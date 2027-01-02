package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/webdav"
)

// webDAVHandler authenticates with the existing Basic Auth / guest policy and
// applies the existing path visibility rules before dispatching RFC 4918.
func (s *Server) webDAVHandler() http.Handler {
	locks := webdav.NewMemLS()
	var personal sync.Map
	dav := &webdav.Handler{
		FileSystem: secureDAVFS{server: s},
		LockSystem: locks,
		Logger: func(r *http.Request, err error) {
			if err != nil {
				dlog("webdav %s %s: %v", r.Method, r.URL.Path, err)
			}
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions && (r.RequestURI == "*" || r.URL.Path == "*") {
			w.Header().Set("DAV", "1, 2")
			w.Header().Set("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, MKCOL, COPY, MOVE, LOCK, UNLOCK, PROPPATCH")
			w.WriteHeader(http.StatusOK)
			return
		}
		// Some WebDAV clients build "//" or "/." when the configured base URL
		// already ends with a slash. Treat those root variants as the root.
		if path.Clean("/"+r.URL.Path) == "/" && r.URL.Path != "/" {
			r = r.Clone(r.Context())
			r.URL.Path = "/"
			r.URL.RawPath = ""
		}
		if debugEnabled() {
			info := &debugReqInfo{}
			r = r.WithContext(context.WithValue(r.Context(), debugReqKey{}, info))
			lw := &logWriter{ResponseWriter: w}
			w = lw
			start := time.Now()
			defer func() {
				st := lw.status
				if st == 0 {
					st = 200
				}
				dlog("%s %s %s -> %d %dB user=%q perms=%s %s [webdav]", clientIP(r), r.Method, r.URL.RequestURI(), st, lw.bytes, info.user, info.perms.String(), time.Since(start).Round(time.Millisecond))
			}()
		}
		if s.isBanned(clientIP(r)) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		perm, user, logged, failed := s.auth(r)
		if failed || (!logged && perm == 0 && len(s.liveCfg().users) > 0) {
			w.Header().Set("WWW-Authenticate", `Basic realm="webd-go WebDAV", charset="UTF-8"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		live := s.liveCfg()
		route := live.privateRoute(r.URL.Path)
		if r.URL.Path != "/" {
			up, code := s.resolveUserPathInfo(user, r.URL.Path, perm)
			if code != 0 {
				http.NotFound(w, r)
				return
			}
			perm = up.perms
			if route == "@users" && r.Method != "OPTIONS" && r.Method != "GET" && r.Method != "HEAD" && r.Method != "PROPFIND" {
				http.Error(w, "read-only private view", 403)
				return
			}
			if route == "@users" {
				s.auditPrivateRead(user, "webdav", up, clientIP(r))
			}
		}
		if !perm.Has(PermL) && !perm.Has(PermR) {
			http.Error(w, "forbidden", 403)
			return
		}
		var required Perm
		switch r.Method {
		case "OPTIONS":
		case "GET", "HEAD":
			required = PermR
		case "PROPFIND":
			required = PermL
		case "PUT", "MKCOL", "LOCK", "UNLOCK", "PROPPATCH":
			required = PermU
		case "DELETE":
			required = PermM
		case "MOVE", "COPY":
			required = PermM | PermU
			if r.Method == "COPY" {
				required |= PermR | PermL
			}
		default:
			http.Error(w, "method not allowed", 405)
			return
		}
		if perm&required != required {
			http.Error(w, "forbidden", 403)
			return
		}
		shared := len(live.shares) > 0 || route != ""
		privateRootWrite := route == "@private" && path.Clean(r.URL.Path) == "/@private"
		if strings.Contains(r.URL.Path, "\\") || (required&(PermM|PermU) != 0 && (davProtectedRoot(r.URL.Path, shared) && route != "@private" || privateRootWrite)) {
			http.Error(w, "protected root", 403)
			return
		}
		if r.Method == "MOVE" || r.Method == "COPY" {
			dst, err := url.Parse(r.Header.Get("Destination"))
			if err != nil || !strings.HasPrefix(dst.Path, "/") {
				http.Error(w, "invalid destination", 400)
				return
			}
			srcPath := strings.ToLower(path.Clean(r.URL.Path))
			dstPath := strings.ToLower(path.Clean(dst.Path))
			if live.privateRoute(dst.Path) != route || davProtectedRoot(dst.Path, shared) || strings.HasPrefix(srcPath+"/", dstPath+"/") || strings.HasPrefix(dstPath+"/", srcPath+"/") || (shared && davShareID(dst.Path) != davShareID(r.URL.Path)) || (route == "@shared" && privateShareOwner(dst.Path) != privateShareOwner(r.URL.Path)) || (!shared && path.Dir(dstPath) == "/" && !s.liveCfg().allowRootUpload) {
				http.Error(w, "forbidden destination", 403)
				return
			}
		}
		requestDAV := *dav
		if route == "@private" {
			ls, _ := personal.LoadOrStore(user, webdav.NewMemLS())
			requestDAV.LockSystem = ls.(webdav.LockSystem)
		}
		quotaExceededFlag := &atomic.Bool{}
		preconditionFailed := &atomic.Bool{}
		requestDAV.FileSystem = secureDAVFS{server: s, perms: perm, user: user, ip: clientIP(r), quotaExceeded: quotaExceededFlag, preconditionFailed: preconditionFailed}
		w = davQuotaWriter{ResponseWriter: w, quota: quotaExceededFlag, precondition: preconditionFailed}
		if r.Method == "PUT" {
			tracked := &trackedBody{ReadCloser: r.Body, headers: r.Header.Clone()}
			r = r.Clone(context.WithValue(r.Context(), uploadBodyKey{}, tracked))
			r.Body = tracked
		}
		// An omitted PROPFIND Depth means infinity in the handler. Cap it at one
		// level so opening the 75TB share root cannot recursively walk the tree.
		if r.Method == "PROPFIND" && (r.Header.Get("Depth") == "" || strings.EqualFold(r.Header.Get("Depth"), "infinity")) {
			r = r.Clone(r.Context())
			r.Header.Set("Depth", "1")
		}
		if r.Method == "COPY" {
			r = r.WithContext(context.WithValue(r.Context(), davAuditActionKey{}, "copy"))
		}
		requestDAV.ServeHTTP(w, r)
	})
}

func privateShareOwner(name string) string {
	parts := strings.Split(strings.Trim(path.Clean("/"+name), "/"), "/")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}
func davShareID(name string) string {
	id, _, _ := strings.Cut(strings.TrimPrefix(path.Clean(name), "/"), "/")
	return id
}
func davProtectedRoot(name string, shared bool) bool {
	p := path.Clean("/" + name)
	return p == "/" || (shared && path.Dir(p) == "/")
}

type secureDAVFS struct {
	server             *Server
	perms              Perm
	user               string
	ip                 string
	quotaExceeded      *atomic.Bool
	preconditionFailed *atomic.Bool
}
type davQuotaWriter struct {
	http.ResponseWriter
	quota        *atomic.Bool
	precondition *atomic.Bool
}

func (w davQuotaWriter) WriteHeader(code int) {
	if w.precondition != nil && w.precondition.Load() && code >= 400 {
		code = http.StatusPreconditionFailed
	} else if code == http.StatusMethodNotAllowed && w.quota != nil && w.quota.Load() {
		code = 507
	}
	w.ResponseWriter.WriteHeader(code)
}

func (fs secureDAVFS) resolved(name string) (string, string, error) {
	if name == "/" || name == "" {
		return "", fs.server.root, nil
	}
	if strings.Contains(name, "\\") {
		return "", "", os.ErrPermission
	}
	rel, full, _, code := fs.server.resolveUserPath(fs.user, name, fs.perms)
	if code != 0 {
		return "", "", os.ErrPermission
	}
	return rel, full, nil
}

func (fs secureDAVFS) Mkdir(ctx context.Context, name string, mode os.FileMode) error {
	rel, full, err := fs.resolved(name)
	if err != nil || rel == "" {
		return os.ErrPermission
	}
	if !validWinName(path.Base(rel)) {
		return os.ErrInvalid
	}
	unlock := fs.server.lockFile(full, true)
	defer unlock()
	if err := os.Mkdir(full, mode.Perm()); err != nil {
		return err
	}
	fs.server.recordAudit(fs.user, "webdav", "mkdir", name, "", fs.ip)
	return nil
}

func (fs secureDAVFS) OpenFile(ctx context.Context, name string, flag int, mode os.FileMode) (webdav.File, error) {
	live := fs.server.liveCfg()
	users := live.private && path.Clean("/"+name) == "/@users"
	sharedRoot := live.private && path.Clean("/"+name) == "/@shared"
	ownerRoot := live.private && strings.HasPrefix(path.Clean("/"+name), "/@shared/") && strings.Count(path.Clean("/"+name), "/") == 2
	if (users || sharedRoot || ownerRoot || len(live.shares) > 0 && (name == "/" || name == "")) && flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) == 0 {
		if users {
			if _, _, err := fs.resolved(name); err != nil {
				return nil, err
			}
		}
		return &davVirtualRoot{fs: fs, users: users, shared: sharedRoot, ownerRoot: ownerRoot, virtual: name}, nil
	}
	rel, full, err := fs.resolved(name)
	if err != nil {
		return nil, err
	}
	if rel == "" && flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0 {
		return nil, os.ErrPermission
	}
	if strings.Contains(rel, "/.Trash/") || strings.HasPrefix(rel, ".Trash/") || strings.HasPrefix(path.Base(rel), ".webd-upload-") {
		return nil, os.ErrNotExist
	}
	if !validWinName(path.Base(rel)) {
		return nil, os.ErrInvalid
	}
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) == 0 {
		unlock := fs.server.lockFile(full, false)
		f, err := os.Open(full)
		if err != nil {
			unlock()
			return nil, err
		}
		if st, e := f.Stat(); e == nil && st.IsDir() {
			return &davReadDirFile{File: f, fs: fs, virtual: name, unlock: unlock}, nil
		}
		return &davLockedFile{File: f, unlock: unlock}, nil
	}
	if !fs.perms.Has(PermU) || rel == "" || ((path.Dir(rel) == "." && !fs.server.liveCfg().allowRootUpload) && !isPrivateStore(rel)) {
		return nil, os.ErrPermission
	}
	if st, err := os.Stat(full); err == nil && st.IsDir() {
		return nil, os.ErrPermission
	}
	token := make([]byte, 12)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	tmp := filepath.Join(filepath.Dir(full), ".webd-upload-"+hex.EncodeToString(token))
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, mode.Perm())
	if err != nil {
		return nil, err
	}
	body, _ := ctx.Value(uploadBodyKey{}).(*trackedBody)
	action, _ := ctx.Value(davAuditActionKey{}).(string)
	if action == "" {
		action = "upload"
	}
	return &davUploadFile{File: f, fs: fs, rel: rel, virtual: name, full: full, temp: tmp, body: body, auditAction: action, preconditionFailed: fs.preconditionFailed}, nil
}

type davLockedFile struct {
	*os.File
	unlock func()
}

func (f *davLockedFile) Close() error                         { e := f.File.Close(); f.unlock(); return e }
func (f *davLockedFile) Readdir(n int) ([]os.FileInfo, error) { return f.File.Readdir(n) }
func (f *davLockedFile) Readdirnames(n int) ([]string, error) { return f.File.Readdirnames(n) }

type davFileInfo struct {
	name string
	dir  bool
}

type davNamedFileInfo struct {
	os.FileInfo
	name string
}

func (i davNamedFileInfo) Name() string { return i.name }

func (i davFileInfo) Name() string { return i.name }
func (i davFileInfo) Size() int64  { return 0 }
func (i davFileInfo) Mode() os.FileMode {
	if i.dir {
		return os.ModeDir | 0555
	}
	return 0444
}
func (i davFileInfo) ModTime() time.Time { return time.Time{} }
func (i davFileInfo) IsDir() bool        { return i.dir }
func (i davFileInfo) Sys() any           { return nil }

type davVirtualRoot struct {
	users     bool
	shared    bool
	ownerRoot bool
	virtual   string
	fs        secureDAVFS
	pos       int
	items     []os.FileInfo
}

func (f *davVirtualRoot) Close() error                   { return nil }
func (f *davVirtualRoot) Read([]byte) (int, error)       { return 0, os.ErrInvalid }
func (f *davVirtualRoot) Seek(int64, int) (int64, error) { return 0, os.ErrInvalid }
func (f *davVirtualRoot) Write([]byte) (int, error)      { return 0, os.ErrPermission }
func (f *davVirtualRoot) Stat() (os.FileInfo, error)     { return davFileInfo{name: "/", dir: true}, nil }
func (f *davVirtualRoot) Readdir(count int) ([]os.FileInfo, error) {
	if f.items == nil {
		live := f.fs.server.liveCfg()
		if f.shared {
			seen := map[string]bool{}
			for _, g := range live.privateSharesFor(f.fs.user) {
				if !seen[g.Owner] {
					f.items = append(f.items, davFileInfo{name: g.Owner, dir: true})
					seen[g.Owner] = true
				}
			}
		}
		if f.ownerRoot {
			owner := path.Base(f.virtual)
			seen := map[string]bool{}
			for _, g := range live.privateOwnerShares(f.fs.user, owner) {
				part, _, _ := strings.Cut(g.Path, "/")
				if part != "" && !seen[part] {
					f.items = append(f.items, davFileInfo{name: part, dir: true})
					seen[part] = true
				}
			}
		}
		for _, e := range live.privateEntries(f.fs.user, f.users) {
			f.items = append(f.items, davFileInfo{name: e.Name, dir: true})
		}
		if !f.users {
			folders := f.fs.server.shareFolders(f.fs.user)
			for id := range live.shares {
				if live.privateRoute(id) != "" {
					continue
				}
				if p, ok := f.fs.server.sharePermission(f.fs.user, id); ok && p.Has(PermL) && f.fs.perms.Has(PermL) {
					name := folders[id]
					if name == "" {
						name = id
					}
					f.items = append(f.items, davFileInfo{name: name, dir: true})
				}
			}
		}
		sort.Slice(f.items, func(i, j int) bool { return f.items[i].Name() < f.items[j].Name() })
	}
	if f.pos >= len(f.items) {
		if count > 0 {
			return nil, io.EOF
		}
		return nil, nil
	}
	start := f.pos
	if count <= 0 || start+count > len(f.items) {
		f.pos = len(f.items)
	} else {
		f.pos += count
	}
	return f.items[start:f.pos], nil
}

type davReadDirFile struct {
	*os.File
	fs       secureDAVFS
	virtual  string
	injected bool
	unlock   func()
}

func (f *davReadDirFile) Close() error {
	e := f.File.Close()
	if f.unlock != nil {
		f.unlock()
	}
	return e
}
func (f *davReadDirFile) Stat() (os.FileInfo, error) {
	st, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return f.fs.virtualFileInfo(f.virtual, st), nil
}
func (f *davReadDirFile) Readdir(count int) ([]os.FileInfo, error) {
	live := f.fs.server.liveCfg()
	root := f.virtual == "/" || f.virtual == ""
	if root && !f.injected && live.private {
		f.injected = true
		es := live.privateEntries(f.fs.user, false)
		if len(es) > 0 {
			var out []os.FileInfo
			for _, e := range es {
				out = append(out, davFileInfo{name: e.Name, dir: true})
			}
			if count <= 0 {
				more, err := f.Readdir(count)
				return append(out, more...), err
			}
			return out, nil
		}
	}
	entries, err := f.File.Readdir(count)
	if err != nil && len(entries) == 0 {
		return entries, err
	}
	filtered := entries[:0]
	for _, entry := range entries {
		if root && live.privateRoute(entry.Name()) != "" {
			continue
		}
		child := path.Join(f.virtual, entry.Name())
		if _, _, err := f.fs.resolved(child); err != nil || strings.HasPrefix(entry.Name(), ".webd-upload-") {
			continue
		}
		filtered = append(filtered, entry)
	}
	return filtered, err
}

type uploadBodyKey struct{}
type davAuditActionKey struct{}

type trackedBody struct {
	io.ReadCloser
	headers http.Header
	mu      sync.Mutex
	err     error
}

func (b *trackedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err != nil && err != io.EOF {
		b.mu.Lock()
		b.err = err
		b.mu.Unlock()
	}
	return n, err
}

func (b *trackedBody) failed() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.err != nil
}

type davUploadFile struct {
	*os.File
	fs                 secureDAVFS
	rel, full, temp    string
	virtual            string
	body               *trackedBody
	writeErr           error
	auditAction        string
	preconditionFailed *atomic.Bool
}

func (f *davUploadFile) Write(b []byte) (int, error) {
	n, err := f.File.Write(b)
	if err != nil {
		f.writeErr = err
	}
	return n, err
}

// Override the embedded file's fast path so copy errors abort publication too.
func (f *davUploadFile) ReadFrom(r io.Reader) (int64, error) {
	n, err := f.File.ReadFrom(r)
	if err != nil {
		f.writeErr = err
	}
	return n, err
}

func (f *davUploadFile) Close() error {
	if err := f.File.Close(); err != nil {
		_ = os.Remove(f.temp)
		return err
	}
	if f.writeErr != nil || (f.body != nil && f.body.failed()) {
		_ = os.Remove(f.temp)
		return errors.New("incomplete WebDAV upload discarded")
	}
	up, code := f.fs.server.resolveUserPathInfo(f.fs.user, f.virtual, f.fs.perms)
	if code != 0 {
		return os.ErrPermission
	}
	quotaUnlock, quotaErr := f.fs.server.lockPrivateWrite(f.fs.user, up)
	if quotaErr != nil {
		_ = os.Remove(f.temp)
		return quotaErr
	}
	defer quotaUnlock()
	unlockFile := f.fs.server.lockFile(f.full, true)
	defer unlockFile()
	if f.body != nil {
		ok, e := preconditionsOK(f.body.headers, f.full)
		if e != nil {
			_ = os.Remove(f.temp)
			return e
		}
		if !ok {
			_ = os.Remove(f.temp)
			if f.preconditionFailed != nil {
				f.preconditionFailed.Store(true)
			}
			return errors.New("write precondition failed")
		}
	}
	tmpInfo, quotaErr := os.Stat(f.temp)
	if quotaErr == nil {
		quotaErr = f.fs.server.checkPrivateQuota(f.fs.user, up, tmpInfo.Size())
	}
	if quotaErr != nil {
		_ = os.Remove(f.temp)
		if strings.Contains(quotaErr.Error(), "quota exceeded") && f.fs.quotaExceeded != nil {
			f.fs.quotaExceeded.Store(true)
		}
		return quotaErr
	}
	var backup string
	if st, err := os.Lstat(f.full); err == nil {
		if err := f.fs.server.archiveVersion(f.fs.user, f.virtual, f.fs.perms, f.full, f.rel, "webdav"); err != nil {
			_ = os.Remove(f.temp)
			return err
		}

		if !st.Mode().IsRegular() {
			_ = os.Remove(f.temp)
			return os.ErrPermission
		}
		backup, _, err = f.fs.server.moveToTrash(f.full, f.rel, f.fs.user, f.virtual)
		if err != nil {
			_ = os.Remove(f.temp)
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(f.temp)
		return err
	}
	if err := os.Rename(f.temp, f.full); err != nil {
		_ = os.Remove(f.temp)
		if backup != "" {
			_ = os.Rename(backup, f.full)
		}
		return err
	}
	f.fs.server.recordAudit(f.fs.user, "webdav", f.auditAction, f.virtual, "", f.fs.ip)
	return nil
}

func (fs secureDAVFS) RemoveAll(ctx context.Context, name string) error {
	rel, full, err := fs.resolved(name)
	if err != nil || rel == "" {
		return os.ErrPermission
	}
	unlock := fs.server.lockFile(full, true)
	defer unlock()
	if _, err := os.Lstat(full); err != nil {
		return err
	}
	_, trash, err := fs.server.moveToTrash(full, rel, fs.user, name)
	if err != nil {
		return err
	}
	fs.server.recordAudit(fs.user, "webdav", "delete", name, trash, fs.ip)
	return nil
}

func (fs secureDAVFS) Rename(ctx context.Context, oldName, newName string) error {
	oldRel, oldFull, err := fs.resolved(oldName)
	if err != nil || oldRel == "" {
		return os.ErrPermission
	}
	newRel, newFull, err := fs.resolved(newName)
	if err != nil || newRel == "" || !validWinName(path.Base(newRel)) {
		return os.ErrPermission
	}
	if oldRel == newRel {
		return nil
	}
	unlock := fs.server.lockFile(commonLockPath(oldFull, newFull), true)
	defer unlock()
	if _, err := os.Lstat(newFull); err == nil {
		return os.ErrExist
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(oldFull, newFull); err != nil {
		return err
	}
	fs.server.recordAudit(fs.user, "webdav", "move", oldName, newName, fs.ip)
	return nil
}

func (fs secureDAVFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	clean := path.Clean("/" + name)
	if fs.server.liveCfg().private && (clean == "/@users" || clean == "/@shared" || strings.HasPrefix(clean, "/@shared/")) {
		if _, _, err := fs.resolved(name); err != nil {
			return nil, err
		}
		return davFileInfo{name: path.Base(clean), dir: true}, nil
	}
	if fs.server.liveCfg().private && path.Clean("/"+name) == "/@users" {
		if _, _, err := fs.resolved(name); err != nil {
			return nil, err
		}
		return davFileInfo{name: "@users", dir: true}, nil
	}
	if len(fs.server.liveCfg().shares) > 0 && (name == "/" || name == "") {
		return davFileInfo{name: "/", dir: true}, nil
	}
	_, full, err := fs.resolved(name)
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(full)
	if err != nil {
		return nil, err
	}
	return fs.virtualFileInfo(name, st), nil
}

func (fs secureDAVFS) virtualFileInfo(name string, st os.FileInfo) os.FileInfo {
	if st == nil {
		return nil
	}
	if up, code := fs.server.resolveUserPathInfo(fs.user, name, fs.perms); code == 0 && up.shareID != "" && !strings.HasPrefix(up.shareID, "private:") && up.shareRel == "" {
		base := path.Base(path.Clean("/" + name))
		if base != "" && base != "/" && base != "." {
			return davNamedFileInfo{FileInfo: st, name: base}
		}
	}
	return st
}

func webDAVTLSFiles(cfg *Config) (cert, key string) {
	cert, key = cfg.WebDAVTLSCert, cfg.WebDAVTLSKey
	base := configDiskPath(cfg)
	if base == "" {
		base = cfg.Path
	}
	if cert != "" && !filepath.IsAbs(cert) {
		cert = filepath.Join(filepath.Dir(base), cert)
	}
	if key != "" && !filepath.IsAbs(key) {
		key = filepath.Join(filepath.Dir(base), key)
	}
	return cert, key
}
