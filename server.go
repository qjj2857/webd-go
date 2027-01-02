package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

//go:embed web/index.html
var indexHTML []byte

const maxEditSize = 1 << 20 // 1MB

var textExts = map[string]bool{
	"txt": true, "md": true, "markdown": true, "json": true, "log": true,
	"ini": true, "conf": true, "cfg": true, "yaml": true, "yml": true,
	"xml": true, "csv": true, "tsv": true, "properties": true, "toml": true,
	"go": true, "py": true, "js": true, "mjs": true, "ts": true, "tsx": true,
	"jsx": true, "css": true, "sh": true, "bat": true,
	"cmd": true, "c": true, "h": true, "cpp": true, "hpp": true, "cc": true,
	"java": true, "php": true, "rs": true, "sql": true, "lua": true, "pl": true,
	"rb": true, "vue": true, "nfo": true, "srt": true, "ass": true, "iss": true,
}

func extOf(name string) string {
	i := strings.LastIndexByte(name, '.')
	if i < 0 || i == len(name)-1 {
		return ""
	}
	return strings.ToLower(name[i+1:])
}

func isTextExt(name string) bool { return textExts[extOf(name)] }

func contentTypeOf(name string) string {
	switch extOf(name) {
	case "png":
		return "image/png"
	case "jpg", "jpeg":
		return "image/jpeg"
	case "gif":
		return "image/gif"
	case "webp":
		return "image/webp"
	case "avif":
		return "image/avif"
	case "bmp":
		return "image/bmp"
	case "ico":
		return "image/x-icon"
	case "pdf":
		return "application/pdf"
	case "html", "htm":
		return "text/html; charset=utf-8"
	case "css":
		return "text/css; charset=utf-8"
	case "js", "mjs":
		return "text/javascript; charset=utf-8"
	case "json":
		return "application/json; charset=utf-8"
	case "xml":
		return "application/xml; charset=utf-8"
	case "svg":
		return "image/svg+xml"
	case "woff":
		return "font/woff"
	case "woff2":
		return "font/woff2"
	case "ttf":
		return "font/ttf"
	case "otf":
		return "font/otf"
	case "wasm":
		return "application/wasm"
	}
	if isTextExt(name) {
		return "text/plain; charset=utf-8"
	}
	return "application/octet-stream"
}

func hiddenPath(rel string) bool {
	for _, seg := range strings.Split(rel, "/") {
		if strings.HasPrefix(seg, ".") && seg != "." && seg != ".." {
			return true
		}
	}
	return false
}

// isTrash reports whether rel points at the recycle bin. On Windows the
// comparison is case-insensitive because the filesystem is; on other systems
// ".trash" is a distinct ordinary (hidden) directory, not the recycle bin.
func isTrash(rel string) bool {
	first := rel
	if i := strings.IndexByte(rel, '/'); i >= 0 {
		first = rel[:i]
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(first, ".Trash")
	}
	return first == ".Trash"
}

type session struct {
	user  string
	perms Perm
	exp   time.Time
}

type failRec struct {
	n  int
	at time.Time
}

const (
	loginFailWindow    = 10 * time.Minute
	basicFailThreshold = 30
)

type Server struct {
	cfg              *Config
	root             string
	rootReal         string
	global           *pace
	stats            *tracker
	live             atomic.Pointer[liveConfig]
	confMu           sync.Mutex // serializes config file read/rewrite (reload vs save bans)
	adminConfigMu    sync.Mutex // serializes admin config save + reload transactions
	trashMu          sync.Mutex
	fileLocks        fileLockTable
	versionMu        sync.Mutex
	privateQuotaMu   sync.Mutex
	privateUserLocks sync.Map
	auditMu          sync.Mutex
	search           *searchIndex
	mu               sync.Mutex
	sessions         map[string]session
	bans             map[string]time.Time
	fails            map[string]failRec
	bfail            map[string]failRec
}

func newServer(cfg *Config) *Server {
	s := &Server{
		cfg:      cfg,
		root:     cfg.Root,
		global:   newPace(cfg.MaxSpeed),
		stats:    newTracker(),
		sessions: map[string]session{},
		bans:     map[string]time.Time{},
		fails:    map[string]failRec{},
		bfail:    map[string]failRec{},
	}
	s.live.Store(liveConfigFrom(cfg))
	s.rootReal = cfg.Root
	if rp, err := filepath.EvalSymlinks(cfg.Root); err == nil {
		s.rootReal = rp
	}
	s.search = newSearchIndex(s)
	for ip, until := range cfg.Bans {
		if time.Now().Unix() < until {
			s.bans[ip] = time.Unix(until, 0)
		}
	}
	return s
}

func clientIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

func (s *Server) isBanned(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until, ok := s.bans[ip]
	if !ok {
		return false
	}
	if time.Now().Before(until) {
		return true
	}
	// Ban expired: remove it from memory and from the config file.
	delete(s.bans, ip)
	delete(s.fails, ip)
	delete(s.bfail, ip)
	s.saveBansLocked()
	return false
}

func (s *Server) recordFail(ip string) bool {
	s.mu.Lock()
	now := time.Now()
	if until, ok := s.bans[ip]; ok && now.Before(until) {
		s.mu.Unlock()
		return true
	}
	f := s.fails[ip]
	if now.Sub(f.at) > loginFailWindow {
		f = failRec{}
	}
	f.n++
	f.at = now
	if f.n >= 3 {
		until := now.Add(time.Hour)
		s.bans[ip] = until
		delete(s.fails, ip)
		s.saveBansLocked()
		s.mu.Unlock()
		s.recordAlert("web-login-ban", ip, "3 次网页登录失败，已封禁 1 小时", until)
		dlog("ban ip %s for 1 hour (3 failed attempts)", ip)
		return true
	}
	s.fails[ip] = f
	if len(s.fails) > 64 {
		for k, v := range s.fails {
			if now.Sub(v.at) > loginFailWindow {
				delete(s.fails, k)
			}
		}
	}
	s.mu.Unlock()
	return false
}

// recordBasicFail counts wrong Basic Auth credentials separately from the web
// login counter: a much higher threshold stops password brute-forcing scripts
// without letting a single stale device lock out a shared NAT address.
// Only requests that actually carry a wrong Authorization header reach this
// function; anonymous downloads without credentials are never counted here
// (intentional — see auth and ServeHTTP).
func (s *Server) recordBasicFail(ip string) bool {
	s.mu.Lock()
	now := time.Now()
	if until, ok := s.bans[ip]; ok && now.Before(until) {
		s.mu.Unlock()
		return true
	}
	f := s.bfail[ip]
	if now.Sub(f.at) > loginFailWindow {
		f = failRec{}
	}
	f.n++
	f.at = now
	if f.n >= basicFailThreshold {
		until := now.Add(time.Hour)
		s.bans[ip] = until
		delete(s.bfail, ip)
		delete(s.fails, ip)
		s.saveBansLocked()
		s.mu.Unlock()
		s.recordAlert("basic-auth-ban", ip, fmt.Sprintf("%d 次 HTTP Basic 认证失败，已封禁 1 小时", basicFailThreshold), until)
		dlog("ban ip %s for 1 hour (%d failed basic auth attempts)", ip, basicFailThreshold)
		return true
	}
	s.bfail[ip] = f
	if len(s.bfail) > 64 {
		for k, v := range s.bfail {
			if now.Sub(v.at) > loginFailWindow {
				delete(s.bfail, k)
			}
		}
	}
	s.mu.Unlock()
	return false
}

func (s *Server) clearFail(ip string) {
	s.mu.Lock()
	delete(s.fails, ip)
	delete(s.bfail, ip)
	s.mu.Unlock()
}

// saveBansLocked rewrites the config file, replacing all Webd.Ban lines with the active bans.
// It writes a temp file first and renames it over the config to avoid truncating the config.
func (s *Server) saveBansLocked() {
	if s.cfg.Path == "" {
		return
	}
	s.confMu.Lock()
	defer s.confMu.Unlock()
	data, err := os.ReadFile(s.cfg.Path)
	if err != nil {
		// Never create a config file that did not exist; keep the ban in memory only.
		dlog("save bans: read %s: %v", s.cfg.Path, err)
		return
	}
	var out []string
	for _, ln := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ln)), "webd.ban") {
			continue
		}
		out = append(out, ln)
	}
	ips := make([]string, 0, len(s.bans))
	for ip := range s.bans {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		out = append(out, fmt.Sprintf("Webd.Ban %s %d", ip, s.bans[ip].Unix()))
	}
	tmp := s.cfg.Path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(out, "\n")+"\n"), 0644); err != nil {
		dlog("save bans: write %s: %v", tmp, err)
		return
	}
	if err := os.Rename(tmp, s.cfg.Path); err != nil {
		dlog("save bans: rename %s: %v", s.cfg.Path, err)
		_ = os.Remove(tmp)
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
			dlog("%s %s %s -> %d %dB user=%q perms=%s %s", clientIP(r), r.Method, r.URL.RequestURI(), st, lw.bytes, info.user, info.perms.String(), time.Since(start).Round(time.Millisecond))
		}()
	}
	// Security policy (INTENTIONAL — do not "fix" this into counting anonymous
	// requests or into removing the ban):
	//   - Anonymous requests with no credentials (e.g. plain wget/curl download
	//     of a known path) never increment any failure counter and are served
	//     with the configured guest permissions (Webd.Guest, even when users
	//     exist). Missing auth headers are never treated as a failed login.
	//   - Only repeated WRONG credentials from an IP trigger a ban: 3 failed web
	//     logins or 30 failed Basic auth attempts within 10 minutes (separate
	//     counters; see recordFail / recordBasicFail).
	//   - Once an IP is banned, every request from that IP, including anonymous
	//     downloads, returns 403 for 1 hour. That is the intended effect of the ban.
	if s.isBanned(clientIP(r)) {
		dlog("reject banned ip %s", clientIP(r))
		httpErr(w, 403, "too many failed login attempts, IP banned for 1 hour")
		return
	}
	if (r.Method == http.MethodPost || r.Method == http.MethodPut) && !sameOrigin(r, s.liveCfg().hosts) {
		dlog("reject cross-origin %s %s from %s", r.Method, r.URL.RequestURI(), r.Header.Get("Origin"))
		httpErr(w, 403, "cross-origin request denied")
		return
	}
	p := r.URL.Path
	switch p {
	case "/", "/index.html":
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Write(indexHTML)
			return
		}
	case "/api/list":
		s.handleList(w, r)
		return
	case "/api/exists":
		s.handleExists(w, r)
		return
	case "/api/search":
		s.handleSearch(w, r)
		return
	case "/api/search/status":
		s.handleSearchStatus(w, r)
		return
	case "/api/ui-config":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpErr(w, 405, "method not allowed")
			return
		}
		lc := s.liveCfg()
		writeJSON(w, 200, map[string]any{"browser_title": lc.browserTitle, "brand_text": lc.brandText, "trash_days": lc.trashDays})
		return
	case "/api/me":
		perm, user, logged, _ := s.auth(r)
		writeJSON(w, 200, map[string]any{"perms": perm.String(), "user": user, "logged": logged, "is_admin": s.liveCfg().isAdmin(user)})
		return
	case "/api/login":
		s.handleLogin(w, r)
		return
	case "/api/logout":
		s.handleLogout(w, r)
		return
	case "/api/qr.png":
		s.handleQR(w, r)
		return
	case "/api/zip":
		s.handleZip(w, r)
		return
	case "/favicon.ico":
		w.Header().Set("Content-Type", "image/x-icon")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(appIcon)
		return
	case "/qrcode.js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(qrJS)
		return
	case "/api/admin/overview":
		s.handleAdminOverview(w, r)
		return
	case "/api/admin/reload":
		s.handleAdminReload(w, r)
		return
	case "/api/admin/config":
		s.handleAdminConfig(w, r)
		return
	case "/api/admin/audit":
		s.handleAdminAudit(w, r)
		return
	case "/api/admin/alerts":
		s.handleAdminAlerts(w, r)
		return
	case "/api/private/shares":
		s.handlePrivateShares(w, r)
		return
	case "/api/trash":
		s.handleTrash(w, r)
		return
	case "/api/versions":
		s.handleVersions(w, r)
		return
	case "/api/version/content":
		s.handleVersionContent(w, r)
		return
	case "/api/version/restore":
		s.handleVersionRestore(w, r)
		return
	case "/api/lanip":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			httpErr(w, 405, "method not allowed")
			return
		}
		writeJSON(w, 200, map[string]string{"ip": lanIPFor(s.cfg)})
		return
	}

	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		if strings.HasPrefix(p, "/api/") {
			httpErr(w, 404, "not found")
			return
		}
		q := r.URL.Query()
		if r.Method == http.MethodPost && (q.Has("mkdir") || q.Has("rename") || q.Has("delete")) {
			s.handleOps(w, r)
			return
		}
		s.handleUpload(w, r)
		return
	}
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		s.handleDownload(w, r)
		return
	}
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func sameOrigin(r *http.Request, extraHosts []string) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Host, r.Host) {
		// Guard against DNS rebinding: after evil.example is rebound to the LAN
		// IP, Origin and Host both become evil.example, so matching them is not
		// enough. Browser writes are only accepted on IP literals, localhost,
		// this machine's own hostname, or hostnames listed in Webd.Host.
		return hostTrusted(r.Host, extraHosts)
	}
	// A reverse proxy/port forward may rewrite Host while the browser's Origin
	// keeps the public name; accept that only when the Origin hostname was
	// explicitly configured via Webd.Host.
	return hostListed(u.Host, extraHosts)
}

func hostTrusted(hostport string, extraHosts []string) bool {
	host := hostOnly(hostport)
	if host == "" {
		return false
	}
	if host == "localhost" || net.ParseIP(host) != nil {
		return true
	}
	if hn, err := os.Hostname(); err == nil && hn != "" && strings.EqualFold(host, hostOnly(hn)) {
		return true
	}
	return hostListed(hostport, extraHosts)
}

func hostListed(hostport string, extraHosts []string) bool {
	host := hostOnly(hostport)
	if host == "" {
		return false
	}
	for _, h := range extraHosts {
		p := hostOnly(h)
		if p == "" {
			continue
		}
		if p == host {
			return true
		}
		// "*.example.com" trusts any subdomain of example.com, but not the
		// apex itself and not lookalikes such as example.com.evil.com.
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if len(suffix) > 1 && strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

// hostOnly strips the port, surrounding IPv6 brackets and a trailing dot, and
// lowercases the hostname.
func hostOnly(hostport string) string {
	s := strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	} else if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		s = strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
	}
	return strings.ToLower(strings.TrimSuffix(s, "."))
}

func passEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// auth resolves permissions for a request. Intentional design notes:
//   - No Authorization header and no session cookie -> guest permissions
//     (exactly Webd.Guest, whether or not users are configured), with NO
//     failure counting: anonymous wget/curl downloads keep working even after
//     other clients on the same NAT sent wrong Basic credentials.
//   - Wrong Basic credentials are counted separately via recordBasicFail with
//     a high threshold (30 per 10 minutes); a valid login/Basic clears both
//     login and Basic failure counters.
//   - When no Webd.User is configured, any Authorization header is ignored and
//     the request falls through to guest permissions.
func (s *Server) auth(r *http.Request) (perm Perm, user string, logged, failed bool) {
	defer func() { debugSetIdentity(r, perm, user) }()
	lc := s.liveCfg()
	if name, pass, ok := r.BasicAuth(); ok && len(lc.users) > 0 {
		for _, u := range lc.users {
			if u.Name == name && passEqual(u.Pass, pass) {
				s.clearFail(clientIP(r))
				return u.Perms, name, true, false
			}
		}
		ip := clientIP(r)
		s.recordBasicFail(ip)
		dlog("basic auth failed: user=%q ip=%s", name, ip)
		return 0, "", false, true
	}
	if c, err := r.Cookie("u"); err == nil && c.Value != "" {
		s.mu.Lock()
		sess, ok := s.sessions[c.Value]
		if ok && time.Now().After(sess.exp) {
			// Drop expired sessions lazily so they do not accumulate forever.
			delete(s.sessions, c.Value)
			ok = false
		}
		s.mu.Unlock()
		if ok {
			return sess.perms, sess.user, true, false
		}
	}
	// Anonymous visitors get exactly the configured Webd.Guest permissions,
	// whether or not Webd.User entries exist. This branch never records a
	// failure: anonymous wget/curl downloads are not failed logins.
	return lc.guest, "", false, false
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// internalErr logs the real error and returns a generic message so local paths
// and OS details never leak to clients.
func internalErr(w http.ResponseWriter, op string, err error) {
	dlog("%s: %v", op, err)
	httpErr(w, 500, "internal error")
}

func httpPathErr(w http.ResponseWriter, code int) {
	if code == http.StatusNotFound {
		httpErr(w, code, "not found")
		return
	}
	httpErr(w, code, "bad path")
}

// cleanTempUploads removes leftover ".webd-upload-*" files from uploads interrupted by a crash.
func cleanTempUploads(root string) int {
	return cleanTempUploadsBefore(root, time.Time{})
}

// cleanTempUploadsBefore removes leftover ".webd-upload-*" files last modified
// before cutoff. A zero cutoff removes matching files regardless of age. The
// startup cleanup passes the process start time so a background scan can never
// delete temp files created by uploads in the current run.
func cleanTempUploadsBefore(root string, cutoff time.Time) int {
	n := 0
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && isTrash(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type().IsRegular() && strings.HasPrefix(d.Name(), ".webd-upload-") {
			if !cutoff.IsZero() {
				if info, ierr := d.Info(); ierr != nil || !info.ModTime().Before(cutoff) {
					return nil
				}
			}
			if os.Remove(p) == nil {
				n++
			}
		}
		return nil
	})
	return n
}

// resolve maps a URL path to a clean relative path and an absolute local path,
// rejecting traversal (".."), absolute/Windows drive paths, ".Trash", hidden
// files without S permission, and symlink/junction escapes or links that point
// at private paths inside the root. The returned code is 0 when allowed, or an
// HTTP status (400 bad path, 404 private path).
func (s *Server) resolve(p string, perm Perm) (rel, full string, code int) {
	if runtime.GOOS == "windows" {
		p = strings.ReplaceAll(p, "\\", "/")
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			dlog("reject path %q: contains '..'", p)
			return "", "", 400
		}
		if runtime.GOOS == "windows" && strings.Contains(seg, ":") {
			dlog("reject path %q: drive/colon segment", p)
			return "", "", 400
		}
	}
	clean := path.Clean("/" + strings.TrimPrefix(p, "/"))
	rel = strings.TrimPrefix(clean, "/")
	if runtime.GOOS == "windows" && rel != "" {
		for _, seg := range strings.Split(rel, "/") {
			if !validWinName(seg) {
				dlog("reject path %q: invalid Windows name %q", p, seg)
				return "", "", 400
			}
		}
	}
	full = filepath.Join(s.root, filepath.FromSlash(rel))
	r, err := filepath.Rel(s.root, full)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(os.PathSeparator)) || filepath.IsAbs(r) {
		dlog("reject path %q: escapes root", p)
		return "", "", 400
	}
	rr, ok := realRel(s.rootReal, full)
	if !ok {
		dlog("reject path %q: symlink escapes root", p)
		return "", "", 400
	}
	// .Trash and dot-files are private no matter how they are reached
	// (direct URL, symlink or directory junction inside the root).
	if internalStore(rel) || internalStore(rr) {
		dlog("reject path %q: trash is private", p)
		return "", "", 400
	}
	if (hiddenPath(rel) || hiddenPath(rr)) && !perm.Has(PermS) {
		dlog("reject path %q: hidden path", p)
		return "", "", 404
	}
	return rel, full, 0
}

func isStateStore(rel string) bool {
	first := strings.Split(filepath.ToSlash(rel), "/")[0]
	if runtime.GOOS == "windows" {
		return strings.EqualFold(first, ".webd-state")
	}
	return first == ".webd-state"
}
func isVersionStore(rel string) bool {
	first := strings.Split(filepath.ToSlash(rel), "/")[0]
	if runtime.GOOS == "windows" {
		return strings.EqualFold(first, ".webd-versions")
	}
	return first == ".webd-versions"
}

// validWinName rejects Windows device names and names ending with a dot or space.
func validWinName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return true
	}
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 {
			return false
		}
		switch name[i] {
		case '<', '>', '"', '|', '?', '*', ':':
			return false
		}
	}
	base := strings.ToUpper(name)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	switch base {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return false
	}
	return true
}

// realRel resolves existing symlinks/junctions in full and returns the path
// relative to rootReal (slash separated), reporting false if it escapes root.
func realRel(rootReal, full string) (string, bool) {
	p := full
	var rest []string
	for {
		if _, err := os.Lstat(p); err == nil {
			rp, err := resolvedFilePath(p)
			if err != nil {
				return "", false
			}
			p = rp
			break
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", false
		}
		rest = append([]string{filepath.Base(p)}, rest...)
		p = parent
	}
	real := filepath.Join(append([]string{p}, rest...)...)
	r, err := filepath.Rel(rootReal, real)
	if err != nil || r == ".." || strings.HasPrefix(r, ".."+string(os.PathSeparator)) || filepath.IsAbs(r) {
		return "", false
	}
	return filepath.ToSlash(r), true
}

type listEntry struct {
	Name     string `json:"name"`
	Dir      bool   `json:"dir"`
	Size     int64  `json:"size"`
	MTime    int64  `json:"mtime"`
	Editable bool   `json:"editable"`
}

func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpErr(w, 405, "method not allowed")
		return
	}
	perm, user, logged, _ := s.auth(r)
	qp := r.URL.Query().Get("path")
	if qp == "" {
		qp = "/"
	}
	live := s.liveCfg()
	liveShares := live.shares
	if clean, ok := normalizeVirtualPath(qp); ok && live.private && (clean == "@users" || clean == "@shared" || strings.HasPrefix(clean, "@shared/") && strings.Count(clean, "/") == 1) {
		up, code := s.resolveUserPathInfo(user, qp, perm)
		if code != 0 {
			httpPathErr(w, code)
			return
		}
		if clean == "@users" {
			s.auditPrivateRead(user, "web", up, clientIP(r))
			writeJSON(w, 200, map[string]any{"path": "/@users/", "perms": up.perms.String(), "user": user, "logged": logged, "is_admin": live.isAdmin(user), "entries": live.privateEntries(user, true)})
			return
		}
		entries := []listEntry{}
		if clean == "@shared" {
			seen := map[string]bool{}
			for _, g := range live.privateSharesFor(user) {
				if !seen[g.Owner] {
					entries = append(entries, listEntry{Name: g.Owner, Dir: true})
					seen[g.Owner] = true
				}
			}
		} else {
			owner := strings.TrimPrefix(clean, "@shared/")
			seen := map[string]bool{}
			for _, g := range live.privateOwnerShares(user, owner) {
				name := g.Path
				if strings.HasPrefix(name, owner+"/") {
					name = strings.TrimPrefix(name, owner+"/")
				}
				part, _, _ := strings.Cut(name, "/")
				if part != "" && !seen[part] {
					entries = append(entries, listEntry{Name: part, Dir: true})
					seen[part] = true
				}
			}
		}
		writeJSON(w, 200, map[string]any{"path": "/" + clean + "/", "perms": up.perms.String(), "user": user, "logged": logged, "is_admin": live.isAdmin(user), "entries": entries})
		return
	}
	if len(liveShares) > 0 && !live.isAdmin(user) {
		cleanQp, valid := normalizeVirtualPath(qp)
		if !valid {
			httpPathErr(w, 400)
			return
		}
		if cleanQp == "" {
			if !perm.Has(PermL) {
				writeJSON(w, 403, map[string]any{"error": "no list permission", "perms": perm.String(), "user": user, "logged": logged})
				return
			}
			entries := append([]listEntry{}, live.privateEntries(user, false)...)
			folders := s.shareFolders(user)
			for id := range liveShares {
				if live.privateRoute(id) != "" {
					continue
				}
				p, ok := s.sharePermission(user, id)
				if !ok || !p.Has(PermL) || !perm.Has(PermL) {
					continue
				}
				name := folders[id]
				if name == "" {
					name = id
				}
				entries = append(entries, listEntry{Name: name, Dir: true})
			}
			sort.Slice(entries, func(i, j int) bool { return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name) })
			writeJSON(w, 200, map[string]any{"path": "/", "perms": s.effectivePerm(user, perm).String(), "user": user, "logged": logged, "is_admin": live.isAdmin(user), "entries": entries})
			return
		}
	}
	up, code := s.resolveUserPathInfo(user, qp, perm)
	if code != 0 {
		httpPathErr(w, code)
		return
	}
	perm = up.perms
	if !perm.Has(PermL) {
		writeJSON(w, 403, map[string]any{"error": "no list permission", "perms": perm.String(), "user": user, "logged": logged})
		return
	}
	rel, full := up.rel, up.full
	st, err := os.Stat(full)
	if err != nil || !st.IsDir() {
		httpErr(w, 404, "directory not found")
		return
	}
	des, err := os.ReadDir(full)
	if err != nil {
		internalErr(w, "list "+rel, err)
		return
	}
	s.auditPrivateRead(user, "web", up, clientIP(r))
	entries := make([]listEntry, 0, len(des))
	virtualNames := map[string]bool{}
	if up.virtual == "" {
		for _, e := range live.privateEntries(user, false) {
			entries = append(entries, e)
			virtualNames[e.Name] = true
		}
		folders := s.shareFolders(user)
		for id := range liveShares {
			if live.privateRoute(id) != "" {
				continue
			}
			p, ok := s.sharePermission(user, id)
			if !ok || !p.Has(PermL) || !perm.Has(PermL) {
				continue
			}
			name := folders[id]
			if name == "" {
				name = id
			}
			entries = append(entries, listEntry{Name: name, Dir: true})
			virtualNames[name] = true
		}
	}
	for _, de := range des {
		name := de.Name()
		if virtualNames[name] {
			continue
		}
		if strings.HasPrefix(up.shareID, "private:") {
			owner := strings.TrimPrefix(up.shareID, "private:")
			if !live.privateVisible(user, owner, up.shareRel, name) {
				continue
			}
		}
		if strings.EqualFold(name, ".Trash") || rel == "" && (internalStore(name) || live.privateRoute(name) != "") {
			continue
		}
		if strings.HasPrefix(name, ".") && !perm.Has(PermS) {
			continue
		}
		entryPath := filepath.Join(full, name)
		// Links pointing at private paths must stay invisible (metadata
		// included). Plain entries inherit the already-validated real path of
		// their directory, so only reparse points need an EvalSymlinks.
		entryInfo, err := de.Info()
		if err != nil {
			continue
		}
		if isReparsePoint(entryInfo) {
			if isPrivateStore(up.rel) {
				continue
			}
			if up.shareID != "" && !s.realWithinShare(up.shareRoot, entryPath) {
				continue
			}
			if rr, ok := realRel(s.rootReal, entryPath); !ok || internalStore(rr) || (hiddenPath(rr) && !perm.Has(PermS)) {
				continue
			}
		}
		info, err := os.Stat(entryPath)
		if err != nil {
			continue
		}
		isDir := info.IsDir()
		entries = append(entries, listEntry{
			Name:     name,
			Dir:      isDir,
			Size:     info.Size(),
			MTime:    info.ModTime().Unix(),
			Editable: !isDir && isTextExt(name) && info.Size() <= maxEditSize,
		})
	}
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].Dir != entries[j].Dir {
			return entries[i].Dir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	outPath := "/" + up.virtual
	if up.virtual == "" {
		outPath = "/"
	} else {
		outPath += "/"
	}
	dlog("list %s: %d entries", outPath, len(entries))
	writeJSON(w, 200, map[string]any{
		"path": outPath, "perms": perm.String(), "user": user, "logged": logged, "is_admin": live.isAdmin(user), "entries": entries,
	})
}

// handleExists reports whether a path exists (and whether it is a directory)
// so the web UI can ask for overwrite consent before streaming a large upload.
// The upload handler still enforces the overwrite rule on the actual PUT.
func (s *Server) handleExists(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpErr(w, 405, "method not allowed")
		return
	}
	perm, user, _, _ := s.auth(r)
	if !perm.Has(PermU) {
		httpErr(w, 403, "no upload permission")
		return
	}
	qp := r.URL.Query().Get("path")
	up, code := s.resolveUserPathInfo(user, qp, perm)
	if code != 0 {
		httpPathErr(w, code)
		return
	}
	perm = up.perms
	if !perm.Has(PermU) {
		httpErr(w, 403, "no upload permission")
		return
	}
	if up.virtual == "" {
		httpErr(w, 400, "bad path")
		return
	}
	full := up.full
	out := map[string]any{"exists": false, "dir": false}
	if st, err := os.Lstat(full); err == nil {
		out["exists"] = true
		if st.IsDir() {
			out["dir"] = true
		} else if st2, err2 := os.Stat(full); err2 == nil && st2.IsDir() {
			out["dir"] = true
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	perm, user, _, _ := s.auth(r)
	basePerm := perm
	up, code := s.resolveUserPathInfo(user, r.URL.Path, perm)
	if code != 0 || up.virtual == "" {
		http.NotFound(w, r)
		return
	}
	perm = up.perms
	if !perm.Has(PermR) {
		httpErr(w, 403, "no read permission")
		return
	}
	rel, full := up.rel, up.full
	fileUnlock := s.lockFile(full, false)
	defer fileUnlock()
	s.auditPrivateRead(user, "web", up, clientIP(r))
	if r.URL.Query().Has("text") {
		s.handleText(w, r, rel, full)
		return
	}
	if st, err := os.Stat(full); err == nil && st.IsDir() {
		// Static site hosting: redirect to the trailing-slash URL so relative
		// links resolve inside the directory, then serve index.html/index.htm.
		if !strings.HasSuffix(r.URL.Path, "/") {
			// Build from the cleaned virtual path, never from r.URL.Path:
			// a request for //evil.com would otherwise redirect to //evil.com/
			// (scheme-relative URL -> open redirect to an external host).
			loc := (&url.URL{Path: "/" + up.virtual + "/", RawQuery: r.URL.RawQuery}).String()
			http.Redirect(w, r, loc, http.StatusMovedPermanently)
			return
		}
		served := false
		for _, idx := range []string{"index.html", "index.htm"} {
			iup, icode := s.resolveUserPathInfo(user, "/"+up.virtual+"/"+idx, basePerm)
			if icode != 0 || iup.virtual == "" || !iup.perms.Has(PermR) {
				continue
			}
			if ist, ierr := os.Stat(iup.full); ierr == nil && !ist.IsDir() {
				rel, full = iup.rel, iup.full
				served = true
				break
			}
		}
		if !served {
			http.NotFound(w, r)
			return
		}
	}
	f, err := os.Open(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentTypeOf(rel))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if extOf(rel) == "svg" {
		// SVG may contain inline scripts that would run in the webd origin on
		// direct navigation. A sandbox CSP blocks script execution while still
		// letting the file work as an <img>/CSS asset in static sites.
		w.Header().Set("Content-Security-Policy", "sandbox")
	}
	w.Header().Set("ETag", fileETag(st))
	var rw http.ResponseWriter = w
	if r.Method != http.MethodHead {
		lw := newLimitWriter(w, s.maxConnRate, s.global)
		rw = &limitResponseWriter{ResponseWriter: w, w: lw}
	}
	if r.Method != http.MethodHead {
		id := s.stats.begin(clientIP(r), user, rel, st.Size())
		defer s.stats.end(id)
		rw = &dlWriter{ResponseWriter: rw, t: s.stats, id: id}
	}
	http.ServeContent(rw, r, path.Base(rel), st.ModTime(), f)
}

func (s *Server) handleText(w http.ResponseWriter, r *http.Request, rel, full string) {
	// handleDownload holds the read lock, including while a writer is queued.
	if !isTextExt(rel) {
		httpErr(w, 415, "not a text file")
		return
	}
	st, err := os.Stat(full)
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	if st.Size() > maxEditSize {
		httpErr(w, 413, "file too large to edit")
		return
	}
	data, err := os.ReadFile(full)
	if err != nil {
		internalErr(w, "read "+rel, err)
		return
	}
	text, enc, ok := decodeText(data, r.URL.Query().Get("enc"))
	if !ok {
		httpErr(w, 400, "decode failed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Encoding", enc)
	w.Header().Set("ETag", fileETag(st))
	w.Header().Set("Cache-Control", "no-store")
	out := newLimitWriter(w, s.maxConnRate, s.global)
	_, _ = out.Write([]byte(text))
}

// overwriteRequested reports whether the client explicitly asked to replace an
// existing file (?overwrite / ?overwrite=1). A value of 0/false means no.
func overwriteRequested(r *http.Request) bool {
	vals, ok := r.URL.Query()["overwrite"]
	if !ok {
		return false
	}
	if len(vals) == 0 {
		return true
	}
	v := strings.TrimSpace(vals[0])
	return v == "" || parseBool(v)
}

// raOffOffset extracts the resume offset from the legacy webd RaOff header
// ("bytes=<start base36>/<total base36>"), or 0 when absent/invalid.
func raOffOffset(r *http.Request) int64 {
	h := strings.TrimSpace(r.Header.Get("RaOff"))
	if h == "" {
		return 0
	}
	if i := strings.IndexByte(h, '='); i >= 0 {
		if parts := strings.SplitN(h[i+1:], "/", 2); len(parts) == 2 {
			if n, err := strconv.ParseInt(parts[0], 36, 64); err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

// moveToTrash moves full (share-relative rel) into .Trash keeping its parent
// directory hierarchy, and returns the trash path plus its /-relative name.
func (s *Server) moveToTrash(full, rel, user, virtual string) (string, string, error) {
	s.trashMu.Lock()
	defer s.trashMu.Unlock()
	parentRel := path.Dir(rel)
	if parentRel == "." {
		parentRel = ""
	}
	trashDir, err := s.trashParent(parentRel, true)
	if err != nil {
		return "", "", err
	}
	base := path.Base(rel)
	ts := time.Now().Unix()
	for {
		destBase := fmt.Sprintf(".%d.%s", ts, base)
		dest := filepath.Join(trashDir, destBase)
		_, err := os.Lstat(dest)
		if os.IsNotExist(err) {
			meta, err := s.saveTrashRecord(path.Join(parentRel, destBase), user, virtual)
			if err != nil {
				return "", "", err
			}
			if err := os.Rename(full, dest); err != nil {
				_ = os.Remove(meta)
				return "", "", err
			}
			return dest, path.Join("/.Trash", parentRel, destBase), nil
		}
		if err != nil {
			return "", "", err
		}
		ts++
	}
}

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	perm, user, _, _ := s.auth(r)
	if !perm.Has(PermU) {
		httpErr(w, 403, "no upload permission")
		return
	}
	if strings.HasSuffix(r.URL.Path, "/") {
		httpErr(w, 400, "upload path must include a file name")
		return
	}
	up, code := s.resolveUserPathInfo(user, r.URL.Path, perm)
	if code != 0 {
		httpPathErr(w, code)
		return
	}
	perm = up.perms
	if !perm.Has(PermU) {
		httpErr(w, 403, "no upload permission")
		return
	}
	rel, full := up.rel, up.full
	if rel == "" {
		httpErr(w, 400, "bad path")
		return
	}
	encName := ""
	if r.Method == http.MethodPut {
		encName = r.URL.Query().Get("enc")
	}
	editorSave := encName != ""
	initial, statErr := os.Lstat(full)
	if statErr != nil && !os.IsNotExist(statErr) {
		internalErr(w, "inspect upload target", statErr)
		return
	}
	targetExists := initial != nil
	// Uploads directly into the share root are refused unless explicitly
	// allowed. This catches curl with hash-route URLs
	// (http://host:9212/#/dir/ silently becomes PUT /file). Editor saves
	// (PUT ?enc=) of an existing root-level text file are exempt so editing
	// them keeps working; they cannot be used to create arbitrary root files.
	within := up.shareRel
	rootEditorSave := editorSave && targetExists && within != "" && isTextExt(within)
	if !isPrivateStore(rel) && !s.liveCfg().allowRootUpload && within != "" && !strings.Contains(within, "/") && !rootEditorSave {
		dlog("reject upload to root %s ip=%s (AllowRootUpload=false)", rel, clientIP(r))
		httpErr(w, 400, "upload to root directory is disabled")
		return
	}
	dir := filepath.Dir(full)
	st, err := os.Stat(dir)
	if err != nil || !st.IsDir() {
		httpErr(w, 404, "directory not found")
		return
	}
	if st, err := os.Stat(full); err == nil && st.IsDir() {
		httpErr(w, 409, "target is a directory")
		return
	}
	offset := raOffOffset(r)
	if offset > 0 {
		if !targetExists {
			httpErr(w, 400, "bad resume offset")
			return
		}
		if st, err := os.Stat(full); err != nil || offset > st.Size() {
			httpErr(w, 400, "bad resume offset")
			return
		}
	}
	if editorSave && normEnc(encName) == "" {
		httpErr(w, 400, "unsupported encoding")
		return
	}
	// Overwriting an existing file requires an explicit signal: the web UI
	// asks the user and retries with ?overwrite, while curl/wget must add
	// ?overwrite themselves. Legacy uploads carrying RaOff are part of the
	// original protocol (resume/chunked upload) and imply overwrite consent.
	legacyUpload := strings.TrimSpace(r.Header.Get("RaOff")) != ""
	if targetExists && !overwriteRequested(r) && !legacyUpload {
		dlog("reject overwrite %s ip=%s (need ?overwrite)", rel, clientIP(r))
		writeJSON(w, 409, map[string]string{
			"error": "file already exists; add ?overwrite to replace it",
			"code":  "exists",
		})
		return
	}

	// Editor save with a chosen encoding: body is UTF-8 text, convert before writing.
	var body io.Reader = r.Body
	if editorSave && r.Method == http.MethodPut {
		r.Body = http.MaxBytesReader(w, r.Body, maxEditSize+1)
		data, err := io.ReadAll(r.Body)
		if err != nil || len(data) > maxEditSize {
			httpErr(w, 413, "file too large")
			return
		}
		out, _, lossy, ok := encodeText(string(data), encName)
		if !ok {
			httpErr(w, 400, "unsupported encoding")
			return
		}
		if lossy {
			httpErr(w, 400, "text contains characters not representable in the selected encoding")
			return
		}
		body = bytes.NewReader(out)
	}

	// Receive the whole body into a temp file first (for legacy resume, copy
	// the kept prefix first). Nothing on disk changes if the transfer fails.
	tmp, err := os.CreateTemp(dir, ".webd-upload-*")
	if err != nil {
		internalErr(w, "create upload temp "+rel, err)
		return
	}
	tmpName := tmp.Name()
	var werr error
	if offset > 0 {
		readUnlock := s.lockFile(full, false)
		src, oerr := os.Open(full)
		if oerr != nil {
			werr = oerr
		} else {
			_, werr = io.CopyN(tmp, src, offset)
			src.Close()
		}
		readUnlock()
	}
	if werr == nil {
		_, werr = io.Copy(tmp, body)
	}
	cerr := tmp.Close()
	if werr == nil {
		werr = cerr
	}
	if werr == nil {
		werr = os.Chmod(tmpName, 0644)
	}
	if werr != nil {
		os.Remove(tmpName)
		internalErr(w, "finish upload "+rel, werr)
		return
	}

	quotaUnlock, quotaErr := s.lockPrivateWrite(user, up)
	if quotaErr != nil {
		_ = os.Remove(tmpName)
		httpErr(w, 500, "private quota check failed")
		return
	}
	defer quotaUnlock()
	fileUnlock := s.lockFile(full, true)
	defer fileUnlock()
	if !checkWritePreconditions(w, r, full) {
		_ = os.Remove(tmpName)
		return
	}
	current, statErr := os.Lstat(full)
	if statErr != nil && !os.IsNotExist(statErr) {
		_ = os.Remove(tmpName)
		internalErr(w, "inspect upload target", statErr)
		return
	}
	// The upload body can take minutes. Do not publish over a new or replaced target.
	if (current != nil) != targetExists || targetExists && (!os.SameFile(initial, current) || fileETag(initial) != fileETag(current)) {
		_ = os.Remove(tmpName)
		httpErr(w, 409, "upload target changed during transfer")
		return
	}
	tmpInfo, quotaErr := os.Stat(tmpName)
	if quotaErr == nil {
		quotaErr = s.checkPrivateQuota(user, up, tmpInfo.Size())
	}
	if quotaErr != nil {
		_ = os.Remove(tmpName)
		if strings.Contains(quotaErr.Error(), "quota exceeded") {
			httpErr(w, 413, quotaErr.Error())
		} else {
			httpErr(w, 500, "private quota check failed")
		}
		return
	}
	// All overwrites keep the old file in .Trash (same hierarchy as delete)
	// before the new content is moved into place.
	var backupPath string
	if targetExists {
		if berr := s.archiveVersion(user, r.URL.Path, perm, full, rel, "web"); berr != nil {
			_ = os.Remove(tmpName)
			internalErr(w, "archive file version "+rel, berr)
			return
		}
		dest, trashRel, berr := s.moveToTrash(full, rel, user, up.virtual)
		if berr != nil {
			os.Remove(tmpName)
			internalErr(w, "backup overwritten file "+rel, berr)
			return
		}
		backupPath = dest
		dlog("backup overwritten %s -> %s ip=%s", rel, trashRel, clientIP(r))
	}
	if err := os.Rename(tmpName, full); err != nil {
		os.Remove(tmpName)
		if backupPath != "" {
			if rerr := os.Rename(backupPath, full); rerr != nil {
				dlog("restore backup of %s failed: %v", rel, rerr)
			}
		}
		internalErr(w, "finish upload "+rel, err)
		return
	}

	// Old upload URL: /path/file?N<base36 mtime> (possibly with &overwrite)
	if rawq := r.URL.RawQuery; strings.HasPrefix(rawq, "N") {
		first := rawq
		if i := strings.IndexByte(first, '&'); i >= 0 {
			first = first[:i]
		}
		if ts, err := strconv.ParseInt(first[1:], 36, 64); err == nil && ts > 0 {
			t := time.Unix(ts, 0)
			_ = os.Chtimes(full, t, t)
		}
	}
	if st, err := os.Stat(full); err == nil {
		dlog("upload %s size=%d offset=%d enc=%q overwrite=%v ip=%s", rel, st.Size(), offset, r.URL.Query().Get("enc"), targetExists, clientIP(r))
	}
	s.searchChanged(rel)
	s.recordAudit(user, "web", "upload", up.virtual, "", clientIP(r))
	if st, e := os.Stat(full); e == nil {
		w.Header().Set("ETag", fileETag(st))
	}
	w.WriteHeader(200)
}

// handleZip streams selected files/folders as a zip archive (folders recursively).
func (s *Server) handleZip(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErr(w, 405, "method not allowed")
		return
	}
	perm, user, _, _ := s.auth(r)
	if !perm.Has(PermR) {
		httpErr(w, 403, "no read permission")
		return
	}
	var req struct {
		Paths []string `json:"paths"`
		Dir   string   `json:"dir"`
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if err := r.ParseForm(); err == nil {
			req.Paths = r.Form["paths"]
			req.Dir = r.FormValue("dir")
		}
	} else if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		req.Paths = nil
	}
	if len(req.Paths) == 0 {
		httpErr(w, 400, "bad request")
		return
	}
	type item struct {
		rel, full, virtual string
		perms              Perm
		shareRoot          string
		shared             bool
	}
	var items []item
	seen := map[string]bool{}
	basePerm := perm
	sharedMode := len(s.liveCfg().shares) > 0
	for _, p := range req.Paths {
		up, code := s.resolveUserPathInfo(user, p, basePerm)
		if code != 0 {
			httpPathErr(w, code)
			return
		}
		if up.virtual == "" {
			httpErr(w, 400, "bad path")
			return
		}
		if !up.perms.Has(PermR) {
			if sharedMode {
				httpErr(w, 403, "no read permission for share")
			} else {
				httpErr(w, 403, "no read permission")
			}
			return
		}
		if _, err := os.Stat(up.full); err != nil {
			httpErr(w, 404, "not found")
			return
		}
		s.auditPrivateRead(user, "web", up, clientIP(r))
		if !seen[up.rel] {
			seen[up.rel] = true
			items = append(items, item{
				rel: up.rel, full: up.full, virtual: up.virtual,
				perms: up.perms, shareRoot: up.shareRoot, shared: up.shareID != "",
			})
		}
	}
	// Walk the resolved target for links/junctions, otherwise WalkDir treats a
	// linked directory as a 0-byte file and produces an empty archive. resolve()
	// above already verified that the target stays inside the root and is not
	// private.
	for i := range items {
		if rp, err := resolvedFilePath(items[i].full); err == nil {
			items[i].full = rp
		}
	}
	name := "webd.zip"
	if len(items) == 1 {
		base := path.Base(items[0].virtual)
		if base == "" || base == "." || base == "/" {
			base = path.Base(items[0].rel)
		}
		name = base + ".zip"
	} else if d := strings.Trim(req.Dir, "/"); d != "" {
		name = path.Base(d) + ".zip"
	} else if rb := filepath.Base(strings.TrimRight(s.root, `/\`)); rb != "" && rb != "." && rb != string(filepath.Separator) {
		name = rb + ".zip"
	}
	dlog("zip %s (%d items) ip=%s", name, len(items), clientIP(r))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	w.Header().Set("Cache-Control", "no-store")
	id := s.stats.begin(clientIP(r), user, name, 0)
	defer s.stats.end(id)
	lw := newLimitWriter(w, s.maxConnRate, s.global)
	w = &dlWriter{ResponseWriter: &limitResponseWriter{ResponseWriter: w, w: lw}, t: s.stats, id: id}
	zw := zip.NewWriter(w)
	defer zw.Close()

	for _, it := range items {
		base := path.Base(it.virtual)
		if base == "" || base == "." || base == "/" {
			base = path.Base(it.rel)
		}
		info, err := os.Stat(it.full)
		if err != nil {
			continue
		}
		walker := &zipWalker{
			s: s, zw: zw, perm: it.perms, shareRoot: it.shareRoot, shared: it.shared,
			ancestor: map[string]bool{},
		}
		if !info.IsDir() {
			if err := walker.addFile(it.full, base); err != nil {
				break
			}
			continue
		}
		h := &zip.FileHeader{Name: base + "/", Method: zip.Store}
		h.Modified = info.ModTime()
		if _, err := zw.CreateHeader(h); err != nil {
			break
		}
		key := filepath.Clean(it.full)
		walker.ancestor[key] = true
		err = walker.walk(it.full, base, it.rel)
		if err != nil {
			break
		}
	}
}

// zipWalker writes directory trees into a zip archive. Unlike filepath.WalkDir
// it follows symlinks/junctions that stay inside the shared root (nested links
// used to be opened as files, aborting the walk and silently truncating the
// archive), skips private targets and guards against link cycles.
type zipWalker struct {
	s         *Server
	zw        *zip.Writer
	perm      Perm
	shareRoot string
	shared    bool
	ancestor  map[string]bool // real directory paths on the current recursion path
}

func (z *zipWalker) walk(dir, entryPrefix, relPrefix string) error {
	des, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	for _, de := range des {
		name := de.Name()
		full := filepath.Join(dir, name)
		rel := path.Join(relPrefix, name)
		entry := entryPrefix + "/" + name
		rr := rel
		deInfo, err := de.Info()
		if err != nil {
			continue
		}
		if isReparsePoint(deInfo) {
			if isPrivateStore(z.shareRoot) {
				continue
			}
			if z.shared && !z.s.realWithinShare(z.shareRoot, full) {
				continue
			}
			rp, err := resolvedFilePath(full)
			if err != nil {
				continue
			}
			r, ok := realRel(z.s.rootReal, rp)
			if !ok {
				continue
			}
			full, rr = rp, r
		}
		if isPrivateStore(z.shareRoot) {
			if !strings.HasPrefix(rel, z.shareRoot+"/") || hiddenPath(strings.TrimPrefix(rel, z.shareRoot+"/")) && !z.perm.Has(PermS) {
				continue
			}
		} else if internalStore(rel) || internalStore(rr) || ((hiddenPath(rel) || hiddenPath(rr)) && !z.perm.Has(PermS)) {
			continue
		}
		info, err := os.Stat(full)
		if err != nil {
			continue
		}
		if info.IsDir() {
			key := filepath.Clean(full)
			if z.ancestor[key] {
				continue // link cycle: skip instead of recursing forever
			}
			h := &zip.FileHeader{Name: entry + "/", Method: zip.Store}
			h.Modified = info.ModTime()
			if _, err := z.zw.CreateHeader(h); err != nil {
				return err
			}
			z.ancestor[key] = true
			err := z.walk(full, entry, rel)
			delete(z.ancestor, key)
			if err != nil {
				return err
			}
			continue
		}
		if err := z.addFile(full, entry); err != nil {
			return err
		}
	}
	return nil
}

func (z *zipWalker) addFile(full, entry string) error {
	info, err := os.Stat(full)
	if err != nil {
		return nil
	}
	h, err := zip.FileInfoHeader(info)
	if err != nil {
		return nil
	}
	h.Name = entry
	h.Method = zip.Store
	fw, err := z.zw.CreateHeader(h)
	if err != nil {
		return err
	}
	unlock := z.s.lockFile(full, false)
	defer unlock()
	f, err := os.Open(full)
	if err != nil {
		return nil
	}
	_, err = io.Copy(fw, f)
	f.Close()
	return err
}

func (s *Server) handleOps(w http.ResponseWriter, r *http.Request) {
	perm, user, _, _ := s.auth(r)
	if !perm.Has(PermM) {
		httpErr(w, 403, "no modify permission")
		return
	}
	basePerm := perm
	q := r.URL.Query()
	up, code := s.resolveUserPathInfo(user, r.URL.Path, perm)
	if code != 0 {
		httpPathErr(w, code)
		return
	}
	perm = up.perms
	if !perm.Has(PermM) {
		httpErr(w, 403, "no modify permission")
		return
	}
	rel, full := up.rel, up.full
	if up.shareRel == "" {
		httpErr(w, 400, "protected root")
		return
	}
	switch {
	case q.Has("mkdir"):
		unlock := s.lockFile(full, true)
		defer unlock()
		if _, err := os.Stat(full); err == nil {
			httpErr(w, 409, "already exists")
			return
		}
		if err := os.Mkdir(full, 0755); err != nil {
			internalErr(w, "mkdir "+rel, err)
			return
		}
		dlog("mkdir %s ip=%s", rel, clientIP(r))
		s.recordAudit(user, "web", "mkdir", up.virtual, "", clientIP(r))
		s.searchChanged(rel)
		w.WriteHeader(200)

	case q.Has("rename"):
		body, err := io.ReadAll(io.LimitReader(r.Body, 4097))
		if err != nil {
			httpErr(w, 400, "bad request")
			return
		}
		if len(body) > 4096 {
			httpErr(w, 413, "destination too long")
			return
		}
		dst := strings.TrimSpace(string(body))
		if dst == "" {
			httpErr(w, 400, "empty destination")
			return
		}
		srcInfo, err := os.Stat(full)
		if err != nil {
			httpErr(w, 404, "source not found")
			return
		}
		if !strings.HasPrefix(dst, "/") {
			parent := path.Dir("/" + up.virtual)
			dst = strings.TrimSuffix(parent, "/") + "/" + dst
		}
		dup, dcode := s.resolveUserPathInfo(user, dst, basePerm)
		if dcode != 0 {
			httpPathErr(w, dcode)
			return
		}
		if !dup.perms.Has(PermM) {
			if len(s.liveCfg().shares) > 0 {
				httpErr(w, 403, "destination share is not writable")
			} else {
				httpErr(w, 403, "no modify permission")
			}
			return
		}
		drel, dfull := dup.rel, dup.full
		if dup.shareRel == "" || isPrivateStore(rel) != isPrivateStore(drel) {
			httpErr(w, 400, "bad destination")
			return
		}
		if drel == rel {
			w.WriteHeader(200)
			return
		}
		// On Windows paths are case-insensitive, so Stat(dfull) for a case-only
		// rename (foo.txt -> Foo.txt) finds the source itself and would return
		// "destination exists". Skip the existence check and let os.Rename
		// update the on-disk name casing.
		caseOnly := runtime.GOOS == "windows" && strings.EqualFold(rel, drel)
		if !caseOnly {
			if _, err := os.Stat(dfull); err == nil {
				httpErr(w, 409, "destination exists")
				return
			}
		}
		if st, err := os.Stat(filepath.Dir(dfull)); err != nil || !st.IsDir() {
			httpErr(w, 404, "destination directory not found")
			return
		}
		if srcInfo.IsDir() {
			// Moving a directory into itself or its own subtree can never work;
			// report a client error instead of an internal error from os.Rename.
			if inside, err := filepath.Rel(full, dfull); err == nil && inside != "." && inside != ".." && !strings.HasPrefix(inside, ".."+string(os.PathSeparator)) {
				httpErr(w, 400, "cannot move a folder into itself")
				return
			}
		}
		unlock := s.lockFile(commonLockPath(filepath.Dir(full), filepath.Dir(dfull)), true)
		defer unlock()
		if _, err := os.Lstat(dfull); err == nil && !caseOnly {
			httpErr(w, 409, "destination exists")
			return
		} else if err != nil && !os.IsNotExist(err) {
			httpErr(w, 500, "cannot inspect destination")
			return
		}
		if err := os.Rename(full, dfull); err != nil {
			internalErr(w, "rename "+rel+" -> "+drel, err)
			return
		}
		dlog("rename %s -> %s ip=%s", rel, drel, clientIP(r))
		s.recordAudit(user, "web", "rename", up.virtual, dup.virtual, clientIP(r))
		s.searchChanged(rel, drel)
		w.WriteHeader(200)

	case q.Has("delete"):
		if _, err := os.Stat(full); err != nil {
			httpErr(w, 404, "not found")
			return
		}
		unlock := s.lockFile(full, true)
		defer unlock()
		// Move to .Trash/<original directory>/.<timestamp>.<name>, keeping hierarchy.
		_, trashRel, err := s.moveToTrash(full, rel, user, up.virtual)
		if err != nil {
			internalErr(w, "trash "+rel, err)
			return
		}
		dlog("delete %s -> %s ip=%s", rel, trashRel, clientIP(r))
		s.recordAudit(user, "web", "delete", up.virtual, trashRel, clientIP(r))
		s.searchChanged(rel)
		writeJSON(w, 200, map[string]string{"trashed": trashRel})
	}
}

func randomToken() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErr(w, 405, "method not allowed")
		return
	}
	// The 4KB body limit does not bound time: a client could send headers and
	// then stall forever. Put a read deadline around the form read.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(15 * time.Second))
	defer func() { _ = rc.SetReadDeadline(time.Time{}) }()
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := r.ParseForm(); err != nil {
		httpErr(w, 400, "bad request")
		return
	}
	ip := clientIP(r)
	user, pass := r.PostFormValue("user"), r.PostFormValue("pass")
	for _, u := range s.liveCfg().users {
		if u.Name == user && passEqual(u.Pass, pass) {
			s.clearFail(ip)
			tok, err := randomToken()
			if err != nil {
				internalErr(w, "generate session token", err)
				return
			}
			now := time.Now()
			s.mu.Lock()
			for k, v := range s.sessions {
				if now.After(v.exp) {
					delete(s.sessions, k)
				}
			}
			s.sessions[tok] = session{user: u.Name, perms: u.Perms, exp: now.Add(7 * 24 * time.Hour)}
			s.mu.Unlock()
			http.SetCookie(w, &http.Cookie{Name: "u", Value: tok, Path: "/", MaxAge: 7 * 24 * 3600, HttpOnly: true, SameSite: http.SameSiteLaxMode})
			dlog("login ok user=%s perms=%s ip=%s", u.Name, u.Perms, ip)
			writeJSON(w, 200, map[string]any{"user": u.Name, "perms": u.Perms.String(), "is_admin": s.liveCfg().isAdmin(u.Name)})
			return
		}
	}
	if s.recordFail(ip) {
		httpErr(w, 403, "too many failed login attempts, IP banned for 1 hour")
		return
	}
	dlog("login failed user=%q ip=%s", user, ip)
	httpErr(w, 401, "wrong username or password")
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErr(w, 405, "method not allowed")
		return
	}
	if c, err := r.Cookie("u"); err == nil {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "u", Value: "", Path: "/", MaxAge: -1, HttpOnly: true})
	writeJSON(w, 200, map[string]string{"ok": "1"})
}

func (s *Server) handleQR(w http.ResponseWriter, r *http.Request) {
	u := r.URL.Query().Get("url")
	if u == "" || len(u) > 1024 {
		httpErr(w, 400, "bad url")
		return
	}
	png, err := qrcode.Encode(u, qrcode.Medium, 512)
	if err != nil {
		internalErr(w, "qr encode", err)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(png)
}

func localIP() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	fallback := ""
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok || ipn.IP.IsLoopback() || ipn.IP.IsLinkLocalUnicast() {
			continue
		}
		v4 := ipn.IP.To4()
		if v4 == nil {
			continue
		}
		if v4[0] == 10 || (v4[0] == 192 && v4[1] == 168) || (v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31) {
			return v4.String()
		}
		if fallback == "" {
			fallback = v4.String()
		}
	}
	if fallback != "" {
		return fallback
	}
	return "127.0.0.1"
}

func accessURLs(cfg *Config) []string {
	seen := map[string]bool{}
	var out []string
	scheme := "http"
	if cfg.Protocol == "https" {
		scheme = "https"
	}
	add := func(host, port string) {
		u := scheme + "://" + net.JoinHostPort(host, port) + "/"
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	for _, spec := range cfg.Listen {
		host, port, err := net.SplitHostPort(normalizeListen(spec))
		if err != nil {
			host, port = "", cfg.listenPort()
		}
		if port == "" {
			port = cfg.listenPort()
		}
		switch {
		case host == "" || host == "0.0.0.0" || host == "::":
			// wildcard listeners are reachable via LAN and loopback
			add(localIP(), port)
			add("127.0.0.1", port)
		case strings.EqualFold(host, "localhost") || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()):
			add("127.0.0.1", port)
		default:
			// fixed interface address: loopback is not reachable, only this host
			add(host, port)
		}
	}
	if len(out) == 0 {
		add("127.0.0.1", cfg.listenPort())
	}
	return out
}

// lanIPFor returns the address to show in QR codes / /api/lanip, honoring the
// configured listen addresses (loopback-only servers stay on 127.0.0.1).
func lanIPFor(cfg *Config) string {
	wildcard := false
	for _, spec := range cfg.Listen {
		host, _, err := net.SplitHostPort(normalizeListen(spec))
		if err != nil || host == "" || host == "0.0.0.0" || host == "::" {
			wildcard = true
			continue
		}
		if strings.EqualFold(host, "localhost") {
			continue
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return host
		}
	}
	if wildcard {
		return localIP()
	}
	return "127.0.0.1"
}
