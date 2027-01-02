package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

type trashRecord struct {
	ID   string `json:"id"`
	User string `json:"user"`
	Path string `json:"path"`
}
type trashItem struct {
	trashRecord
	Deleted time.Time `json:"deleted"`
	Size    int64     `json:"size"`
	Dir     bool      `json:"dir"`
	Restore bool      `json:"restore"`
}

func parseTrashName(name string) (int64, string, bool) {
	if !strings.HasPrefix(name, ".") {
		return 0, "", false
	}
	stamp, orig, ok := strings.Cut(name[1:], ".")
	n, e := strconv.ParseInt(stamp, 10, 64)
	return n, orig, ok && e == nil && n > 0 && n <= 253402300799 && strconv.FormatInt(n, 10) == stamp && orig != "" && orig != "." && orig != ".."
}
func safeTrashDir(root, rel string, create bool) (string, error) {
	if !filepath.IsLocal(filepath.FromSlash(rel)) {
		return "", os.ErrPermission
	}
	for _, part := range strings.Split(rel, "/") {
		root = filepath.Join(root, part)
		if create {
			if err := os.Mkdir(root, 0700); err != nil && !os.IsExist(err) {
				return "", err
			}
		}
		st, e := os.Lstat(root)
		if e != nil {
			return "", e
		}
		if !st.IsDir() || isReparsePoint(st) {
			return "", os.ErrPermission
		}
	}
	return root, nil
}
func (s *Server) trashParent(parent string, create bool) (string, error) {
	// A legacy timestamp-shaped directory may itself be a deleted tree.
	for _, part := range strings.Split(parent, "/") {
		if _, _, ok := parseTrashName(part); ok {
			return "", os.ErrPermission
		}
	}
	return safeTrashDir(s.root, path.Join(".Trash", parent), create)
}
func (s *Server) trashMeta(rel string, create bool) (string, error) {
	dir, e := safeTrashDir(s.root, ".webd-state/trash", create)
	if e != nil {
		return "", e
	}
	return filepath.Join(dir, fmt.Sprintf("%x.json", sha256.Sum256([]byte(rel)))), nil
}
func (s *Server) saveTrashRecord(rel, user, virtual string) (string, error) {
	meta, e := s.trashMeta(rel, true)
	if e != nil {
		return "", e
	}
	var id [16]byte
	rand.Read(id[:])
	data, e := json.Marshal(trashRecord{hex.EncodeToString(id[:]), user, "/" + strings.Trim(virtual, "/")})
	if e != nil {
		return "", e
	}
	// A previous failed upload may have rolled its backup back into place.
	if e = os.Remove(meta); e != nil && !os.IsNotExist(e) {
		return "", e
	}
	f, e := os.OpenFile(meta, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return "", e
	}
	_, e = f.Write(data)
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		_ = os.Remove(meta)
	}
	return meta, e
}

// Never descend into a deleted directory, even if it contains timestamp-shaped names.
func (s *Server) walkTrash(fn func(string, string, os.FileInfo, time.Time) bool) error {
	root, e := s.trashParent("", false)
	if os.IsNotExist(e) {
		return nil
	}
	if e != nil {
		return e
	}
	return filepath.WalkDir(root, func(full string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if full == root {
			return nil
		}
		st, e := d.Info()
		if e != nil {
			return e
		}
		if isReparsePoint(st) || st.Mode()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		ts, _, ok := parseTrashName(d.Name())
		if !ok {
			return nil
		}
		rel, e := filepath.Rel(root, full)
		if e != nil {
			return e
		}
		if !fn(full, filepath.ToSlash(rel), st, time.Unix(ts, 0).UTC()) {
			return filepath.SkipAll
		}
		if d.IsDir() {
			return filepath.SkipDir
		}
		return nil
	})
}
func (s *Server) trashTarget(rec trashRecord, rel, user string, base Perm) (userPath, bool) {
	if user != rec.User {
		return userPath{}, false
	}
	up, code := s.resolveUserPathInfo(user, rec.Path, base)
	_, orig, _ := parseTrashName(path.Base(rel))
	need := PermR | PermL
	return up, code == 0 && up.shareRel != "" && up.rel == path.Join(path.Dir(rel), orig) && up.perms&need == need
}
func (s *Server) handleTrash(w http.ResponseWriter, r *http.Request) {
	perm, user, logged, failed := s.auth(r)
	if failed || !logged || user == "" {
		httpErr(w, 401, "login required")
		return
	}
	admin := slices.Contains(s.liveCfg().admins, user)
	var in struct {
		ID   string `json:"id"`
		Path string `json:"path"`
	}
	switch r.Method {
	case "GET":
	case "POST", "DELETE":
		if r.Method == "DELETE" && (!admin || !sameOrigin(r, s.liveCfg().hosts)) {
			httpErr(w, 403, "admin required")
			return
		}
		if r.Method == "POST" && !perm.Has(PermU) {
			httpErr(w, 403, "no write permission")
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384))
		dec.DisallowUnknownFields()
		if dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF || len(in.ID) != 32 {
			httpErr(w, 400, "invalid trash request")
			return
		}
	default:
		httpErr(w, 405, "method not allowed")
		return
	}
	items := []trashItem{}
	var chosen trashItem
	var src, meta, relative string
	s.trashMu.Lock()
	err := s.walkTrash(func(full, rel string, st os.FileInfo, deleted time.Time) bool {
		m, e := s.trashMeta(rel, false)
		if e != nil {
			return true
		}
		mi, e := os.Lstat(m)
		if e != nil || !mi.Mode().IsRegular() || isReparsePoint(mi) || mi.Size() > 65536 {
			return true
		}
		data, e := os.ReadFile(m)
		var rec trashRecord
		if e != nil || json.Unmarshal(data, &rec) != nil || len(rec.ID) != 32 || in.ID != "" && rec.ID != in.ID {
			return true
		}
		up, visible := s.trashTarget(rec, rel, user, perm)
		if !visible && !admin {
			return true
		}
		item := trashItem{rec, deleted, st.Size(), st.IsDir(), visible && up.perms.Has(PermU) && (up.owner != "" || strings.Contains(up.shareRel, "/") || s.liveCfg().allowRootUpload)}
		if in.ID != "" {
			chosen, src, meta, relative = item, full, m, rel
			return false
		}
		items = append(items, item)
		return true
	})
	s.trashMu.Unlock()
	if err != nil {
		httpErr(w, 500, "cannot read trash")
		return
	}
	if r.Method == "GET" {
		sort.Slice(items, func(i, j int) bool { return items[i].Deleted.After(items[j].Deleted) })
		writeJSON(w, 200, map[string]any{"items": items, "trash_days": s.liveCfg().trashDays, "admin": admin})
		return
	}
	if src == "" {
		httpErr(w, 404, "trash item not found")
		return
	}
	var up userPath
	if r.Method == "POST" {
		if !chosen.Restore || chosen.Path != in.Path {
			httpErr(w, 403, "restore denied")
			return
		}
		var ok bool
		up, ok = s.trashTarget(chosen.trashRecord, relative, user, perm)
		if !ok || !up.perms.Has(PermU) {
			httpErr(w, 403, "restore denied")
			return
		}
		unlock, e := s.lockPrivateWrite(user, up)
		if e != nil {
			httpErr(w, 500, "quota unavailable")
			return
		}
		defer unlock()
	}
	// Uploads take the account lock first. Recheck identity after acquiring both locks.
	s.trashMu.Lock()
	defer s.trashMu.Unlock()
	b, e := os.ReadFile(meta)
	var current trashRecord
	if e != nil || json.Unmarshal(b, &current) != nil || current != chosen.trashRecord {
		httpErr(w, 404, "trash item changed")
		return
	}
	if r.Method == "DELETE" {
		if os.RemoveAll(src) != nil {
			httpErr(w, 500, "purge failed")
			return
		}
		_ = os.Remove(meta)
		s.recordAudit(user, "admin", "trash-purge", chosen.Path, "", clientIP(r))
		writeJSON(w, 200, map[string]bool{"deleted": true})
		return
	}
	if _, e = os.Lstat(up.full); !errors.Is(e, os.ErrNotExist) {
		httpErr(w, 409, "目标已存在或不可用，请先移走同名文件")
		return
	}
	var size int64
	err = filepath.WalkDir(src, func(_ string, d os.DirEntry, e error) error {
		if e != nil {
			return e
		}
		st, e := d.Info()
		if e != nil {
			return e
		}
		if isReparsePoint(st) || (!st.IsDir() && !st.Mode().IsRegular()) {
			return os.ErrPermission
		}
		if !st.IsDir() {
			size += st.Size()
		}
		return nil
	})
	if err != nil {
		httpErr(w, 409, "unsafe or missing trash item")
		return
	}
	if s.checkPrivateQuota(user, up, size) != nil {
		httpErr(w, 413, "private quota exceeded")
		return
	}
	if restoreNoReplace(src, up.full) != nil {
		httpErr(w, 409, "请确认原目录存在且可写")
		return
	}
	_ = os.Remove(meta)
	s.searchChanged(up.rel)
	s.recordAudit(user, "web", "trash-restore", chosen.Path, "", clientIP(r))
	writeJSON(w, 200, map[string]bool{"restored": true})
}
