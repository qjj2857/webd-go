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
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
	unicode16 "unicode/utf16"
	"unicode/utf8"
)

type fileVersion struct {
	ID       string    `json:"id"`
	Path     string    `json:"path"`
	Created  time.Time `json:"created"`
	Modified time.Time `json:"modified"`
	Source   string    `json:"source"`
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
}

func (s *Server) versionInfo(user, virtual string, base Perm) (key, rel string, days int, ok bool) {
	p, code := s.resolveUserPathInfo(user, virtual, base)
	if code != 0 {
		return "", "", 0, false
	}
	key, rel = "root", p.rel
	if p.shareID != "" {
		key, rel = p.shareID, p.shareRel
	}
	return key, rel, s.liveCfg().versionDays[key], true
}
func (s *Server) versionDir(key, rel string) string {
	sum := sha256.Sum256([]byte(key + "\x00" + filepath.ToSlash(rel)))
	return filepath.Join(s.root, ".webd-versions", hex.EncodeToString(sum[:]))
}
func versionSource(v string) string {
	if v == "webdav" {
		return "webdav"
	}
	return "web"
}
func encodeVersionComponent(v string) string {
	var b strings.Builder
	for index, r := range v {
		if r == '_' || r == '%' || r == ' ' && (index == len(v)-1) || r == '.' && (index == len(v)-1) || strings.ContainsRune(`<>:"/\\|?*`, r) {
			fmt.Fprintf(&b, "%%%02X", r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
func decodeVersionComponent(v string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		if v[i] == '%' {
			if i+2 >= len(v) {
				return "", errors.New("bad escape")
			}
			n, e := hex.DecodeString(v[i+1 : i+3])
			if e != nil {
				return "", e
			}
			b.WriteByte(n[0])
			i += 2
		} else {
			b.WriteByte(v[i])
		}
	}
	return b.String(), nil
}
func versionName(v fileVersion) string { return formatVersionName(v, runtime.GOOS == "windows", false) }

// Keep escapes and directory separators intact, including at the cut points.
func compactVersionText(encoded string, budget int, windows bool) string {
	if budget <= 0 {
		return ""
	}
	if versionUnits(encoded, windows) <= budget {
		return encoded
	}
	if budget < 4 {
		return ""
	}
	left, right := 0, len(encoded)
	budget -= 3
	for budget > 0 && left < right {
		prefix := left <= len(encoded)-right
		var size int
		if prefix {
			_, size = utf8.DecodeRuneInString(encoded[left:right])
			if encoded[left] == '%' {
				size = 3
			} else if encoded[left] == '_' {
				size = 2
			}
		} else {
			_, size = utf8.DecodeLastRuneInString(encoded[left:right])
			if right-left >= 3 && encoded[right-3] == '%' {
				size = 3
			} else if encoded[right-1] == '_' {
				size = 2
			}
		}
		if size > right-left {
			break
		}
		start := left
		if !prefix {
			start = right - size
		}
		units := versionUnits(encoded[start:start+size], windows)
		if units > budget {
			break
		}
		budget -= units
		if prefix {
			left += size
		} else {
			right -= size
		}
	}
	return encoded[:left] + "..." + encoded[right:]
}
func versionUnits(s string, windows bool) int {
	if windows {
		return len(unicode16.Encode([]rune(s)))
	}
	return len(s)
}
func formatVersionName(v fileVersion, windows, legacy bool) string {
	stamp := v.Modified.UTC().Format("20060102T150405.000000000Z")
	clean := strings.TrimPrefix(filepath.ToSlash(v.Path), "/")
	parts := strings.Split(clean, "/")
	for i := range parts {
		parts[i] = encodeVersionComponent(parts[i])
	}
	clean = strings.Join(parts, "__")
	// Reserve the full timestamp, source, ID, separators and metadata suffix.
	budget := 255 - len(stamp+versionSource(v.Source)+v.ID+"______.json")
	if !legacy && versionUnits(clean, windows) > budget {
		sum := sha256.Sum256([]byte(v.Path))
		marker := "path-" + hex.EncodeToString(sum[:12]) + "__"
		leaf := compactVersionText(parts[len(parts)-1], budget-len(marker), windows)
		dirs := compactVersionText(strings.Join(parts[:len(parts)-1], "__"), budget-len(marker)-versionUnits(leaf, windows)-2, windows)
		if dirs != "" {
			dirs += "__"
		}
		clean = dirs + marker + leaf
	} else if legacy && len(unicode16.Encode([]rune(clean))) > 140 {
		sum := sha256.Sum256([]byte(v.Path))
		runes := []rune(clean)
		var prefix strings.Builder
		units := 0
		for _, r := range runes {
			n := 1
			if r > 0xFFFF {
				n = 2
			}
			if units+n > 95 {
				break
			}
			prefix.WriteRune(r)
			units += n
		}
		clean = prefix.String() + "__path-" + hex.EncodeToString(sum[:12])
	}
	if clean == "" {
		clean = "root"
	}
	return stamp + "__" + versionSource(v.Source) + "__" + clean + "__" + v.ID
}
func matchesVersionName(v fileVersion, name string) bool {
	if v.Name != name || len(v.ID) != 32 || versionSource(v.Source) != v.Source {
		return false
	}
	if _, err := hex.DecodeString(v.ID); err != nil {
		return false
	}
	// Accept snapshots moved between NTFS and Unix and the old prefix-only layout.
	return name == versionName(v) || name == formatVersionName(v, runtime.GOOS != "windows", false) || name == formatVersionName(v, true, true)
}
func parseVersionName(name string) (time.Time, string, string, string, bool) {
	first := strings.Index(name, "__")
	if first < 1 {
		return time.Time{}, "", "", "", false
	}
	stampText := name[:first]
	rest := name[first+2:]
	second := strings.Index(rest, "__")
	if second < 1 {
		return time.Time{}, "", "", "", false
	}
	source := rest[:second]
	rest = rest[second+2:]
	last := strings.LastIndex(rest, "__")
	if last < 0 {
		return time.Time{}, "", "", "", false
	}
	pathText, leaf := rest[:last], rest[last+2:]
	stamp, err := time.Parse("20060102T150405.000000000Z", stampText)
	if err != nil || source != "web" && source != "webdav" {
		return time.Time{}, "", "", "", false
	}
	if len(leaf) != 32 {
		return time.Time{}, "", "", "", false
	}
	if _, err = hex.DecodeString(leaf); err != nil {
		return time.Time{}, "", "", "", false
	}
	raw := strings.Split(pathText, "__")
	for i := range raw {
		decoded, e := decodeVersionComponent(raw[i])
		if e != nil {
			return time.Time{}, "", "", "", false
		}
		raw[i] = decoded
	}
	pathValue := "/" + strings.Join(raw, "/")
	return stamp.UTC(), source, pathValue, leaf, true
}
func (s *Server) archiveVersion(user, virtual string, base Perm, full, rel, source string) error {
	s.versionMu.Lock()
	defer s.versionMu.Unlock()
	key, relKey, days, ok := s.versionInfo(user, virtual, base)
	if !ok || days <= 0 {
		return nil
	}
	st, err := os.Stat(full)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() {
		return nil
	}
	dir := s.versionDir(key, relKey)
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	var random [16]byte
	if _, err = rand.Read(random[:]); err != nil {
		return err
	}
	id := hex.EncodeToString(random[:])
	created := time.Now().UTC()
	source = versionSource(source)
	meta := fileVersion{ID: id, Path: virtual, Created: created, Modified: st.ModTime().UTC(), Source: source, Size: st.Size()}
	name := versionName(meta)
	src, err := os.Open(full)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err = io.Copy(tmp, src); err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	dst := filepath.Join(dir, name)
	if err = os.Rename(tmpName, dst); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	meta.Name = name
	b, _ := json.Marshal(meta)
	if err = os.WriteFile(dst+".json", b, 0600); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}
func (s *Server) listVersions(user, virtual string, base Perm) ([]fileVersion, error) {
	key, rel, days, ok := s.versionInfo(user, virtual, base)
	if !ok {
		return nil, errors.New("path is unavailable")
	}
	if days <= 0 {
		return nil, errors.New("version history is disabled")
	}
	dir := s.versionDir(key, rel)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []fileVersion{}, nil
	}
	if err != nil {
		return nil, err
	}
	cutoff := time.Now().Add(-time.Duration(days) * 24 * time.Hour)
	items := []fileVersion{}
	for _, e := range entries {
		if e.IsDir() || strings.HasSuffix(e.Name(), ".json") || strings.HasPrefix(e.Name(), ".tmp-") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()+".json"))
		if err != nil {
			continue
		}
		var v fileVersion
		if json.Unmarshal(b, &v) != nil || v.Path != virtual || v.Created.Before(cutoff) {
			continue
		}
		if v.Name == "" {
			if v.ID != e.Name() {
				continue
			}
			v.Name = e.Name()
			v.Source = "web"
		} else {
			if !matchesVersionName(v, e.Name()) {
				continue
			}
		}
		items = append(items, v)
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Created.After(items[j].Created) })
	return items, nil
}
func (s *Server) handleVersionContent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpErr(w, 405, "method not allowed")
		return
	}
	perm, user, _, _ := s.auth(r)
	if !perm.Has(PermR) {
		httpErr(w, 403, "no read permission")
		return
	}
	virtual := r.URL.Query().Get("path")
	id := r.URL.Query().Get("id")
	if len(id) != 32 {
		httpErr(w, 404, "version not found")
		return
	}
	if _, err := hex.DecodeString(id); err != nil {
		httpErr(w, 404, "version not found")
		return
	}
	key, rel, days, ok := s.versionInfo(user, virtual, perm)
	if !ok || days <= 0 {
		httpErr(w, 404, "version not found")
		return
	}
	items, err := s.listVersions(user, virtual, perm)
	if err != nil {
		httpErr(w, 404, "version not found")
		return
	}
	var selected *fileVersion
	for i := range items {
		if items[i].ID == id {
			selected = &items[i]
			break
		}
	}
	if selected == nil {
		httpErr(w, 404, "version not found")
		return
	}
	if !isTextExt(rel) || selected.Size > maxEditSize {
		httpErr(w, 415, "text preview unavailable")
		return
	}
	_, _, _, _, valid := parseVersionName(selected.Name)
	if !valid {
		httpErr(w, 404, "version not found")
		return
	}
	full := filepath.Join(s.versionDir(key, rel), selected.Name)
	unlock := s.lockFile(full, false)
	defer unlock()
	f, err := os.Open(full)
	if err != nil {
		httpErr(w, 404, "version not found")
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxEditSize {
		httpErr(w, 415, "text preview unavailable")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", "inline; filename=version.txt")
	w.Header().Set("Cache-Control", "no-store")
	s.auditPrivateRead(user, "web", userPath{virtual: virtual, shareID: key, shareRel: rel}, clientIP(r))
	if r.Method == http.MethodGet {
		_, _ = io.Copy(w, io.LimitReader(f, maxEditSize+1))
	}
}

func (s *Server) handleVersions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpErr(w, 405, "method not allowed")
		return
	}
	perm, user, _, _ := s.auth(r)
	if !perm.Has(PermR) {
		httpErr(w, 403, "no read permission")
		return
	}
	virtual := r.URL.Query().Get("path")
	p, code := s.resolveUserPathInfo(user, virtual, perm)
	if code != 0 || !p.perms.Has(PermR) {
		httpErr(w, 403, "no read permission")
		return
	}
	s.auditPrivateRead(user, "web", p, clientIP(r))
	items, err := s.listVersions(user, virtual, perm)
	if err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	_, _, days, _ := s.versionInfo(user, virtual, perm)
	writeJSON(w, 200, map[string]any{"versions": items, "version_days": days})
}
func (s *Server) pruneVersions() {
	base := filepath.Join(s.root, ".webd-versions")
	now := time.Now()
	_ = filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), ".tmp-") {
			if st, e := d.Info(); e == nil && now.Sub(st.ModTime()) > 24*time.Hour {
				_ = os.Remove(path)
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".json") {
			return nil
		}
		meta, e := os.ReadFile(path + ".json")
		if e != nil {
			return nil
		}
		var v fileVersion
		if json.Unmarshal(meta, &v) != nil {
			return nil
		}
		if v.Name != "" {
			if !matchesVersionName(v, d.Name()) {
				return nil
			}
		} else if d.Name() != v.ID {
			return nil
		}
		policyKey := "root"
		if s.liveCfg() != nil && len(s.liveCfg().shares) > 0 {
			clean, valid := normalizeVirtualPath(v.Path)
			if !valid {
				return nil
			}
			policyKey, _, _ = strings.Cut(clean, "/")
			if _, ok := s.liveCfg().shares[policyKey]; !ok {
				return nil
			}
		}
		days := s.liveCfg().versionDays[policyKey]
		if days > 0 && now.Sub(v.Created) > time.Duration(days)*24*time.Hour {
			_ = os.Remove(path)
			_ = os.Remove(path + ".json")
		}
		return nil
	})
}
func (s *Server) handleVersionRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErr(w, 405, "method not allowed")
		return
	}
	perm, user, _, _ := s.auth(r)
	if !perm.Has(PermU) {
		httpErr(w, 403, "no write permission")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	var in struct {
		Path string `json:"path"`
		ID   string `json:"id"`
	}
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		httpErr(w, 400, "invalid request")
		return
	}
	if len(in.ID) != 32 {
		httpErr(w, 400, "invalid version id")
		return
	}
	if _, err := hex.DecodeString(in.ID); err != nil {
		httpErr(w, 400, "invalid version id")
		return
	}
	p, code := s.resolveUserPathInfo(user, in.Path, perm)
	if code != 0 || !p.perms.Has(PermU) || !p.perms.Has(PermR) || p.shareRel == "" {
		httpErr(w, 403, "no write permission")
		return
	}
	versions, err := s.listVersions(user, in.Path, perm)
	if err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	found := false
	for _, v := range versions {
		if v.ID == in.ID {
			found = true
			break
		}
	}
	if !found {
		httpErr(w, 404, "version not found")
		return
	}
	key, relKey, _, _ := s.versionInfo(user, in.Path, perm)
	srcName := in.ID
	for _, v := range versions {
		if v.ID == in.ID && v.Name != "" {
			srcName = v.Name
			break
		}
	}
	src := filepath.Join(s.versionDir(key, relKey), srcName)
	if st, err := os.Stat(src); err != nil || !st.Mode().IsRegular() {
		httpErr(w, 404, "version not found")
		return
	}
	if st, err := os.Lstat(p.full); err == nil && !st.Mode().IsRegular() {
		httpErr(w, 409, "target is not a regular file")
		return
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		httpErr(w, 500, "cannot inspect target")
		return
	}
	if err = os.MkdirAll(filepath.Dir(p.full), 0755); err != nil {
		httpErr(w, 500, "cannot prepare target")
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(p.full), ".webd-upload-")
	if err != nil {
		httpErr(w, 500, "cannot stage version")
		return
	}
	tmpName := tmp.Name()
	inFile, err := os.Open(src)
	if err == nil {
		_, err = io.Copy(tmp, inFile)
		_ = inFile.Close()
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(tmpName)
		httpErr(w, 500, "cannot read version")
		return
	}
	quotaUnlock, quotaErr := s.lockPrivateWrite(user, p)
	if quotaErr != nil {
		_ = os.Remove(tmpName)
		httpErr(w, 500, "private quota check failed")
		return
	}
	defer quotaUnlock()
	fileUnlock := s.lockFile(p.full, true)
	defer fileUnlock()
	tmpInfo, quotaErr := os.Stat(tmpName)
	if quotaErr == nil {
		quotaErr = s.checkPrivateQuota(user, p, tmpInfo.Size())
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
	if err = s.archiveVersion(user, in.Path, perm, p.full, p.rel, "web"); err != nil {
		_ = os.Remove(tmpName)
		httpErr(w, 500, "cannot protect current file")
		return
	}
	var trash string
	if _, err = os.Lstat(p.full); err == nil {
		trash, _, err = s.moveToTrash(p.full, p.rel, user, p.virtual)
		if err != nil {
			_ = os.Remove(tmpName)
			httpErr(w, 500, "cannot back up current file")
			return
		}
	}
	if err = os.Rename(tmpName, p.full); err != nil {
		_ = os.Remove(tmpName)
		if trash != "" {
			_ = os.Rename(trash, p.full)
		}
		httpErr(w, 500, "cannot restore version")
		return
	}
	s.searchChanged(p.rel)
	s.recordAudit(user, "web", "restore", p.virtual, "", clientIP(r))
	writeJSON(w, 200, map[string]bool{"restored": true})
}
