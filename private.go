package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
)

func isPrivateStore(rel string) bool {
	first, _, _ := strings.Cut(filepath.ToSlash(rel), "/")
	return strings.EqualFold(first, ".webd-private")
}
func internalStore(rel string) bool {
	return isTrash(rel) || isPrivateStore(rel) || isVersionStore(rel) || isStateStore(rel)
}
func privateUserDirName(user string) bool {
	return user != "" && user != "." && user != ".." && !strings.ContainsAny(user, `/\\`) && validWinName(user)
}
func (s *Server) privateRoot(user string) string {
	return filepath.Join(s.root, ".webd-private", user)
}
func (s *Server) legacyPrivateRoot(user string) string {
	sum := sha256.Sum256([]byte(user))
	return filepath.Join(s.root, ".webd-private", hex.EncodeToString(sum[:]))
}
func (s *Server) migratePrivateRoot(user string) error {
	root := s.privateRoot(user)
	legacy := s.legacyPrivateRoot(user)
	if filepath.Clean(root) == filepath.Clean(legacy) {
		return nil
	}
	if _, err := os.Lstat(root); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	st, err := os.Lstat(legacy)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil || !st.IsDir() || isReparsePoint(st) {
		return os.ErrPermission
	}
	return os.Rename(legacy, root)
}
func (l *liveConfig) knownUser(user string) bool {
	return user != "" && slices.ContainsFunc(l.users, func(u User) bool { return u.Name == user })
}
func (l *liveConfig) privateEntries(user string, users bool) []listEntry {
	if !l.private || !l.knownUser(user) {
		return nil
	}
	var entries []listEntry
	if !users {
		entries = append(entries, listEntry{Name: "@private", Dir: true})
		if len(l.privateSharesFor(user)) > 0 {
			entries = append(entries, listEntry{Name: "@shared", Dir: true})
		}
	}
	if slices.Contains(l.admins, user) {
		if !users {
			return append(entries, listEntry{Name: "@users", Dir: true})
		}
		for _, u := range l.users {
			if u.Name != "" && u.Name != "." && u.Name != ".." && validWinName(u.Name) && !strings.ContainsAny(u.Name, `/\`) {
				entries = append(entries, listEntry{Name: u.Name, Dir: true})
			}
		}
	}
	return entries
}
func (l *liveConfig) privateSharesFor(user string) []PrivateGrant {
	var out []PrivateGrant
	for _, g := range l.privateGrants {
		if g.Subject == user && l.knownUser(g.Owner) {
			out = append(out, g)
		}
	}
	return out
}
func (l *liveConfig) privateVisible(user, owner, dir, name string) bool {
	child := strings.Trim(strings.Trim(dir, "/")+"/"+name, "/")
	for _, g := range l.privateOwnerShares(user, owner) {
		if child == g.Path || strings.HasPrefix(child, g.Path+"/") || strings.HasPrefix(g.Path, child+"/") {
			return true
		}
	}
	return false
}
func (l *liveConfig) privateOwnerShares(user, owner string) []PrivateGrant {
	var out []PrivateGrant
	for _, g := range l.privateSharesFor(user) {
		if g.Owner == owner {
			out = append(out, g)
		}
	}
	return out
}
func (l *liveConfig) privateRoute(v string) string {
	if !l.private {
		return ""
	}
	clean, ok := normalizeVirtualPath(v)
	if !ok {
		return ""
	}
	first, _, _ := strings.Cut(clean, "/")
	if first == "@private" || first == "@users" || first == "@shared" {
		return first
	}
	return ""
}
func (s *Server) resolveSharedPrivate(user, owner, rest, virtual string, base Perm) (userPath, int) {
	var rights Perm
	best := -1
	for _, g := range s.liveCfg().privateOwnerShares(user, owner) {
		if (rest == g.Path || strings.HasPrefix(rest, g.Path+"/")) && len(g.Path) > best {
			rights = g.Perms
			best = len(g.Path)
		} else if strings.HasPrefix(g.Path, rest+"/") && len(rest) > best {
			rights = PermR | PermL
			best = len(rest)
		}
	}
	if best < 0 {
		return userPath{}, 404
	}
	if !rights.Has(PermR) {
		return userPath{}, 404
	}
	if rights == PermR|PermL && rest != "" {
		rights = PermR | PermL
	}
	sharePerm := PermR | PermL | PermU
	if base.Has(PermS) {
		sharePerm |= PermS
	}
	p, code := s.resolvePrivatePath(owner, "@private/"+rest, sharePerm)
	if code != 0 {
		return userPath{}, code
	}
	p.virtual = virtual
	p.shareRel = rest
	p.perms &= base & rights
	p.shareID = "private:" + owner
	p.owner = owner
	if p.perms == 0 {
		return userPath{}, 403
	}
	return p, 0
}
func (s *Server) resolvePrivatePath(user, clean string, base Perm) (userPath, int) {
	l := s.liveCfg()
	if !l.private || !l.knownUser(user) {
		return userPath{}, 404
	}
	first, rest, _ := strings.Cut(clean, "/")
	target := user
	if first == "@shared" {
		if rest == "" {
			if len(l.privateSharesFor(user)) == 0 {
				return userPath{}, 404
			}
			return userPath{virtual: clean, perms: base&PermR | PermL, shareID: "@shared"}, 0
		}
		owner, sharePath, _ := strings.Cut(rest, "/")
		if owner == "" || len(l.privateOwnerShares(user, owner)) == 0 {
			return userPath{}, 404
		}
		if sharePath == "" {
			return userPath{virtual: clean, perms: base&PermR | PermL, shareID: "@shared:" + owner}, 0
		}
		return s.resolveSharedPrivate(user, owner, sharePath, clean, base)
	}
	if first == "@users" {
		if !slices.Contains(l.admins, user) {
			return userPath{}, 404
		}
		base &= PermR | PermL | PermS
		if rest == "" {
			if !base.Has(PermL) {
				return userPath{}, 403
			}
			return userPath{virtual: clean, perms: base, shareID: "@users"}, 0
		}
		target, rest, _ = strings.Cut(rest, "/")
		if !l.knownUser(target) {
			return userPath{}, 404
		}
	} else if first != "@private" {
		return userPath{}, 404
	}
	if base == 0 {
		return userPath{}, 403
	}
	if !privateUserDirName(target) {
		return userPath{}, 404
	}
	if hiddenPath(rest) && !base.Has(PermS) {
		return userPath{}, 404
	}
	if err := s.migratePrivateRoot(target); err != nil {
		return userPath{}, 500
	}
	root := s.privateRoot(target)
	rootRel := ".webd-private/" + filepath.Base(root)
	// Never follow a junction, including at the store and account boundaries.
	for _, dir := range []string{filepath.Dir(root), root} {
		st, err := os.Lstat(dir)
		if os.IsNotExist(err) {
			if err = os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
				return userPath{}, 500
			}
			st, err = os.Lstat(dir)
		}
		if err != nil || !st.IsDir() || isReparsePoint(st) {
			return userPath{}, 404
		}
	}
	full, rel := root, rootRel
	if rest != "" {
		for _, part := range strings.Split(rest, "/") {
			if runtime.GOOS == "windows" && !validWinName(part) {
				return userPath{}, 400
			}
			full = filepath.Join(full, part)
			rel += "/" + part
			st, err := os.Lstat(full)
			if err == nil && isReparsePoint(st) || err != nil && !os.IsNotExist(err) {
				return userPath{}, 404
			}
		}
	}
	rr, ok := realRel(s.rootReal, full)
	if !ok || rr != rootRel && !strings.HasPrefix(rr, rootRel+"/") {
		return userPath{}, 404
	}
	return userPath{rel: rel, full: full, virtual: clean, shareID: "private:" + target, shareRoot: rootRel, shareRel: rest, perms: base, owner: target}, 0
}
func (s *Server) handlePrivateShares(w http.ResponseWriter, r *http.Request) {
	_, user, logged, failed := s.auth(r)
	if failed || !logged || user == "" {
		httpErr(w, 401, "unauthorized")
		return
	}
	live := s.liveCfg()
	switch r.Method {
	case http.MethodGet:
		out := make([]adminPrivateGrant, 0)
		for _, g := range live.privateGrants {
			if g.Owner == user || g.Subject == user {
				out = append(out, adminPrivateGrant{Owner: g.Owner, Subject: g.Subject, Path: g.Path, Perms: g.Perms.String()})
			}
		}
		writeJSON(w, 200, map[string]any{"shares": out})
		return
	case http.MethodPost, http.MethodDelete:
	default:
		httpErr(w, 405, "method not allowed")
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || r.TLS == nil && !strings.EqualFold(host, "localhost") && !net.ParseIP(host).IsLoopback() {
		httpErr(w, 403, "share changes require HTTPS or a local connection")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var in adminPrivateGrant
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err = dec.Decode(&in); err != nil {
		httpErr(w, 400, "invalid share request")
		return
	}
	var tail any
	if err = dec.Decode(&tail); err != io.EOF {
		httpErr(w, 400, "config body must contain one JSON object")
		return
	}
	if (r.Method == http.MethodPost && in.Owner != "" && in.Owner != user) || (r.Method == http.MethodDelete && (in.Owner == "" || in.Subject == "" || in.Owner != user && in.Subject != user)) || in.Subject == "" || !validAdminName(in.Subject) || !validAdminName(in.Owner) && in.Owner != "" || strings.ContainsAny(in.Path, "\\\"\\r\\n") || in.Perms == "" || validPermissionText(in.Perms) != nil {
		httpErr(w, 400, "invalid share details")
		return
	}
	clean, ok := normalizeVirtualPath("/" + in.Path)
	if !ok || strings.Trim(clean, "/") != in.Path || hiddenPath(in.Path) {
		httpErr(w, 400, "invalid private folder path")
		return
	}
	perms := parsePerm(in.Perms)
	if !perms.Has(PermR) || perms&^(PermR|PermL|PermU) != 0 {
		httpErr(w, 400, "permissions must include r and may only use r/l/u")
		return
	}
	if r.Method == http.MethodPost && !live.knownUser(in.Subject) {
		httpErr(w, 400, "recipient does not exist")
		return
	}
	if r.Method == http.MethodPost {
		in.Owner = user
	}
	if r.Method == http.MethodPost {
		if in.Subject == user {
			httpErr(w, 400, "cannot share with yourself")
			return
		}
		target, code := s.resolvePrivatePath(user, "@private/"+in.Path, PermR|PermL|PermU|PermS)
		if code != 0 {
			httpErr(w, 404, "private folder not found")
			return
		}
		st, err := os.Stat(target.full)
		if err != nil || !st.IsDir() {
			httpErr(w, 400, "share target must be an existing folder")
			return
		}
	}
	s.adminConfigMu.Lock()
	defer s.adminConfigMu.Unlock()
	if !s.liveCfg().private {
		httpErr(w, 409, "private spaces are disabled")
		return
	}
	inConfig := adminConfigInput{Private: ptrBool(s.liveCfg().private), TrashDays: ptrInt(s.liveCfg().trashDays), BrowserTitle: ptrString(s.liveCfg().browserTitle), BrandText: ptrString(s.liveCfg().brandText), VersionDays: cloneIntMap(s.liveCfg().versionDays), PrivateQuotas: ptrQuotas(cloneInt64Map(s.liveCfg().privateQuotas))}
	for _, u := range s.liveCfg().users {
		inConfig.Users = append(inConfig.Users, adminConfigUser{Name: u.Name, Perms: u.Perms.String()})
	}
	for g, m := range s.liveCfg().groups {
		inConfig.Groups = ensureAdminGroups(inConfig.Groups)
		inConfig.Groups[g] = append([]string(nil), m...)
	}
	for id, sh := range s.liveCfg().shares {
		inConfig.Shares = append(inConfig.Shares, adminConfigShare{ID: id, Name: sh.Name, Root: sh.Root})
	}
	for _, g := range s.liveCfg().grants {
		inConfig.Grants = append(inConfig.Grants, adminConfigGrant{Share: g.Share, Subject: g.Subject, Perms: g.Perms.String()})
	}
	inConfig.Admins = append([]string(nil), s.liveCfg().admins...)
	removed := false
	for _, g := range s.liveCfg().privateGrants {
		if g.Owner == in.Owner && g.Subject == in.Subject && g.Path == in.Path && (g.Owner == user || g.Subject == user) {
			removed = true
			if r.Method == http.MethodPost {
				httpErr(w, 409, "share already exists")
				return
			}
			continue
		}
		inConfig.PrivateGrants = append(inConfig.PrivateGrants, adminPrivateGrant{Owner: g.Owner, Subject: g.Subject, Path: g.Path, Perms: g.Perms.String()})
	}
	if r.Method == http.MethodPost {
		inConfig.PrivateGrants = append(inConfig.PrivateGrants, adminPrivateGrant{Owner: user, Subject: in.Subject, Path: in.Path, Perms: perms.String()})
	} else if !removed {
		httpErr(w, 404, "share not found")
		return
	}
	if err = validateAdminInput(inConfig); err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	s.confMu.Lock()
	old, err := os.ReadFile(s.cfg.Path)
	if err != nil {
		s.confMu.Unlock()
		httpErr(w, 500, "cannot read configuration")
		return
	}
	version := sha256.Sum256(old)
	inConfig.Version = hex.EncodeToString(version[:])
	candidate, err := rewriteAdminConfig(old, inConfig)
	if err == nil {
		err = atomicConfigReplace(s.cfg.Path, candidate)
	}
	s.confMu.Unlock()
	if err != nil {
		httpErr(w, 500, "cannot save share configuration")
		return
	}
	if _, err = s.ReloadConfig(); err != nil {
		_ = atomicConfigReplaceNoBackup(s.cfg.Path, old)
		_, _ = s.ReloadConfig()
		httpErr(w, 500, "share update failed; previous config restored")
		return
	}
	action := "private-share"
	if r.Method == http.MethodDelete {
		action = "private-unshare"
	}
	s.recordAudit(user, "web", action, "/@private/"+in.Path, "/@shared/"+in.Owner+"/"+in.Path, clientIP(r))
	writeJSON(w, 200, map[string]bool{"saved": true})
}
func ptrBool(v bool) *bool                           { return &v }
func ptrInt(v int) *int                              { return &v }
func ptrString(v string) *string                     { return &v }
func ptrQuotas(v map[string]int64) *map[string]int64 { return &v }
func ensureAdminGroups(m map[string][]string) map[string][]string {
	if m == nil {
		return map[string][]string{}
	}
	return m
}
func (s *Server) auditPrivateRead(user, source string, p userPath, ip string) {
	if strings.HasPrefix(p.virtual, "@users/") || p.virtual == "@users" {
		s.recordAudit(user, source, "private-read", p.virtual, "", ip)
	}
}
