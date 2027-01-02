package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (string, bool) {
	perm, user, logged, failed := s.auth(r)
	if failed || !logged || user == "" {
		dlog("admin denied: user=%q logged=%v %s %s ip=%s", user, logged, r.Method, r.URL.Path, clientIP(r))
		http.Error(w, "unauthorized", 401)
		return "", false
	}
	for _, name := range s.liveCfg().admins {
		if name == user {
			dlog("admin allowed: user=%s perms=%s %s %s ip=%s", user, perm.String(), r.Method, r.URL.Path, clientIP(r))
			return user, true
		}
	}
	dlog("admin forbidden: user=%s perms=%s %s %s ip=%s", user, perm.String(), r.Method, r.URL.Path, clientIP(r))
	http.Error(w, "forbidden", 403)
	return "", false
}
func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		httpErr(w, 405, "method not allowed")
		return
	}
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	live := s.liveCfg()
	users := make([]map[string]any, 0, len(live.users))
	for _, u := range live.users {
		users = append(users, map[string]any{"name": u.Name, "perms": u.Perms.String()})
	}
	groups := make([]string, 0, len(live.groups))
	for n := range live.groups {
		groups = append(groups, n)
	}
	sort.Strings(groups)
	shares := make([]map[string]string, 0, len(live.shares))
	for id, sh := range live.shares {
		shares = append(shares, map[string]string{"id": id, "name": sh.Name, "root": sh.Root})
	}
	sort.Slice(shares, func(i, j int) bool { return shares[i]["id"] < shares[j]["id"] })
	version, err := s.configVersion()
	if err != nil {
		httpErr(w, 500, "cannot read config version")
		return
	}
	grants := make([]map[string]string, 0, len(live.grants))
	for _, g := range live.grants {
		grants = append(grants, map[string]string{"share": g.Share, "subject": g.Subject, "perms": g.Perms.String()})
	}
	privateGrants := []adminPrivateGrant{}
	for _, g := range live.privateGrants {
		privateGrants = append(privateGrants, adminPrivateGrant{g.Owner, g.Subject, g.Path, g.Perms.String()})
	}
	writeJSON(w, 200, map[string]any{"users": users, "groups": groups, "group_members": live.groups, "shares": shares, "grants": grants, "admins": live.admins, "webdav": s.cfg.WebDAV, "webdav_listen": s.cfg.WebDAVListen, "version_days": live.versionDays, "private": live.private, "trash_days": live.trashDays, "browser_title": live.browserTitle, "brand_text": live.brandText, "private_quotas": live.privateQuotas, "private_grants": privateGrants, "config_version": version})
}
func (s *Server) handleAdminReload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpErr(w, 405, "method not allowed")
		return
	}
	if _, ok := s.requireAdmin(w, r); !ok {
		return
	}
	report, err := s.ReloadConfig()
	if err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, report)
}

type adminConfigUser struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	Perms    string `json:"perms"`
}
type adminConfigShare struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Root string `json:"root"`
}
type adminConfigGrant struct {
	Share   string `json:"share"`
	Subject string `json:"subject"`
	Perms   string `json:"perms"`
}
type adminPrivateGrant struct {
	Owner   string `json:"owner"`
	Subject string `json:"subject"`
	Path    string `json:"path"`
	Perms   string `json:"perms"`
}
type adminConfigInput struct {
	Version       string              `json:"version"`
	Users         []adminConfigUser   `json:"users"`
	Groups        map[string][]string `json:"groups"`
	Shares        []adminConfigShare  `json:"shares"`
	Grants        []adminConfigGrant  `json:"grants"`
	PrivateGrants []adminPrivateGrant `json:"private_grants"`
	Admins        []string            `json:"admins"`
	VersionDays   map[string]int      `json:"version_days"`
	Private       *bool               `json:"private"`
	TrashDays     *int                `json:"trash_days"`
	BrowserTitle  *string             `json:"browser_title"`
	BrandText     *string             `json:"brand_text"`
	PrivateQuotas *map[string]int64   `json:"private_quotas"`
}

func (s *Server) configVersion() (string, error) {
	if s.cfg.Path == "" {
		return "", nil
	}
	s.confMu.Lock()
	defer s.confMu.Unlock()
	b, e := os.ReadFile(s.cfg.Path)
	if e != nil {
		return "", e
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
func (s *Server) handleAdminConfig(w http.ResponseWriter, r *http.Request) {
	s.adminConfigMu.Lock()
	defer s.adminConfigMu.Unlock()
	if r.Method != http.MethodPut {
		httpErr(w, 405, "method not allowed")
		return
	}
	adminUser, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || (r.TLS == nil && !strings.EqualFold(host, "localhost") && !net.ParseIP(host).IsLoopback()) {
		httpErr(w, 403, "configuration writes require HTTPS or a local connection")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		httpErr(w, 400, "invalid request body")
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var in adminConfigInput
	if err = dec.Decode(&in); err != nil {
		httpErr(w, 400, "invalid config JSON: "+err.Error())
		return
	}
	var trailing any
	if err = dec.Decode(&trailing); err != io.EOF {
		httpErr(w, 400, "config body must contain one JSON object")
		return
	}
	if in.Private == nil {
		enabled := s.liveCfg().private
		in.Private = &enabled
	}
	if in.TrashDays == nil {
		days := s.liveCfg().trashDays
		in.TrashDays = &days
	}
	if in.BrowserTitle == nil {
		value := s.liveCfg().browserTitle
		in.BrowserTitle = &value
	}
	if in.BrandText == nil {
		value := s.liveCfg().brandText
		in.BrandText = &value
	}
	if in.VersionDays == nil {
		in.VersionDays = cloneIntMap(s.liveCfg().versionDays)
	}
	if in.PrivateQuotas == nil {
		quotas := cloneInt64Map(s.liveCfg().privateQuotas)
		in.PrivateQuotas = &quotas
	}
	if in.PrivateGrants == nil {
		for _, g := range s.liveCfg().privateGrants {
			in.PrivateGrants = append(in.PrivateGrants, adminPrivateGrant{Owner: g.Owner, Subject: g.Subject, Path: g.Path, Perms: g.Perms.String()})
		}
	}
	if in.Version == "" {
		httpErr(w, 400, "missing config version")
		return
	}
	if err = validateAdminInput(in); err != nil {
		httpErr(w, 400, err.Error())
		return
	}
	s.confMu.Lock()
	old, err := os.ReadFile(s.cfg.Path)
	if err != nil {
		s.confMu.Unlock()
		httpErr(w, 500, "cannot read config")
		return
	}
	sum := sha256.Sum256(old)
	if in.Version != hex.EncodeToString(sum[:]) {
		s.confMu.Unlock()
		httpErr(w, 409, "configuration changed; reload and retry")
		return
	}
	candidate, err := rewriteAdminConfig(old, in)
	if err == nil {
		var fresh *Config
		fresh, err = loadConfigForReload(candidate, s.cfg.cli)
		if err == nil {
			err = validateAdminSemantics(fresh, in)
		}
		if err == nil {
			seen := map[string]bool{}
			for _, u := range fresh.Users {
				key := strings.ToLower(u.Name)
				if seen[key] {
					err = fmt.Errorf("duplicate user in config (case-insensitive): %s", u.Name)
					break
				}
				seen[key] = true
			}
		}
	}
	if err != nil {
		s.confMu.Unlock()
		httpErr(w, 400, "configuration validation failed: "+err.Error())
		return
	}
	if err = atomicConfigReplace(s.cfg.Path, candidate); err != nil {
		s.confMu.Unlock()
		httpErr(w, 500, "cannot save configuration")
		return
	}
	s.confMu.Unlock()
	if _, err = s.ReloadConfig(); err != nil {
		restoreErr := atomicConfigReplaceNoBackup(s.cfg.Path, old)
		if restoreErr == nil {
			_, restoreErr = s.ReloadConfig()
		}
		httpErr(w, 500, "reload failed; previous configuration restored")
		return
	}
	next := sha256.Sum256(candidate)
	s.recordAudit(adminUser, "admin", "config-save", "/web-go.conf", "", clientIP(r))
	writeJSON(w, 200, map[string]any{"saved": true, "version": hex.EncodeToString(next[:])})
}
func validAdminName(v string) bool {
	if v == "" || len(v) > 64 || strings.HasPrefix(v, "@") {
		return false
	}
	for _, r := range v {
		if r < 33 || r > 126 || strings.ContainsRune(`:"/\\#`, r) {
			return false
		}
	}
	return true
}
func validPermissionText(v string) error {
	if v == "0" {
		return nil
	}
	if v == "" {
		return fmt.Errorf("empty permissions")
	}
	seen := map[rune]bool{}
	for _, r := range v {
		if !strings.ContainsRune("rlumSD", r) || seen[r] {
			return fmt.Errorf("invalid permissions")
		}
		seen[r] = true
	}
	return nil
}
func canonicalPerm(v string) string {
	p := parsePerm(v)
	if p == 0 {
		return "0"
	}
	return p.String()
}
func validateAdminInput(in adminConfigInput) error {
	users := map[string]bool{}
	foldedUsers := map[string]bool{}
	for _, u := range in.Users {
		key := strings.ToLower(u.Name)
		if !validAdminName(u.Name) || users[u.Name] || foldedUsers[key] {
			return fmt.Errorf("invalid or duplicate user %q", u.Name)
		}
		users[u.Name] = true
		foldedUsers[key] = true
		if len(u.Password) > 1024 {
			return fmt.Errorf("password too long")
		}
		if strings.ContainsAny(u.Password, "\"\r\n") {
			return fmt.Errorf("password for %s contains unsupported characters", u.Name)
		}
		if err := validPermissionText(u.Perms); err != nil {
			return fmt.Errorf("invalid permissions for %s", u.Name)
		}
	}
	for group, members := range in.Groups {
		if !validAdminName(group) {
			return fmt.Errorf("invalid group name")
		}
		seen := map[string]bool{}
		for _, u := range members {
			if !users[u] || seen[u] {
				return fmt.Errorf("invalid member %s in group %s", u, group)
			}
			seen[u] = true
		}
	}
	shares := map[string]bool{}
	for _, sh := range in.Shares {
		if strings.ContainsAny(sh.Name+sh.Root, "\"\r\n") || !validAdminName(sh.ID) || shares[sh.ID] || strings.TrimSpace(sh.Name) == "" || sh.Root == "" || filepath.IsAbs(sh.Root) {
			return fmt.Errorf("invalid share %q", sh.ID)
		}
		clean := filepath.Clean(sh.Root)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return fmt.Errorf("share path must be relative to Webd.Root")
		}
		shares[sh.ID] = true
	}
	for _, g := range in.Grants {
		if !shares[g.Share] {
			return fmt.Errorf("grant references unknown share %s", g.Share)
		}
		if strings.HasPrefix(g.Subject, "@") {
			if _, ok := in.Groups[strings.TrimPrefix(g.Subject, "@")]; !ok {
				return fmt.Errorf("grant references unknown group")
			}
		} else if !users[g.Subject] {
			return fmt.Errorf("grant references unknown user")
		}
		if g.Perms == "" || validPermissionText(g.Perms) != nil {
			return fmt.Errorf("invalid grant permissions")
		}
	}

	for key, days := range in.VersionDays {
		if days < 0 || days > 3650 {
			return fmt.Errorf("version retention out of range")
		}
		if key != "root" && !shares[key] {
			return fmt.Errorf("version policy references unknown share")
		}
	}
	seen := map[string]bool{}
	for _, a := range in.Admins {
		if !users[a] || seen[a] {
			return fmt.Errorf("invalid admin %s", a)
		}
		seen[a] = true
	}
	for _, g := range in.PrivateGrants {
		if !users[g.Owner] || !users[g.Subject] || g.Owner == g.Subject || strings.ContainsAny(g.Path, "\"\r\n") || g.Path == "" || g.Perms == "" || validPermissionText(g.Perms) != nil {
			return fmt.Errorf("invalid private grant")
		}
		if _, ok := normalizeVirtualPath("/" + g.Path); !ok || strings.HasPrefix(g.Path, "/") || strings.HasPrefix(g.Path, ".") || strings.Contains(g.Path, "//") || hiddenPath(g.Path) {
			return fmt.Errorf("invalid private grant path")
		}
		perms := parsePerm(g.Perms)
		if !perms.Has(PermR) || perms&^(PermR|PermL|PermU) != 0 {
			return fmt.Errorf("private grant must include read and use only r/l/u")
		}
	}
	for user, bytes := range *in.PrivateQuotas {
		if !users[user] || bytes < 0 || bytes > 1<<50 {
			return fmt.Errorf("invalid private quota for %s", user)
		}
	}
	if in.TrashDays != nil && (*in.TrashDays < 0 || *in.TrashDays > 3650) {
		return fmt.Errorf("trash retention out of range")
	}
	if in.BrowserTitle != nil && (len(*in.BrowserTitle) > 200 || strings.ContainsAny(*in.BrowserTitle, "\"\r\n\x00")) {
		return fmt.Errorf("invalid browser title")
	}
	if in.BrandText != nil && (len(*in.BrandText) > 200 || strings.ContainsAny(*in.BrandText, "\"\r\n\x00")) {
		return fmt.Errorf("invalid brand text")
	}
	if len(in.Admins) == 0 {
		return fmt.Errorf("at least one administrator is required")
	}
	return nil
}
func validateAdminSemantics(c *Config, in adminConfigInput) error {
	for _, sh := range in.Shares {
		root := sh.Root
		if !filepath.IsAbs(root) {
			root = filepath.Join(c.Root, root)
		}
		rel, e := filepath.Rel(c.Root, root)
		if e != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("share %s must remain inside Webd.Root", sh.ID)
		}
	}
	return nil
}
func quoteConfig(v string) string { return `"` + v + `"` }
func rewriteAdminConfig(old []byte, in adminConfigInput) ([]byte, error) {
	if in.PrivateQuotas == nil {
		empty := map[string]int64{}
		in.PrivateQuotas = &empty
	}
	passwords := map[string]string{}
	for _, line := range strings.Split(string(old), "\n") {
		t := splitLine(strings.TrimSpace(line))
		if len(t) >= 4 && strings.EqualFold(t[0], "Webd.User") {
			passwords[t[2]] = t[3]
		}
	}
	var lines []string
	for _, line := range strings.Split(strings.ReplaceAll(string(old), "\r\n", "\n"), "\n") {
		if fields := strings.Fields(line); len(fields) > 0 {
			switch strings.ToLower(fields[0]) {
			case "webd.user", "webd.group", "webd.share", "webd.grant", "webd.admin", "webd.versiondays", "webd.private", "webd.trashdays", "webd.browsertitle", "webd.brandtext", "webd.privatequota", "webd.privategrant":
				continue
			}
		}
		lines = append(lines, line)
	}
	for _, u := range in.Users {
		pass := u.Password
		if pass == "" {
			pass = passwords[u.Name]
		}
		if pass == "" {
			return nil, fmt.Errorf("password required for new user %s", u.Name)
		}
		lines = append(lines, "Webd.User "+canonicalPerm(u.Perms)+" "+quoteConfig(u.Name)+" "+quoteConfig(pass))
	}
	groups := make([]string, 0, len(in.Groups))
	for g := range in.Groups {
		groups = append(groups, g)
	}
	sort.Strings(groups)
	for _, g := range groups {
		members := append([]string(nil), in.Groups[g]...)
		sort.Strings(members)
		args := []string{"Webd.Group", quoteConfig(g)}
		for _, u := range members {
			args = append(args, quoteConfig(u))
		}
		lines = append(lines, strings.Join(args, " "))
	}
	for _, sh := range in.Shares {
		lines = append(lines, "Webd.Share "+quoteConfig(sh.ID)+" "+quoteConfig(sh.Name)+" "+quoteConfig(sh.Root))
	}
	for _, g := range in.Grants {
		lines = append(lines, "Webd.Grant "+quoteConfig(g.Share)+" "+quoteConfig(g.Subject)+" "+canonicalPerm(g.Perms))
	}
	a := append([]string(nil), in.Admins...)
	sort.Strings(a)
	args := []string{"Webd.Admin"}
	for _, v := range a {
		args = append(args, quoteConfig(v))
	}
	lines = append(lines, strings.Join(args, " "))
	ids := make([]string, 0, len(in.VersionDays))
	for id := range in.VersionDays {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		if in.VersionDays[id] > 0 {
			lines = append(lines, fmt.Sprintf("Webd.VersionDays %s %d", quoteConfig(id), in.VersionDays[id]))
		}
	}
	if in.Private != nil && *in.Private {
		lines = append(lines, "Webd.Private true")
	}
	if in.TrashDays != nil && *in.TrashDays > 0 {
		lines = append(lines, fmt.Sprintf("Webd.TrashDays %d", *in.TrashDays))
	}
	if in.BrowserTitle != nil {
		lines = append(lines, "Webd.BrowserTitle "+quoteConfig(*in.BrowserTitle))
	}
	if in.BrandText != nil {
		lines = append(lines, "Webd.BrandText "+quoteConfig(*in.BrandText))
	}
	privateGrants := append([]adminPrivateGrant(nil), in.PrivateGrants...)
	sort.Slice(privateGrants, func(i, j int) bool {
		if privateGrants[i].Owner != privateGrants[j].Owner {
			return privateGrants[i].Owner < privateGrants[j].Owner
		}
		if privateGrants[i].Subject != privateGrants[j].Subject {
			return privateGrants[i].Subject < privateGrants[j].Subject
		}
		return privateGrants[i].Path < privateGrants[j].Path
	})
	for _, g := range privateGrants {
		lines = append(lines, "Webd.PrivateGrant "+quoteConfig(g.Owner)+" "+quoteConfig(g.Subject)+" "+quoteConfig(g.Path)+" "+canonicalPerm(g.Perms))
	}
	quotaUsers := make([]string, 0, len(*in.PrivateQuotas))
	for user := range *in.PrivateQuotas {
		quotaUsers = append(quotaUsers, user)
	}
	sort.Strings(quotaUsers)
	for _, user := range quotaUsers {
		if (*in.PrivateQuotas)[user] > 0 {
			lines = append(lines, fmt.Sprintf("Webd.PrivateQuota %s %d", quoteConfig(user), (*in.PrivateQuotas)[user]))
		}
	}
	return []byte(strings.TrimRight(strings.Join(lines, "\n"), "\n") + "\n"), nil
}
func atomicConfigReplace(path string, data []byte) error {
	backup := path + ".bak"
	if _, err := os.Stat(path); err == nil {
		if err = copyConfigBackup(backup, path); err != nil {
			return err
		}
	}
	return atomicConfigReplaceNoBackup(path, data)
}
func copyConfigBackup(dst, src string) error {
	b, e := os.ReadFile(src)
	if e != nil {
		return e
	}
	return atomicConfigReplaceNoBackup(dst, b)
}
