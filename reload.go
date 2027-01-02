package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

// liveConfig holds the subset of settings that can be changed without
// restarting the process. newServer publishes an immutable snapshot and
// ReloadConfig swaps in a fresh one, so request handlers can read it without
// locking. Restart-only settings (Webd.Root, Webd.Listen, Webd.Hide) stay in
// Server.cfg and are intentionally left untouched by a reload.
type liveConfig struct {
	users           []User
	groups          map[string][]string
	shares          map[string]Share
	grants          []Grant
	admins          []string
	versionDays     map[string]int
	trashDays       int
	browserTitle    string
	brandText       string
	private         bool
	privateQuotas   map[string]int64
	privateGrants   []PrivateGrant
	guest           Perm
	maxSpeed        int64
	maxConnSpeed    int64
	allowRootUpload bool
	hosts           []string
	browser         string
	debug           bool
}

// ReloadReport describes the outcome of a live config reload for the GUI.
type ReloadReport struct {
	Users           int
	Guest           Perm
	MaxSpeed        int64
	MaxConnSpeed    int64
	Debug           bool
	Browser         string
	RestartOnly     []string // restart-only settings that differ in the file (ignored)
	AllowRootUpload bool
	HostCount       int
	ShareCount      int
	GroupCount      int
}

func cloneInt64Map(in map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
func cloneIntMap(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
func liveConfigFrom(cfg *Config) *liveConfig {
	return &liveConfig{
		users:       append([]User(nil), cfg.Users...),
		groups:      cloneGroups(cfg.Groups),
		shares:      cloneShares(cfg.Shares),
		grants:      append([]Grant(nil), cfg.Grants...),
		admins:      append([]string(nil), cfg.Admins...),
		versionDays: cloneIntMap(cfg.VersionDays),
		trashDays:   cfg.TrashDays, browserTitle: cfg.BrowserTitle, brandText: cfg.BrandText, privateQuotas: cloneInt64Map(cfg.PrivateQuotas), privateGrants: append([]PrivateGrant(nil), cfg.PrivateGrants...),
		private:         cfg.Private,
		guest:           cfg.Guest,
		maxSpeed:        cfg.MaxSpeed,
		maxConnSpeed:    cfg.MaxConnSpeed,
		allowRootUpload: cfg.AllowRootUpload,
		hosts:           append([]string(nil), cfg.Hosts...),
		browser:         cfg.Browser,
		debug:           cfg.Debug,
	}
}

func (s *Server) liveCfg() *liveConfig {
	return s.live.Load()
}

// maxConnRate returns the current per-connection download limit (0 = unlimited).
// It is passed to limit writers as a callback so a reload also applies to
// downloads that are already in progress.
func (s *Server) maxConnRate() int64 {
	return s.live.Load().maxConnSpeed
}

func sameIntMap(a, b map[string]int) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// readConfigStable reads the config file only when two consecutive reads see
// identical content and the file's size/mtime did not change in between, so a
// config that an editor is still writing is not applied half-way.
func readConfigStable(path string) ([]byte, error) {
	before, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	first, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	second, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	after, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(first, second) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, errors.New("config file is being modified; save it completely and try again")
	}
	return first, nil
}

// ReloadConfig re-reads the configuration file and applies the settings that
// can change at runtime: users, guest permissions, download limits, root-upload
// switch, trusted Hosts, browser path and debug logging. Settings that require
// a restart (share root, listen addresses, hide window/tray) keep their running
// values and are listed in ReloadReport.RestartOnly when the file differs.
func (s *Server) ReloadConfig() (ReloadReport, error) {
	if s.cfg.Path == "" {
		return ReloadReport{}, errors.New("no config file path")
	}
	// Serialize reading the config file with saveBansLocked, which rewrites it
	// when an IP gets banned or a ban expires. The read happens without s.mu so
	// the lock order (saveBansLocked holds s.mu then confMu) cannot deadlock.
	s.confMu.Lock()
	raw, err := readConfigStable(s.cfg.Path)
	var fresh *Config
	if err == nil {
		fresh, err = loadConfigForReload(raw, s.cfg.cli)
	}
	s.confMu.Unlock()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ReloadReport{}, fmt.Errorf("config file not found: %s", s.cfg.Path)
		}
		return ReloadReport{}, err
	}

	lc := liveConfigFrom(fresh)
	prev := s.live.Swap(lc)
	s.global.setRate(lc.maxSpeed)

	// Keep logged-in sessions in sync: drop sessions of removed users or users
	// whose password changed, and refresh permissions for everyone else.
	newUsers := make(map[string]User, len(lc.users))
	for _, u := range lc.users {
		newUsers[u.Name] = u
	}
	oldPass := map[string]string{}
	if prev != nil {
		for _, u := range prev.users {
			oldPass[u.Name] = u.Pass
		}
	}
	now := time.Now()
	s.mu.Lock()
	for tok, sess := range s.sessions {
		if now.After(sess.exp) {
			delete(s.sessions, tok)
			continue
		}
		u, ok := newUsers[sess.user]
		if !ok {
			delete(s.sessions, tok)
			continue
		}
		if old, had := oldPass[sess.user]; had && old != u.Pass {
			delete(s.sessions, tok)
			continue
		}
		sess.perms = u.Perms
		s.sessions[tok] = sess
	}
	s.mu.Unlock()

	configureDebug(lc.debug, s.cfg.Path)

	rep := ReloadReport{
		Users:           len(lc.users),
		Guest:           lc.guest,
		MaxSpeed:        lc.maxSpeed,
		MaxConnSpeed:    lc.maxConnSpeed,
		Debug:           lc.debug,
		Browser:         lc.browser,
		AllowRootUpload: lc.allowRootUpload,
		HostCount:       len(lc.hosts),
		ShareCount:      len(lc.shares),
		GroupCount:      len(lc.groups),
	}
	if fresh.Root != s.cfg.Root {
		rep.RestartOnly = append(rep.RestartOnly, "Webd.Root 共享目录")
	}
	if !sameStrings(fresh.Listen, s.cfg.Listen) {
		rep.RestartOnly = append(rep.RestartOnly, "Webd.Listen HTTP 监听地址")
	}
	if !sameStrings(fresh.HTTPSListen, s.cfg.HTTPSListen) || !sameStrings(fresh.HTTPSWebDAVHosts, s.cfg.HTTPSWebDAVHosts) {
		rep.RestartOnly = append(rep.RestartOnly, "Webd.HTTPS 监听或域名分流")
	}
	if fresh.WebDAV != s.cfg.WebDAV || !sameStrings(fresh.WebDAVListen, s.cfg.WebDAVListen) || fresh.WebDAVTLSCert != s.cfg.WebDAVTLSCert || fresh.WebDAVTLSKey != s.cfg.WebDAVTLSKey {
		rep.RestartOnly = append(rep.RestartOnly, "Webd.WebDAV 监听和证书路径")
	}
	if fresh.ACMEAgree != s.cfg.ACMEAgree || fresh.ACMEStaging != s.cfg.ACMEStaging || fresh.ACMEEmail != s.cfg.ACMEEmail || !sameStrings(fresh.ACMEDomains, s.cfg.ACMEDomains) {
		rep.RestartOnly = append(rep.RestartOnly, "Webd.ACME 自动证书")
	}
	if fresh.Hide != s.cfg.Hide {
		rep.RestartOnly = append(rep.RestartOnly, "Webd.Hide 隐藏窗口")
	}
	if len(fresh.Shares) != len(s.cfg.Shares) {
		rep.RestartOnly = append(rep.RestartOnly, "Webd.Share 共享映射数量")
	}
	for id, oldShare := range s.cfg.Shares {
		if next, ok := fresh.Shares[id]; !ok || next.Root != oldShare.Root {
			rep.RestartOnly = append(rep.RestartOnly, "Webd.Share "+id+" 物理目录")
			break
		}
	}
	if len(rep.RestartOnly) > 0 {
		dlog("config reloaded; restart-only changes ignored: %s", strings.Join(rep.RestartOnly, ", "))
	} else {
		dlog("config reloaded: users=%d guest=%s maxSpeed=%d maxConnSpeed=%d debug=%v hosts=%d",
			rep.Users, rep.Guest, rep.MaxSpeed, rep.MaxConnSpeed, rep.Debug, rep.HostCount)
	}
	return rep, nil
}
