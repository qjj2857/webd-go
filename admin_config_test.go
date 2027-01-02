package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAdminConfigSaveVersionBackupAndPasswordPreserve(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(t.TempDir(), "webd.conf")
	original := []byte("Webd.Root \"" + root + "\"\nWebd.Listen 127.0.0.1:0\nWebd.Guest 0\nWebd.User rlmu admin old-secret\nWebd.User rl staff staff-secret\nWebd.Group dept staff\nWebd.Share docs Documents docs\nWebd.Grant docs staff rl\nWebd.Admin admin\n")
	if err := os.WriteFile(path, original, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Path: path, Root: root, Listen: []string{"127.0.0.1:0"}, Guest: 0, Users: []User{{Name: "admin", Pass: "old-secret", Perms: PermR | PermL | PermM | PermU}, {Name: "staff", Pass: "staff-secret", Perms: PermR | PermL}}, Groups: map[string][]string{"dept": {"staff"}}, Shares: map[string]Share{"docs": {Name: "Documents", Root: "docs"}}, Grants: []Grant{{Share: "docs", Subject: "staff", Perms: PermR | PermL}}, Admins: []string{"admin"}}
	s := newServer(cfg)
	version := sha256.Sum256(original)
	body := map[string]any{"version": hex.EncodeToString(version[:]), "users": []any{map[string]any{"name": "admin", "password": "", "perms": "rlmu"}, map[string]any{"name": "staff", "password": "", "perms": "rl"}, map[string]any{"name": "new", "password": "new-pass", "perms": "rl"}}, "groups": map[string][]string{"dept": {"staff", "new"}}, "shares": []any{map[string]any{"id": "docs", "name": "Documents", "root": "docs"}}, "grants": []any{map[string]any{"share": "docs", "subject": "@dept", "perms": "rl"}}, "admins": []string{"admin"}}
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest("PUT", "/api/admin/config", strings.NewReader(string(raw)))
	req.RemoteAddr = "127.0.0.1:1234"
	req.SetBasicAuth("admin", "old-secret")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("save=%d %s", w.Code, w.Body.String())
	}
	saved, _ := os.ReadFile(path)
	if !strings.Contains(string(saved), "old-secret") || !strings.Contains(string(saved), "staff-secret") || !strings.Contains(string(saved), "new-pass") {
		t.Fatalf("password preservation: %s", saved)
	}
	if _, err := os.Stat(path + ".bak"); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.sharePermission("new", "docs"); !ok {
		t.Fatal("new ACL did not reload")
	}
	stale := httptest.NewRequest("PUT", "/api/admin/config", strings.NewReader(string(raw)))
	stale.RemoteAddr = "127.0.0.1:1234"
	stale.SetBasicAuth("admin", "old-secret")
	sw := httptest.NewRecorder()
	s.ServeHTTP(sw, stale)
	if sw.Code != 409 {
		t.Fatalf("stale version=%d %s", sw.Code, sw.Body.String())
	}
}
func TestAdminConfigRejectsRemotePlaintextAndUnsafe(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(t.TempDir(), "webd.conf")
	data := []byte("Webd.Root \"" + root + "\"\nWebd.User rl admin pass\nWebd.Admin admin\n")
	_ = os.WriteFile(path, data, 0600)
	cfg := &Config{Path: path, Root: root, Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL}}, Admins: []string{"admin"}}
	s := newServer(cfg)
	sum := sha256.Sum256(data)
	body := `{"version":"` + hex.EncodeToString(sum[:]) + `","users":[{"name":"admin","password":"","perms":"rl"}],"groups":{},"shares":[],"grants":[],"admins":["admin"]}`
	req := httptest.NewRequest("PUT", "/api/admin/config", strings.NewReader(body))
	req.RemoteAddr = "192.0.2.4:99"
	req.SetBasicAuth("admin", "pass")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatalf("remote plaintext=%d want 403", w.Code)
	}
}
func TestRewriteAdminConfigPreservesUnmanagedSettings(t *testing.T) {
	old := []byte("Webd.Root data\nWebd.WebDAV true\nWebd.WebDAV.Listen 9213\nWebd.ACME.Email admin@example.com\nWebd.User rl admin secret\nWebd.Admin admin\n")
	in := adminConfigInput{Users: []adminConfigUser{{Name: "admin", Perms: "rl"}}, Admins: []string{"admin"}, Groups: map[string][]string{}, Shares: []adminConfigShare{}, Grants: []adminConfigGrant{}}
	out, err := rewriteAdminConfig(old, in)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"Webd.WebDAV true", "Webd.WebDAV.Listen 9213", "Webd.ACME.Email admin@example.com", "secret"} {
		if !strings.Contains(string(out), v) {
			t.Fatalf("lost %q: %s", v, out)
		}
	}
	c := &Config{Groups: map[string][]string{}, Shares: map[string]Share{}}
	if err := loadConfigReader(c, strings.NewReader(string(out))); err != nil {
		t.Fatal(err)
	}
	if len(c.Users) != 1 || c.Users[0].Pass != "secret" || !c.WebDAV || c.ACMEEmail != "admin@example.com" {
		t.Fatalf("roundtrip: %+v", c)
	}
}
