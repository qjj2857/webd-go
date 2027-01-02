package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestConfigRootRelativeToConfigFileAndDefaultRootUpload(t *testing.T) {
	work := t.TempDir()
	configDir := filepath.Join(work, "config")
	root := filepath.Join(configDir, "data")
	if err := os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(configDir, "web-go.conf")
	if err := os.WriteFile(config, []byte("Webd.Root data\nWebd.Listen 127.0.0.1:0\nWebd.Guest 0\nWebd.User rluSD admin pass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(work); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	cfg, err := loadConfigPath(config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Root != root {
		t.Fatalf("root=%q want config-relative %q", cfg.Root, root)
	}
	fresh, err := loadConfigForReload([]byte("Webd.Root data\nWebd.Listen 127.0.0.1:0\nWebd.Protocol https\nWebd.ACME.Domains files.example.com\nWebd.ACME.Email ops@example.com\nWebd.ACME.AgreeTOS true\n"), cfg.cli)
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Root != root {
		t.Fatalf("reload root=%q want %q", fresh.Root, root)
	}
	defaultReload, err := loadConfigForReload([]byte("Webd.Listen 127.0.0.1:0\n"), cfg.cli)
	if err != nil {
		t.Fatal(err)
	}
	wantDefault, _ := filepath.Abs("web")
	if defaultReload.Root != wantDefault {
		t.Fatalf("default reload root=%q want working-directory root %q", defaultReload.Root, wantDefault)
	}
	if err = os.WriteFile(filepath.Join(root, "visible.txt"), []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Users = []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU}}
	cfg.Guest = 0
	s := newServer(cfg)
	list := httptest.NewRecorder()
	listReq := httptest.NewRequest("GET", "/api/list?path=/", nil)
	listReq.SetBasicAuth("admin", "pass")
	s.ServeHTTP(list, listReq)
	if list.Code != 200 || !strings.Contains(list.Body.String(), "visible.txt") {
		t.Fatalf("root listing=%d %s", list.Code, list.Body.String())
	}
	get := httptest.NewRecorder()
	getReq := httptest.NewRequest("GET", "/visible.txt", nil)
	getReq.SetBasicAuth("admin", "pass")
	s.ServeHTTP(get, getReq)
	if get.Code != 200 || get.Body.String() != "existing" {
		t.Fatalf("root GET=%d %q", get.Code, get.Body.String())
	}
	if !cfg.AllowRootUpload {
		t.Fatal("root upload should be enabled by default")
	}
	r := httptest.NewRequest("PUT", "/root.txt", strings.NewReader("root upload"))
	r.SetBasicAuth("admin", "pass")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("default root upload=%d %s", w.Code, w.Body.String())
	}
	if err = os.WriteFile(config, []byte("Webd.Root data\nWebd.Listen 127.0.0.1:0\nWebd.Guest 0\nWebd.AllowRootUpload false\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadConfigPath(config)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AllowRootUpload {
		t.Fatal("explicit false must disable root upload")
	}
}

func TestPrivateRootUsesUsernameAndMigratesLegacyHash(t *testing.T) {
	root := t.TempDir()
	cfg := &Config{Root: root, Private: true, Guest: 0, Users: []User{{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermS}}}
	s := newServer(cfg)
	legacy := s.legacyPrivateRoot("alice")
	if err := os.MkdirAll(legacy, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "old.txt"), []byte("preserved"), 0600); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/@private/old.txt", nil)
	r.SetBasicAuth("alice", "pw")
	s.ServeHTTP(w, r)
	if w.Code != 200 || strings.TrimSpace(w.Body.String()) != "preserved" {
		t.Fatalf("private read=%d %q", w.Code, w.Body.String())
	}
	if s.privateRoot("alice") != filepath.Join(root, ".webd-private", "alice") {
		t.Fatalf("private root=%q", s.privateRoot("alice"))
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("legacy directory remains: %v", err)
	}
}
