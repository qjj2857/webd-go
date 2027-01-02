package main

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestTrashRetentionUsesTrashTimestampAndCanPause(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root, TrashDays: 30})
	old := filepath.Join(root, ".Trash", ".1.old.txt")
	fresh := filepath.Join(root, ".Trash", "."+strconv.FormatInt(time.Now().Unix(), 10)+".fresh.txt")
	unknown := filepath.Join(root, ".Trash", "legacy.txt")
	for _, p := range []string{old, fresh, unknown} {
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if n := s.pruneTrash(); n != 1 {
		t.Fatalf("removed %d", n)
	}
	for _, tc := range []struct {
		p      string
		exists bool
	}{{old, false}, {fresh, true}, {unknown, true}} {
		_, err := os.Stat(tc.p)
		if (err == nil) != tc.exists {
			t.Fatalf("%s exists=%v err=%v", tc.p, err, err)
		}
	}
	s.live.Store(liveConfigFrom(&Config{Root: root}))
	if n := s.pruneTrash(); n != 0 {
		t.Fatalf("disabled removed %d", n)
	}
}
func TestRetentionAndBrandConfigParse(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(t.TempDir(), "web-go.conf")
	data := "Webd.Root \"" + root + "\"\nWebd.TrashDays 45\nWebd.VersionDays root 90\nWebd.BrowserTitle \"公司云盘\"\nWebd.BrandText \"资料中心\"\n"
	if err := os.WriteFile(conf, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfigPath(conf)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.TrashDays != 45 || cfg.VersionDays["root"] != 90 || cfg.BrowserTitle != "公司云盘" || cfg.BrandText != "资料中心" {
		t.Fatalf("config %+v", cfg)
	}
	for _, bad := range []string{"Webd.TrashDays -1\n", "Webd.TrashDays 3651\n", "Webd.TrashDays nope\n"} {
		if err := loadConfigReader(&Config{}, strings.NewReader(bad)); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
func TestConfigFilenameDefaultAndLegacyFallback(t *testing.T) {
	oldArgs := os.Args
	os.Args = []string{oldArgs[0]}
	defer func() { os.Args = oldArgs }()
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "root")
	if err = os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	cfg, err := loadConfigPath("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Path != "web-go.conf" {
		t.Fatalf("default %q", cfg.Path)
	}
	if err = os.WriteFile("webd.conf", []byte("Webd.Root \""+root+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadConfigPath("")
	if err != nil || cfg.Path != "webd.conf" {
		t.Fatalf("legacy path %q %v", cfg.Path, err)
	}
	if err = os.WriteFile("web-go.conf", []byte("Webd.Root \""+root+"\"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err = loadConfigPath("")
	if err != nil || cfg.Path != "web-go.conf" {
		t.Fatalf("modern path %q %v", cfg.Path, err)
	}
}
func TestAdminRewriteRetentionAndBrandRoundTrip(t *testing.T) {
	title := "公司网盘"
	brand := "研发文件中心"
	days := 45
	in := adminConfigInput{Users: []adminConfigUser{{Name: "admin", Password: "pw", Perms: "rlmu"}, {Name: "staff", Password: "pw", Perms: "rlu"}}, Groups: map[string][]string{}, Shares: []adminConfigShare{}, Grants: []adminConfigGrant{}, Admins: []string{"admin"}, TrashDays: &days, BrowserTitle: &title, BrandText: &brand, VersionDays: map[string]int{"root": 90}}
	out, err := rewriteAdminConfig([]byte("Webd.Root root\nWebd.TrashDays 3\nWebd.BrowserTitle old\nWebd.BrandText old\n"), in)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	if err = loadConfigReader(cfg, strings.NewReader(string(out))); err != nil {
		t.Fatal(err)
	}
	if cfg.TrashDays != 45 || cfg.VersionDays["root"] != 90 || cfg.BrowserTitle != title || cfg.BrandText != brand {
		t.Fatalf("%+v", cfg)
	}
	quota := int64(1234)
	in.PrivateGrants = []adminPrivateGrant{{Owner: "admin", Subject: "staff", Path: "docs/team", Perms: "rlu"}}
	in.PrivateQuotas = &map[string]int64{"admin": quota}
	out, err = rewriteAdminConfig(out, in)
	if err != nil {
		t.Fatal(err)
	}
	cfg = &Config{}
	if err = loadConfigReader(cfg, strings.NewReader(string(out))); err != nil || cfg.PrivateQuotas["admin"] != quota || len(cfg.PrivateGrants) != 1 || cfg.PrivateGrants[0].Path != "docs/team" {
		t.Fatalf("quota round trip %+v %v", cfg, err)
	}
	emptyQuotas := map[string]int64{}
	in.PrivateQuotas = &emptyQuotas
	out, err = rewriteAdminConfig(out, in)
	if err != nil {
		t.Fatal(err)
	}
	cfg = &Config{}
	if err = loadConfigReader(cfg, strings.NewReader(string(out))); err != nil || len(cfg.PrivateQuotas) != 0 {
		t.Fatalf("clear quota %+v %v", cfg, err)
	}
	for _, g := range []adminPrivateGrant{{Owner: "admin", Subject: "staff", Path: "../secret", Perms: "rl"}, {Owner: "admin", Subject: "staff", Path: "docs", Perms: "rlm"}, {Owner: "admin", Subject: "admin", Path: "docs", Perms: "rl"}} {
		test := in
		test.PrivateGrants = []adminPrivateGrant{g}
		if err := validateAdminInput(test); err == nil {
			t.Fatalf("accepted private grant %+v", g)
		}
	}
	empty := ""
	in.BrowserTitle = &empty
	in.BrandText = &empty
	out, err = rewriteAdminConfig(out, in)
	if err != nil {
		t.Fatal(err)
	}
	cfg = &Config{}
	if err = loadConfigReader(cfg, strings.NewReader(string(out))); err != nil || cfg.BrowserTitle != "" || cfg.BrandText != "" {
		t.Fatalf("clear: %+v %v", cfg, err)
	}
}
func TestConfigurableHTTPSListenerPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	cfg := &Config{Root: t.TempDir(), WebDAV: true, WebDAVListen: []string{addr}}
	if got := normalizeListen(cfg.WebDAVListen[0]); got != addr {
		t.Fatalf("normalized %q want %q", got, addr)
	}
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	s.Listener, _ = net.Listen("tcp", "127.0.0.1:0")
	s.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	s.StartTLS()
	defer s.Close()
	resp, err := s.Client().Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatal(resp.Status)
	}
}

func TestFindDefaultConfigPrefersWebGoAndFallsBackLegacy(t *testing.T) {
	dir := t.TempDir()
	if _, ok := findDefaultConfig(dir); ok {
		t.Fatal("empty dir should not find config")
	}
	if err := os.WriteFile(filepath.Join(dir, "webd.conf"), []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	if p, ok := findDefaultConfig(dir); !ok || filepath.Base(p) != "webd.conf" {
		t.Fatalf("legacy lookup = %q %v", p, ok)
	}
	if err := os.WriteFile(filepath.Join(dir, "web-go.conf"), []byte(""), 0600); err != nil {
		t.Fatal(err)
	}
	if p, ok := findDefaultConfig(dir); !ok || filepath.Base(p) != "web-go.conf" {
		t.Fatalf("modern lookup = %q %v", p, ok)
	}
}
