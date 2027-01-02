package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDebugLogsWebWebDAVAndAdminPermissions(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(t.TempDir(), "web-go.conf")
	if err := os.WriteFile(conf, []byte("Webd.Debug true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Root: root, Path: conf, Guest: 0,
		Admins: []string{"admin"},
		Users: []User{
			{Name: "admin", Pass: "pw", Perms: PermR | PermL | PermU | PermM | PermS | PermD},
			{Name: "alice", Pass: "pw", Perms: PermR | PermL},
		},
	}
	t.Cleanup(func() { configureDebug(false, "") })
	configureDebug(true, conf)
	s := newServer(cfg)

	webReq := func(user, method, target string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(method, target, nil)
		r.SetBasicAuth(user, "pw")
		s.ServeHTTP(w, r)
		return w
	}
	if w := webReq("admin", "GET", "/api/list?path=/"); w.Code != 200 {
		t.Fatalf("web list=%d %s", w.Code, w.Body.String())
	}
	if w := webReq("admin", "GET", "/api/admin/overview"); w.Code != 200 {
		t.Fatalf("admin overview=%d %s", w.Code, w.Body.String())
	}
	if w := webReq("alice", "GET", "/api/admin/overview"); w.Code != 403 {
		t.Fatalf("non-admin overview=%d %s", w.Code, w.Body.String())
	}
	dav := s.webDAVHandler()
	dw := httptest.NewRecorder()
	dr := httptest.NewRequest("PROPFIND", "/", nil)
	dr.Header.Set("Depth", "0")
	dr.SetBasicAuth("admin", "pw")
	dav.ServeHTTP(dw, dr)
	if dw.Code != 207 {
		t.Fatalf("webdav propfind=%d %s", dw.Code, dw.Body.String())
	}
	configureDebug(false, "")
	data, err := os.ReadFile(filepath.Join(filepath.Dir(conf), "webd.log"))
	if err != nil {
		t.Fatal(err)
	}
	logText := string(data)
	for _, want := range []string{
		`GET /api/list?path=/`,
		`user="admin" perms=rlumSD`,
		`admin allowed: user=admin perms=rlumSD GET /api/admin/overview`,
		`admin forbidden: user=alice perms=rl GET /api/admin/overview`,
		`PROPFIND / -> 207`,
		`user="admin" perms=rlumSD`,
		`[webdav]`,
	} {
		if !strings.Contains(logText, want) {
			t.Fatalf("debug log missing %q:\n%s", want, logText)
		}
	}
}
