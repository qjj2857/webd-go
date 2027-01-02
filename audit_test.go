package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditCapturesWebAndDAVOperations(t *testing.T) {
	root := t.TempDir()
	conf := filepath.Join(t.TempDir(), "webd.conf")
	cfg := &Config{Root: root, Path: conf, Guest: 0, AllowRootUpload: true, Users: []User{{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermM}, {Name: "admin", Pass: "admin", Perms: PermR | PermL}}, Admins: []string{"admin"}}
	s := newServer(cfg)
	cache := t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	if err := os.MkdirAll(filepath.Dir(s.auditPath()), 0700); err != nil {
		t.Fatal(err)
	}
	web := httptest.NewRequest("PUT", "/web.txt", strings.NewReader("web"))
	web.SetBasicAuth("alice", "pw")
	web.RemoteAddr = "192.0.2.5:22"
	ww := httptest.NewRecorder()
	s.ServeHTTP(ww, web)
	if ww.Code != 200 {
		t.Fatalf("web=%d %s", ww.Code, ww.Body.String())
	}
	dav := httptest.NewRequest("PUT", "/dav.txt", strings.NewReader("dav"))
	dav.SetBasicAuth("alice", "pw")
	dav.RemoteAddr = "192.0.2.6:23"
	dw := httptest.NewRecorder()
	s.webDAVHandler().ServeHTTP(dw, dav)
	if dw.Code < 200 || dw.Code >= 300 {
		t.Fatalf("dav=%d %s", dw.Code, dw.Body.String())
	}
	req := httptest.NewRequest("GET", "/api/admin/audit?limit=10", nil)
	req.SetBasicAuth("admin", "admin")
	rw := httptest.NewRecorder()
	s.ServeHTTP(rw, req)
	if rw.Code != 200 {
		t.Fatalf("audit=%d %s", rw.Code, rw.Body.String())
	}
	var out struct {
		Records []auditRecord `json:"records"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Records) != 2 {
		t.Fatalf("records=%+v", out.Records)
	}
	seen := map[string]auditRecord{}
	for _, rec := range out.Records {
		seen[rec.Source] = rec
	}
	for _, src := range []string{"web", "webdav"} {
		rec, ok := seen[src]
		if !ok || rec.User != "alice" || rec.Action != "upload" || rec.Path != map[string]string{"web": "/web.txt", "webdav": "/dav.txt"}[src] || rec.Time.IsZero() {
			t.Fatalf("%s record %+v", src, rec)
		}
	}
	if !strings.HasPrefix(s.auditPath(), cache) {
		t.Fatalf("audit path outside temp cache: %s", s.auditPath())
	}
}
func TestAuditAdminOnlyAndFilter(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root, Path: filepath.Join(t.TempDir(), "webd.conf"), Users: []User{{Name: "admin", Pass: "pw", Perms: PermR | PermL}, {Name: "staff", Pass: "pw", Perms: PermR | PermL}}, Admins: []string{"admin"}})
	s.recordAudit("alice", "web", "delete", "/a.txt", "/.Trash/a", "192.0.2.1")
	for _, tc := range []struct {
		u    string
		want int
	}{{"staff", 403}, {"admin", 200}} {
		r := httptest.NewRequest("GET", "/api/admin/audit?action=delete", nil)
		r.SetBasicAuth(tc.u, "pw")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("%s %d", tc.u, w.Code)
		}
		if tc.want == 200 && !strings.Contains(w.Body.String(), "a.txt") {
			t.Fatal(w.Body.String())
		}
	}
}
