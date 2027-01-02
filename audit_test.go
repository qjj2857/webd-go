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
	cfg := &Config{Root: root, Path: filepath.Join(t.TempDir(), "webd.conf"), Guest: 0, AllowRootUpload: true, Users: []User{{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermM}, {Name: "admin", Pass: "admin", Perms: PermR | PermL}}, Admins: []string{"admin"}}
	s := newServer(cfg)
	cache := t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	web := httptest.NewRequest("PUT", "/web.txt", strings.NewReader("web"))
	web.SetBasicAuth("alice", "pw")
	web.RemoteAddr = "192.0.2.5:22"
	ww := httptest.NewRecorder()
	s.ServeHTTP(ww, web)
	if ww.Code != 200 {
		t.Fatalf("web %d %s", ww.Code, ww.Body.String())
	}
	dav := httptest.NewRequest("PUT", "/dav.txt", strings.NewReader("dav"))
	dav.SetBasicAuth("alice", "pw")
	dav.RemoteAddr = "192.0.2.6:23"
	dw := httptest.NewRecorder()
	s.webDAVHandler().ServeHTTP(dw, dav)
	if dw.Code < 200 || dw.Code >= 300 {
		t.Fatalf("dav %d %s", dw.Code, dw.Body.String())
	}
	req := httptest.NewRequest("GET", "/api/admin/audit?limit=10", nil)
	req.SetBasicAuth("admin", "admin")
	rw := httptest.NewRecorder()
	s.ServeHTTP(rw, req)
	if rw.Code != 200 {
		t.Fatalf("audit %d %s", rw.Code, rw.Body.String())
	}
	var out struct {
		Records []auditRecord `json:"records"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil || len(out.Records) != 2 {
		t.Fatalf("%s %v", rw.Body.String(), err)
	}
	seen := map[string]auditRecord{}
	for _, rec := range out.Records {
		seen[rec.Source] = rec
	}
	for _, src := range []string{"web", "webdav"} {
		rec, ok := seen[src]
		want := map[string]string{"web": "/web.txt", "webdav": "/dav.txt"}[src]
		if !ok || rec.User != "alice" || rec.Action != "upload" || rec.Path != want || rec.Time.IsZero() {
			t.Fatalf("%s %+v", src, rec)
		}
	}
	if !strings.HasPrefix(s.auditPath(), cache) {
		t.Fatalf("audit path %s", s.auditPath())
	}
}
func TestAuditAdminOnlyAndFilter(t *testing.T) {
	s := newServer(&Config{Root: t.TempDir(), Path: filepath.Join(t.TempDir(), "webd.conf"), Users: []User{{Name: "admin", Pass: "pw", Perms: PermR | PermL}, {Name: "staff", Pass: "pw", Perms: PermR | PermL}}, Admins: []string{"admin"}})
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
			t.Fatalf("%s status %d", tc.u, w.Code)
		}
		if tc.want == 200 && !strings.Contains(w.Body.String(), "a.txt") {
			t.Fatal(w.Body.String())
		}
	}
}
func TestAuditWebDAVCopyAndMove(t *testing.T) {
	root := t.TempDir()
	_ = os.Mkdir(filepath.Join(root, "sub"), 0700)
	_ = os.WriteFile(filepath.Join(root, "sub", "src.txt"), []byte("x"), 0600)
	s := newServer(&Config{Root: root, Guest: 0, Users: []User{{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermM}}})
	h := s.webDAVHandler()
	request := func(method, src, dst string) {
		r := httptest.NewRequest(method, src, nil)
		r.SetBasicAuth("alice", "pw")
		if dst != "" {
			r.Header.Set("Destination", dst)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code < 200 || w.Code >= 300 {
			t.Fatalf("%s %d %s", method, w.Code, w.Body.String())
		}
	}
	request("COPY", "/sub/src.txt", "/sub/copy.txt")
	request("MOVE", "/sub/copy.txt", "/sub/moved.txt")
	data, err := os.ReadFile(s.auditPath())
	if err != nil {
		t.Fatal(err)
	}
	var recs []auditRecord
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var r auditRecord
		if json.Unmarshal([]byte(line), &r) == nil {
			recs = append(recs, r)
		}
	}
	if len(recs) != 2 {
		t.Fatalf("%+v", recs)
	}
	if recs[0].Action != "copy" || recs[0].Path != "/sub/copy.txt" || recs[1].Action != "move" || recs[1].Path != "/sub/copy.txt" || recs[1].Destination != "/sub/moved.txt" {
		t.Fatalf("records=%+v", recs)
	}
}
func TestAuditRotation(t *testing.T) {
	s := newServer(&Config{Root: t.TempDir(), Path: filepath.Join(t.TempDir(), "webd.conf")})
	p := s.auditPath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, make([]byte, auditMaxBytes), 0600); err != nil {
		t.Fatal(err)
	}
	s.recordAudit("u", "web", "upload", "/x", "", "")
	for _, suffix := range []string{"", ".1"} {
		if _, err := os.Stat(p + suffix); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := os.Stat(p + ".4"); !os.IsNotExist(err) {
		t.Fatal("unexpected rotation")
	}
}
