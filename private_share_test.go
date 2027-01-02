package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateGrantWebAndWebDAV(t *testing.T) {
	root, cache := t.TempDir(), t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	perms := PermR | PermL | PermU | PermM
	cfg := &Config{Root: root, Private: true, Users: []User{{Name: "alice", Pass: "pw", Perms: perms}, {Name: "bob", Pass: "pw", Perms: perms}, {Name: "eve", Pass: "pw", Perms: perms}}, PrivateGrants: []PrivateGrant{{Owner: "alice", Subject: "bob", Path: "项目/周报", Perms: PermR | PermL | PermU}}, PrivateQuotas: map[string]int64{"alice": 22}}
	s := newServer(cfg)
	base := filepath.Join(s.privateRoot("alice"), "项目", "周报")
	if err := os.MkdirAll(base, 0700); err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{"ok.txt": "visible", "../secret.txt": "secret"} {
		target := filepath.Join(base, name)
		if name == "../secret.txt" {
			target = filepath.Join(filepath.Dir(base), "secret.txt")
		}
		if err := os.WriteFile(target, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	call := func(h http.Handler, user, method, url, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		r.SetBasicAuth(user, "pw")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	web, dav := http.Handler(s), s.webDAVHandler()
	if w := call(web, "bob", "GET", "/api/list?path=/", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "@shared") {
		t.Fatalf("shared root %d %s", w.Code, w.Body)
	}
	if w := call(web, "bob", "GET", "/@shared/alice/项目/周报/ok.txt", ""); w.Code != 200 || w.Body.String() != "visible" {
		t.Fatalf("shared read %d %s", w.Code, w.Body)
	}
	if w := call(web, "bob", "GET", "/api/list?path=/@shared/alice/项目/", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "周报") || strings.Contains(w.Body.String(), "secret.txt") {
		t.Fatalf("parent listing %d %s", w.Code, w.Body)
	}
	if w := call(web, "bob", "GET", "/@shared/alice/项目/secret.txt", ""); w.Code == 200 {
		t.Fatal("sibling file leaked")
	}
	if w := call(web, "eve", "GET", "/@shared/alice/项目/周报/ok.txt", ""); w.Code == 200 {
		t.Fatal("ungranted user read")
	}
	if w := call(web, "bob", "PUT", "/@shared/alice/项目/周报/new.txt", "1234"); w.Code != 200 {
		t.Fatalf("shared write %d %s", w.Code, w.Body)
	}
	req := httptest.NewRequest("PROPFIND", "/@shared/alice/项目/", nil)
	req.Header.Set("Depth", "1")
	req.SetBasicAuth("bob", "pw")
	w := httptest.NewRecorder()
	dav.ServeHTTP(w, req)
	if w.Code != 207 || !strings.Contains(w.Body.String(), "周报") || strings.Contains(w.Body.String(), "secret.txt") {
		t.Fatalf("DAV parent %d %s", w.Code, w.Body)
	}
	req = httptest.NewRequest("PUT", "/@shared/alice/项目/周报/new-dav.txt", strings.NewReader("1234"))
	req.SetBasicAuth("bob", "pw")
	w = httptest.NewRecorder()
	dav.ServeHTTP(w, req)
	if w.Code < 200 || w.Code >= 300 {
		t.Fatalf("DAV write %d %s", w.Code, w.Body)
	}
	if w := call(web, "bob", "PUT", "/@shared/alice/项目/周报/over.txt", "1234"); w.Code != 413 {
		t.Fatalf("owner quota %d %s", w.Code, w.Body)
	}
	req = httptest.NewRequest("COPY", "/@shared/alice/项目/周报/ok.txt", nil)
	req.SetBasicAuth("bob", "pw")
	req.Header.Set("Destination", "/@shared/alice/项目/secret-copy.txt")
	w = httptest.NewRecorder()
	dav.ServeHTTP(w, req)
	if w.Code < 400 {
		t.Fatalf("copied outside grant %d", w.Code)
	}
	if b, err := os.ReadFile(filepath.Join(base, "new.txt")); err != nil || string(b) != "1234" {
		t.Fatalf("web write %q %v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(base, "new-dav.txt")); err != nil || string(b) != "1234" {
		t.Fatalf("DAV write %q %v", b, err)
	}
	cfg.PrivateGrants = nil
	s.live.Store(liveConfigFrom(cfg))
	if _, code := s.resolveUserPathInfo("bob", "/@shared/alice/项目/周报/ok.txt", perms); code == 0 {
		t.Fatal("revoked grant still effective")
	}
}
