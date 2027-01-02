package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestPrivateQuotaAcrossWebDAVAndReplacement(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	root := t.TempDir()
	quota := int64(10)
	perms := PermR | PermL | PermU | PermM
	cfg := &Config{Root: root, Private: true, Guest: 0, Users: []User{{Name: "alice", Pass: "pw", Perms: perms}}, PrivateQuotas: map[string]int64{"alice": quota}}
	s := newServer(cfg)
	call := func(h http.Handler, method, url, body string) int {
		t.Helper()
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		r.SetBasicAuth("alice", "pw")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 && w.Code != 201 {
			t.Logf("%s %s: %d %s resolved=%+v", method, url, w.Code, w.Body.String(), func() userPath { p, _ := s.resolveUserPathInfo("alice", url, cfg.Users[0].Perms); return p }())
		}
		return w.Code
	}
	if status := call(s, "PUT", "/@private/a.txt", "123456"); status != 200 {
		t.Fatalf("web upload %d", status)
	}
	if status := call(s.webDAVHandler(), "PUT", "/@private/b.txt", "12345"); status != 507 && status != 413 {
		t.Fatalf("dav quota status %d", status)
	}
	if status := call(s, "PUT", "/@private/a.txt?overwrite", "12345678901"); status != 413 {
		t.Fatalf("overwrite status %d", status)
	}
	data, err := os.ReadFile(filepath.Join(s.privateRoot("alice"), "a.txt"))
	if err != nil || string(data) != "123456" {
		t.Fatalf("old file changed %q %v", data, err)
	}
	if status := call(s, "PUT", "/@private/a.txt?overwrite", "1234"); status != 200 {
		t.Fatalf("smaller replacement %d", status)
	}
}
func TestPrivateQuotaSerializesConcurrentUploads(t *testing.T) {
	root := t.TempDir()
	quota := int64(8)
	cfg := &Config{Root: root, Private: true, Users: []User{{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermM}}, PrivateQuotas: map[string]int64{"alice": quota}}
	s := newServer(cfg)
	if _, code := s.resolveUserPathInfo("alice", "/@private", cfg.Users[0].Perms); code != 0 {
		t.Fatal(code)
	}
	var wg sync.WaitGroup
	statuses := make(chan int, 2)
	for _, name := range []string{"a", "b"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			up, code := s.resolveUserPathInfo("alice", "/@private/"+name, cfg.Users[0].Perms)
			if code != 0 {
				statuses <- code
				return
			}
			unlock, _ := s.lockPrivateWrite("alice", up)
			defer unlock()
			if err := s.checkPrivateQuota("alice", up, 6); err != nil {
				statuses <- 413
				return
			}
			if err := os.WriteFile(up.full, []byte("123456"), 0600); err != nil {
				statuses <- 500
				return
			}
			statuses <- 201
		}(name)
	}
	wg.Wait()
	close(statuses)
	ok, rejected := 0, 0
	for status := range statuses {
		if status == 201 {
			ok++
		} else if status == 413 {
			rejected++
		} else {
			t.Fatalf("unexpected %d", status)
		}
	}
	if ok != 1 || rejected != 1 {
		t.Fatalf("success=%d rejected=%d", ok, rejected)
	}
}
