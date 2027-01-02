package main

import (
	"net/http/httptest"
	"testing"
)

func TestWebDAVAcceptsRootVariantsAndOptionsStar(t *testing.T) {
	root := t.TempDir()
	cfg := &Config{
		Root: root, Guest: 0,
		Users:  []User{{Name: "admin", Pass: "pw", Perms: PermR | PermL | PermU | PermM}},
		Shares: map[string]Share{"3333": {Name: "3333", Root: "3333"}},
		Grants: []Grant{{Share: "3333", Subject: "admin", Perms: PermR | PermL | PermU | PermM}},
	}
	s := newServer(cfg)
	dav := s.webDAVHandler()
	for _, target := range []string{"http://example.com//", "http://example.com/.", "http://example.com/"} {
		req := httptest.NewRequest("PROPFIND", target, nil)
		req.Header.Set("Depth", "1")
		req.SetBasicAuth("admin", "pw")
		w := httptest.NewRecorder()
		dav.ServeHTTP(w, req)
		if w.Code != 207 {
			t.Fatalf("PROPFIND %s = %d %s", target, w.Code, w.Body.String())
		}
	}
	star := httptest.NewRequest("OPTIONS", "http://example.com/", nil)
	star.RequestURI = "*"
	w := httptest.NewRecorder()
	dav.ServeHTTP(w, star)
	if w.Code != 200 || w.Header().Get("DAV") == "" {
		t.Fatalf("OPTIONS * = %d DAV=%q", w.Code, w.Header().Get("DAV"))
	}
}
