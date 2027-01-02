package main

import (
	"archive/zip"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateSpaces(t *testing.T) {
	for _, shared := range []bool{false, true} {
		label := "root"
		if shared {
			label = "shares"
		}
		t.Run(label, func(t *testing.T) {
			cache := t.TempDir()
			t.Setenv("LOCALAPPDATA", cache)
			t.Setenv("XDG_CACHE_HOME", cache)
			perms := PermR | PermL | PermU | PermM | PermS
			cfg := &Config{Root: t.TempDir(), Guest: perms, Private: true, Admins: []string{"admin"}}
			for _, name := range []string{"alice", "bob", "admin"} {
				cfg.Users = append(cfg.Users, User{Name: name, Pass: "pw", Perms: perms})
			}
			if shared {
				cfg.Shares = map[string]Share{"team": {Root: "team"}}
			}
			s := newServer(cfg)
			dav := s.webDAVHandler()
			req := func(h http.Handler, user, method, url, body string, want int) string {
				t.Helper()
				r := httptest.NewRequest(method, url, strings.NewReader(body))
				if user != "" {
					r.SetBasicAuth(user, "pw")
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("%s %s %s: %d want %d %s", user, method, url, w.Code, want, w.Body.String())
				}
				return w.Body.String()
			}
			for _, h := range []http.Handler{s, dav} {
				method, url, status := "GET", "/api/list?path=/", 200
				if h != s {
					method, url, status = "PROPFIND", "/", 207
				}
				for _, u := range []string{"alice", "admin", ""} {
					body := req(h, u, method, url, "", status)
					if strings.Contains(body, "@private") != (u != "") || strings.Contains(body, "@users") != (u == "admin") || strings.Contains(body, ".webd-private") {
						t.Fatal(body)
					}
				}
			}
			const file = "/@private/report.txt"
			req(s, "alice", "PUT", file, "alice data", 200)
			req(dav, "bob", "PUT", file, "bob data", 201)
			for _, h := range []http.Handler{s, dav} {
				if req(h, "alice", "GET", file, "", 200) != "alice data" || req(h, "bob", "GET", file, "", 200) != "bob data" {
					t.Fatal("wrong owner")
				}
				req(h, "", "GET", file, "", 404)
				req(h, "bob", "GET", "/@users/alice/report.txt", "", 404)
				if req(h, "admin", "GET", "/@users/alice/report.txt", "", 200) != "alice data" {
					t.Fatal("admin read")
				}
				req(h, "admin", "PUT", "/@users/alice/report.txt", "changed", 403)
			}
			if !strings.Contains(req(s, "admin", "GET", "/api/list?path=/@users/", "", 200), "alice") || !strings.Contains(req(dav, "admin", "PROPFIND", "/@users/", "", 207), "alice") {
				t.Fatal("admin user listing")
			}
			if !strings.Contains(req(dav, "alice", "PROPFIND", "/@private/", "", 207), "report.txt") {
				t.Fatal("private listing")
			}
			req(dav, "alice", "DELETE", "/@private/", "", 403)
			req(s, "alice", "POST", "/@private?delete", "", 400)
			physical := "/.webd-private/" + filepath.Base(s.privateRoot("alice")) + "/report.txt"
			if _, code := s.resolveUserPathInfo("bob", physical, perms); code == 0 {
				t.Fatal("physical store exposed")
			}
			if b, err := os.ReadFile(s.auditPath()); err != nil || !strings.Contains(string(b), "private-read") {
				t.Fatalf("audit: %s %v", b, err)
			}
			link := filepath.Join(s.privateRoot("bob"), "other")
			if err := makeDirLink(link, s.privateRoot("alice")); err != nil {
				t.Fatal(err)
			}
			defer os.Remove(link)
			req(s, "bob", "GET", "/@private/other/report.txt", "", 404)
			req(dav, "bob", "GET", "/@private/other/report.txt", "", 404)
			archive := req(s, "bob", "POST", "/api/zip", `{"paths":["/@private"]}`, 200)
			zr, err := zip.NewReader(strings.NewReader(archive), int64(len(archive)))
			if err != nil {
				t.Fatal(err)
			}
			if len(zr.File) != 2 || zr.File[1].Name != "@private/report.txt" {
				t.Fatalf("unexpected archive: %+v", zr.File)
			}
			cfg.Private = false
			s.live.Store(liveConfigFrom(cfg))
			if _, code := s.resolveUserPathInfo("bob", physical, perms); code == 0 {
				t.Fatal("disabled store exposed")
			}
		})
	}
}
