package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/net/webdav"
)

func TestWebDAVAuthAndBasicOperations(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, ".Trash"), 0700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, ".Trash", "hidden.txt"), []byte("hidden"), 0600)
	s := newServer(&Config{Root: root, Guest: 0, AllowRootUpload: true, Users: []User{{Name: "writer", Pass: "secret", Perms: PermR | PermL | PermU | PermM}}})
	h := s.webDAVHandler()

	req := httptest.NewRequest("OPTIONS", "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated OPTIONS = %d, want 401", w.Code)
	}

	req = httptest.NewRequest("PROPFIND", "/", strings.NewReader(""))
	req.Header.Set("Depth", "1")
	req.SetBasicAuth("writer", "secret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 207 || !strings.Contains(w.Body.String(), "hello.txt") || strings.Contains(w.Body.String(), "hidden.txt") {
		t.Fatalf("PROPFIND = %d %s", w.Code, w.Body.String())
	}

	req = httptest.NewRequest("PUT", "/new.txt", strings.NewReader("created"))
	req.SetBasicAuth("writer", "secret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("PUT = %d %s", w.Code, w.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(root, "new.txt")); err != nil || string(got) != "created" {
		t.Fatalf("PUT content = %q, err=%v", got, err)
	}

	req = httptest.NewRequest("DELETE", "/new.txt", nil)
	req.SetBasicAuth("writer", "secret")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("DELETE = %d %s", w.Code, w.Body.String())
	}
	matches, err := filepath.Glob(filepath.Join(root, ".Trash", ".*.new.txt"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("deleted file not moved to trash: matches=%v err=%v", matches, err)
	}
}

func TestWebDAVShareRootAndIsolation(t *testing.T) {
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, "dept"), 0700)
	_ = os.WriteFile(filepath.Join(root, "dept", "private.txt"), []byte("private"), 0600)
	cfg := &Config{
		Root: root, Guest: 0,
		Users: []User{
			{Name: "alice", Pass: "secret", Perms: PermR | PermL | PermU | PermM},
			{Name: "bob", Pass: "secret", Perms: PermR | PermL | PermU | PermM},
		},
		Groups: map[string][]string{"engineering": {"alice"}},
		Shares: map[string]Share{"eng": {Name: "Engineering", Root: "dept"}},
		Grants: []Grant{{Share: "eng", Subject: "@engineering", Perms: PermR | PermL}},
	}
	s := newServer(cfg)
	h := s.webDAVHandler()
	rootFS := secureDAVFS{server: s, perms: PermR | PermL | PermU | PermM, user: "alice"}
	rootFile := &davVirtualRoot{fs: rootFS}
	rootEntries, rootErr := rootFile.Readdir(0)
	if rootErr != nil || len(rootEntries) != 1 || rootEntries[0].Name() != "Engineering" {
		t.Fatalf("virtual root entries=%v err=%v", rootEntries, rootErr)
	}
	if _, _, err := rootFS.resolved("/Engineering"); err != nil {
		t.Fatalf("virtual share display-name Stat: %v", err)
	}
	if _, _, err := rootFS.resolved("/eng"); err != nil {
		t.Fatalf("virtual share ID Stat: %v", err)
	}
	opened, err := rootFS.OpenFile(context.Background(), "/eng", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("virtual share OpenFile: %v", err)
	}
	_ = opened.Close()
	request := func(method, target, user string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		req.Header.Set("Depth", "1")
		req.SetBasicAuth(user, "secret")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	if w := request("PROPFIND", "/", "alice"); w.Code != 207 || !strings.Contains(w.Body.String(), "/Engineering/") || strings.Contains(w.Body.String(), "/eng/") {
		t.Fatalf("authorized root listing: %d %s", w.Code, w.Body.String())
	}
	if w := request("PROPFIND", "/", "bob"); w.Code != 207 || strings.Contains(w.Body.String(), "/Engineering/") || strings.Contains(w.Body.String(), "/eng/") {
		t.Fatalf("unauthorized root listing leaked share: %d %s", w.Code, w.Body.String())
	}
	if w := request("GET", "/eng/private.txt", "bob"); w.Code == 200 {
		t.Fatal("unauthorized user read shared file")
	}
	if w := request("GET", "/eng/private.txt", "alice"); w.Code != 200 || w.Body.String() != "private" {
		t.Fatalf("authorized user read: %d %q", w.Code, w.Body.String())
	}
}

func TestWebDAVPermissionMapping(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello"), 0600)
	s := newServer(&Config{Root: root, Guest: 0, Users: []User{{Name: "reader", Pass: "secret", Perms: PermR | PermL}}})
	h := s.webDAVHandler()
	for _, method := range []string{"PUT", "MKCOL", "DELETE", "MOVE", "COPY", "LOCK"} {
		req := httptest.NewRequest(method, "/new.txt", strings.NewReader("x"))
		req.SetBasicAuth("reader", "secret")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("%s with read-only user = %d, want 403", method, w.Code)
		}
	}
}

func TestSecureDAVFSRejectsPrivateAndTraversalPaths(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root})
	fs := secureDAVFS{server: s, perms: PermR | PermL | PermU | PermM}
	for _, name := range []string{"../outside", "/.Trash/secret", "/.hidden"} {
		if _, err := fs.Stat(context.Background(), name); err == nil {
			t.Errorf("Stat(%q) unexpectedly succeeded", name)
		}
	}
}

func TestWebDAVConfigParsing(t *testing.T) {
	cfg := &Config{Bans: map[string]int64{}, Groups: map[string][]string{}, Shares: map[string]Share{}}
	text := "Webd.WebDAV true\nWebd.WebDAV.Listen 9443\nWebd.WebDAV.TLSCert cert.pem\nWebd.WebDAV.TLSKey key.pem\nWebd.Group engineering alice bob\nWebd.Share eng Engineering dept/eng\nWebd.Grant eng @engineering rlu\n"
	if err := loadConfigReader(cfg, strings.NewReader("\ufeff"+text)); err != nil {
		t.Fatal(err)
	}
	if !cfg.WebDAV || len(cfg.WebDAVListen) != 1 || cfg.WebDAVListen[0] != "9443" || cfg.WebDAVTLSCert != "cert.pem" || cfg.WebDAVTLSKey != "key.pem" || len(cfg.Groups["engineering"]) != 2 || cfg.Shares["eng"].Root != "dept/eng" || len(cfg.Grants) != 1 {
		t.Fatalf("parsed config = %#v", cfg)
	}
}

var _ webdav.FileSystem = secureDAVFS{}
