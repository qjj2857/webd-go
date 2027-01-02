package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPrivateModeStillListsPhysicalRootFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".webd-private", "alice"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "root-file.txt"), []byte("root"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "3333"), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Root: root, Private: true, Guest: 0, Admins: []string{"admin"}, Users: []User{
		{Name: "admin", Pass: "pw", Perms: PermR | PermL | PermU | PermS},
		{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermS},
	}}
	s := newServer(cfg)
	for _, tc := range []struct {
		user  string
		names []string
	}{
		{"admin", []string{"root-file.txt", "3333", "@private", "@users"}},
		{"alice", []string{"root-file.txt", "3333", "@private"}},
	} {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/list?path=/", nil)
		r.SetBasicAuth(tc.user, "pw")
		s.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("%s root list=%d %s", tc.user, w.Code, w.Body.String())
		}
		body := w.Body.String()
		for _, name := range tc.names {
			if !strings.Contains(body, `"`+name+`"`) {
				t.Fatalf("%s root list missing %q: %s", tc.user, name, body)
			}
		}
		if strings.Contains(body, ".webd-private") {
			t.Fatalf("%s root list exposed private store: %s", tc.user, body)
		}
	}
}

func TestAdminListsAndUploadsPhysicalRootWithVirtualShares(t *testing.T) {
	root := t.TempDir()
	for _, rel := range []string{"3333/inside.txt", "sub/deep.txt", "root-file.txt"} {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(rel), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{
		Root: root, Private: true, Guest: 0, AllowRootUpload: true,
		Admins: []string{"admin"},
		Users: []User{
			{Name: "admin", Pass: "pw", Perms: PermR | PermL | PermU | PermS},
			{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermS},
		},
		Shares: map[string]Share{"admin": {Name: "3333", Root: "3333"}, "docs": {Name: "项目资料", Root: "docs"}},
		Grants: []Grant{{Share: "docs", Subject: "alice", Perms: PermR | PermL | PermU}},
	}
	s := newServer(cfg)
	request := func(user, method, target, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.SetBasicAuth(user, "pw")
		s.ServeHTTP(w, req)
		return w
	}
	list := request("admin", "GET", "/api/list?path=/", "")
	if list.Code != 200 {
		t.Fatalf("admin root list=%d %s", list.Code, list.Body.String())
	}
	body := list.Body.String()
	for _, name := range []string{"3333", "sub", "root-file.txt", "@private", "@users"} {
		if !strings.Contains(body, `"`+name+`"`) {
			t.Fatalf("admin root list missing %q: %s", name, body)
		}
	}
	if strings.Contains(body, ".webd-private") {
		t.Fatalf("admin root list exposed private store: %s", body)
	}
	aliceList := request("alice", "GET", "/api/list?path=/", "")
	if aliceList.Code != 200 || strings.Contains(aliceList.Body.String(), "root-file.txt") || strings.Contains(aliceList.Body.String(), `"sub"`) {
		t.Fatalf("alice root list leaked physical root: %d %s", aliceList.Code, aliceList.Body.String())
	}
	if w := request("alice", "PUT", "/root-hack.txt", "no"); w.Code == 200 {
		t.Fatalf("alice uploaded to physical root: %d %s", w.Code, w.Body.String())
	}
	for _, tc := range []struct {
		target string
		rel    string
	}{
		{"/uploaded.txt", "uploaded.txt"},
		{"/sub/uploaded2.txt", "sub/uploaded2.txt"},
		{"/3333/uploaded3.txt", "3333/uploaded3.txt"},
	} {
		w := request("admin", "PUT", tc.target, "uploaded")
		if w.Code != 200 {
			t.Fatalf("admin upload %s = %d %s", tc.target, w.Code, w.Body.String())
		}
		data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(tc.rel)))
		if err != nil || string(data) != "uploaded" {
			t.Fatalf("uploaded file %s = %q err=%v", tc.rel, data, err)
		}
	}
	subList := request("admin", "GET", "/api/list?path=/sub", "")
	if subList.Code != 200 || !strings.Contains(subList.Body.String(), "deep.txt") || !strings.Contains(subList.Body.String(), "uploaded2.txt") {
		t.Fatalf("admin sub list=%d %s", subList.Code, subList.Body.String())
	}
}
