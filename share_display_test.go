package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShareDisplayNamePerUser(t *testing.T) {
	root := t.TempDir()
	for _, d := range []string{"zt", "qsg"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "zt", "zt.txt"), []byte("zt"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "qsg", "qsg.txt"), []byte("qsg"), 0600); err != nil {
		t.Fatal(err)
	}
	all := PermR | PermL | PermU | PermM | PermS
	cfg := &Config{
		Root: root, Guest: 0, AllowRootUpload: true,
		Users: []User{
			{Name: "zt", Pass: "pw", Perms: all},
			{Name: "qsg", Pass: "pw", Perms: all},
			{Name: "both", Pass: "pw", Perms: all},
			{Name: "admin", Pass: "pw", Perms: all},
		},
		Shares: map[string]Share{
			"zt电影":  {Name: "电影", Root: "zt"},
			"qsg电影": {Name: "电影", Root: "qsg"},
		},
		Grants: []Grant{
			{Share: "zt电影", Subject: "zt", Perms: all},
			{Share: "qsg电影", Subject: "qsg", Perms: all},
			{Share: "zt电影", Subject: "both", Perms: all},
			{Share: "qsg电影", Subject: "both", Perms: all},
		},
		Admins: []string{"admin"},
	}
	s := newServer(cfg)
	movie := "/" + url.PathEscape("电影")

	listRoot := func(user string) []string {
		t.Helper()
		req := httptest.NewRequest("GET", "/api/list?path=/", nil)
		req.SetBasicAuth(user, "pw")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("%s root list = %d %s", user, w.Code, w.Body.String())
		}
		var out struct {
			Entries []listEntry `json:"entries"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		names := make([]string, 0, len(out.Entries))
		for _, e := range out.Entries {
			names = append(names, e.Name)
		}
		return names
	}

	for _, user := range []string{"zt", "qsg"} {
		if got := listRoot(user); len(got) != 1 || got[0] != "电影" {
			t.Fatalf("%s root sees %v, want [电影]", user, got)
		}
	}
	if got := listRoot("both"); len(got) != 2 || !strings.Contains(strings.Join(got, ","), "zt电影") || !strings.Contains(strings.Join(got, ","), "qsg电影") {
		t.Fatalf("user with both colliding shares sees %v, want fallback IDs", got)
	}

	download := func(user, target string) (int, string) {
		t.Helper()
		req := httptest.NewRequest("GET", target, nil)
		req.SetBasicAuth(user, "pw")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	if code, body := download("zt", movie+"/zt.txt"); code != 200 || body != "zt" {
		t.Fatalf("zt display-name download = %d %q", code, body)
	}
	if code, body := download("qsg", movie+"/qsg.txt"); code != 200 || body != "qsg" {
		t.Fatalf("qsg display-name download = %d %q", code, body)
	}
	if code, _ := download("zt", movie+"/qsg.txt"); code != 404 {
		t.Fatalf("zt accessed qsg content through same display name: %d", code)
	}
	// Backward-compatible direct share ID paths remain valid.
	if code, body := download("zt", "/"+url.PathEscape("zt电影")+"/zt.txt"); code != 200 || body != "zt" {
		t.Fatalf("zt share-ID download = %d %q", code, body)
	}

	// WebDAV root exposes the per-user display name and resolves it.
	req := httptest.NewRequest("PROPFIND", "/", nil)
	req.Header.Set("Depth", "1")
	req.SetBasicAuth("qsg", "pw")
	w := httptest.NewRecorder()
	s.webDAVHandler().ServeHTTP(w, req)
	if w.Code != 207 || !strings.Contains(w.Body.String(), "/"+url.PathEscape("电影")+"/") || !strings.Contains(w.Body.String(), ">电影<") || strings.Contains(w.Body.String(), ">qsg<") || strings.Contains(w.Body.String(), "qsg电影") {
		t.Fatalf("webdav root listing = %d %s", w.Code, w.Body.String())
	}
	req = httptest.NewRequest("GET", movie+"/qsg.txt", nil)
	req.SetBasicAuth("qsg", "pw")
	w = httptest.NewRecorder()
	s.webDAVHandler().ServeHTTP(w, req)
	if w.Code != 200 || w.Body.String() != "qsg" {
		t.Fatalf("webdav display-name GET = %d %q", w.Code, w.Body.String())
	}

	// Admin overview keeps both IDs and display names distinguishable.
	req = httptest.NewRequest("GET", "/api/admin/overview", nil)
	req.SetBasicAuth("admin", "pw")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("admin overview = %d %s", w.Code, w.Body.String())
	}
	var overview struct {
		Shares []map[string]string `json:"shares"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &overview); err != nil {
		t.Fatal(err)
	}
	if len(overview.Shares) != 2 {
		t.Fatalf("admin shares = %+v", overview.Shares)
	}
	found := map[string]bool{}
	for _, sh := range overview.Shares {
		found[sh["id"]+"|"+sh["name"]] = true
	}
	if !found["zt电影|电影"] || !found["qsg电影|电影"] {
		t.Fatalf("admin shares = %+v", overview.Shares)
	}
	if got := http.StatusOK; got != http.StatusOK {
		t.Fatal("unreachable")
	}
}
