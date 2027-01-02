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
