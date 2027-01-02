package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrashTreeExpiry(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root, TrashDays: 1})
	dir := filepath.Join(root, "docs")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, ".1.child"), []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	full, virtual, e := s.moveToTrash(dir, "docs", "alice", "/docs")
	if e != nil {
		t.Fatal(e)
	}
	if n := s.pruneTrash(); n != 0 {
		t.Fatal(n)
	}
	if _, e = os.Stat(filepath.Join(full, ".1.child")); e != nil {
		t.Fatal(e)
	}
	old := filepath.Join(root, ".Trash", ".1.docs")
	meta, e := s.trashMeta(filepath.Base(virtual), false)
	if e != nil {
		t.Fatal(e)
	}
	expired, e := s.trashMeta(".1.docs", false)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(meta, expired); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(full, old); e != nil {
		t.Fatal(e)
	}
	s.live.Store(liveConfigFrom(&Config{Root: root}))
	if s.pruneTrash() != 0 {
		t.Fatal("cleaned while disabled")
	}
	s.live.Store(liveConfigFrom(&Config{Root: root, TrashDays: 1}))
	if s.pruneTrash() != 1 {
		t.Fatal("expired tree remains")
	}
	for _, name := range []string{old, expired} {
		if _, e = os.Stat(name); !os.IsNotExist(e) {
			t.Fatal(name, e)
		}
	}
}

func TestTrashListRestoreAndAdminPurge(t *testing.T) {
	root, cache := t.TempDir(), t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	p := PermR | PermL | PermU | PermM
	cfg := &Config{Root: root, Users: []User{{Name: "alice", Pass: "pw", Perms: p}, {Name: "bob", Pass: "pw", Perms: p}, {Name: "admin", Pass: "pw", Perms: PermL}}, Admins: []string{"admin"}, TrashDays: 30}
	s := newServer(cfg)
	dav := s.webDAVHandler()
	file := filepath.Join(root, "docs", "report.txt")
	if e := os.Mkdir(filepath.Dir(file), 0700); e != nil {
		t.Fatal(e)
	}
	put := func(data string) {
		t.Helper()
		if e := os.WriteFile(file, []byte(data), 0600); e != nil {
			t.Fatal(e)
		}
	}
	put("old")
	call := func(h http.Handler, user, method, url, body string, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		if user != "" {
			r.SetBasicAuth(user, "pw")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %s %d %s", method, url, w.Code, w.Body)
		}
		return w.Body.String()
	}
	const api = "/api/trash"
	list := func(user string, n int) trashItem {
		t.Helper()
		var res struct {
			Items []trashItem
			Days  int `json:"trash_days"`
		}
		data := call(s, user, "GET", api, "", 200)
		if json.Unmarshal([]byte(data), &res) != nil || res.Days != 30 || len(res.Items) != n {
			t.Fatal(data)
		}
		if n == 0 {
			return trashItem{}
		}
		return res.Items[0]
	}
	call(s, "alice", "POST", "/docs/report.txt?delete", "", 200)
	call(s, "", "GET", api, "", 401)
	list("bob", 0)
	it := list("alice", 1)
	body := `{"id":"` + it.ID + `","path":"/docs/report.txt"}`
	call(s, "bob", "POST", api, body, 404)
	call(s, "alice", "POST", api, strings.Replace(body, "report", "other", 1), 403)
	put("new")
	call(s, "alice", "POST", api, body, 409)
	if b, _ := os.ReadFile(file); string(b) != "new" {
		t.Fatal("conflict overwrote target")
	}
	if e := os.Remove(file); e != nil {
		t.Fatal(e)
	}
	call(s, "alice", "POST", api, body, 200)
	if b, _ := os.ReadFile(file); string(b) != "old" {
		t.Fatal("restore failed")
	}
	list("alice", 0)
	call(dav, "alice", "DELETE", "/docs/report.txt", "", 204)
	it = list("admin", 1)
	call(s, "alice", "POST", api, body, 404)
	purge := `{"id":"` + it.ID + `"}`
	call(s, "alice", "DELETE", api, purge, 403)
	call(s, "admin", "DELETE", api, purge, 200)
	list("alice", 0)
	put("nested")
	cfg.AllowRootUpload = true
	s.live.Store(liveConfigFrom(cfg))
	call(s, "alice", "POST", "/docs?delete", "", 200)
	it = list("alice", 1)
	if !it.Dir {
		t.Fatal("not directory")
	}
	call(s, "alice", "POST", api, `{"id":"`+it.ID+`","path":"/docs"}`, 200)
	if b, _ := os.ReadFile(file); string(b) != "nested" {
		t.Fatal("missing child")
	}
}
