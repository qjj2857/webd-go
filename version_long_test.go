package main

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLongVersionDiskLifecycle(t *testing.T) {
	root := t.TempDir()
	cache := t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	t.Setenv("XDG_CACHE_HOME", cache)
	dir := "研发 部/" + strings.Repeat("项目_%🚀/", 19) + "报表"
	leaf := "最终__版 100%🚀.xlsx"
	virtual := "/" + dir + "/" + leaf
	file := filepath.Join(root, filepath.FromSlash(virtual[1:]))
	if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Root: root, Guest: PermR | PermL | PermU, VersionDays: map[string]int{"root": 7}}
	s := newServer(cfg)
	if err := os.WriteFile(file, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.archiveVersion("", virtual, cfg.Guest, file, virtual[1:], "webdav"); err != nil {
		t.Fatal(err)
	}
	list, err := s.listVersions("", virtual, cfg.Guest)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %+v %v", list, err)
	}
	v := list[0]
	for _, windows := range []bool{false, true} {
		name := formatVersionName(v, windows, false)
		_, _, p, _, ok := parseVersionName(name)
		if !ok || !strings.HasSuffix(p, "/"+leaf) || !strings.Contains(p, "研发 部") || !strings.Contains(p, "报表") || versionUnits(name+".json", windows) > 255 {
			t.Fatal(name)
		}
	}
	legacy := v
	legacy.Name = formatVersionName(v, true, true)
	if !matchesVersionName(legacy, legacy.Name) {
		t.Fatal("legacy filename")
	}
	if err := os.WriteFile(file, []byte("new"), 0600); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]string{"path": virtual, "id": v.ID})
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("POST", "/api/version/restore", strings.NewReader(string(b))))
	if data, err := os.ReadFile(file); err != nil || string(data) != "old" || w.Code != 200 {
		t.Fatalf("restore: %d %s %v", w.Code, w.Body, err)
	}
	stored := filepath.Join(s.versionDir("root", virtual[1:]), v.Name)
	v.Created = time.Now().Add(-8 * 24 * time.Hour)
	b, _ = json.Marshal(v)
	if err := os.WriteFile(stored+".json", b, 0600); err != nil {
		t.Fatal(err)
	}
	s.live.Store(liveConfigFrom(&Config{Root: root}))
	s.pruneVersions()
	if _, err := os.Stat(stored); err != nil {
		t.Fatal(err)
	}
	s.live.Store(liveConfigFrom(cfg))
	s.pruneVersions()
	for _, suffix := range []string{"", ".json"} {
		if _, err := os.Stat(stored + suffix); !os.IsNotExist(err) {
			t.Fatal("expired snapshot still present", err)
		}
	}
}
