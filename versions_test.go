package main

import (
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVersionContentPreview(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "note.txt")
	_ = os.WriteFile(file, []byte("current"), 0600)
	reader := PermR | PermL
	writer := reader | PermU
	cfg := &Config{Root: root, Users: []User{{Name: "owner", Pass: "pw", Perms: writer}, {Name: "reader", Pass: "pw", Perms: reader}}, Shares: map[string]Share{"docs": {Root: "."}}, Grants: []Grant{{Share: "docs", Subject: "owner", Perms: writer}, {Share: "docs", Subject: "reader", Perms: reader}}, VersionDays: map[string]int{"docs": 30}}
	s := newServer(cfg)
	if e := s.archiveVersion("owner", "/docs/note.txt", writer, file, "note.txt", "web"); e != nil {
		t.Fatal(e)
	}
	items, e := s.listVersions("reader", "/docs/note.txt", reader)
	if e != nil || len(items) != 1 {
		t.Fatalf("list %+v %v", items, e)
	}
	req := httptest.NewRequest("GET", "/api/version/content?path="+url.QueryEscape("/docs/note.txt")+"&id="+items[0].ID, nil)
	req.SetBasicAuth("reader", "pw")
	if _, r, days, ok := s.versionInfo("reader", "/docs/note.txt", reader); !ok || days != 30 || !isTextExt(r) {
		t.Fatalf("version info %s %d %v", r, days, ok)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 || w.Body.String() != "current" || w.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("preview %d %s", w.Code, w.Body)
	}
	req = httptest.NewRequest("GET", "/api/version/content?path="+url.QueryEscape("/private/hidden.exe")+"&id="+items[0].ID, nil)
	req.SetBasicAuth("reader", "pw")
	w = httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code == 200 {
		t.Fatal("cross-path preview accepted")
	}
}

func TestFileVersionsArchiveListRestore(t *testing.T) {
	root := t.TempDir()
	_ = os.Mkdir(filepath.Join(root, "docs"), 0700)
	file := filepath.Join(root, "docs", "note.txt")
	_ = os.WriteFile(file, []byte("one"), 0600)
	cfg := &Config{Root: root, Guest: 0, AllowRootUpload: true, Path: filepath.Join(t.TempDir(), "webd.conf"), VersionDays: map[string]int{"docs": 30}, Users: []User{{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermM}, {Name: "reader", Pass: "pw", Perms: PermR | PermL}}, Shares: map[string]Share{"docs": {Name: "Docs", Root: "docs"}}, Grants: []Grant{{Share: "docs", Subject: "alice", Perms: PermR | PermL | PermU | PermM}, {Share: "docs", Subject: "reader", Perms: PermR | PermL}}}
	s := newServer(cfg)
	archive := func(value string) {
		t.Helper()
		if err := s.archiveVersion("alice", "/docs/note.txt", cfg.Users[0].Perms, file, "docs/note.txt", "web"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	archive("two")
	versions, err := s.listVersions("alice", "/docs/note.txt", cfg.Users[0].Perms)
	if err != nil || len(versions) != 1 || versions[0].Source != "web" || versions[0].Name == "" {
		t.Fatalf("versions=%+v err=%v", versions, err)
	}
	req := httptest.NewRequest("POST", "/api/version/restore", strings.NewReader(`{"path":"/docs/note.txt","id":"`+versions[0].ID+`"}`))
	req.SetBasicAuth("alice", "pw")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("restore=%d %s", w.Code, w.Body.String())
	}
	if got, _ := os.ReadFile(file); string(got) != "one" {
		t.Fatalf("restored %q", got)
	}
	versions, err = s.listVersions("alice", "/docs/note.txt", cfg.Users[0].Perms)
	if err != nil || len(versions) != 2 {
		t.Fatalf("after restore %+v %v", versions, err)
	}
	r := httptest.NewRequest("GET", "/api/versions?path="+url.QueryEscape("/docs/note.txt"), nil)
	r.SetBasicAuth("reader", "pw")
	rw := httptest.NewRecorder()
	s.ServeHTTP(rw, r)
	var payload struct {
		Versions []fileVersion `json:"versions"`
	}
	if rw.Code != 200 || json.Unmarshal(rw.Body.Bytes(), &payload) != nil || len(payload.Versions) != 2 || payload.Versions[0].Name == "" || payload.Versions[0].Source == "" {
		t.Fatalf("list %d %s", rw.Code, rw.Body.String())
	}
	rr := httptest.NewRequest("POST", "/api/version/restore", strings.NewReader(`{"path":"/docs/note.txt","id":"`+versions[0].ID+`"}`))
	rr.SetBasicAuth("reader", "pw")
	rw = httptest.NewRecorder()
	s.ServeHTTP(rw, rr)
	if rw.Code != 403 {
		t.Fatalf("reader restore=%d", rw.Code)
	}
	hidden := httptest.NewRequest("GET", "/.webd-versions", nil)
	hidden.SetBasicAuth("alice", "pw")
	hw := httptest.NewRecorder()
	s.ServeHTTP(hw, hidden)
	if hw.Code == 200 {
		t.Fatal("version store leaked")
	}
}
func TestFileVersionsDisabledAndPrune(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "x")
	_ = os.WriteFile(p, []byte("x"), 0600)
	s := newServer(&Config{Root: root})
	if err := s.archiveVersion("", "/x", PermR|PermL, p, "x", "web"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, ".webd-versions")); !os.IsNotExist(err) {
		t.Fatal("disabled policy wrote versions")
	}
	s.live.Store(liveConfigFrom(&Config{Root: root, VersionDays: map[string]int{"root": 1}}))
	if err := s.archiveVersion("", "/x", PermR|PermL, p, "x", "web"); err != nil {
		t.Fatal(err)
	}
	s.pruneVersions()
	entries, err := os.ReadDir(filepath.Join(root, ".webd-versions"))
	if err != nil || len(entries) != 1 {
		t.Fatalf("archive dirs %d %v", len(entries), err)
	}
	files, e := os.ReadDir(filepath.Join(root, ".webd-versions", entries[0].Name()))
	if e != nil || len(files) != 2 {
		t.Fatalf("archive files %d %v", len(files), e)
	}
}
func TestSharedVersionPruneKeepsConfiguredHistory(t *testing.T) {
	root := t.TempDir()
	_ = os.Mkdir(filepath.Join(root, "docs"), 0700)
	p := filepath.Join(root, "docs", "x.txt")
	_ = os.WriteFile(p, []byte("x"), 0600)
	cfg := &Config{Root: root, Shares: map[string]Share{"docs": {Root: "docs"}}, Grants: []Grant{{Share: "docs", Subject: "alice", Perms: PermR | PermL}}, VersionDays: map[string]int{"docs": 30}}
	s := newServer(cfg)
	if err := s.archiveVersion("alice", "/docs/x.txt", PermR|PermL, p, "docs/x.txt", "webdav"); err != nil {
		t.Fatal(err)
	}
	s.pruneVersions()
	items, err := s.listVersions("alice", "/docs/x.txt", PermR|PermL)
	if err != nil || len(items) != 1 {
		t.Fatalf("shared history %+v %v", items, err)
	}
}
func TestVersionFilenameRoundTrip(t *testing.T) {
	created := time.Date(2027, 1, 2, 9, 8, 7, 123456789, time.FixedZone("CST", 8*3600)).UTC()
	meta := fileVersion{ID: "0123456789abcdef0123456789abcdef", Path: "/研发 部/报表 v2/最终版.xlsx", Created: created, Modified: created, Source: "webdav"}
	name := versionName(meta)
	stamp, source, p, id, ok := parseVersionName(name)
	if !ok || stamp != created || source != "webdav" || p != meta.Path || id != meta.ID {
		t.Fatalf("%q -> %v %v %q %q", name, stamp, source, p, id)
	}
	if strings.ContainsAny(name, `<>:"/\\|?*`) {
		t.Fatalf("unsafe filename %q", name)
	}
}
func TestVersionSourceFromWebAndWebDAV(t *testing.T) {
	root := t.TempDir()
	_ = os.WriteFile(filepath.Join(root, "web.txt"), []byte("old-web"), 0600)
	_ = os.WriteFile(filepath.Join(root, "dav.txt"), []byte("old-dav"), 0600)
	cfg := &Config{Root: root, Guest: 0, AllowRootUpload: true, Users: []User{{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermM}}, VersionDays: map[string]int{"root": 30}}
	s := newServer(cfg)
	req := httptest.NewRequest("PUT", "/web.txt?overwrite", strings.NewReader("new-web"))
	req.SetBasicAuth("alice", "pw")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code < 200 || w.Code >= 300 {
		t.Fatalf("web upload %d %s", w.Code, w.Body.String())
	}
	dav := s.webDAVHandler()
	dr := httptest.NewRequest("PUT", "/dav.txt", strings.NewReader("new-dav"))
	dr.SetBasicAuth("alice", "pw")
	dw := httptest.NewRecorder()
	dav.ServeHTTP(dw, dr)
	if dw.Code < 200 || dw.Code >= 300 {
		t.Fatalf("DAV upload %d %s", dw.Code, dw.Body.String())
	}
	web, err := s.listVersions("alice", "/web.txt", cfg.Users[0].Perms)
	if err != nil || len(web) != 1 || web[0].Source != "web" {
		t.Fatalf("web source %+v %v", web, err)
	}
	versions, err := s.listVersions("alice", "/dav.txt", cfg.Users[0].Perms)
	if err != nil || len(versions) != 1 || versions[0].Source != "webdav" {
		t.Fatalf("DAV source %+v %v", versions, err)
	}
}
func TestVersionLongFilenameBoundedAndSidecarRetainsPath(t *testing.T) {
	path := "/" + strings.Repeat("部门目录", 50) + "/" + strings.Repeat("报告", 40) + ".docx"
	now := time.Now().UTC()
	meta := fileVersion{ID: "0123456789abcdef0123456789abcdef", Path: path, Modified: now, Created: now, Source: "webdav"}
	name := versionName(meta)
	if versionUnits(name+".json", true) > 255 || !strings.Contains(name, ".docx__") {
		t.Fatalf("filename too long: %d", len([]rune(name)))
	}
	if !strings.Contains(name, "path-") {
		t.Fatalf("expected readable truncation marker: %s", name)
	}
	_, src, _, id, ok := parseVersionName(name)
	if !ok || src != "webdav" || id != meta.ID {
		t.Fatalf("parse %q", name)
	}
}
func TestVersionArchiveFilenameContainsReadableMetadata(t *testing.T) {
	root := t.TempDir()
	p := filepath.Join(root, "file.txt")
	_ = os.WriteFile(p, []byte("old"), 0600)
	cfg := &Config{Root: root, VersionDays: map[string]int{"root": 30}}
	s := newServer(cfg)
	if err := s.archiveVersion("", "/研发/a b.txt", PermR|PermL|PermU, p, "file.txt", "webdav"); err != nil {
		t.Fatal(err)
	}
	items, err := s.listVersions("", "/研发/a b.txt", PermR|PermL|PermU)
	if err != nil || len(items) != 1 {
		t.Fatalf("%+v %v", items, err)
	}
	v := items[0]
	if !strings.Contains(v.Name, "__webdav__研发__a b.txt__") || v.Source != "webdav" {
		t.Fatalf("%+v", v)
	}
	b, err := os.ReadFile(filepath.Join(s.versionDir("root", "研发/a b.txt"), v.Name))
	if err != nil || string(b) != "old" {
		t.Fatalf("%q %v", b, err)
	}
}
