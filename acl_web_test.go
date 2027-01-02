package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type aclListResp struct {
	Path    string      `json:"path"`
	Perms   string      `json:"perms"`
	User    string      `json:"user"`
	Logged  bool        `json:"logged"`
	Entries []listEntry `json:"entries"`
	Error   string      `json:"error"`
}

type aclSearchResp struct {
	Path    string         `json:"path"`
	Total   int            `json:"total"`
	Perms   string         `json:"perms"`
	Results []searchResult `json:"results"`
	Error   string         `json:"error"`
}

func aclServer(t *testing.T) (*Server, string) {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{
		"dept/eng/docs/report.txt":      "report",
		"dept/eng/docs/.hidden-eng.txt": "hidden eng",
		"dept/eng/root.txt":             "root",
		"dept/eng/site/index.html":      "<h1>eng site</h1>",
		"dept/eng/site/app.js":          "console.log(1)",
		"pub/pub.txt":                   "pub",
		"pub/.hidden-pub.txt":           "hidden pub",
		"private/priv.txt":              "private",
	}
	for rel, body := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := &Config{
		Root:  root,
		Guest: 0,
		Users: []User{
			{Name: "alice", Pass: "pw", Perms: PermR | PermL | PermU | PermM | PermS},
			{Name: "bob", Pass: "pw", Perms: PermR | PermL | PermU | PermM | PermS},
			{Name: "listonly", Pass: "pw", Perms: PermR | PermL | PermU | PermM},
			{Name: "reader", Pass: "pw", Perms: PermR | PermL | PermU | PermM},
		},
		Groups: map[string][]string{
			"engineering": {"alice"},
		},
		Shares: map[string]Share{
			"eng":  {Name: "Engineering", Root: "dept/eng"},
			"pub":  {Name: "Public", Root: "pub"},
			"priv": {Name: "Private", Root: "private"},
		},
		Grants: []Grant{
			{Share: "eng", Subject: "@engineering", Perms: PermR | PermL | PermU | PermM | PermS},
			{Share: "pub", Subject: "alice", Perms: PermR | PermL},
			{Share: "pub", Subject: "listonly", Perms: PermL},
			{Share: "priv", Subject: "alice", Perms: PermR | PermL | PermU | PermM},
			{Share: "eng", Subject: "reader", Perms: PermR},
		},
	}
	return newServer(cfg), root
}

func aclRequest(t *testing.T, s *Server, method, target, user, body string) *httptest.ResponseRecorder {
	t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, target, rd)
	if user != "" {
		req.SetBasicAuth(user, "pw")
	}
	if method == http.MethodPost && strings.HasPrefix(target, "/api/zip") {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	return w
}

func aclDecodeList(t *testing.T, w *httptest.ResponseRecorder) aclListResp {
	t.Helper()
	var out aclListResp
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode list: %v (%s)", err, w.Body.String())
	}
	return out
}

func aclDecodeSearch(t *testing.T, w *httptest.ResponseRecorder) aclSearchResp {
	t.Helper()
	var out aclSearchResp
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode search: %v (%s)", err, w.Body.String())
	}
	return out
}

func aclEntryNames(entries []listEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name)
	}
	sort.Strings(out)
	return out
}

func aclZipEntries(t *testing.T, data []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		if strings.HasSuffix(f.Name, "/") {
			out[f.Name] = ""
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", f.Name, err)
		}
		b, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			t.Fatalf("read zip entry %s: %v", f.Name, err)
		}
		out[f.Name] = string(b)
	}
	return out
}

func TestACLWebListAndDownloadVirtualPaths(t *testing.T) {
	s, _ := aclServer(t)

	// Root listing only exposes shares the user may list.
	w := aclRequest(t, s, "GET", "/api/list?path=/", "alice", "")
	if w.Code != 200 {
		t.Fatalf("alice root list = %d %s", w.Code, w.Body.String())
	}
	lr := aclDecodeList(t, w)
	if lr.Path != "/" || strings.Join(aclEntryNames(lr.Entries), ",") != "Engineering,Private,Public" {
		t.Fatalf("alice root list = %+v", lr)
	}
	if lr.Perms != (PermR | PermL | PermU | PermM | PermS).String() {
		t.Fatalf("alice root perms = %q", lr.Perms)
	}
	w = aclRequest(t, s, "GET", "/api/list?path=/", "bob", "")
	if w.Code != 200 {
		t.Fatalf("bob root list = %d %s", w.Code, w.Body.String())
	}
	if lr = aclDecodeList(t, w); len(lr.Entries) != 0 {
		t.Fatalf("bob root list leaked shares: %+v", lr.Entries)
	}
	if w = aclRequest(t, s, "GET", "/api/list?path=/eng", "bob", ""); w.Code == 200 {
		t.Fatalf("bob share list = %d %s", w.Code, w.Body.String())
	}
	if w = aclRequest(t, s, "GET", "/api/list?path=/eng", "", ""); w.Code != 404 {
		t.Fatalf("guest share list = %d %s", w.Code, w.Body.String())
	}

	// Share paths stay virtual in list responses.
	w = aclRequest(t, s, "GET", "/api/list?path=/eng/docs", "alice", "")
	if w.Code != 200 {
		t.Fatalf("list eng/docs = %d %s", w.Code, w.Body.String())
	}
	lr = aclDecodeList(t, w)
	if lr.Path != "/eng/docs/" || lr.Perms != (PermR|PermL|PermU|PermM|PermS).String() {
		t.Fatalf("eng/docs response = %+v", lr)
	}
	if got := strings.Join(aclEntryNames(lr.Entries), ","); got != ".hidden-eng.txt,report.txt" {
		t.Fatalf("eng/docs entries = %q", got)
	}
	w = aclRequest(t, s, "GET", "/api/list?path=/pub", "alice", "")
	if w.Code != 200 {
		t.Fatalf("list pub = %d %s", w.Code, w.Body.String())
	}
	lr = aclDecodeList(t, w)
	if lr.Path != "/pub/" || lr.Perms != (PermR|PermL).String() {
		t.Fatalf("pub response = %+v", lr)
	}
	if got := strings.Join(aclEntryNames(lr.Entries), ","); got != "pub.txt" {
		t.Fatalf("pub entries = %q", got)
	}

	// Downloads resolve through the share ACL and virtual path.
	w = aclRequest(t, s, "GET", "/eng/docs/report.txt", "alice", "")
	if w.Code != 200 || w.Body.String() != "report" {
		t.Fatalf("download eng report = %d %q", w.Code, w.Body.String())
	}
	w = aclRequest(t, s, "GET", "/pub/pub.txt", "alice", "")
	if w.Code != 200 || w.Body.String() != "pub" {
		t.Fatalf("download pub file = %d %q", w.Code, w.Body.String())
	}
	for _, target := range []string{"/eng/docs/report.txt", "/pub/pub.txt", "/priv/priv.txt"} {
		if w = aclRequest(t, s, "GET", target, "bob", ""); w.Code == 200 {
			t.Fatalf("bob downloaded %s: %d", target, w.Code)
		}
	}
	if w = aclRequest(t, s, "GET", "/priv/priv.txt", "bob", ""); w.Code != 404 {
		t.Fatalf("bob private download = %d %s", w.Code, w.Body.String())
	}
	// Hidden files need S on that particular share, even if global perms have S.
	if w = aclRequest(t, s, "GET", "/eng/docs/.hidden-eng.txt", "alice", ""); w.Code != 200 {
		t.Fatalf("eng hidden download = %d %s", w.Code, w.Body.String())
	}
	if w = aclRequest(t, s, "GET", "/pub/.hidden-pub.txt", "alice", ""); w.Code != 404 {
		t.Fatalf("pub hidden download = %d %s", w.Code, w.Body.String())
	}

	// Directory redirects and index.html resolution use the virtual path.
	w = aclRequest(t, s, "GET", "/eng/site", "alice", "")
	if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/eng/site/" {
		t.Fatalf("site redirect = %d %q", w.Code, w.Header().Get("Location"))
	}
	w = aclRequest(t, s, "GET", "/eng/site/", "alice", "")
	if w.Code != 200 || w.Body.String() != "<h1>eng site</h1>" {
		t.Fatalf("site index = %d %q", w.Code, w.Body.String())
	}
	w = aclRequest(t, s, "GET", "/eng", "alice", "")
	if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/eng/" {
		t.Fatalf("share root redirect = %d %q", w.Code, w.Header().Get("Location"))
	}
}

func TestACLWebUploadPermissionsAndVirtualPaths(t *testing.T) {
	s, root := aclServer(t)

	w := aclRequest(t, s, "PUT", "/eng/docs/new.txt", "alice", "hello")
	if w.Code != 200 {
		t.Fatalf("upload eng/docs/new.txt = %d %s", w.Code, w.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(root, "dept", "eng", "docs", "new.txt")); err != nil || string(got) != "hello" {
		t.Fatalf("uploaded content = %q err=%v", got, err)
	}

	// Global u does not grant upload on a share whose grant lacks u.
	if w = aclRequest(t, s, "PUT", "/pub/new.txt", "alice", "nope"); w.Code != 403 {
		t.Fatalf("upload read-only share = %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "pub", "new.txt")); err == nil {
		t.Fatal("upload wrote into read-only share")
	}
	if w = aclRequest(t, s, "PUT", "/eng/docs/bob.txt", "bob", "nope"); w.Code != 404 {
		t.Fatalf("upload unauthorized share = %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "dept", "eng", "docs", "bob.txt")); err == nil {
		t.Fatal("unauthorized upload wrote file")
	}

	// Uploading directly to the virtual share root is still a root upload.
	if w = aclRequest(t, s, "PUT", "/eng/root-new.txt", "alice", "nope"); w.Code != 400 || !strings.Contains(w.Body.String(), "root") {
		t.Fatalf("share root upload = %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "dept", "eng", "root-new.txt")); err == nil {
		t.Fatal("share root upload wrote file")
	}
	// Existing root-level text file editor saves remain allowed.
	if w = aclRequest(t, s, "PUT", "/eng/root.txt?enc=utf-8&overwrite", "alice", "edited"); w.Code != 200 {
		t.Fatalf("share root editor save = %d %s", w.Code, w.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(root, "dept", "eng", "root.txt")); err != nil || string(got) != "edited" {
		t.Fatalf("edited content = %q err=%v", got, err)
	}

	w = aclRequest(t, s, "GET", "/api/exists?path=/eng/docs/new.txt", "alice", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"exists":true`) {
		t.Fatalf("exists writable share = %d %s", w.Code, w.Body.String())
	}
	if w = aclRequest(t, s, "GET", "/api/exists?path=/pub/pub.txt", "alice", ""); w.Code != 403 {
		t.Fatalf("exists read-only share = %d %s", w.Code, w.Body.String())
	}
}

func TestACLWebZipPermissionsAndVirtualPaths(t *testing.T) {
	s, _ := aclServer(t)

	// Multiple shares in one archive use each share's own permissions.
	w := aclRequest(t, s, "POST", "/api/zip", "alice", `{"paths":["/eng/docs","/pub"]}`)
	if w.Code != 200 {
		t.Fatalf("zip mixed shares = %d %s", w.Code, w.Body.String())
	}
	entries := aclZipEntries(t, w.Body.Bytes())
	if entries["docs/report.txt"] != "report" || entries["pub/pub.txt"] != "pub" {
		t.Fatalf("zip entries = %v", entries)
	}
	if _, ok := entries["docs/.hidden-eng.txt"]; !ok {
		t.Fatalf("eng hidden file missing with S: %v", entries)
	}
	if _, ok := entries["pub/.hidden-pub.txt"]; ok {
		t.Fatalf("pub hidden file leaked without S: %v", entries)
	}

	// Selecting a share root names the archive after the virtual share id.
	w = aclRequest(t, s, "POST", "/api/zip", "alice", `{"paths":["/eng"]}`)
	if w.Code != 200 {
		t.Fatalf("zip eng root = %d %s", w.Code, w.Body.String())
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, "eng.zip") {
		t.Fatalf("zip filename = %q", cd)
	}
	entries = aclZipEntries(t, w.Body.Bytes())
	if entries["eng/docs/report.txt"] != "report" || entries["eng/root.txt"] != "root" {
		t.Fatalf("eng zip entries = %v", entries)
	}

	if w = aclRequest(t, s, "POST", "/api/zip", "bob", `{"paths":["/eng"]}`); w.Code != 404 {
		t.Fatalf("zip unauthorized share = %d %s", w.Code, w.Body.String())
	}
	if w = aclRequest(t, s, "POST", "/api/zip", "listonly", `{"paths":["/pub"]}`); w.Code != 403 {
		t.Fatalf("zip without r = %d %s", w.Code, w.Body.String())
	}
	if w = aclRequest(t, s, "POST", "/api/zip", "alice", `{"paths":["/priv/priv.txt","/eng/root.txt"]}`); w.Code != 200 {
		t.Fatalf("zip two writable/readable shares = %d %s", w.Code, w.Body.String())
	}
}

func TestACLWebOpsPermissionsAndVirtualPaths(t *testing.T) {
	s, root := aclServer(t)

	// mkdir requires m on the resolved share.
	if w := aclRequest(t, s, "POST", "/eng/docs/newdir?mkdir", "alice", ""); w.Code != 200 {
		t.Fatalf("mkdir eng = %d %s", w.Code, w.Body.String())
	}
	if st, err := os.Stat(filepath.Join(root, "dept", "eng", "docs", "newdir")); err != nil || !st.IsDir() {
		t.Fatalf("mkdir physical dir: %v", err)
	}
	if w := aclRequest(t, s, "POST", "/pub/newdir?mkdir", "alice", ""); w.Code != 403 {
		t.Fatalf("mkdir read-only share = %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "pub", "newdir")); err == nil {
		t.Fatal("mkdir created dir in read-only share")
	}
	if w := aclRequest(t, s, "POST", "/eng/docs/bobdir?mkdir", "bob", ""); w.Code != 404 {
		t.Fatalf("mkdir unauthorized share = %d %s", w.Code, w.Body.String())
	}

	// Relative rename destinations are resolved against the virtual parent.
	aPath := filepath.Join(root, "dept", "eng", "docs", "a.txt")
	if err := os.WriteFile(aPath, []byte("a"), 0644); err != nil {
		t.Fatal(err)
	}
	if w := aclRequest(t, s, "POST", "/eng/docs/a.txt?rename", "alice", "b.txt"); w.Code != 200 {
		t.Fatalf("rename relative = %d %s", w.Code, w.Body.String())
	}
	bPath := filepath.Join(root, "dept", "eng", "docs", "b.txt")
	if got, err := os.ReadFile(bPath); err != nil || string(got) != "a" {
		t.Fatalf("renamed file = %q err=%v", got, err)
	}
	if _, err := os.Stat(aPath); !os.IsNotExist(err) {
		t.Fatalf("old file still exists: %v", err)
	}

	// Cross-share rename requires m on the destination share.
	if w := aclRequest(t, s, "POST", "/eng/docs/b.txt?rename", "alice", "/pub/b.txt"); w.Code != 403 {
		t.Fatalf("rename to read-only share = %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(bPath); err != nil {
		t.Fatalf("failed rename removed source: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "pub", "b.txt")); err == nil {
		t.Fatal("rename wrote destination in read-only share")
	}

	pubMove := filepath.Join(root, "pub", "move.txt")
	if err := os.WriteFile(pubMove, []byte("m"), 0644); err != nil {
		t.Fatal(err)
	}
	if w := aclRequest(t, s, "POST", "/pub/move.txt?rename", "alice", "moved.txt"); w.Code != 403 {
		t.Fatalf("rename read-only source = %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(pubMove); err != nil {
		t.Fatalf("read-only rename changed source: %v", err)
	}
	if w := aclRequest(t, s, "POST", "/pub/move.txt?delete", "alice", ""); w.Code != 403 {
		t.Fatalf("delete read-only share = %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(pubMove); err != nil {
		t.Fatalf("read-only delete removed file: %v", err)
	}

	if w := aclRequest(t, s, "POST", "/eng/docs/b.txt?delete", "alice", ""); w.Code != 200 {
		t.Fatalf("delete eng = %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(bPath); !os.IsNotExist(err) {
		t.Fatalf("deleted file still exists: %v", err)
	}
}

func TestACLWebSearchScopesAndVirtualPaths(t *testing.T) {
	s, _ := aclServer(t)
	idx := startSearch(t, s, filepath.Join(t.TempDir(), "search.gob"))
	waitSearchReady(t, idx)

	w := aclRequest(t, s, "GET", "/api/search?q=report", "alice", "")
	if w.Code != 200 {
		t.Fatalf("search report = %d %s", w.Code, w.Body.String())
	}
	sr := aclDecodeSearch(t, w)
	if sr.Total != 1 || len(sr.Results) != 1 || sr.Results[0].Path != "/Engineering/docs/report.txt" {
		t.Fatalf("search report = %+v", sr)
	}

	// Root search covers accessible shares, uses virtual paths and applies S
	// per share.
	w = aclRequest(t, s, "GET", "/api/search?q=txt", "alice", "")
	if w.Code != 200 {
		t.Fatalf("search all txt = %d %s", w.Code, w.Body.String())
	}
	sr = aclDecodeSearch(t, w)
	gotPaths := map[string]bool{}
	for _, r := range sr.Results {
		gotPaths[r.Path] = true
	}
	for _, want := range []string{"/Engineering/docs/report.txt", "/Engineering/root.txt", "/Public/pub.txt", "/Private/priv.txt", "/Engineering/docs/.hidden-eng.txt"} {
		if !gotPaths[want] {
			t.Fatalf("search missing %s in %v", want, gotPaths)
		}
	}
	if gotPaths["/Public/.hidden-pub.txt"] {
		t.Fatalf("search leaked pub hidden file: %v", gotPaths)
	}
	for p := range gotPaths {
		if strings.Contains(p, "dept/") || strings.HasPrefix(p, "/dept") || strings.HasPrefix(p, "/private") {
			t.Fatalf("search exposed physical/private path %q", p)
		}
	}

	w = aclRequest(t, s, "GET", "/api/search?q=pub&path=/pub", "alice", "")
	if w.Code != 200 {
		t.Fatalf("search scoped pub = %d %s", w.Code, w.Body.String())
	}
	sr = aclDecodeSearch(t, w)
	if sr.Path != "/pub/" || sr.Perms != (PermR|PermL).String() || sr.Total != 1 || sr.Results[0].Path != "/Public/pub.txt" {
		t.Fatalf("search scoped pub = %+v", sr)
	}

	if w = aclRequest(t, s, "GET", "/api/search?q=report&path=/pub", "alice", ""); w.Code != 200 {
		t.Fatalf("search wrong share = %d %s", w.Code, w.Body.String())
	} else if sr = aclDecodeSearch(t, w); sr.Total != 0 {
		t.Fatalf("search wrong share returned results: %+v", sr)
	}

	// No grant: root search returns nothing rather than leaking other shares.
	if w = aclRequest(t, s, "GET", "/api/search?q=report", "bob", ""); w.Code != 200 {
		t.Fatalf("bob root search = %d %s", w.Code, w.Body.String())
	} else if sr = aclDecodeSearch(t, w); sr.Total != 0 || len(sr.Results) != 0 {
		t.Fatalf("bob root search leaked results: %+v", sr)
	}
	if w = aclRequest(t, s, "GET", "/api/search?q=report&path=/eng", "bob", ""); w.Code != 404 {
		t.Fatalf("bob scoped search = %d %s", w.Code, w.Body.String())
	}
	// Search requires l on the share, not merely r.
	if w = aclRequest(t, s, "GET", "/api/search?q=report&path=/eng", "reader", ""); w.Code != 403 {
		t.Fatalf("reader scoped search = %d %s", w.Code, w.Body.String())
	}
	// l is enough even without r.
	if w = aclRequest(t, s, "GET", "/api/search?q=pub&path=/pub", "listonly", ""); w.Code != 200 {
		t.Fatalf("listonly scoped search = %d %s", w.Code, w.Body.String())
	}
	if w = aclRequest(t, s, "GET", "/api/search?q=report&path=/eng/../priv", "alice", ""); w.Code != 400 {
		t.Fatalf("search traversal = %d %s", w.Code, w.Body.String())
	}
}

func TestACLSharedSymlinkIsolation(t *testing.T) {
	s, root := aclServer(t)
	link := filepath.Join(root, "dept", "eng", "leak.txt")
	if err := os.Symlink(filepath.Join("..", "..", "pub", "pub.txt"), link); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if w := aclRequest(t, s, "GET", "/eng/leak.txt", "alice", ""); w.Code == 200 {
		t.Fatalf("cross-share symlink download leaked: %d %s", w.Code, w.Body.String())
	}
	w := aclRequest(t, s, "GET", "/api/list?path=/eng", "alice", "")
	if w.Code != 200 {
		t.Fatalf("list eng with symlink = %d %s", w.Code, w.Body.String())
	}
	lr := aclDecodeList(t, w)
	for _, e := range lr.Entries {
		if e.Name == "leak.txt" {
			t.Fatal("cross-share symlink listed")
		}
	}
	w = aclRequest(t, s, "POST", "/api/zip", "alice", `{"paths":["/eng"]}`)
	if w.Code != 200 {
		t.Fatalf("zip eng with symlink = %d %s", w.Code, w.Body.String())
	}
	if entries := aclZipEntries(t, w.Body.Bytes()); len(entries) > 0 {
		for name := range entries {
			if strings.HasSuffix(name, "leak.txt") {
				t.Fatalf("cross-share symlink zipped: %v", entries)
			}
		}
	}
}
