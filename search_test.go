package main

import (
	"encoding/gob"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type searchResp struct {
	Query    string         `json:"query"`
	Path     string         `json:"path"`
	Sort     string         `json:"sort"`
	Order    string         `json:"order"`
	Offset   int            `json:"offset"`
	Limit    int            `json:"limit"`
	Total    int            `json:"total"`
	HasMore  bool           `json:"hasMore"`
	Results  []searchResult `json:"results"`
	Indexing bool           `json:"indexing"`
	Ready    bool           `json:"ready"`
	Phase    string         `json:"phase"`
	Indexed  int            `json:"indexed"`
	Updated  int64          `json:"updated"`
	Source   string         `json:"source"`
	Perms    string         `json:"perms"`
	User     string         `json:"user"`
	Logged   bool           `json:"logged"`
}

func newSearchServer(root string, guest Perm, users []User) *Server {
	return newServer(&Config{Root: root, Guest: guest, Users: users})
}

func startSearch(t *testing.T, s *Server, cacheFile string) *searchIndex {
	t.Helper()
	s.search.cacheFile = cacheFile
	s.search.start()
	t.Cleanup(func() { s.search.stop() })
	return s.search
}

func searchGet(t *testing.T, s *Server, target, user, pass string) (*httptest.ResponseRecorder, searchResp) {
	t.Helper()
	req := httptest.NewRequest("GET", target, nil)
	if user != "" {
		req.SetBasicAuth(user, pass)
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	var out searchResp
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode %s: %v (%s)", target, err, w.Body.String())
		}
	}
	return w, out
}

func waitSearchReady(t *testing.T, idx *searchIndex) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := idx.statusSnapshot()
		if st.Ready && !st.Indexing && st.Phase == "ready" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("search index not ready: %+v", idx.statusSnapshot())
}

func waitSearch(t *testing.T, s *Server, target, user, pass string, cond func(searchResp) bool) searchResp {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var last searchResp
	var code int
	for time.Now().Before(deadline) {
		w, r := searchGet(t, s, target, user, pass)
		code = w.Code
		last = r
		if w.Code == 200 && cond(r) {
			return r
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("search condition not met for %s (code %d): %+v", target, code, last)
	return last
}

func resultPaths(r searchResp) []string {
	out := make([]string, 0, len(r.Results))
	for _, x := range r.Results {
		out = append(out, x.Path)
	}
	return out
}

func sortStrings(a []string) []string {
	b := append([]string(nil), a...)
	sort.Strings(b)
	return b
}

func retryRemoveAll(t *testing.T, p string) {
	t.Helper()
	var err error
	for i := 0; i < 100; i++ {
		if err = os.RemoveAll(p); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("remove %s: %v", p, err)
}

func mustWrite(t *testing.T, p string, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestSearchBasicPermissionsAndFilters(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "Docs", "Report 2024.txt"), "a")
	mustWrite(t, filepath.Join(root, "Docs", "notes.md"), "bb")
	mustWrite(t, filepath.Join(root, "Pictures", "Holiday", "beach.JPG"), "ccc")
	mustWrite(t, filepath.Join(root, ".hidden", "secret.txt"), "hidden dir")
	mustWrite(t, filepath.Join(root, ".secret.txt"), "hidden file")
	mustWrite(t, filepath.Join(root, ".Trash", "Docs", ".1.old.txt"), "trash")
	mustWrite(t, filepath.Join(root, "Docs", ".webd-upload-123"), "temp")
	mustWrite(t, filepath.Join(root, "中文目录", "报告.txt"), "cn")

	// A directory junction/symlink pointing outside the share must never be
	// indexed or exposed through search, regardless of permissions.
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "outside-secret.txt"), "x")
	if err := makeDirLink(filepath.Join(root, "linkout"), outside); err != nil {
		t.Logf("skip link setup: %v", err)
	}

	admin := []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM | PermS | PermD}}
	srv := newSearchServer(root, PermR|PermL, admin)
	idx := startSearch(t, srv, filepath.Join(t.TempDir(), "search.gob"))
	waitSearchReady(t, idx)

	// Basic case-insensitive substring search (guest rl can search).
	w, r := searchGet(t, srv, "/api/search?q=REPORT", "", "")
	if w.Code != 200 || r.Total != 1 || len(r.Results) != 1 || r.Results[0].Path != "/Docs/Report 2024.txt" {
		t.Fatalf("basic search: %d %+v %s", w.Code, r, w.Body.String())
	}
	if r.Results[0].Dir || r.Results[0].Name != "Report 2024.txt" || r.Indexing || !r.Ready || r.Phase != "ready" || r.Source != "scan" || r.Perms != "rl" {
		t.Fatalf("basic search fields: %+v", r)
	}
	if r.Indexed < 9 {
		t.Fatalf("indexed count too small: %d", r.Indexed)
	}
	// Multiple space-separated terms are ANDed.
	if _, r = searchGet(t, srv, "/api/search?q="+url.QueryEscape("report 2024"), "", ""); r.Total != 1 {
		t.Fatalf("multi-term AND: %+v", r)
	}
	if _, r = searchGet(t, srv, "/api/search?q="+url.QueryEscape("report 2023"), "", ""); r.Total != 0 {
		t.Fatalf("multi-term AND negative: %+v", r)
	}
	if _, r = searchGet(t, srv, "/api/search?q=BEACH", "", ""); r.Total != 1 || r.Results[0].Path != "/Pictures/Holiday/beach.JPG" {
		t.Fatalf("case/path search: %+v", r)
	}
	if _, r = searchGet(t, srv, "/api/search?q="+url.QueryEscape("报告"), "", ""); r.Total != 1 || r.Results[0].Path != "/中文目录/报告.txt" {
		t.Fatalf("CJK search: %+v", r)
	}
	// Directories are searchable too.
	if _, r = searchGet(t, srv, "/api/search?q=Docs", "", ""); r.Total != 1 || !r.Results[0].Dir || r.Results[0].Path != "/Docs" {
		t.Fatalf("directory search: %+v", r)
	}

	// Hidden paths need S; .Trash and upload temp files are never indexed.
	if _, r = searchGet(t, srv, "/api/search?q=secret", "", ""); r.Total != 0 {
		t.Fatalf("guest should not see hidden paths: %+v", r)
	}
	if _, r = searchGet(t, srv, "/api/search?q=secret", "admin", "pass"); r.Total != 2 {
		t.Fatalf("admin with S should see hidden paths: %+v", r)
	}
	for _, q := range []string{"old", "webd-upload", "outside"} {
		if _, r = searchGet(t, srv, "/api/search?q="+url.QueryEscape(q), "admin", "pass"); r.Total != 0 {
			t.Fatalf("q=%s should exclude trash/temp/outside link: %+v", q, r)
		}
	}

	// Scope restriction.
	if _, r = searchGet(t, srv, "/api/search?q=txt&path=/Docs/", "", ""); r.Total != 1 || r.Results[0].Path != "/Docs/Report 2024.txt" || r.Path != "/Docs/" {
		t.Fatalf("scope search: %+v", r)
	}
	if w, _ = searchGet(t, srv, "/api/search?q=txt&path=/no-such/", "", ""); w.Code != 404 {
		t.Fatalf("scope missing: %d", w.Code)
	}
	if w, _ = searchGet(t, srv, "/api/search?q=secret&path=/.hidden/", "", ""); w.Code == 200 {
		t.Fatalf("hidden scope should be denied for guest: %d %s", w.Code, w.Body.String())
	}
	if _, r = searchGet(t, srv, "/api/search?q=secret&path=/.hidden/", "admin", "pass"); r.Total != 1 || r.Results[0].Path != "/.hidden/secret.txt" {
		t.Fatalf("hidden scope for admin: %+v", r)
	}

	// Permission and parameter validation.
	nolist := newSearchServer(root, PermR, admin)
	idx2 := startSearch(t, nolist, filepath.Join(t.TempDir(), "search.gob"))
	waitSearchReady(t, idx2)
	if w, _ = searchGet(t, nolist, "/api/search?q=a", "", ""); w.Code != 403 || !strings.Contains(w.Body.String(), `"perms":"r"`) {
		t.Fatalf("search without l should be 403: %d %s", w.Code, w.Body.String())
	}
	if w, _ = searchGet(t, nolist, "/api/search/status", "", ""); w.Code != 403 {
		t.Fatalf("status without l should be 403: %d", w.Code)
	}
	for _, target := range []string{
		"/api/search",
		"/api/search?q=",
		"/api/search?q=a&sort=nope",
		"/api/search?q=a&order=sideways",
		"/api/search?q=a&offset=-1",
		"/api/search?q=a&offset=x",
		"/api/search?q=a&limit=0",
		"/api/search?q=" + strings.Repeat("a", searchMaxQueryLen+1),
	} {
		if w, _ = searchGet(t, srv, target, "", ""); w.Code != 400 {
			t.Fatalf("%s should be 400, got %d %s", target, w.Code, w.Body.String())
		}
	}
	if _, r = searchGet(t, srv, "/api/search?q=txt&limit=999", "", ""); r.Limit != searchMaxLimit {
		t.Fatalf("limit clamp: %d", r.Limit)
	}
}

func TestSearchSortingAndPagination(t *testing.T) {
	root := t.TempDir()
	files := []struct {
		rel   string
		size  int
		stamp int64
	}{
		{"a/alpha.txt", 30, 3000},
		{"b/beta.txt", 10, 1000},
		{"c/gamma.txt", 20, 2000},
	}
	for _, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f.rel))
		mustWrite(t, p, strings.Repeat("x", f.size))
		ts := time.Unix(f.stamp, 0)
		if err := os.Chtimes(p, ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	srv := newSearchServer(root, PermR|PermL, nil)
	idx := startSearch(t, srv, filepath.Join(t.TempDir(), "search.gob"))
	waitSearchReady(t, idx)

	paths := func(q string) []string {
		w, r := searchGet(t, srv, "/api/search?"+q, "", "")
		if w.Code != 200 {
			t.Fatalf("query %s: %d %s", q, w.Code, w.Body.String())
		}
		return resultPaths(r)
	}
	eq := func(name string, got, want []string) {
		t.Helper()
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s: got %v want %v", name, got, want)
		}
	}
	eq("name asc", paths("q=txt&sort=name&order=asc"), []string{"/a/alpha.txt", "/b/beta.txt", "/c/gamma.txt"})
	eq("name desc", paths("q=txt&sort=name&order=desc"), []string{"/c/gamma.txt", "/b/beta.txt", "/a/alpha.txt"})
	eq("size asc", paths("q=txt&sort=size&order=asc"), []string{"/b/beta.txt", "/c/gamma.txt", "/a/alpha.txt"})
	eq("size desc", paths("q=txt&sort=size&order=desc"), []string{"/a/alpha.txt", "/c/gamma.txt", "/b/beta.txt"})
	eq("mtime asc", paths("q=txt&sort=mtime&order=asc"), []string{"/b/beta.txt", "/c/gamma.txt", "/a/alpha.txt"})
	eq("mtime desc", paths("q=txt&sort=mtime&order=desc"), []string{"/a/alpha.txt", "/c/gamma.txt", "/b/beta.txt"})
	eq("path asc", paths("q=txt&sort=path&order=asc"), []string{"/a/alpha.txt", "/b/beta.txt", "/c/gamma.txt"})
	eq("path desc", paths("q=txt&sort=path&order=desc"), []string{"/c/gamma.txt", "/b/beta.txt", "/a/alpha.txt"})
	// Default ordering is name ascending.
	eq("default", paths("q=txt"), []string{"/a/alpha.txt", "/b/beta.txt", "/c/gamma.txt"})

	// Pagination metadata.
	_, r := searchGet(t, srv, "/api/search?q=txt&sort=size&order=asc&limit=1&offset=0", "", "")
	if r.Total != 3 || r.Limit != 1 || r.Offset != 0 || !r.HasMore || len(r.Results) != 1 || r.Results[0].Path != "/b/beta.txt" {
		t.Fatalf("page1: %+v", r)
	}
	_, r = searchGet(t, srv, "/api/search?q=txt&sort=size&order=asc&limit=1&offset=1", "", "")
	if r.Total != 3 || !r.HasMore || len(r.Results) != 1 || r.Results[0].Path != "/c/gamma.txt" {
		t.Fatalf("page2: %+v", r)
	}
	_, r = searchGet(t, srv, "/api/search?q=txt&sort=size&order=asc&limit=1&offset=2", "", "")
	if r.Total != 3 || r.HasMore || len(r.Results) != 1 || r.Results[0].Path != "/a/alpha.txt" {
		t.Fatalf("page3: %+v", r)
	}
	_, r = searchGet(t, srv, "/api/search?q=txt&offset=99", "", "")
	if r.Total != 3 || r.HasMore || len(r.Results) != 0 {
		t.Fatalf("offset past end: %+v", r)
	}
	if w, _ := searchGet(t, srv, "/api/search?q=txt&offset=100001", "", ""); w.Code != 400 {
		t.Fatalf("offset above limit should be rejected: %d %s", w.Code, w.Body.String())
	}
	// Metadata returned in results is refreshed from disk.
	if r.Results == nil {
		t.Fatal("results should be [] not null")
	}
}

func TestSearchSnapshotValidationAndCorruption(t *testing.T) {
	root := t.TempDir()
	cacheFile := filepath.Join(t.TempDir(), "search.gob")
	mustWrite(t, filepath.Join(root, "keep", "one.txt"), "1")
	mustWrite(t, filepath.Join(root, "gone", "two.txt"), "22")
	mustWrite(t, filepath.Join(root, "oldname", "moved.txt"), "333")
	mustWrite(t, filepath.Join(root, "dir", "a.txt"), "4444")

	srv1 := newSearchServer(root, PermR|PermL, nil)
	idx1 := startSearch(t, srv1, cacheFile)
	waitSearchReady(t, idx1)
	if st := idx1.statusSnapshot(); st.Source != "scan" || st.Indexed < 7 {
		t.Fatalf("initial status: %+v", st)
	}
	idx1.stop()
	if _, err := os.Stat(cacheFile); err != nil {
		t.Fatalf("snapshot not saved: %v", err)
	}

	// External changes between runs: new dir/files, deleted dir, renamed dir,
	// modified file. The snapshot load must pick them up via mtime validation.
	mustWrite(t, filepath.Join(root, "newdir", "fresh.txt"), "new")
	mustWrite(t, filepath.Join(root, "keep", "added.txt"), "added")
	if err := os.RemoveAll(filepath.Join(root, "gone")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(root, "oldname"), filepath.Join(root, "renamed")); err != nil {
		t.Fatal(err)
	}
	cacheFile2 := cacheFile
	srv2 := newSearchServer(root, PermR|PermL, nil)
	idx2 := startSearch(t, srv2, cacheFile2)
	waitSearchReady(t, idx2)
	if st := idx2.statusSnapshot(); st.Source != "snapshot" {
		t.Fatalf("expected snapshot load, got %+v", st)
	}
	w, r := searchGet(t, srv2, "/api/search?q=txt", "", "")
	if w.Code != 200 {
		t.Fatalf("search after snapshot: %d", w.Code)
	}
	paths := resultPaths(r)
	has := func(p string) bool {
		for _, x := range paths {
			if x == p {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"/newdir/fresh.txt", "/keep/one.txt", "/keep/added.txt", "/renamed/moved.txt", "/dir/a.txt"} {
		if !has(want) {
			t.Fatalf("snapshot validation missing %s in %v", want, paths)
		}
	}
	for _, gone := range []string{"/gone/two.txt", "/oldname/moved.txt"} {
		if has(gone) {
			t.Fatalf("snapshot validation still has %s in %v", gone, paths)
		}
	}
	idx2.stop()

	// A corrupt snapshot is ignored and rebuilt from a full scan.
	if err := os.WriteFile(cacheFile, []byte("not a gob snapshot"), 0644); err != nil {
		t.Fatal(err)
	}
	srv3 := newSearchServer(root, PermR|PermL, nil)
	idx3 := startSearch(t, srv3, cacheFile)
	waitSearchReady(t, idx3)
	if st := idx3.statusSnapshot(); st.Source != "scan" {
		t.Fatalf("corrupt snapshot should fall back to scan: %+v", st)
	}
	if _, r = searchGet(t, srv3, "/api/search?q=fresh", "", ""); r.Total != 1 {
		t.Fatalf("rebuilt index search: %+v", r)
	}
}

func TestSearchPaginationAcrossHeap(t *testing.T) {
	root := t.TempDir()
	const n = 57
	base := time.Now().Add(-2 * time.Hour).Truncate(time.Second)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("f%02d.txt", i)
		mustWrite(t, filepath.Join(root, name), strings.Repeat("x", i+1))
		ts := base.Add(time.Duration((i*37)%n) * time.Second)
		if err := os.Chtimes(filepath.Join(root, name), ts, ts); err != nil {
			t.Fatal(err)
		}
	}
	srv := newSearchServer(root, PermR|PermL, nil)
	idx := startSearch(t, srv, filepath.Join(t.TempDir(), "search.gob"))
	waitSearchReady(t, idx)

	collect := func(sortKey, order string) []string {
		var out []string
		for off := 0; ; {
			w, r := searchGet(t, srv, fmt.Sprintf("/api/search?q=txt&sort=%s&order=%s&limit=7&offset=%d", sortKey, order, off), "", "")
			if w.Code != 200 || r.Total != n {
				t.Fatalf("query %s/%s offset=%d: %d total=%d", sortKey, order, off, w.Code, r.Total)
			}
			for _, x := range r.Results {
				out = append(out, x.Path)
			}
			if !r.HasMore {
				break
			}
			off += 7
		}
		if len(out) != n {
			t.Fatalf("query %s/%s returned %d results", sortKey, order, len(out))
		}
		return out
	}
	check := func(label string, got, want []string) {
		t.Helper()
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: at %d got %s want %s", label, i, got[i], want[i])
			}
		}
	}
	byName := make([]string, n)
	for i := range byName {
		byName[i] = fmt.Sprintf("/f%02d.txt", i)
	}
	rev := func(in []string) []string {
		out := make([]string, len(in))
		for i := range in {
			out[i] = in[len(in)-1-i]
		}
		return out
	}
	check("name asc", collect("name", "asc"), byName)
	check("name desc", collect("name", "desc"), rev(byName))
	check("size asc", collect("size", "asc"), byName)
	check("size desc", collect("size", "desc"), rev(byName))
	check("path asc", collect("path", "asc"), byName)
	check("path desc", collect("path", "desc"), rev(byName))

	order := make([]int, n)
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(i, j int) bool { return (order[i]*37)%n < (order[j]*37)%n })
	byTime := make([]string, n)
	for i, v := range order {
		byTime[i] = fmt.Sprintf("/f%02d.txt", v)
	}
	check("mtime asc", collect("mtime", "asc"), byTime)
	check("mtime desc", collect("mtime", "desc"), rev(byTime))
}

func TestSearchSnapshotRejectsInvalidNames(t *testing.T) {
	root := t.TempDir()
	cacheFile := filepath.Join(t.TempDir(), "search.gob")
	mustWrite(t, filepath.Join(root, "ok.txt"), "x")

	f, err := os.Create(cacheFile)
	if err != nil {
		t.Fatal(err)
	}
	snap := searchSnapshot{
		Version: searchSnapshotVersion,
		Root:    root,
		Nodes: []searchSnapNode{
			{Name: "", Parent: -1, IsDir: true},
			{Name: "../evil", Parent: 0, IsDir: false},
		},
	}
	if err := gob.NewEncoder(f).Encode(&snap); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	srv := newSearchServer(root, PermR|PermL, nil)
	idx := startSearch(t, srv, cacheFile)
	waitSearchReady(t, idx)
	if st := idx.statusSnapshot(); st.Source != "scan" {
		t.Fatalf("snapshot with invalid node name should be ignored, got %+v", st)
	}
	if st := idx.statusSnapshot(); st.Indexed != 1 {
		t.Fatalf("rebuilt index count: %+v", st)
	}
	_, r := searchGet(t, srv, "/api/search?q=txt", "", "")
	if r.Total != 1 || len(r.Results) != 1 || r.Results[0].Path != "/ok.txt" {
		t.Fatalf("rebuilt index results: %+v", r)
	}
}

func TestSearchHTTPOpsUpdateIndex(t *testing.T) {
	root := t.TempDir()
	admin := []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM | PermS | PermD}}
	srv := newSearchServer(root, 0, admin)
	idx := startSearch(t, srv, filepath.Join(t.TempDir(), "search.gob"))
	waitSearchReady(t, idx)

	do := func(method, target, body string) {
		t.Helper()
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.SetBasicAuth("admin", "pass")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("%s %s -> %d %s", method, target, w.Code, w.Body.String())
		}
	}
	do("POST", "/folder?mkdir", "")
	waitSearch(t, srv, "/api/search?q=folder", "admin", "pass", func(r searchResp) bool {
		return r.Total == 1 && r.Results[0].Path == "/folder" && r.Results[0].Dir
	})
	// Root uploads are blocked by default, so upload into the new folder.
	do("PUT", "/folder/hello.txt", "hello")
	waitSearch(t, srv, "/api/search?q=hello", "admin", "pass", func(r searchResp) bool {
		return r.Total == 1 && r.Results[0].Path == "/folder/hello.txt"
	})
	// Editor save (PUT ?enc=) is allowed and updates size metadata.
	do("PUT", "/folder/hello.txt?enc=utf-8&overwrite", "hello world!")
	waitSearch(t, srv, "/api/search?q=hello", "admin", "pass", func(r searchResp) bool {
		return r.Total == 1 && r.Results[0].Size == int64(len("hello world!"))
	})
	do("POST", "/folder/hello.txt?rename", "/folder/world.txt")
	waitSearch(t, srv, "/api/search?q=hello", "admin", "pass", func(r searchResp) bool { return r.Total == 0 })
	waitSearch(t, srv, "/api/search?q=world", "admin", "pass", func(r searchResp) bool {
		return r.Total == 1 && r.Results[0].Path == "/folder/world.txt"
	})
	do("POST", "/folder/world.txt?delete", "")
	waitSearch(t, srv, "/api/search?q=world", "admin", "pass", func(r searchResp) bool { return r.Total == 0 })
	// Deleted file went to .Trash and must stay unsearchable.
	if _, r := searchGet(t, srv, "/api/search?q=world", "admin", "pass"); r.Total != 0 {
		t.Fatalf("trash file leaked into search: %+v", r)
	}
}

func TestSearchScanningState(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, "rootfile.txt"), "r")
	mustWrite(t, filepath.Join(root, "sub", "deep.txt"), "d")

	srv := newSearchServer(root, PermR|PermL, nil)
	idx := srv.search
	idx.cacheFile = filepath.Join(t.TempDir(), "search.gob")
	scanStarted := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	idx.testOnScanDir = func(rel string) {
		once.Do(func() {
			close(scanStarted)
			<-release
		})
	}
	idx.start()
	t.Cleanup(func() { idx.stop() })

	select {
	case <-scanStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("initial scan did not start")
	}
	// While the scan is paused after the root directory, partial results are
	// searchable and clearly marked as scanning (ready=false).
	w, r := searchGet(t, srv, "/api/search?q=rootfile", "", "")
	if w.Code != 200 || r.Total != 1 || r.Results[0].Path != "/rootfile.txt" || !r.Indexing || r.Ready || r.Phase != "scanning" {
		t.Fatalf("partial scan result: %d %+v %s", w.Code, r, w.Body.String())
	}
	_, r = searchGet(t, srv, "/api/search?q=deep", "", "")
	if r.Indexing != true || r.Ready != false || r.Total != 0 {
		t.Fatalf("unscanned subtree should not be complete: %+v", r)
	}
	req := httptest.NewRequest("GET", "/api/search/status", nil)
	sw := httptest.NewRecorder()
	srv.ServeHTTP(sw, req)
	var st map[string]any
	if err := json.Unmarshal(sw.Body.Bytes(), &st); err != nil || sw.Code != 200 {
		t.Fatalf("status response: %d %s", sw.Code, sw.Body.String())
	}
	if st["indexing"] != true || st["ready"] != false || st["phase"] != "scanning" || st["indexed"].(float64) < 2 {
		t.Fatalf("status fields: %v", st)
	}
	close(release)
	waitSearchReady(t, idx)
	_, r = searchGet(t, srv, "/api/search?q=deep", "", "")
	if r.Total != 1 || r.Results[0].Path != "/sub/deep.txt" || r.Indexing || !r.Ready || r.Phase != "ready" {
		t.Fatalf("after scan: %+v", r)
	}
}

func TestSearchWatcherUpdates(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("watcher is Windows-only; other platforms use periodic validation")
	}
	root := t.TempDir()
	srv := newSearchServer(root, PermR|PermL, nil)
	idx := startSearch(t, srv, filepath.Join(t.TempDir(), "search.gob"))
	waitSearchReady(t, idx)

	// New file.
	mustWrite(t, filepath.Join(root, "watched.txt"), "abc")
	waitSearch(t, srv, "/api/search?q=watched", "", "", func(r searchResp) bool {
		return r.Total == 1 && len(r.Results) > 0 && r.Results[0].Path == "/watched.txt"
	})
	// New directory with content, then rename the directory.
	mustWrite(t, filepath.Join(root, "dir1", "inner.txt"), "12345")
	waitSearch(t, srv, "/api/search?q=inner", "", "", func(r searchResp) bool {
		return r.Total == 1 && len(r.Results) > 0 && r.Results[0].Path == "/dir1/inner.txt"
	})
	if err := os.Rename(filepath.Join(root, "dir1"), filepath.Join(root, "dir2")); err != nil {
		t.Fatal(err)
	}
	waitSearch(t, srv, "/api/search?q=inner", "", "", func(r searchResp) bool {
		return r.Total == 1 && len(r.Results) > 0 && r.Results[0].Path == "/dir2/inner.txt"
	})
	_, r := searchGet(t, srv, "/api/search?q=dir1", "", "")
	// The old directory name must be gone.
	ok := true
	for _, x := range r.Results {
		if strings.Contains(x.Path, "dir1") {
			ok = false
		}
	}
	if !ok {
		t.Fatalf("old directory still indexed: %+v", r)
	}
	// File metadata update.
	mustWrite(t, filepath.Join(root, "watched.txt"), "0123456789")
	waitSearch(t, srv, "/api/search?q=watched", "", "", func(r searchResp) bool {
		return r.Total == 1 && len(r.Results) > 0 && r.Results[0].Size == 10
	})
	// Delete directory subtree.
	retryRemoveAll(t, filepath.Join(root, "dir2"))
	waitSearch(t, srv, "/api/search?q=inner", "", "", func(r searchResp) bool { return r.Total == 0 })
	// Delete file.
	if err := os.Remove(filepath.Join(root, "watched.txt")); err != nil {
		t.Fatal(err)
	}
	waitSearch(t, srv, "/api/search?q=watched", "", "", func(r searchResp) bool { return r.Total == 0 })
}

func TestSearchHiddenFilterTree(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, filepath.Join(root, ".dotdir", "inside.txt"), "x")
	mustWrite(t, filepath.Join(root, "vis", "open.txt"), "y")
	srv := newSearchServer(root, PermL, nil)
	idx := startSearch(t, srv, filepath.Join(t.TempDir(), "search.gob"))
	waitSearchReady(t, idx)
	_, r := searchGet(t, srv, "/api/search?q=txt", "", "")
	if got := sortStrings(resultPaths(r)); strings.Join(got, ",") != "/vis/open.txt" {
		t.Fatalf("hidden tree filter: %v", got)
	}
	admin := newSearchServer(root, PermL|PermS, nil)
	idx2 := startSearch(t, admin, filepath.Join(t.TempDir(), "search.gob"))
	waitSearchReady(t, idx2)
	_, r = searchGet(t, admin, "/api/search?q=txt", "", "")
	if got := sortStrings(resultPaths(r)); strings.Join(got, ",") != "/.dotdir/inside.txt,/vis/open.txt" {
		t.Fatalf("hidden tree with S: %v", got)
	}
}
