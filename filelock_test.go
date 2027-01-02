package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFileLockTablePathsAndModes(t *testing.T) {
	var tab fileLockTable
	root := t.TempDir()
	a := filepath.Join(root, "dir", "a.txt")
	b := filepath.Join(root, "dir", "b.txt")
	other := filepath.Join(root, "else.txt")
	r1 := tab.lock(a, false)
	r2 := tab.lock(a, false)
	got := make(chan func(), 1)
	go func() { got <- tab.lock(a, true) }()
	select {
	case <-got:
		t.Fatal("writer entered while readers held")
	case <-time.After(20 * time.Millisecond):
	}
	r1()
	select {
	case <-got:
		t.Fatal("writer entered while another reader held")
	case <-time.After(20 * time.Millisecond):
	}
	r2()
	var w func()
	select {
	case w = <-got:
	case <-time.After(time.Second):
		t.Fatal("writer did not wake")
	}
	readDone := make(chan func(), 1)
	go func() { readDone <- tab.lock(a, false) }()
	select {
	case <-readDone:
		t.Fatal("reader entered while writer held")
	case <-time.After(20 * time.Millisecond):
	}
	w()
	var r func()
	select {
	case r = <-readDone:
	case <-time.After(time.Second):
		t.Fatal("reader did not wake")
	}
	r()
	parent := tab.lock(filepath.Join(root, "dir"), true)
	childDone := make(chan func(), 1)
	go func() { childDone <- tab.lock(b, false) }()
	select {
	case <-childDone:
		t.Fatal("child entered under parent writer")
	case <-time.After(20 * time.Millisecond):
	}
	otherUnlock := tab.lock(other, true)
	otherUnlock()
	parent()
	select {
	case u := <-childDone:
		u()
	case <-time.After(time.Second):
		t.Fatal("child did not wake")
	}
}
func TestFileLockTableUnrelatedPathsConcurrent(t *testing.T) {
	var tab fileLockTable
	root := t.TempDir()
	a := tab.lock(filepath.Join(root, "a"), true)
	done := make(chan func(), 1)
	go func() { done <- tab.lock(filepath.Join(root, "b"), true) }()
	select {
	case b := <-done:
		b()
	case <-time.After(time.Second):
		a()
		t.Fatal("unrelated locks blocked")
	}
	a()
}
func TestTextEditorETagRoundTrip(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root, AllowRootUpload: true, Guest: PermR | PermL | PermU})
	p := filepath.Join(root, "f.txt")
	_ = os.WriteFile(p, []byte("one"), 0600)
	r := httptest.NewRequest("GET", "/f.txt?text", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	tag := w.Header().Get("ETag")
	if w.Code != 200 || tag == "" {
		t.Fatalf("text GET %d tag=%q", w.Code, tag)
	}
	save := func(etag, body string) *httptest.ResponseRecorder {
		q := httptest.NewRequest("PUT", "/f.txt?enc=utf-8&overwrite", strings.NewReader(body))
		q.Header.Set("If-Match", etag)
		out := httptest.NewRecorder()
		s.ServeHTTP(out, q)
		return out
	}
	w = save(tag, "two-long")
	next := w.Header().Get("ETag")
	if w.Code != 200 || next == "" {
		t.Fatalf("save %d tag=%q %s", w.Code, next, w.Body)
	}
	w = save(next, "three-long")
	if w.Code != 200 {
		t.Fatalf("second save %d %s", w.Code, w.Body)
	}
	w = save(tag, "stale")
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale %d", w.Code)
	}
}
func TestWebUploadRejectsStaleETag(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root, AllowRootUpload: true, Guest: PermR | PermL | PermU})
	p := filepath.Join(root, "f.txt")
	if e := os.WriteFile(p, []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	r := httptest.NewRequest("GET", "/f.txt", nil)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	tag := w.Header().Get("ETag")
	if w.Code != 200 || tag == "" {
		t.Fatalf("GET %d %q", w.Code, tag)
	}
	if e := os.WriteFile(p, []byte("external-change"), 0600); e != nil {
		t.Fatal(e)
	}
	r = httptest.NewRequest("PUT", "/f.txt?overwrite", strings.NewReader("stale-save"))
	r.Header.Set("If-Match", tag)
	w = httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("PUT status %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(p); string(b) != "external-change" {
		t.Fatalf("lost concurrent content %q", b)
	}
}
func TestWritePreconditions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if e := os.WriteFile(p, []byte("one"), 0600); e != nil {
		t.Fatal(e)
	}
	st, _ := os.Stat(p)
	tag := fileETag(st)
	if ok, e := preconditionsOK(http.Header{"If-Match": []string{tag}}, p); e != nil || !ok {
		t.Fatalf("matching ETag: %v %v", ok, e)
	}
	if e := os.WriteFile(p, []byte("two-long"), 0600); e != nil {
		t.Fatal(e)
	}
	if ok, e := preconditionsOK(http.Header{"If-Match": []string{tag}}, p); e != nil || ok {
		t.Fatalf("stale ETag accepted: %v %v", ok, e)
	}
	if ok, e := preconditionsOK(http.Header{"If-None-Match": []string{"*"}}, p); e != nil || ok {
		t.Fatalf("If-None-Match wildcard accepted: %v %v", ok, e)
	}
}

type duringUpload struct {
	Reader     *strings.Reader
	beforeRead func()
}

func (r duringUpload) Read(b []byte) (int, error) { r.beforeRead(); return r.Reader.Read(b) }
func TestCreateDuringUpload(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root, AllowRootUpload: true, Users: []User{{Name: "u", Pass: "pw", Perms: PermU | PermL | PermR}}})
	p := filepath.Join(root, "f.txt")
	req := httptest.NewRequest("PUT", "/f.txt", duringUpload{strings.NewReader("mine"), func() {
		if err := os.WriteFile(p, []byte("other"), 0600); err != nil {
			t.Fatal(err)
		}
	}})
	req.SetBasicAuth("u", "pw")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if b, err := os.ReadFile(p); err != nil || string(b) != "other" || w.Code != 409 {
		t.Fatalf("%d: %q %v", w.Code, b, err)
	}
}
func TestQueuedReadersAndWriter(t *testing.T) {
	var table fileLockTable
	for _, write := range []bool{false, false, false, true, false} {
		table.waiting = append(table.waiting, &fileLockRequest{key: "dir", write: write, ready: make(chan struct{})})
	}
	for _, n := range []int{3, 1, 1} {
		table.grant()
		if len(table.active) != n {
			t.Fatalf("granted %d, want %d", len(table.active), n)
		}
		table.active = nil
	}
	if len(table.waiting) != 0 {
		t.Fatal("stranded waiter")
	}
}
func TestWebDAVRejectsStaleETag(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root, AllowRootUpload: true, Users: []User{{Name: "u", Pass: "pw", Perms: PermR | PermL | PermU}}})
	p := filepath.Join(root, "f.txt")
	_ = os.WriteFile(p, []byte("old"), 0600)
	h := s.webDAVHandler()
	r := httptest.NewRequest("GET", "/f.txt", nil)
	r.SetBasicAuth("u", "pw")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	tag := w.Header().Get("ETag")
	if tag == "" {
		t.Fatal("GET omitted ETag")
	}
	for _, tc := range []struct {
		header, value string
		ok            bool
	}{{"If-Match", "W/" + tag, false}, {"If-None-Match", "W/" + tag, false}, {"If-Match", tag, true}} {
		req := httptest.NewRequest("PUT", "/f.txt", strings.NewReader("new data"))
		req.SetBasicAuth("u", "pw")
		req.Header.Set(tc.header, tc.value)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if tc.ok && rec.Code/100 != 2 || !tc.ok && rec.Code != 412 {
			t.Fatalf("%s %s: %d %s", tc.header, tc.value, rec.Code, rec.Body)
		}
	}
	_ = os.WriteFile(p, []byte("external-change"), 0600)
	r = httptest.NewRequest("PUT", "/f.txt", strings.NewReader("stale-write"))
	r.SetBasicAuth("u", "pw")
	r.Header.Set("If-Match", tag)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("DAV PUT %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(p); string(b) != "external-change" {
		t.Fatalf("lost external data: %q", b)
	}
}
func TestWebDAVPutWaitsForSharedFileLock(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root, AllowRootUpload: true, Users: []User{{Name: "u", Pass: "pw", Perms: PermR | PermL | PermU}}})
	file := filepath.Join(root, "file.txt")
	if e := os.WriteFile(file, []byte("old"), 0600); e != nil {
		t.Fatal(e)
	}
	unlock := s.lockFile(file, false)
	done := make(chan int, 1)
	go func() {
		r := httptest.NewRequest("PUT", "/file.txt", strings.NewReader("new"))
		r.SetBasicAuth("u", "pw")
		w := httptest.NewRecorder()
		s.webDAVHandler().ServeHTTP(w, r)
		done <- w.Code
	}()
	select {
	case code := <-done:
		t.Fatalf("PUT bypassed read lock: %d", code)
	case <-time.After(30 * time.Millisecond):
	}
	if b, _ := os.ReadFile(file); string(b) != "old" {
		t.Fatal("file changed while reader held lock")
	}
	unlock()
	select {
	case code := <-done:
		if code < 200 || code >= 300 {
			t.Fatalf("PUT failed: %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("PUT remained blocked")
	}
	if b, _ := os.ReadFile(file); string(b) != "new" {
		t.Fatal("PUT not committed")
	}
}
