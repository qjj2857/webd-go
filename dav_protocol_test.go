package main

import (
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebDAVProtectedShares(t *testing.T) {
	root := t.TempDir()
	p := PermL | PermR | PermM | PermU
	for _, dir := range []string{"a", "b"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	h := newServer(&Config{Root: root, Users: []User{{Name: "u", Pass: "pw", Perms: p}}, Shares: map[string]Share{"a": {Root: "a"}, "b": {Root: "b"}}, Grants: []Grant{{Share: "a", Subject: "u", Perms: p}, {Share: "b", Subject: "u", Perms: PermR | PermL}}}).webDAVHandler()
	for _, op := range []struct{ method, src, dst string }{{"DELETE", "/a/", ""}, {"COPY", "/a/x", "/b/y"}, {"MOVE", "/a/x", "/b/y"}, {"MOVE", "/a/x", "/a/"}, {"COPY", "/a/x", "/a/x/y"}} {
		r := httptest.NewRequest(op.method, op.src, nil)
		r.SetBasicAuth("u", "pw")
		r.Header.Set("Destination", op.dst)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Errorf("%v: %d", op, w.Code)
		}
	}
}

type interruptedDAVBody struct{}

func (interruptedDAVBody) Read(p []byte) (int, error) {
	return copy(p, "partial"), errors.New("interrupted")
}
func TestWebDAVProtocol(t *testing.T) {
	root := t.TempDir()
	s := newServer(&Config{Root: root, AllowRootUpload: true, Users: []User{{Name: "writer", Pass: "pw", Perms: PermL | PermU | PermR}, {Name: "manager", Pass: "pw", Perms: PermL | PermR | PermU | PermM}}})
	h := s.webDAVHandler()
	call := func(user, method, path string, body io.Reader, headers ...string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, body)
		r.SetBasicAuth(user, "pw")
		for i := 0; i < len(headers); i += 2 {
			r.Header.Set(headers[i], headers[i+1])
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	expect := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("got %d want %d: %s", w.Code, status, w.Body.String())
		}
	}
	expect(call("writer", "MKCOL", "/docs", nil), 201)
	file := "/docs/中文%20%23.docx"
	expect(call("writer", "PUT", file, strings.NewReader("original")), 201)
	if w := call("writer", "PUT", file, interruptedDAVBody{}); w.Code < 400 {
		t.Fatal("interrupted PUT succeeded")
	}
	if w := call("writer", "GET", file, nil); w.Body.String() != "original" {
		t.Fatal(w.Body.String())
	}
	if w := call("writer", "PUT", "/docs", strings.NewReader("x")); w.Code < 400 {
		t.Fatal("replaced directory")
	}
	expect(call("writer", "POST", file, nil), 405)
	lock := call("writer", "LOCK", file, strings.NewReader(`<D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype></D:lockinfo>`))
	expect(lock, 200)
	token := lock.Header().Get("Lock-Token")
	if token == "" {
		t.Fatal("no token")
	}
	expect(call("manager", "PUT", file, strings.NewReader("bad")), 423)
	expect(call("writer", "LOCK", file, nil, "If", "("+token+")"), 200)
	expect(call("writer", "UNLOCK", file, nil, "Lock-Token", token), 204)
	expect(call("manager", "COPY", file, nil, "Destination", "/docs/copy"), 201)
	expect(call("manager", "MOVE", "/docs/copy", nil, "Destination", "/docs/moved"), 201)
	if b, e := os.ReadFile(filepath.Join(root, "docs", "moved")); e != nil || string(b) != "original" {
		t.Fatal(string(b), e)
	}
	for _, depth := range []string{"", "infinity"} {
		w := call("writer", "PROPFIND", "/", nil, "Depth", depth)
		expect(w, 207)
		if strings.Contains(w.Body.String(), "moved") {
			t.Fatal("depth exceeded")
		}
	}
}
