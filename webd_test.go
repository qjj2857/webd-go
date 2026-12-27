package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// makeDirLink creates a directory symlink (or Windows junction, which needs no
// special privilege) so link-based bypasses can be tested on Windows too.
func makeDirLink(link, target string) error {
	err := os.Symlink(target, link)
	if err == nil || runtime.GOOS != "windows" {
		return err
	}
	if _, jerr := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); jerr != nil {
		return err
	}
	return nil
}

func TestParsers(t *testing.T) {
	if parseSize("200K") != 200*1024 || parseSize("2M") != 2*1024*1024 || parseSize("0") != 0 {
		t.Fatal("parseSize")
	}
	if parseSize("200KB") != 200*1024 || parseSize("2MB") != 2<<20 || parseSize("1.5G") != int64(1.5*float64(1<<30)) || parseSize("0B") != 0 {
		t.Fatal("parseSize with B suffix")
	}
	if parsePerm("rlumSD").String() != "rlumSD" || parsePerm("0") != 0 {
		t.Fatal("parsePerm")
	}
	if got := splitLine(`Webd.Root "D:\my share" # comment`); len(got) != 2 || got[1] != `D:\my share` {
		t.Fatalf("splitLine: %#v", got)
	}
	if normalizeListen("9212") != ":9212" || normalizeListen("[::]:9212,Dual") != "[::]:9212" {
		t.Fatal("normalizeListen")
	}
	if isTrash(".trash") != (runtime.GOOS == "windows") {
		t.Fatalf("isTrash(.trash) on %s", runtime.GOOS)
	}
	if !isTrash(".Trash/sub") {
		t.Fatal("isTrash(.Trash/sub)")
	}
	for _, bad := range []string{"a\x01b", "a\tb", "a:b", "a<b", "CON", "name.", "name "} {
		if validWinName(bad) {
			t.Fatalf("validWinName(%q) should be false", bad)
		}
	}
	for _, good := range []string{"a.txt", "中文名", "a b.txt", ""} {
		if !validWinName(good) {
			t.Fatalf("validWinName(%q) should be true", good)
		}
	}
}

func TestHTTPFlow(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "NUC", "old"), 0755)
	os.WriteFile(filepath.Join(root, "NUC", "old", "a.txt"), []byte("hello"), 0644)
	os.WriteFile(filepath.Join(root, ".hidden"), []byte("x"), 0644)
	cfg := &Config{Root: root, Guest: PermR | PermL, Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM | PermS | PermD}}}
	srv := newServer(cfg)

	do := func(method, target, user, pass, body string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}

	// guest permissions follow Webd.Guest even when users are configured:
	// rl can list and download, but has no upload/delete rights.
	w := do("GET", "/api/list?path=/NUC/old/", "", "", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"perms":"rl"`) || !strings.Contains(w.Body.String(), "a.txt") {
		t.Fatalf("guest list should follow Webd.Guest (rl): %d %s", w.Code, w.Body)
	}
	w = do("GET", "/NUC/old/a.txt", "", "", "", nil)
	if w.Code != 200 || w.Body.String() != "hello" {
		t.Fatalf("guest download: %d %q", w.Code, w.Body)
	}
	// admin list: hidden files filtered, perms exposed
	w = do("GET", "/api/list?path=/NUC/old/", "admin", "pass", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"perms":"rlumSD"`) || !strings.Contains(w.Body.String(), "a.txt") {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	// fresh listing after external file creation (issue8)
	os.WriteFile(filepath.Join(root, "NUC", "old", "new.txt"), []byte("n"), 0644)
	w = do("GET", "/api/list?path=/NUC/old/", "admin", "pass", "", nil)
	if !strings.Contains(w.Body.String(), "new.txt") {
		t.Fatal("fresh list missing external file")
	}
	// download + range
	w = do("GET", "/NUC/old/a.txt", "", "", "", nil)
	if w.Code != 200 || w.Body.String() != "hello" {
		t.Fatalf("download: %d %q", w.Code, w.Body)
	}
	w = do("GET", "/NUC/old/a.txt", "", "", "", map[string]string{"Range": "bytes=1-3"})
	if w.Code != 206 || w.Body.String() != "ell" {
		t.Fatalf("range: %d %q", w.Code, w.Body)
	}
	if w = do("GET", "/.hidden", "", "", "", nil); w.Code != 404 {
		t.Fatalf("hidden should be 404, got %d", w.Code)
	}
	// upload: guest denied, admin allowed
	if w = do("PUT", "/NUC/old/up.txt", "", "", "v1", nil); w.Code != 403 {
		t.Fatalf("guest upload: %d", w.Code)
	}
	if w = do("PUT", "/NUC/old/up.txt", "admin", "pass", "v1", nil); w.Code != 200 {
		t.Fatalf("admin upload: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "NUC", "old", "up.txt")); string(b) != "v1" {
		t.Fatalf("upload content: %q", b)
	}
	// old upload protocol (POST + RaOff + ?N)
	if w = do("POST", "/NUC/old/legacy.txt?N123", "admin", "pass", "legacy", map[string]string{"RaOff": "bytes=0/6"}); w.Code != 200 {
		t.Fatalf("legacy upload: %d", w.Code)
	}
	// mkdir, rename, delete keeps directory hierarchy in .Trash
	if w = do("POST", "/NUC/old/sub?mkdir", "admin", "pass", "", nil); w.Code != 200 {
		t.Fatalf("mkdir: %d", w.Code)
	}
	if w = do("POST", "/NUC/old/up.txt?rename", "admin", "pass", "/NUC/old/sub/moved.txt", nil); w.Code != 200 {
		t.Fatalf("rename: %d %s", w.Code, w.Body)
	}
	w = do("POST", "/NUC/old/sub/moved.txt?delete", "admin", "pass", "", nil)
	if w.Code != 200 {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	var delRes map[string]string
	json.Unmarshal(w.Body.Bytes(), &delRes)
	if !strings.HasPrefix(delRes["trashed"], "/.Trash/NUC/old/sub/.") || !strings.HasSuffix(delRes["trashed"], ".moved.txt") {
		t.Fatalf("trash path: %q", delRes["trashed"])
	}
	trashFull := filepath.Join(root, filepath.FromSlash(delRes["trashed"]))
	if b, _ := os.ReadFile(trashFull); string(b) != "v1" {
		t.Fatalf("trash content: %q", b)
	}
	// text preview (GET ?text)
	w = do("GET", "/NUC/old/a.txt?text", "", "", "", nil)
	if w.Code != 200 || w.Body.String() != "hello" {
		t.Fatalf("text: %d %q", w.Code, w.Body)
	}
	// login + cookie session
	req := httptest.NewRequest("POST", "/api/login", strings.NewReader("user=admin&pass=pass"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	lw := httptest.NewRecorder()
	srv.ServeHTTP(lw, req)
	if lw.Code != 200 {
		t.Fatalf("login: %d %s", lw.Code, lw.Body)
	}
	cookie := lw.Result().Cookies()[0]
	if !cookie.HttpOnly {
		t.Fatal("session cookie must be HttpOnly")
	}
	req = httptest.NewRequest("GET", "/api/list?path=/", nil)
	req.AddCookie(cookie)
	lw = httptest.NewRecorder()
	srv.ServeHTTP(lw, req)
	if !strings.Contains(lw.Body.String(), `"logged":true`) || !strings.Contains(lw.Body.String(), ".hidden") {
		t.Fatalf("cookie auth list: %s", lw.Body)
	}
	// .Trash is never exposed and cannot be touched even by admin with S permission
	if w = do("GET", "/api/list?path=/", "admin", "pass", "", nil); w.Code != 200 || strings.Contains(w.Body.String(), ".Trash") {
		t.Fatalf("root list must hide .Trash: %d %s", w.Code, w.Body)
	}
	if w = do("GET", "/api/list?path=/.Trash", "admin", "pass", "", nil); w.Code == 200 {
		t.Fatalf("listing .Trash should fail: %d", w.Code)
	}
	if w = do("POST", "/.Trash?delete", "admin", "pass", "", nil); w.Code == 200 {
		t.Fatalf("deleting .Trash should fail: %d", w.Code)
	}
	if w = do("POST", "/.trash?delete", "admin", "pass", "", nil); w.Code == 200 {
		t.Fatalf("deleting .trash should fail: %d", w.Code)
	}
	if w = do("PUT", "/.Trash/x.txt", "admin", "pass", "x", nil); w.Code == 200 {
		t.Fatalf("upload into .Trash should fail: %d", w.Code)
	}
	if w = do("POST", "/NUC/old?rename", "admin", "pass", "/.Trash/x", nil); w.Code == 200 {
		t.Fatalf("rename into .Trash should fail: %d", w.Code)
	}
	if w = do("POST", "/.Trash/userdir?mkdir", "admin", "pass", "", nil); w.Code == 200 {
		t.Fatalf("mkdir in .Trash should fail: %d", w.Code)
	}
	// QR png
	w = do("GET", "/api/qr.png?url=http%3A%2F%2Fexample.com", "", "", "", nil)
	if w.Code != 200 || !bytes.HasPrefix(w.Body.Bytes(), []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("qr: %d", w.Code)
	}
	// client-side QR library
	w = do("GET", "/qrcode.js", "", "", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "qrcode") {
		t.Fatalf("qrcode.js: %d", w.Code)
	}
	// SPA page
	w = do("GET", "/", "", "", "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "webd") {
		t.Fatalf("index: %d", w.Code)
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("page should deny framing")
	}
	// bad range / nonexistent
	if w = do("GET", "/nope", "", "", "", nil); w.Code != 404 {
		t.Fatalf("missing: %d", w.Code)
	}
}

func TestPathSafety(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	os.WriteFile(filepath.Join(root, "ok.txt"), []byte("ok"), 0644)
	os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0644)
	cfg := &Config{Root: root, Guest: PermR | PermL, Users: []User{
		{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM | PermS},
		{Name: "mod", Pass: "pass", Perms: PermR | PermL | PermU | PermM},
	}}
	srv := newServer(cfg)

	for _, p := range []string{"/../secret.txt", "/NUC/../../secret.txt", `\..\secret.txt`, ".."} {
		if _, _, code := srv.resolve(p, PermR|PermS); code == 0 {
			t.Fatalf("resolve(%q) should be rejected", p)
		}
	}
	// rename destination escaping the root must be rejected
	req := httptest.NewRequest("POST", "/ok.txt?rename", strings.NewReader("/../evil.txt"))
	req.SetBasicAuth("admin", "pass")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatalf("rename escape: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(outside, "evil.txt")); err == nil {
		t.Fatal("escape file created")
	}
	// upload with traversal is rejected
	req = httptest.NewRequest("PUT", "/ok.txt", strings.NewReader("x"))
	req.URL.Path = "/../evil.txt"
	req.SetBasicAuth("admin", "pass")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatalf("upload escape: %d %s", w.Code, w.Body)
	}
	// symlink/junction inside root pointing outside must not be readable
	if err := makeDirLink(filepath.Join(root, "link"), outside); err != nil {
		t.Logf("symlink escape check skipped (no symlink/junction support): %v", err)
	} else {
		req = httptest.NewRequest("GET", "/link/secret.txt", nil)
		w = httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code == 200 {
			t.Fatalf("symlink escape allowed: %s", w.Body)
		}
	}
	// links inside root pointing at .Trash or hidden files must stay private
	os.MkdirAll(filepath.Join(root, ".Trash", "sub"), 0755)
	os.WriteFile(filepath.Join(root, ".Trash", "sub", "t.txt"), []byte("trash"), 0644)
	os.MkdirAll(filepath.Join(root, ".hiddendir"), 0755)
	os.WriteFile(filepath.Join(root, ".hiddendir", "h.txt"), []byte("hidden"), 0644)
	for _, tc := range []struct{ link, target, url string }{
		{"t", ".Trash", "/t/sub/t.txt"},
		{"pub", ".hiddendir", "/pub/h.txt"},
	} {
		if err := makeDirLink(filepath.Join(root, tc.link), filepath.Join(root, tc.target)); err != nil {
			t.Logf("link %s skipped (no symlink/junction support): %v", tc.link, err)
			continue
		}
		req = httptest.NewRequest("GET", tc.url, nil)
		req.SetBasicAuth("mod", "pass") // m user without S
		w = httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if w.Code == 200 {
			t.Fatalf("link %s to %s allowed: %s", tc.link, tc.target, w.Body)
		}
		// zip must not pull private content through the link either
		zreq := httptest.NewRequest("POST", "/api/zip", strings.NewReader(`{"paths":["/`+tc.link+`"]}`))
		zreq.SetBasicAuth("mod", "pass")
		zw := httptest.NewRecorder()
		srv.ServeHTTP(zw, zreq)
		if zw.Code == 200 {
			t.Fatalf("zip through link %s allowed", tc.link)
		}
	}
}

func TestEncoding(t *testing.T) {
	root := t.TempDir()
	// GBK bytes for "你好\n"
	gbkHello := []byte{0xC4, 0xE3, 0xBA, 0xC3, 0x0A}
	os.WriteFile(filepath.Join(root, "g.txt"), gbkHello, 0644)
	cfg := &Config{Root: root, Guest: PermR, Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermU}}}
	srv := newServer(cfg)
	do := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if method == "PUT" {
			req.SetBasicAuth("admin", "pass")
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	// auto detect GBK
	w := do("GET", "/g.txt?text", "")
	if w.Code != 200 || w.Header().Get("X-Encoding") != "gbk" || w.Body.String() != "你好\n" {
		t.Fatalf("gbk decode: %d enc=%q body=%q", w.Code, w.Header().Get("X-Encoding"), w.Body.String())
	}
	// explicit wrong encoding fails cleanly (UTF-8 bytes are not valid GBK? they are ASCII-compatible; test invalid UTF-8 as utf-8)
	os.WriteFile(filepath.Join(root, "bad.txt"), []byte{0xC4, 0xE3}, 0644)
	if w = do("GET", "/bad.txt?text&enc=utf-8", ""); w.Code != 400 {
		t.Fatalf("invalid utf-8 should fail: %d", w.Code)
	}
	// save as GBK
	w = do("PUT", "/g.txt?enc=gbk&overwrite", "测试\n")
	if w.Code != 200 {
		t.Fatalf("save gbk: %d %s", w.Code, w.Body)
	}
	b, _ := os.ReadFile(filepath.Join(root, "g.txt"))
	if !bytes.Equal(b, []byte{0xB2, 0xE2, 0xCA, 0xD4, 0x0A}) {
		t.Fatalf("gbk bytes: % x", b)
	}
	// save as UTF-16 LE with BOM, auto-detected on read
	if err := os.WriteFile(filepath.Join(root, "u16.txt"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	w = do("PUT", "/u16.txt?enc=utf-16le&overwrite", "hi")
	if w.Code != 200 {
		t.Fatalf("save utf16: %d %s", w.Code, w.Body)
	}
	b, _ = os.ReadFile(filepath.Join(root, "u16.txt"))
	if !bytes.Equal(b, []byte{0xFF, 0xFE, 'h', 0, 'i', 0}) {
		t.Fatalf("utf16 bytes: % x", b)
	}
	w = do("GET", "/u16.txt?text", "")
	if w.Header().Get("X-Encoding") != "utf-16le" || w.Body.String() != "hi" {
		t.Fatalf("utf16 read: enc=%q body=%q", w.Header().Get("X-Encoding"), w.Body.String())
	}
	// unsupported encoding
	if w = do("PUT", "/g.txt?enc=nope", "x"); w.Code != 400 {
		t.Fatalf("bad enc: %d", w.Code)
	}
}

func TestZipDownload(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "dir", "sub"), 0755)
	os.WriteFile(filepath.Join(root, "dir", "a.txt"), []byte("A"), 0644)
	os.WriteFile(filepath.Join(root, "dir", "sub", "b.txt"), []byte("B"), 0644)
	os.WriteFile(filepath.Join(root, "dir", ".hidden.txt"), []byte("H"), 0644)
	os.WriteFile(filepath.Join(root, "top.txt"), []byte("T"), 0644)
	os.WriteFile(filepath.Join(root, ".secret"), []byte("S"), 0644)
	cfg := &Config{Root: root, Guest: PermR, Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermS}}}
	srv := newServer(cfg)
	zipReq := func(body string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/zip", strings.NewReader(body))
		if auth {
			req.SetBasicAuth("admin", "pass")
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	w := zipReq(`{"paths":["/dir","/top.txt"],"dir":"/docs"}`, true)
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("zip: %d %s", w.Code, w.Body.String())
	}
	if cd := w.Header().Get("Content-Disposition"); !strings.Contains(cd, "docs.zip") {
		t.Fatalf("zip name should be current dir: %q", cd)
	}
	// form-encoded request (browser streaming download) works too
	freq := httptest.NewRequest("POST", "/api/zip", strings.NewReader("dir=%2F%E7%9B%AE%E5%BD%95&paths=%2Fdir&paths=%2Ftop.txt"))
	freq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	freq.SetBasicAuth("admin", "pass")
	fw := httptest.NewRecorder()
	srv.ServeHTTP(fw, freq)
	if fw.Code != 200 || !strings.Contains(fw.Header().Get("Content-Disposition"), "%E7%9B%AE%E5%BD%95.zip") {
		t.Fatalf("form zip: %d %q", fw.Code, fw.Header().Get("Content-Disposition"))
	}
	zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]string{}
	for _, f := range zr.File {
		if !strings.HasSuffix(f.Name, "/") && f.Method != zip.Store {
			t.Fatalf("zip should store files uncompressed: %s method=%d", f.Name, f.Method)
		}
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		rc.Close()
		names[f.Name] = string(b)
	}
	for _, want := range []string{"dir/", "dir/a.txt", "dir/sub/", "dir/sub/b.txt", "dir/.hidden.txt", "top.txt"} {
		if _, ok := names[want]; !ok {
			t.Fatalf("zip missing %q: %v", want, names)
		}
	}
	if names["dir/sub/b.txt"] != "B" || names["top.txt"] != "T" {
		t.Fatalf("zip content: %v", names)
	}
	// guest cannot read hidden entries, and .Trash / traversal are rejected
	w = zipReq(`{"paths":["/.secret"]}`, false)
	if w.Code != 404 {
		t.Fatalf("guest hidden zip: %d", w.Code)
	}
	if w = zipReq(`{"paths":["/../secret"]}`, true); w.Code != 400 {
		t.Fatalf("traversal zip: %d", w.Code)
	}
	if w = zipReq(`{"paths":["/.Trash"]}`, true); w.Code != 400 {
		t.Fatalf("trash zip: %d", w.Code)
	}
	// zipping a linked/junction directory must include its content, not an empty entry
	os.MkdirAll(filepath.Join(root, "realdir"), 0755)
	os.WriteFile(filepath.Join(root, "realdir", "inside.txt"), []byte("IN"), 0644)
	if err := makeDirLink(filepath.Join(root, "linkdir"), filepath.Join(root, "realdir")); err != nil {
		t.Logf("zip link dir check skipped (no symlink/junction support): %v", err)
	} else {
		w := zipReq(`{"paths":["/linkdir"]}`, true)
		if w.Code != 200 {
			t.Fatalf("zip link dir: %d %s", w.Code, w.Body)
		}
		lzr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		found := ""
		for _, f := range lzr.File {
			if f.Name == "linkdir/inside.txt" {
				rc, _ := f.Open()
				b, _ := io.ReadAll(rc)
				rc.Close()
				found = string(b)
			}
		}
		if found != "IN" {
			t.Fatalf("zip link dir content: %q", found)
		}
	}
	// nested links inside a zipped folder must be followed (and cycles skipped)
	os.MkdirAll(filepath.Join(root, "nested", "real"), 0755)
	os.WriteFile(filepath.Join(root, "nested", "after.txt"), []byte("AFTER"), 0644)
	os.WriteFile(filepath.Join(root, "nested", "real", "x.txt"), []byte("X"), 0644)
	if err := makeDirLink(filepath.Join(root, "nested", "lk"), filepath.Join(root, "nested", "real")); err != nil {
		t.Logf("nested zip link check skipped (no symlink/junction support): %v", err)
	} else {
		_ = makeDirLink(filepath.Join(root, "nested", "loop"), filepath.Join(root, "nested"))
		nw := zipReq(`{"paths":["/nested"]}`, true)
		if nw.Code != 200 {
			t.Fatalf("zip nested link: %d %s", nw.Code, nw.Body)
		}
		nzr, err := zip.NewReader(bytes.NewReader(nw.Body.Bytes()), int64(nw.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, f := range nzr.File {
			if strings.HasSuffix(f.Name, "/") {
				continue
			}
			rc, _ := f.Open()
			b, _ := io.ReadAll(rc)
			rc.Close()
			got[f.Name] = string(b)
		}
		for _, want := range []string{"nested/after.txt", "nested/real/x.txt", "nested/lk/x.txt"} {
			if _, ok := got[want]; !ok {
				t.Fatalf("zip missing %q: %v", want, got)
			}
		}
		if got["nested/after.txt"] != "AFTER" || got["nested/lk/x.txt"] != "X" {
			t.Fatalf("zip nested link content: %v", got)
		}
	}
}

func TestDecodeTextAutoDetect(t *testing.T) {
	gbk, _, lossy, ok := encodeText("中文测试", "gbk")
	if !ok || lossy {
		t.Fatal("gbk encode")
	}
	if s, enc, ok := decodeText(gbk, ""); !ok || enc != "gbk" || s != "中文测试" {
		t.Fatalf("gbk auto: %q %q %v", s, enc, ok)
	}
	gb18030, _, lossy, ok := encodeText("中𠀀文", "gb18030")
	if !ok || lossy {
		t.Fatal("gb18030 encode")
	}
	if s, enc, ok := decodeText(gb18030, ""); !ok || enc != "gb18030" || s != "中𠀀文" {
		t.Fatalf("gb18030 auto: %q %q %v", s, enc, ok)
	}
	big5, _, lossy, ok := encodeText("中文", "big5")
	if !ok || lossy {
		t.Fatal("big5 encode")
	}
	if s, enc, ok := decodeText(big5, "big5"); !ok || enc != "big5" || s != "中文" {
		t.Fatalf("big5 explicit: %q %q %v", s, enc, ok)
	}
}

func TestLoginBanPersists(t *testing.T) {
	root := t.TempDir()
	confPath := filepath.Join(t.TempDir(), "webd.conf")
	os.WriteFile(confPath, []byte("# keep me\nWebd.Root \""+root+"\"\nWebd.User rl admin pass\n"), 0644)
	cfg := &Config{Root: root, Path: confPath, Guest: PermR, Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL}}}
	srv := newServer(cfg)

	login := func(s *Server, pass string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/login", strings.NewReader("user=admin&pass="+pass))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		return w
	}
	for i := 0; i < 2; i++ {
		if w := login(srv, "bad"); w.Code != 401 {
			t.Fatalf("fail #%d: %d %s", i+1, w.Code, w.Body)
		}
	}
	w := login(srv, "bad")
	if w.Code != 403 || !strings.Contains(w.Body.String(), "banned") {
		t.Fatalf("3rd fail should ban: %d %s", w.Code, w.Body)
	}
	b, _ := os.ReadFile(confPath)
	if !strings.Contains(string(b), "Webd.Ban 192.0.2.1 ") || !strings.Contains(string(b), "# keep me") {
		t.Fatalf("ban not written to config:\n%s", b)
	}
	// even correct credentials and downloads are blocked while banned
	if w := login(srv, "pass"); w.Code != 403 {
		t.Fatalf("banned login: %d", w.Code)
	}
	// simulated restart: reload config and verify ban is still active
	cfg2 := &Config{Guest: PermR, Bans: map[string]int64{}}
	if err := loadConfigFile(cfg2, confPath); err != nil {
		t.Fatal(err)
	}
	cfg2.Root, cfg2.Path = root, confPath
	srv2 := newServer(cfg2)
	if !srv2.isBanned("192.0.2.1") {
		t.Fatal("ban not restored after restart")
	}
	// after ban expiry it is removed from the config file
	srv2.mu.Lock()
	srv2.bans["192.0.2.1"] = time.Now().Add(-time.Second)
	srv2.saveBansLocked()
	srv2.mu.Unlock()
	if srv2.isBanned("192.0.2.1") {
		t.Fatal("expired ban still active")
	}
	b, _ = os.ReadFile(confPath)
	if strings.Contains(string(b), "Webd.Ban") {
		t.Fatalf("expired ban left in config:\n%s", b)
	}
}

func TestCleanTempUploads(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "sub"), 0755)
	os.MkdirAll(filepath.Join(root, ".Trash"), 0755)
	os.WriteFile(filepath.Join(root, ".webd-upload-111"), []byte("x"), 0644)
	os.WriteFile(filepath.Join(root, "sub", ".webd-upload-222"), []byte("x"), 0644)
	os.WriteFile(filepath.Join(root, "sub", "keep.txt"), []byte("keep"), 0644)
	os.WriteFile(filepath.Join(root, ".Trash", ".webd-upload-333"), []byte("keep"), 0644)
	n := cleanTempUploads(root)
	if n != 2 {
		t.Fatalf("cleaned %d, want 2", n)
	}
	for _, gone := range []string{".webd-upload-111", "sub/.webd-upload-222"} {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Fatalf("%s not removed", gone)
		}
	}
	for _, keep := range []string{"sub/keep.txt", ".Trash/.webd-upload-333"} {
		if _, err := os.Stat(filepath.Join(root, keep)); err != nil {
			t.Fatalf("%s should be kept: %v", keep, err)
		}
	}
	// cutoff protects temp files modified at/after the cutoff (current run)
	recent := filepath.Join(root, "sub", ".webd-upload-recent")
	os.WriteFile(recent, []byte("x"), 0644)
	if n := cleanTempUploadsBefore(root, time.Now().Add(-time.Minute)); n != 0 {
		t.Fatalf("cutoff cleanup removed %d recent file(s)", n)
	}
	if _, err := os.Stat(recent); err != nil {
		t.Fatalf("recent temp file removed: %v", err)
	}
	if n := cleanTempUploadsBefore(root, time.Now().Add(time.Minute)); n != 1 {
		t.Fatalf("stale cleanup removed %d, want 1", n)
	}
}

func TestDownloadStats(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "a.txt"), []byte("hello world"), 0644)
	cfg := &Config{Root: root, Guest: PermR, Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL}}}
	srv := newServer(cfg)

	// live connection: ip/user/file/speed + history
	id := srv.stats.begin("192.168.1.9", "", "a.txt", 11)
	srv.stats.add(id, 6)
	srv.stats.sample()
	snap := srv.stats.snapshot()
	if len(snap.Downloads) != 1 {
		t.Fatalf("active downloads: %+v", snap)
	}
	d := snap.Downloads[0]
	if d.IP != "192.168.1.9" || d.User != "" || d.File != "a.txt" || d.Speed <= 0 || d.Bytes != 6 || d.Total != 11 {
		t.Fatalf("download view: %+v", d)
	}
	if snap.Total <= 0 || snap.Peak != snap.Total || snap.Hist[len(snap.Hist)-1] != snap.Total {
		t.Fatalf("speed totals: %+v", snap)
	}
	srv.stats.end(id)
	if len(srv.stats.snapshot().Downloads) != 0 {
		t.Fatal("finished download still listed")
	}

	// real download goes through the counting writer
	req := httptest.NewRequest("GET", "/a.txt", nil)
	req.SetBasicAuth("admin", "pass")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != 200 || w.Body.String() != "hello world" {
		t.Fatalf("download: %d %q", w.Code, w.Body)
	}
	srv.stats.sample()
	snap = srv.stats.snapshot()
	if len(snap.Downloads) != 0 || snap.Total <= 0 || snap.Hist[len(snap.Hist)-1] != snap.Total {
		t.Fatalf("after download sample: %+v", snap)
	}
}

func TestImageTypes(t *testing.T) {
	want := map[string]string{
		"a.png": "image/png", "a.JPG": "image/jpeg", "a.jpeg": "image/jpeg",
		"a.gif": "image/gif", "a.webp": "image/webp", "a.avif": "image/avif",
		"a.bmp": "image/bmp", "a.ico": "image/x-icon",
	}
	if got := contentTypeOf("index.html"); got != "text/html; charset=utf-8" {
		t.Fatalf("html content type: %q", got)
	}
	if got := contentTypeOf("a.css"); got != "text/css; charset=utf-8" {
		t.Fatalf("css content type: %q", got)
	}
	if got := contentTypeOf("a.js"); got != "text/javascript; charset=utf-8" {
		t.Fatalf("js content type: %q", got)
	}
	for name, ct := range want {
		if got := contentTypeOf(name); got != ct {
			t.Fatalf("%s: got %q want %q", name, got, ct)
		}
	}
}

func TestHiddenOpsAndLinks(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, ".env"), []byte("secret"), 0644)
	os.MkdirAll(filepath.Join(root, ".Trash"), 0755)
	os.MkdirAll(filepath.Join(root, "sub"), 0755)
	os.WriteFile(filepath.Join(root, "sub", ".key"), []byte("k"), 0644)
	cfg := &Config{Root: root, Guest: PermR, Users: []User{
		{Name: "mod", Pass: "pass", Perms: PermR | PermL | PermU | PermM},
		{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM | PermS},
	}}
	srv := newServer(cfg)
	do := func(method, target, user, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if user != "" {
			req.SetBasicAuth(user, "pass")
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	// m permission without S must not be able to rename or delete hidden files
	if w := do("POST", "/.env?rename", "mod", "/env.txt"); w.Code != 404 {
		t.Fatalf("rename hidden source: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/.env?delete", "mod", ""); w.Code != 404 {
		t.Fatalf("delete hidden source: %d %s", w.Code, w.Body)
	}
	if b, err := os.ReadFile(filepath.Join(root, ".env")); err != nil || string(b) != "secret" {
		t.Fatalf("hidden file was touched: %v %q", err, b)
	}
	// hidden source is protected in subdirectories too
	if w := do("POST", "/sub/.key?delete", "mod", ""); w.Code != 404 {
		t.Fatalf("delete nested hidden: %d %s", w.Code, w.Body)
	}
	// S user can still manage hidden files
	if w := do("POST", "/sub/.key?rename", "admin", "/sub/key.txt"); w.Code != 200 {
		t.Fatalf("S user rename hidden: %d %s", w.Code, w.Body)
	}
	// links pointing at .Trash must not be usable even by a user with S
	if err := makeDirLink(filepath.Join(root, "trashlink"), filepath.Join(root, ".Trash")); err == nil {
		os.WriteFile(filepath.Join(root, ".Trash", "leak.txt"), []byte("L"), 0644)
		if w := do("GET", "/trashlink/leak.txt", "admin", ""); w.Code == 200 {
			t.Fatalf("trash link readable: %s", w.Body)
		}
		if w := do("POST", "/trashlink/leak.txt?delete", "admin", ""); w.Code == 200 {
			t.Fatalf("trash link deletable: %s", w.Body)
		}
	} else {
		t.Logf("trash link check skipped (no symlink/junction support): %v", err)
	}
	// zip walk must skip links pointing at hidden/private paths
	os.MkdirAll(filepath.Join(root, ".hiddendir"), 0755)
	os.WriteFile(filepath.Join(root, ".hiddendir", "x.txt"), []byte("H"), 0644)
	if err := makeDirLink(filepath.Join(root, "sub", "db"), filepath.Join(root, ".hiddendir")); err == nil {
		w := do("POST", "/api/zip", "mod", `{"paths":["/sub"]}`)
		if w.Code != 200 {
			t.Fatalf("zip root: %d %s", w.Code, w.Body)
		}
		zr, err := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range zr.File {
			if strings.Contains(f.Name, "db") || strings.Contains(f.Name, ".hiddendir") || strings.Contains(f.Name, ".key") {
				t.Fatalf("private entry in zip: %s", f.Name)
			}
		}
		// directory listing must not expose links to hidden paths to non-S users
		if w := do("GET", "/api/list?path=/sub/", "mod", ""); w.Code != 200 || strings.Contains(w.Body.String(), `"db"`) {
			t.Fatalf("list leaked hidden link to non-S user: %d %s", w.Code, w.Body)
		}
		if w := do("GET", "/api/list?path=/sub/", "admin", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"db"`) {
			t.Fatalf("list should show hidden link to S user: %d %s", w.Code, w.Body)
		}
	} else {
		t.Logf("zip link check skipped (no symlink/junction support): %v", err)
	}
}

func TestBasicAuthNoBanAndGuestWget(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "file.txt"), []byte("hello wget"), 0644)
	confPath := filepath.Join(t.TempDir(), "webd.conf")
	os.WriteFile(confPath, []byte("Webd.User rl admin secret\n"), 0644)
	cfg := &Config{Root: root, Path: confPath, Guest: PermR, Users: []User{{Name: "admin", Pass: "secret", Perms: PermR | PermL | PermU}}}
	srv := newServer(cfg)
	do := func(method, target, user, pass string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	// wget style anonymous requests (no credentials at all) must work
	if w := do("GET", "/file.txt", "", "", nil); w.Code != 200 || w.Body.String() != "hello wget" {
		t.Fatalf("anonymous download: %d %q", w.Code, w.Body)
	}
	if w := do("HEAD", "/file.txt", "", "", nil); w.Code != 200 {
		t.Fatalf("anonymous HEAD: %d", w.Code)
	}
	if w := do("GET", "/file.txt", "", "", map[string]string{"Range": "bytes=0-4"}); w.Code != 206 || w.Body.String() != "hello" {
		t.Fatalf("anonymous range: %d %q", w.Code, w.Body)
	}
	if w := do("GET", "/api/list?path=/", "", "", nil); w.Code != 403 {
		t.Fatalf("anonymous list: %d", w.Code)
	}
	// Wrong Basic credentials use the separate high-threshold counter, so a few
	// failures must neither ban the IP nor write Webd.Ban; anonymous downloads
	// (no credentials at all) stay unaffected by design (see auth / ServeHTTP).
	for i := 0; i < 5; i++ {
		if w := do("GET", "/file.txt", "admin", "wrong", nil); w.Code == 200 {
			t.Fatalf("wrong basic #%d succeeded", i+1)
		}
	}
	if srv.isBanned("192.0.2.1") {
		t.Fatal("wrong basic credentials banned the IP")
	}
	if b, _ := os.ReadFile(confPath); strings.Contains(string(b), "Webd.Ban") {
		t.Fatalf("ban written after basic failures:\n%s", b)
	}
	if w := do("GET", "/file.txt", "", "", nil); w.Code != 200 {
		t.Fatalf("anonymous download after basic failures: %d", w.Code)
	}
	// stale web-login failures outside the window reset instead of banning
	srv2 := newServer(cfg)
	srv2.fails["192.0.2.1"] = failRec{n: 2, at: time.Now().Add(-loginFailWindow - time.Minute)}
	if srv2.recordFail("192.0.2.1") {
		t.Fatal("stale failures should not ban")
	}
	// GET /api/login and /api/logout must be rejected without counting failures
	// (a third-party page can trigger GETs via <img>, bypassing Origin checks)
	for i := 0; i < 3; i++ {
		if w := do("GET", "/api/login?x="+string(rune('1'+i)), "", "", nil); w.Code != 405 {
			t.Fatalf("GET /api/login #%d: %d %s", i+1, w.Code, w.Body)
		}
	}
	if w := do("GET", "/api/logout", "", "", nil); w.Code != 405 {
		t.Fatalf("GET /api/logout: %d %s", w.Code, w.Body)
	}
	if srv.isBanned("192.0.2.1") {
		t.Fatal("GET /api/login banned the IP")
	}
	if b, _ := os.ReadFile(confPath); strings.Contains(string(b), "Webd.Ban") {
		t.Fatalf("ban written after GET /api/login:\n%s", b)
	}
	// 3 web-login failures within the window still ban
	login := func(pass string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/api/login", strings.NewReader("user=admin&pass="+pass))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	for i := 0; i < 2; i++ {
		if w := login("bad"); w.Code != 401 {
			t.Fatalf("login fail #%d: %d %s", i+1, w.Code, w.Body)
		}
	}
	if w := login("bad"); w.Code != 403 || !srv.isBanned("192.0.2.1") {
		t.Fatalf("3rd login fail should ban: %d %s", w.Code, w.Body)
	}
}

func TestAccessURLs(t *testing.T) {
	c := &Config{Listen: []string{"127.0.0.1:9212"}}
	if got := accessURLs(c); len(got) != 1 || got[0] != "http://127.0.0.1:9212/" {
		t.Fatalf("loopback urls: %v", got)
	}
	if got := lanIPFor(c); got != "127.0.0.1" {
		t.Fatalf("loopback lanIPFor: %s", got)
	}
	c = &Config{Listen: []string{"192.168.50.7:9212"}}
	if got := accessURLs(c); len(got) != 1 || got[0] != "http://192.168.50.7:9212/" {
		t.Fatalf("fixed ip urls: %v", got)
	}
	if got := lanIPFor(c); got != "192.168.50.7" {
		t.Fatalf("fixed ip lanIPFor: %s", got)
	}
	c = &Config{Listen: []string{"localhost:9212"}}
	if got := accessURLs(c); len(got) != 1 || got[0] != "http://127.0.0.1:9212/" {
		t.Fatalf("localhost urls: %v", got)
	}
	if got := lanIPFor(c); got != "127.0.0.1" {
		t.Fatalf("localhost lanIPFor: %s", got)
	}
	c = &Config{Listen: []string{"127.0.0.1:9212", "192.168.50.7:9300"}}
	got := accessURLs(c)
	want := map[string]bool{"http://127.0.0.1:9212/": true, "http://192.168.50.7:9300/": true}
	if len(got) != 2 || !want[got[0]] || !want[got[1]] {
		t.Fatalf("multi listen urls: %v", got)
	}
	c = &Config{Listen: []string{"9212"}}
	got = accessURLs(c)
	if len(got) < 1 || got[len(got)-1] != "http://127.0.0.1:9212/" {
		t.Fatalf("wildcard urls: %v", got)
	}
	c = &Config{Listen: []string{"9212", "127.0.0.1:9400"}}
	got = accessURLs(c)
	has9400 := false
	for _, u := range got {
		if u == "http://127.0.0.1:9400/" {
			has9400 = true
		}
	}
	if !has9400 {
		t.Fatalf("per-spec port missing: %v", got)
	}
}

func TestStaticSiteHosting(t *testing.T) {
	root := t.TempDir()
	site := filepath.Join(root, "site")
	os.MkdirAll(filepath.Join(site, "sub"), 0755)
	os.WriteFile(filepath.Join(site, "index.html"), []byte(`<html><body><a href="sub/page.html">go</a><link rel="stylesheet" href="style.css"></body></html>`), 0644)
	os.WriteFile(filepath.Join(site, "sub", "page.html"), []byte("<h1>page</h1>"), 0644)
	os.WriteFile(filepath.Join(site, "style.css"), []byte("body{}"), 0644)
	os.WriteFile(filepath.Join(site, "app.js"), []byte("console.log(1)"), 0644)
	os.WriteFile(filepath.Join(site, "data.json"), []byte(`{"a":1}`), 0644)
	os.WriteFile(filepath.Join(site, "logo.svg"), []byte("<svg/>"), 0644)
	os.MkdirAll(filepath.Join(root, "empty"), 0755)
	srv := newServer(&Config{Root: root, Guest: PermR | PermL})
	do := func(method, target string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	// HTML files are no longer editable text entries
	w := do("GET", "/api/list?path=/site/")
	if w.Code != 200 {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	var res struct {
		Entries []listEntry `json:"entries"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	for _, en := range res.Entries {
		if en.Name == "index.html" && en.Editable {
			t.Fatal("index.html should not be editable")
		}
	}
	// HTML served as a real page
	for _, tc := range []struct{ path, ct, body string }{
		{"/site/index.html", "text/html", "<html>"},
		{"/site/", "text/html", "<html>"},
		{"/site/sub/page.html", "text/html", "<h1>page</h1>"},
	} {
		w := do("GET", tc.path)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), tc.ct) || !strings.Contains(w.Body.String(), tc.body) {
			t.Fatalf("GET %s: %d %q %q", tc.path, w.Code, w.Header().Get("Content-Type"), w.Body.String())
		}
	}
	// directory without trailing slash redirects so relative links work
	w = do("GET", "/site")
	if w.Code != 301 || w.Header().Get("Location") != "/site/" {
		t.Fatalf("dir redirect: %d %q", w.Code, w.Header().Get("Location"))
	}
	// static assets get usable MIME types
	for path, ct := range map[string]string{
		"/site/style.css": "text/css", "/site/app.js": "text/javascript",
		"/site/data.json": "application/json", "/site/logo.svg": "image/svg+xml",
	} {
		w := do("GET", path)
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), ct) {
			t.Fatalf("GET %s: %d %q", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	// SVG is sandboxed so inline scripts cannot run in the webd origin
	if w := do("GET", "/site/logo.svg"); w.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("svg CSP = %q, want sandbox", w.Header().Get("Content-Security-Policy"))
	}
	// directory without index is still 404; html is not editable via ?text
	if w := do("GET", "/empty/"); w.Code != 404 {
		t.Fatalf("empty dir: %d", w.Code)
	}
	if w := do("GET", "/site/index.html?text"); w.Code != 415 {
		t.Fatalf("html text preview: %d", w.Code)
	}
	// //evil.com must redirect to the cleaned in-root path, not //evil.com/
	os.MkdirAll(filepath.Join(root, "evil.com"), 0755)
	req := httptest.NewRequest("GET", "http://127.0.0.1:9212//evil.com", nil)
	rw := httptest.NewRecorder()
	srv.ServeHTTP(rw, req)
	if rw.Code != 301 || rw.Header().Get("Location") != "/evil.com/" {
		t.Fatalf("open redirect: %d %q", rw.Code, rw.Header().Get("Location"))
	}
}

func TestRenameEdgeCases(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "dir", "sub"), 0755)
	os.WriteFile(filepath.Join(root, "foo.txt"), []byte("x"), 0644)
	srv := newServer(&Config{Root: root, Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM}}})
	do := func(target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", target+"?rename", strings.NewReader(body))
		req.SetBasicAuth("admin", "pass")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	// moving a folder into its own subtree is a client error, not HTTP 500
	if w := do("/dir", "/dir/sub/moved"); w.Code != 400 {
		t.Fatalf("rename dir into itself: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(root, "dir", "sub")); err != nil {
		t.Fatalf("source dir should remain: %v", err)
	}
	// overlong destination names are rejected instead of silently truncated
	if w := do("/foo.txt", "/"+strings.Repeat("a", 5000)); w.Code != 413 {
		t.Fatalf("overlong rename: %d %s", w.Code, w.Body)
	}
	// Windows: case-only rename must succeed and update the on-disk casing
	if runtime.GOOS == "windows" {
		if w := do("/foo.txt", "Foo.txt"); w.Code != 200 {
			t.Fatalf("case-only rename: %d %s", w.Code, w.Body)
		}
		des, err := os.ReadDir(root)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, d := range des {
			if d.Name() == "Foo.txt" {
				found = true
			}
		}
		if !found {
			t.Fatal("case-only rename did not update filename casing")
		}
	}
}

func TestBasicAuthBruteForceLimit(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "file.txt"), []byte("hi"), 0644)
	confPath := filepath.Join(t.TempDir(), "webd.conf")
	os.WriteFile(confPath, []byte("Webd.User rl admin secret\n"), 0644)
	cfg := &Config{Root: root, Path: confPath, Guest: PermR, Users: []User{{Name: "admin", Pass: "secret", Perms: PermR | PermL}}}
	srv := newServer(cfg)
	do := func(user, pass string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/file.txt", nil)
		if user != "" {
			req.SetBasicAuth(user, pass)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	for i := 0; i < basicFailThreshold-1; i++ {
		if w := do("admin", "wrong"); w.Code == 200 {
			t.Fatalf("wrong basic #%d succeeded", i+1)
		}
	}
	if srv.isBanned("192.0.2.1") {
		t.Fatal("banned below threshold")
	}
	// a successful Basic request clears the counter
	if w := do("admin", "secret"); w.Code != 200 {
		t.Fatalf("correct basic: %d", w.Code)
	}
	if len(srv.bfail) != 0 {
		t.Fatalf("basic failure counter not cleared: %v", srv.bfail)
	}
	for i := 0; i < basicFailThreshold-1; i++ {
		do("admin", "wrong")
	}
	if srv.isBanned("192.0.2.1") {
		t.Fatal("banned before threshold")
	}
	do("admin", "wrong")
	if !srv.isBanned("192.0.2.1") {
		t.Fatal("30 wrong Basic attempts should ban the IP")
	}
	if b, _ := os.ReadFile(confPath); !strings.Contains(string(b), "Webd.Ban") {
		t.Fatalf("ban not persisted:\n%s", b)
	}
}

func TestGuestWithBasicHeaderAndLoginBodyLimit(t *testing.T) {
	root := t.TempDir()
	os.WriteFile(filepath.Join(root, "file.txt"), []byte("hi"), 0644)
	// no users configured: a stray Authorization header must fall back to guest permissions
	cfg := &Config{Root: root, Guest: PermR | PermL}
	srv := newServer(cfg)
	req := httptest.NewRequest("GET", "/api/list?path=/", nil)
	req.SetBasicAuth("stale", "creds")
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "file.txt") {
		t.Fatalf("guest list with Basic header: %d %s", w.Code, w.Body)
	}
	// login body is capped; oversized body gets 400 without counting a failure
	srv2 := newServer(&Config{Root: root, Guest: PermR, Users: []User{{Name: "admin", Pass: "pw", Perms: PermR}}})
	big := strings.Repeat("a", 3<<20)
	req = httptest.NewRequest("POST", "/api/login", strings.NewReader("user=admin&pass=pw&pad="+big))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	srv2.ServeHTTP(w, req)
	if w.Code != 400 {
		t.Fatalf("oversized login: %d", w.Code)
	}
	if srv2.isBanned("192.0.2.1") || len(srv2.fails) != 0 {
		t.Fatal("oversized login counted as failure")
	}
}

func TestNoConfigCreationAndLossyEncoding(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(t.TempDir(), "missing.conf")
	srv := newServer(&Config{Root: root, Path: missing, Users: []User{{Name: "admin", Pass: "pw", Perms: PermR | PermL}}})
	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("POST", "/api/login", strings.NewReader("user=admin&pass=bad"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		if i == 2 && w.Code != 403 {
			t.Fatalf("3rd bad login: %d", w.Code)
		}
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("config file was created: %v", err)
	}
	if !srv.isBanned("192.0.2.1") {
		t.Fatal("ban should still be active in memory")
	}
	if _, _, lossy, ok := encodeText("中文", "gbk"); !ok || lossy {
		t.Fatal("GBK should encode Chinese without loss")
	}
	if _, _, lossy, ok := encodeText("emoji 😀", "gbk"); !ok || !lossy {
		t.Fatal("GBK should report lossy encoding for emoji")
	}
	if _, _, lossy, ok := encodeText("x", "nope"); ok || lossy {
		t.Fatal("unknown encoding should be unsupported")
	}
}

func TestPaceLimiter(t *testing.T) {
	if p := newPace(0); p == nil || p.take(100) != 0 {
		t.Fatal("zero rate should disable pacing")
	}
	p := newPace(1000) // 1000 B/s
	if d := p.take(100); d > time.Millisecond {
		t.Fatalf("first take should not wait, got %v", d)
	}
	d := p.take(100)
	if d < 80*time.Millisecond || d > 150*time.Millisecond {
		t.Fatalf("take wait = %v, want ~100ms", d)
	}
	// setRate updates a live pace and resets its schedule.
	p.setRate(2000)
	if d := p.take(100); d > time.Millisecond {
		t.Fatalf("first take after setRate should not wait, got %v", d)
	}
	if d := p.take(100); d < 35*time.Millisecond || d > 85*time.Millisecond {
		t.Fatalf("take wait after doubling rate = %v, want ~50ms", d)
	}
	var buf bytes.Buffer
	lw := newLimitWriter(&buf, func() int64 { return 1 << 20 }, nil)
	payload := bytes.Repeat([]byte("x"), 30000)
	n, err := lw.Write(payload)
	if err != nil || n != len(payload) || buf.Len() != len(payload) {
		t.Fatalf("limitWriter: n=%d err=%v len=%d", n, err, buf.Len())
	}
	// A limit changed while a writer is active (live reload) takes effect on
	// the next write without recreating the writer.
	connRate := int64(0)
	var buf2 bytes.Buffer
	lw2 := newLimitWriter(&buf2, func() int64 { return connRate }, newPace(0))
	if _, err := lw2.Write([]byte("fast")); err != nil {
		t.Fatal(err)
	}
	connRate = 20 * 1024 // 20KB/s -> ~100ms per 2048-byte chunk
	start := time.Now()
	if _, err := lw2.Write(bytes.Repeat([]byte("y"), 4096)); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d < 60*time.Millisecond {
		t.Fatalf("updated connection rate was not applied to active writer: %v", d)
	}
}

func TestOriginAndUnknownAPI(t *testing.T) {
	root := t.TempDir()
	cfg := &Config{Root: root, Guest: PermR | PermL, AllowRootUpload: true, Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM}}}
	srv := newServer(cfg)
	do := func(method, target, origin, host string, auth bool, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if auth {
			req.SetBasicAuth("admin", "pass")
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	// cross-site browser POST/PUT is rejected
	if w := do("PUT", "/evil.txt", "http://evil.example", "example.com", true, "x"); w.Code != 403 {
		t.Fatalf("cross-origin PUT: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(root, "evil.txt")); err == nil {
		t.Fatal("cross-origin upload created a file")
	}
	// DNS rebinding: Origin and Host both say evil.example (rebound to the LAN
	// IP), but the Host is not an IP/localhost/own hostname -> reject the write.
	if w := do("PUT", "/rebind.txt", "http://evil.example:9212", "evil.example:9212", true, "x"); w.Code != 403 {
		t.Fatalf("DNS-rebinding PUT: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(root, "rebind.txt")); err == nil {
		t.Fatal("rebinding upload created a file")
	}
	// same-origin browser request on an IP literal or localhost works
	for _, hp := range []string{"127.0.0.1:9212", "[::1]:9212", "localhost:9212"} {
		if w := do("PUT", "/ok.txt?overwrite", "http://"+hp, hp, true, "ok"); w.Code != 200 {
			t.Fatalf("same-origin PUT via %s: %d %s", hp, w.Code, w.Body)
		}
	}
	// curl/wget (no Origin header) keep working regardless of Host
	if w := do("PUT", "/ok2.txt", "", "example.com", true, "ok"); w.Code != 200 {
		t.Fatalf("no-origin PUT: %d %s", w.Code, w.Body)
	}
	// unknown /api POST returns 404 instead of being treated as an upload
	if w := do("POST", "/api/unknown", "", "", false, ""); w.Code != 404 {
		t.Fatalf("unknown api: %d %s", w.Code, w.Body)
	}
	// API endpoints enforce their HTTP methods
	if w := do("GET", "/api/zip", "", "", true, ""); w.Code != 405 {
		t.Fatalf("GET zip: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/api/list?path=/", "", "", true, ""); w.Code != 405 {
		t.Fatalf("POST list: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/api/lanip", "", "", false, ""); w.Code != 405 {
		t.Fatalf("POST lanip: %d %s", w.Code, w.Body)
	}

	// Webd.Host: explicitly trusted external domain (DDNS / reverse proxy)
	cfg2 := &Config{Root: root, Guest: PermR | PermL, AllowRootUpload: true, Hosts: []string{"files.example.com"},
		Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM}}}
	srv2 := newServer(cfg2)
	do2 := func(method, target, origin, host string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader("ok"))
		req.Host = host
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		req.SetBasicAuth("admin", "pass")
		w := httptest.NewRecorder()
		srv2.ServeHTTP(w, req)
		return w
	}
	// domain configured -> accepted (direct, with or without port)
	for _, tc := range [][2]string{
		{"http://files.example.com:9212", "files.example.com:9212"},
		{"https://files.example.com", "files.example.com"},
		{"http://FILES.example.com.", "FILES.example.com."},
		// reverse proxy rewrites Host, Origin keeps the public domain
		{"https://files.example.com", "127.0.0.1:9212"},
	} {
		if w := do2("PUT", "/site.txt?overwrite", tc[0], tc[1]); w.Code != 200 {
			t.Fatalf("trusted host PUT origin=%s host=%s: %d %s", tc[0], tc[1], w.Code, w.Body)
		}
	}
	// unlisted domain (even when Origin == Host) and cross-site origins stay blocked
	for _, tc := range [][2]string{
		{"http://evil.example:9212", "evil.example:9212"},
		{"http://evil.example", "files.example.com:9212"},
		{"http://files.example.com.evil.example", "files.example.com.evil.example"},
	} {
		if w := do2("PUT", "/bad.txt", tc[0], tc[1]); w.Code != 403 {
			t.Fatalf("untrusted origin=%s host=%s: %d %s", tc[0], tc[1], w.Code, w.Body)
		}
	}
	// wildcard trusted host: *.example.com matches subdomains only
	cfgW := &Config{Root: root, Guest: PermR | PermL, AllowRootUpload: true, Hosts: []string{"*.example.com"},
		Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM}}}
	srvW := newServer(cfgW)
	doW := func(origin, host string) int {
		req := httptest.NewRequest("PUT", "/w.txt?overwrite", strings.NewReader("ok"))
		req.Host = host
		req.Header.Set("Origin", origin)
		req.SetBasicAuth("admin", "pass")
		w := httptest.NewRecorder()
		srvW.ServeHTTP(w, req)
		return w.Code
	}
	for _, hp := range []string{"a.example.com", "a.b.example.com:9212"} {
		if c := doW("http://"+hp, hp); c != 200 {
			t.Fatalf("wildcard subdomain %s: %d", hp, c)
		}
	}
	for _, hp := range []string{"example.com", "badexample.com", "a.example.com.evil.com", "aexample.com"} {
		if c := doW("http://"+hp, hp); c != 403 {
			t.Fatalf("wildcard should not trust %s: %d", hp, c)
		}
	}
	// reverse proxy: Origin on a trusted wildcard subdomain, Host rewritten
	if c := doW("https://a.example.com", "127.0.0.1:9212"); c != 200 {
		t.Fatalf("wildcard proxy origin: %d", c)
	}
	// config file parsing of Webd.Host (repeatable and comma separated)
	conf := filepath.Join(root, "hosts.conf")
	if err := os.WriteFile(conf, []byte("Webd.Host a.example.com\nWebd.Host b.example.com:8080, c.example.com\n"), 0644); err != nil {
		t.Fatal(err)
	}
	c3 := &Config{Bans: map[string]int64{}}
	if err := loadConfigFile(c3, conf); err != nil {
		t.Fatal(err)
	}
	if len(c3.Hosts) != 3 || c3.Hosts[0] != "a.example.com" || c3.Hosts[1] != "b.example.com:8080" || c3.Hosts[2] != "c.example.com" {
		t.Fatalf("Webd.Host parse: %#v", c3.Hosts)
	}
}

func TestOverwriteGuard(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Root: root, Guest: PermR | PermL, AllowRootUpload: true,
		Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM}}}
	srv := newServer(cfg)
	do := func(method, target, body string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.SetBasicAuth("admin", "pass")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	backups := func(rel string) []string {
		m, err := filepath.Glob(filepath.Join(root, ".Trash", filepath.FromSlash(rel), ".*"))
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	if w := do("PUT", "/sub/a.txt", "v1", nil); w.Code != 200 {
		t.Fatalf("initial upload: %d %s", w.Code, w.Body)
	}
	// re-upload without explicit overwrite is refused and leaves the file intact
	if w := do("PUT", "/sub/a.txt", "v2", nil); w.Code != 409 || !strings.Contains(w.Body.String(), `"code":"exists"`) {
		t.Fatalf("overwrite without consent: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "sub", "a.txt")); string(b) != "v1" {
		t.Fatalf("file changed without consent: %q", b)
	}
	if w := do("PUT", "/sub/a.txt?overwrite=false", "v2", nil); w.Code != 409 {
		t.Fatalf("overwrite=false should not consent: %d %s", w.Code, w.Body)
	}
	// explicit ?overwrite replaces and backs up the old version in .Trash
	if w := do("PUT", "/sub/a.txt?overwrite", "v2", nil); w.Code != 200 {
		t.Fatalf("overwrite upload: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "sub", "a.txt")); string(b) != "v2" {
		t.Fatalf("overwritten content: %q", b)
	}
	bs := backups("sub")
	if len(bs) != 1 {
		t.Fatalf("expected 1 trash backup, got %v", bs)
	}
	if b, _ := os.ReadFile(bs[0]); string(b) != "v1" {
		t.Fatalf("backup content: %q", b)
	}
	// CLI form ?overwrite=1 works too and adds another backup
	if w := do("PUT", "/sub/a.txt?overwrite=1", "v3", nil); w.Code != 200 {
		t.Fatalf("overwrite=1 upload: %d %s", w.Code, w.Body)
	}
	if bs = backups("sub"); len(bs) != 2 {
		t.Fatalf("expected 2 trash backups, got %v", bs)
	}
	// editor saves also require overwrite and keep a backup
	if w := do("PUT", "/sub/a.txt?enc=utf-8", "v4", nil); w.Code != 409 {
		t.Fatalf("editor overwrite without consent: %d %s", w.Code, w.Body)
	}
	if w := do("PUT", "/sub/a.txt?enc=utf-8&overwrite", "v4", nil); w.Code != 200 {
		t.Fatalf("editor overwrite: %d %s", w.Code, w.Body)
	}
	if bs = backups("sub"); len(bs) != 3 {
		t.Fatalf("expected 3 trash backups after editor save, got %v", bs)
	}
	// legacy RaOff resume implies overwrite consent, writes atomically and backs up
	if err := os.WriteFile(filepath.Join(root, "legacy.txt"), []byte("abcdef"), 0644); err != nil {
		t.Fatal(err)
	}
	off := strconv.FormatInt(2, 36)
	if w := do("POST", "/legacy.txt", "XY", map[string]string{"RaOff": "bytes=" + off + "/6"}); w.Code != 200 {
		t.Fatalf("legacy resume: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "legacy.txt")); string(b) != "abXY" {
		t.Fatalf("resume content: %q", b)
	}
	// RaOff resume against a missing target must be a client error, not 500
	if w := do("POST", "/missing-resume.txt", "XY", map[string]string{"RaOff": "bytes=" + off + "/6"}); w.Code != 400 {
		t.Fatalf("RaOff missing target: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(root, "missing-resume.txt")); err == nil {
		t.Fatal("RaOff missing target should not create a file")
	}
	// legacy ?N mtime still works together with &overwrite
	off4 := strconv.FormatInt(4, 36)
	mtime := strconv.FormatInt(1700000000, 36)
	if w := do("POST", "/legacy.txt?N"+mtime+"&overwrite", "Z", map[string]string{"RaOff": "bytes=" + off4 + "/6"}); w.Code != 200 {
		t.Fatalf("legacy resume with overwrite: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "legacy.txt")); string(b) != "abXYZ" {
		t.Fatalf("resume2 content: %q", b)
	}
	if fi, err := os.Stat(filepath.Join(root, "legacy.txt")); err != nil || fi.ModTime().Unix() != 1700000000 {
		t.Fatalf("legacy mtime not applied: %v %v", fi, err)
	}
	if bs = backups(""); len(bs) != 2 {
		t.Fatalf("expected 2 root-level backup files, got %v", bs)
	}
	// a failed overwrite attempt must not leave temp files behind
	if w := do("PUT", "/sub/a.txt", "nope", nil); w.Code != 409 {
		t.Fatalf("reject overwrite: %d", w.Code)
	}
	tmp, _ := filepath.Glob(filepath.Join(root, "sub", ".webd-upload-*"))
	if len(tmp) != 0 {
		t.Fatalf("leftover temp files: %v", tmp)
	}
}

func TestExistsAPI(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "a.txt"), []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Root: root, Guest: PermR | PermL,
		Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM}}}
	srv := newServer(cfg)
	do := func(method, target string, auth bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		if auth {
			req.SetBasicAuth("admin", "pass")
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	if w := do("GET", "/api/exists?path=%2Fsub%2Fa.txt", false); w.Code != 403 {
		t.Fatalf("guest exists probe should be 403: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/exists?path=%2Fsub%2Fa.txt", true); w.Code != 200 || !strings.Contains(w.Body.String(), `"exists":true`) || !strings.Contains(w.Body.String(), `"dir":false`) {
		t.Fatalf("existing file probe: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/exists?path=%2Fsub", true); w.Code != 200 || !strings.Contains(w.Body.String(), `"exists":true`) || !strings.Contains(w.Body.String(), `"dir":true`) {
		t.Fatalf("existing dir probe: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/exists?path=%2Fsub%2Fmissing.txt", true); w.Code != 200 || !strings.Contains(w.Body.String(), `"exists":false`) {
		t.Fatalf("missing file probe: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/api/exists?path=%2F..%2Fevil", true); w.Code != 400 {
		t.Fatalf("traversal probe: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/api/exists?path=%2Fsub", true); w.Code != 405 {
		t.Fatalf("POST exists probe: %d %s", w.Code, w.Body)
	}
}

func TestGuestPermsFollowConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "a.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	users := []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM}}
	req := func(srv *Server, method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	// Guest permissions are used exactly as configured, even when users exist.
	srv := newServer(&Config{Root: root, Guest: PermR | PermL | PermU | PermM, Users: users})
	if w := req(srv, "GET", "/api/list?path=/sub/", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"perms":"rlum"`) || !strings.Contains(w.Body.String(), "a.txt") {
		t.Fatalf("guest list with configured perms: %d %s", w.Code, w.Body)
	}
	if w := req(srv, "PUT", "/sub/guest.txt", "guest"); w.Code != 200 {
		t.Fatalf("guest upload with configured u: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "sub", "guest.txt")); string(b) != "guest" {
		t.Fatalf("guest upload content: %q", b)
	}
	if w := req(srv, "POST", "/sub/newdir?mkdir", ""); w.Code != 200 {
		t.Fatalf("guest mkdir with configured m: %d %s", w.Code, w.Body)
	}
	// Guest limited to r can download known paths but cannot list or upload.
	srvR := newServer(&Config{Root: root, Guest: PermR, Users: users})
	if w := req(srvR, "GET", "/api/list?path=/sub/", ""); w.Code != 403 || !strings.Contains(w.Body.String(), `"perms":"r"`) {
		t.Fatalf("guest r list: %d %s", w.Code, w.Body)
	}
	if w := req(srvR, "GET", "/sub/a.txt", ""); w.Code != 200 || w.Body.String() != "hello" {
		t.Fatalf("guest r download: %d %q", w.Code, w.Body)
	}
	if w := req(srvR, "PUT", "/sub/x.txt", "x"); w.Code != 403 {
		t.Fatalf("guest r upload should be 403: %d %s", w.Code, w.Body)
	}
	// Guest 0 disables anonymous access entirely.
	srvOff := newServer(&Config{Root: root, Guest: 0, Users: users})
	if w := req(srvOff, "GET", "/sub/a.txt", ""); w.Code != 403 {
		t.Fatalf("guest disabled download: %d %s", w.Code, w.Body)
	}
}

func TestConfigReloadHotFields(t *testing.T) {
	work := t.TempDir()
	root := filepath.Join(work, "root")
	other := filepath.Join(work, "other")
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(other, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "sub", "a.txt"), []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(work, "webd.conf")
	writeConf := func(lines ...string) {
		t.Helper()
		if err := os.WriteFile(conf, []byte(strings.Join(lines, "\n")+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	writeConf(
		`Webd.Root "`+root+`"`,
		`Webd.Listen 127.0.0.1:19299`,
		`Webd.User rl admin oldpass`,
		`Webd.Guest rl`,
		`Webd.MaxSpeed 1M`,
		`Webd.MaxConnSpeed 100K`,
	)
	cfg := &Config{Guest: PermR | PermL, Bans: map[string]int64{}, Path: conf}
	if err := loadConfigFile(cfg, conf); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { configureDebug(false, "") })
	srv := newServer(cfg)

	req := func(method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		if strings.HasPrefix(target, "/api/login") {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	// Initial state: admin can log in and list directories, guest can list too.
	w := req("POST", "/api/login", "user=admin&pass=oldpass")
	if w.Code != 200 {
		t.Fatalf("initial login: %d %s", w.Code, w.Body)
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == "u" {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatal("login did not set session cookie")
	}
	withCookie := func(method, target, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, target, strings.NewReader(body))
		r.AddCookie(cookie)
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	if w := withCookie("GET", "/api/list?path=/sub/", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"perms":"rl"`) {
		t.Fatalf("initial admin list: %d %s", w.Code, w.Body)
	}

	// Change hot fields and add restart-only changes. Restart-only settings must
	// stay at their running values.
	writeConf(
		`Webd.Root "`+other+`"`,
		`Webd.Listen 127.0.0.1:19298`,
		`Webd.Hide`,
		`Webd.User rlu bob bobpass`,
		`Webd.Guest r`,
		`Webd.MaxSpeed 2M`,
		`Webd.MaxConnSpeed 0`,
		`Webd.AllowRootUpload`,
		`Webd.Host files.example.com`,
		`Webd.Browser "C:/tools/ff.exe"`,
		`Webd.Debug`,
	)
	rep, err := srv.ReloadConfig()
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if rep.Users != 1 || rep.Guest != PermR || rep.MaxSpeed != 2<<20 || rep.MaxConnSpeed != 0 ||
		!rep.Debug || rep.Browser != `C:/tools/ff.exe` || !rep.AllowRootUpload || rep.HostCount != 1 {
		t.Fatalf("reload report: %+v", rep)
	}
	if len(rep.RestartOnly) != 3 {
		t.Fatalf("restart-only changes = %v, want Root/Listen/Hide", rep.RestartOnly)
	}
	if srv.cfg.Root != root || srv.root != root || len(srv.cfg.Listen) != 1 || srv.cfg.Listen[0] != "127.0.0.1:19299" || srv.cfg.Hide {
		t.Fatalf("restart-only config changed: root=%q listen=%v hide=%v", srv.cfg.Root, srv.cfg.Listen, srv.cfg.Hide)
	}
	if got := srv.global.rate.Load(); got != 2<<20 {
		t.Fatalf("global rate not reloaded: %d", got)
	}
	lc := srv.liveCfg()
	if lc.guest != PermR || len(lc.users) != 1 || lc.users[0].Name != "bob" || lc.maxConnSpeed != 0 ||
		!lc.allowRootUpload || lc.browser != `C:/tools/ff.exe` || !lc.debug || len(lc.hosts) != 1 || lc.hosts[0] != "files.example.com" {
		t.Fatalf("live config: %+v", lc)
	}
	if !debugEnabled() {
		t.Fatal("debug logging should be enabled after reload")
	}
	if _, err := os.Stat(filepath.Join(work, "webd.log")); err != nil {
		t.Fatalf("webd.log not created: %v", err)
	}

	// Password change invalidates the old admin session; guest now only has r.
	if w := withCookie("GET", "/api/list?path=/sub/", ""); w.Code != 403 || !strings.Contains(w.Body.String(), `"perms":"r"`) {
		t.Fatalf("old session after reload: %d %s", w.Code, w.Body)
	}
	if w := req("GET", "/api/list?path=/sub/", ""); w.Code != 403 || !strings.Contains(w.Body.String(), `"perms":"r"`) {
		t.Fatalf("guest list after reload: %d %s", w.Code, w.Body)
	}
	if w := req("GET", "/sub/a.txt", ""); w.Code != 200 || w.Body.String() != "hello" {
		t.Fatalf("guest download after reload: %d %q", w.Code, w.Body)
	}
	// Bob (new user, rlu) can list and upload; root upload is now allowed.
	r := httptest.NewRequest("GET", "/api/list?path=/sub/", nil)
	r.SetBasicAuth("bob", "bobpass")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"perms":"rlu"`) {
		t.Fatalf("bob list: %d %s", w.Code, w.Body)
	}
	r = httptest.NewRequest("PUT", "/new.txt", strings.NewReader("root-upload"))
	r.SetBasicAuth("bob", "bobpass")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("root upload after enabling AllowRootUpload: %d %s", w.Code, w.Body)
	}
	if b, err := os.ReadFile(filepath.Join(root, "new.txt")); err != nil || string(b) != "root-upload" {
		t.Fatalf("upload should go to original root: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(other, "new.txt")); err == nil {
		t.Fatal("upload went to the new root; restart-only Root must be ignored")
	}
	// Trusted Host now accepts browser writes from files.example.com, still denies others.
	r = httptest.NewRequest("PUT", "/sub/b.txt", strings.NewReader("x"))
	r.SetBasicAuth("bob", "bobpass")
	r.Host = "files.example.com"
	r.Header.Set("Origin", "http://files.example.com")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("trusted Host write after reload: %d %s", w.Code, w.Body)
	}
	r = httptest.NewRequest("PUT", "/sub/c.txt", strings.NewReader("x"))
	r.SetBasicAuth("bob", "bobpass")
	r.Host = "evil.example.com"
	r.Header.Set("Origin", "http://evil.example.com")
	w = httptest.NewRecorder()
	srv.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatalf("untrusted Host write should be rejected: %d %s", w.Code, w.Body)
	}

	// Turning Debug off and restoring guest rl takes effect on the next reload.
	writeConf(
		`Webd.Root "`+other+`"`,
		`Webd.User rlu bob bobpass`,
		`Webd.Guest rl`,
		`Webd.MaxSpeed 0`,
	)
	rep, err = srv.ReloadConfig()
	if err != nil {
		t.Fatalf("second reload: %v", err)
	}
	if rep.Guest != PermR|PermL || rep.MaxSpeed != 0 || rep.Debug {
		t.Fatalf("second reload report: %+v", rep)
	}
	if debugEnabled() {
		t.Fatal("debug logging should be disabled after reload")
	}
	if got := srv.global.rate.Load(); got != 0 {
		t.Fatalf("global rate should be 0, got %d", got)
	}
	// Bob's session stays valid because only the password changes invalidate it.
	if w := req("GET", "/sub/a.txt", ""); w.Code != 200 {
		t.Fatalf("guest download after second reload: %d %s", w.Code, w.Body)
	}
}

func TestReloadKeepsCLIOverridesAndRejectsMissingFile(t *testing.T) {
	work := t.TempDir()
	root := filepath.Join(work, "root")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	conf := filepath.Join(work, "webd.conf")
	content := "Webd.Root \"" + root + "\"\nWebd.Listen 9212\nWebd.User rl file p\nWebd.Guest rl\nWebd.MaxSpeed 1M\n"
	if err := os.WriteFile(conf, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{
		Root:   root,
		Path:   conf,
		Guest:  PermR,
		Listen: []string{"9212"},
		Users:  []User{{Name: "file", Pass: "p", Perms: PermR | PermL}},
		cli: cliOverrides{
			guestSet: true, guest: PermR,
			users:        []User{{Name: "cli", Pass: "q", Perms: PermR | PermL | PermU}},
			hosts:        []string{"cli.example.com"},
			allowRootSet: true, allowRootUpload: false,
		},
		Bans: map[string]int64{},
	}
	srv := newServer(cfg)
	rep, err := srv.ReloadConfig()
	if err != nil {
		t.Fatal(err)
	}
	lc := srv.liveCfg()
	if lc.guest != PermR {
		t.Fatalf("CLI guest override lost: %s", lc.guest)
	}
	if len(lc.users) != 2 || lc.users[0].Name != "file" || lc.users[1].Name != "cli" {
		t.Fatalf("users after reload: %+v", lc.users)
	}
	if len(lc.hosts) != 1 || lc.hosts[0] != "cli.example.com" {
		t.Fatalf("CLI host override lost: %v", lc.hosts)
	}
	if lc.allowRootUpload {
		t.Fatal("CLI AllowRootUpload=false override lost")
	}
	if rep.MaxSpeed != 1<<20 {
		t.Fatalf("file MaxSpeed should still apply: %d", rep.MaxSpeed)
	}
	if len(rep.RestartOnly) != 0 {
		t.Fatalf("restart-only changes: %v", rep.RestartOnly)
	}
	// Missing config file returns an error and leaves the live config intact.
	if err := os.Remove(conf); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.ReloadConfig(); err == nil {
		t.Fatal("reload of missing config file should fail")
	}
	lc2 := srv.liveCfg()
	if lc2.guest != lc.guest || len(lc2.users) != len(lc.users) || lc2.maxSpeed != lc.maxSpeed {
		t.Fatalf("failed reload modified live config: %+v", lc2)
	}
}

func TestNoRootUpload(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Root: root, Guest: PermR | PermL,
		Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU | PermM}}}
	srv := newServer(cfg)
	do := func(method, target, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		req.SetBasicAuth("admin", "pass")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, req)
		return w
	}
	// plain upload to root is rejected, nothing written
	if w := do("PUT", "/a.txt", "data"); w.Code != 400 || !strings.Contains(w.Body.String(), "root directory is disabled") {
		t.Fatalf("root PUT: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(root, "a.txt")); err == nil {
		t.Fatal("root upload should not create a file")
	}
	// legacy POST upload to root is rejected too
	if w := do("POST", "/b.txt", "data"); w.Code != 400 {
		t.Fatalf("root POST: %d %s", w.Code, w.Body)
	}
	// upload to a subdirectory works
	if w := do("PUT", "/sub/a.txt", "data"); w.Code != 200 {
		t.Fatalf("sub PUT: %d %s", w.Code, w.Body)
	}
	// editor save (PUT ?enc=) of a root-level text file is still allowed
	if err := os.WriteFile(filepath.Join(root, "note.txt"), []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if w := do("PUT", "/note.txt?enc=utf-8&overwrite", "new"); w.Code != 200 {
		t.Fatalf("root editor save: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "note.txt")); string(b) != "new" {
		t.Fatalf("editor save content: %q", b)
	}
	// ?enc= must not bypass the root restriction for new or non-text files
	if w := do("PUT", "/new.txt?enc=utf-8", "data"); w.Code != 400 {
		t.Fatalf("root editor create should be rejected: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(root, "new.txt")); err == nil {
		t.Fatal("root editor create should not write a file")
	}
	if w := do("PUT", "/x.bin?enc=utf-8", "data"); w.Code != 400 {
		t.Fatalf("root binary upload with enc should be rejected: %d %s", w.Code, w.Body)
	}
	if err := os.WriteFile(filepath.Join(root, "blob.bin"), []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}
	if w := do("PUT", "/blob.bin?enc=utf-8&overwrite", "new"); w.Code != 400 {
		t.Fatalf("root non-text editor save should be rejected: %d %s", w.Code, w.Body)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "blob.bin")); string(b) != "old" {
		t.Fatalf("non-text root file changed: %q", b)
	}
	// root uploads are blocked by default; they only work when explicitly allowed
	cfgOn := &Config{Root: root, Guest: PermR | PermL, AllowRootUpload: true,
		Users: []User{{Name: "admin", Pass: "pass", Perms: PermR | PermL | PermU}}}
	srvOn := newServer(cfgOn)
	req := httptest.NewRequest("PUT", "/ok.txt", strings.NewReader("x"))
	req.SetBasicAuth("admin", "pass")
	w := httptest.NewRecorder()
	srvOn.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("root PUT with AllowRootUpload should work: %d %s", w.Code, w.Body)
	}
	conf := filepath.Join(root, "nr.conf")
	if err := os.WriteFile(conf, []byte("Webd.AllowRootUpload\n"), 0644); err != nil {
		t.Fatal(err)
	}
	c4 := &Config{Bans: map[string]int64{}}
	if err := loadConfigFile(c4, conf); err != nil {
		t.Fatal(err)
	}
	if !c4.AllowRootUpload {
		t.Fatal("Webd.AllowRootUpload config not parsed")
	}
	if err := os.WriteFile(conf, []byte("Webd.AllowRootUpload false\n"), 0644); err != nil {
		t.Fatal(err)
	}
	c4.AllowRootUpload = false
	if err := loadConfigFile(c4, conf); err != nil {
		t.Fatal(err)
	}
	if c4.AllowRootUpload {
		t.Fatal("Webd.AllowRootUpload false should keep root uploads blocked")
	}
	// deprecated Webd.NoRootUpload false still unlocks root uploads
	if err := os.WriteFile(conf, []byte("Webd.NoRootUpload false\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := loadConfigFile(c4, conf); err != nil {
		t.Fatal(err)
	}
	if !c4.AllowRootUpload {
		t.Fatal("legacy Webd.NoRootUpload false should allow root uploads")
	}
}
