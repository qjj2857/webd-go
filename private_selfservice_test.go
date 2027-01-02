package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func hexUsername(user string) string {
	sum := sha256.Sum256([]byte(user))
	return hex.EncodeToString(sum[:])
}
func TestPrivateShareSelfService(t *testing.T) {
	root := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "web-go.conf")
	folder := filepath.Join(root, ".webd-private", hexUsername("alice"), "项目")
	if err := os.MkdirAll(filepath.Dir(folder), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	config := `Webd.Root "` + filepath.ToSlash(root) + `"` + "\n" + `Webd.Listen 127.0.0.1:0` + "\n" + `Webd.User rlu alice secret1` + "\n" + `Webd.User rlu bob secret2` + "\n" + `Webd.User rlu carol secret3` + "\n" + `Webd.Admin alice` + "\n" + `Webd.Private true` + "\n"
	if err := os.WriteFile(cfgPath, []byte(config), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfigPath(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(cfg)
	call := func(method, user, body string) (int, []byte) {
		t.Helper()
		r := httptest.NewRequest(method, "/api/private/shares", strings.NewReader(body))
		r.SetBasicAuth(user, "secret"+map[string]string{"alice": "1", "bob": "2", "carol": "3"}[user])
		r.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code, w.Body.Bytes()
	}
	payload := `{"owner":"alice","subject":"bob","path":"项目","perms":"rlu"}`
	if code, b := call("POST", "alice", payload); code != 200 {
		t.Fatalf("create: %d %s", code, b)
	}
	if len(s.liveCfg().privateGrants) != 1 || s.liveCfg().privateGrants[0].Owner != "alice" {
		t.Fatal("grant not applied")
	}
	if code, _ := call("POST", "alice", payload); code != 409 {
		t.Fatalf("duplicate grant status %d", code)
	}
	if code, b := call("GET", "alice", ""); code != 200 || !strings.Contains(string(b), `"perms":"rlu"`) {
		t.Fatalf("list own: %d %s", code, b)
	}
	if code, b := call("GET", "bob", ""); code != 200 || !strings.Contains(string(b), "项目") {
		t.Fatalf("recipient cannot see incoming share: %d %s", code, b)
	}
	if code, b := call("POST", "alice", `{"owner":"alice","subject":"carol","path":"项目","perms":"r"}`); code != 200 {
		t.Fatalf("share carol: %d %s", code, b)
	}
	if code, b := call("GET", "bob", ""); code != 200 || strings.Contains(string(b), "carol") {
		t.Fatalf("recipient sees unrelated share: %d %s", code, b)
	}
	if code, b := call("DELETE", "bob", `{"owner":"alice","subject":"carol","path":"项目","perms":"r"}`); code < 400 {
		t.Fatalf("recipient revoked unrelated share: %d %s", code, b)
	}
	if code, b := call("DELETE", "bob", `{"owner":"alice","subject":"bob","path":"项目","perms":"rlu"}`); code != 200 {
		t.Fatalf("recipient revoke: %d %s", code, b)
	}
	if len(s.liveCfg().privateGrants) != 1 || s.liveCfg().privateGrants[0].Subject != "carol" {
		t.Fatal("recipient revoke changed unrelated grant")
	}
	if code, b := call("POST", "alice", payload); code != 200 {
		t.Fatalf("recreate: %d %s", code, b)
	}
	if code, b := call("POST", "alice", `{"owner":"alice","subject":"bob","path":"missing","perms":"rlu"}`); code < 400 {
		t.Fatalf("missing path: %d %s", code, b)
	}
	if code, b := call("POST", "alice", `{"owner":"alice","subject":"bob","path":"项目","perms":"rlum"}`); code != 400 {
		t.Fatalf("admin permission granted: %d %s", code, b)
	}
	if code, b := call("DELETE", "alice", `{"owner":"alice","subject":"bob","path":"项目","perms":"rlu"}`); code != 200 {
		t.Fatalf("revoke: %d %s", code, b)
	}
	if len(s.liveCfg().privateGrants) != 1 || s.liveCfg().privateGrants[0].Subject != "carol" {
		t.Fatal("unrelated grant was changed")
	}
	if code, b := call("DELETE", "alice", `{"owner":"alice","subject":"carol","path":"项目","perms":"r"}`); code != 200 {
		t.Fatalf("remove Carol grant: %d %s", code, b)
	}
	if len(s.liveCfg().privateGrants) != 0 {
		t.Fatal("grant remains")
	}
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `Webd.User rlu "alice" "secret1"`) || !strings.Contains(string(data), `Webd.User rlu "bob" "secret2"`) {
		t.Fatal("self-service update changed existing credentials")
	}

}
