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

func TestBanCreatesAdminAlertAndAcknowledges(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("LOCALAPPDATA", cache)
	root := t.TempDir()
	config := filepath.Join(t.TempDir(), "web-go.conf")
	if err := os.WriteFile(config, []byte("Webd.Root \""+filepath.ToSlash(root)+"\"\nWebd.User rlu admin password\nWebd.Admin admin\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfigPath(config)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(cfg)
	if s.recordFail("192.0.2.44") || s.recordFail("192.0.2.44") || !s.recordFail("192.0.2.44") {
		t.Fatal("web failure threshold did not ban")
	}
	list := httptest.NewRequest("GET", "/api/admin/alerts?unacked=true", nil)
	list.SetBasicAuth("admin", "password")
	list.RemoteAddr = "127.0.0.1:1234"
	w := httptest.NewRecorder()
	s.handleAdminAlerts(w, list)
	if w.Code != 200 {
		t.Fatalf("list %d %s", w.Code, w.Body)
	}
	var result struct {
		Alerts []alertRecord `json:"alerts"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil || len(result.Alerts) != 1 {
		t.Fatalf("alerts %#v %v", result, err)
	}
	a := result.Alerts[0]
	if a.Kind != "web-login-ban" || a.IP != "192.0.2.44" || a.Until.Before(time.Now()) {
		t.Fatalf("bad alert %#v", a)
	}
	ack := httptest.NewRequest("POST", "/api/admin/alerts", strings.NewReader(`{"id":"`+a.ID+`"}`))
	ack.SetBasicAuth("admin", "password")
	ack.RemoteAddr = "127.0.0.1:1234"
	w = httptest.NewRecorder()
	s.handleAdminAlerts(w, ack)
	if w.Code != 200 {
		t.Fatalf("ack %d %s", w.Code, w.Body)
	}
	list = httptest.NewRequest("GET", "/api/admin/alerts?unacked=true", nil)
	list.SetBasicAuth("admin", "password")
	list.RemoteAddr = "127.0.0.1:1234"
	w = httptest.NewRecorder()
	s.handleAdminAlerts(w, list)
	if w.Code != 200 {
		t.Fatalf("unacked %d %s", w.Code, w.Body)
	}
	if err = json.Unmarshal(w.Body.Bytes(), &result); err != nil || len(result.Alerts) != 0 {
		t.Fatalf("unacked %#v %v", result, err)
	}
	bad := httptest.NewRequest("GET", "/api/admin/alerts", nil)
	bad.SetBasicAuth("nobody", "wrong")
	bad.RemoteAddr = "127.0.0.1:1234"
	w = httptest.NewRecorder()
	s.handleAdminAlerts(w, bad)
	if w.Code == 200 {
		t.Fatal("unauthorized alert read")
	}
}
func TestAlertLogLimit(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	s := newServer(&Config{Root: t.TempDir()})
	if err := os.MkdirAll(filepath.Dir(s.alertPath()), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.alertPath(), make([]byte, alertMaxBytes), 0600); err != nil {
		t.Fatal(err)
	}
	s.recordAlert("test", "192.0.2.1", "bounded", time.Now())
	st, err := os.Stat(s.alertPath())
	if err != nil || st.Size() != alertMaxBytes {
		t.Fatalf("alert log size %v %v", st, err)
	}
}
func TestBasicAuthBanAlert(t *testing.T) {
	t.Setenv("LOCALAPPDATA", t.TempDir())
	s := newServer(&Config{Root: t.TempDir()})
	for i := 1; i < basicFailThreshold; i++ {
		if s.recordBasicFail("192.0.2.55") {
			t.Fatalf("banned early at %d", i)
		}
	}
	if !s.recordBasicFail("192.0.2.55") {
		t.Fatal("threshold did not ban")
	}
	s.auditMu.Lock()
	records, err := s.loadAlertsLocked()
	s.auditMu.Unlock()
	if err != nil || len(records) != 1 || records[0].Kind != "basic-auth-ban" {
		t.Fatalf("%#v %v", records, err)
	}
}
