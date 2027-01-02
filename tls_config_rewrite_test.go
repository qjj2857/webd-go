package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestSplitConfigListKeepsDualSuffix(t *testing.T) {
	got := splitConfigList("[::]:9212,Dual,127.0.0.1:8443")
	want := []string{"[::]:9212,Dual", "127.0.0.1:8443"}
	if len(got) != len(want) {
		t.Fatalf("split=%v want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("split=%v want %v", got, want)
		}
	}
}

func TestRewriteTLSConfigPreservesSettingsAndSwitchesDAVMode(t *testing.T) {
	old := []byte(`# keep note
Webd.User rluSD admin secret
Webd.Share docs "Docs" data
Webd.WebDAV.Listen 0.0.0.0:9213
Webd.Protocol http
Webd.Listen 0.0.0.0:9212
Webd.WebDAV true
`)
	cfg := &Config{Protocol: "https", Listen: []string{"[::]:8443,Dual"}, WebDAV: true, WebDAVHosts: []string{"dav.example.com"}, ACMEDomains: []string{"files.example.com", "dav.example.com"}, ACMEEmail: "ops@example.com", ACMEAgree: true}
	first := rewriteTLSConfig(old, cfg)
	if strings.Contains(string(first), "Webd.WebDAV.Listen") {
		t.Fatalf("unified mode retained legacy listener: %s", first)
	}
	if !strings.Contains(string(first), "Webd.User rluSD admin secret") || !strings.Contains(string(first), "# keep note") {
		t.Fatalf("unrelated settings lost: %s", first)
	}
	loaded, err := loadConfigForReload(first, cliOverrides{})
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Protocol != "https" || len(loaded.Listen) != 1 || loaded.Listen[0] != "[::]:8443,Dual" || !loaded.WebDAV {
		t.Fatalf("loaded TLS config: %+v", loaded)
	}
	second := rewriteTLSConfig(first, cfg)
	if !bytes.Equal(first, second) {
		t.Fatalf("rewrite is not idempotent:\n%s\n%s", first, second)
	}
	cfg.Protocol = ""
	cfg.WebDAVListen = []string{"127.0.0.1:9213"}
	compat := rewriteTLSConfig(first, cfg)
	if !strings.Contains(string(compat), `Webd.WebDAV.Listen "127.0.0.1:9213"`) {
		t.Fatalf("compat listener missing: %s", compat)
	}
	cfg.WebDAV = false
	disabled := rewriteTLSConfig(compat, cfg)
	if strings.Contains(string(disabled), "Webd.WebDAV true") || strings.Contains(string(disabled), "Webd.WebDAV.Listen") {
		t.Fatalf("disabled DAV remained enabled: %s", disabled)
	}
}

func TestValidateProtocolRejectsMixedCertificateModes(t *testing.T) {
	cfg := &Config{Protocol: "https", WebDAV: true, WebDAVHosts: []string{"dav.example.com"}, WebDAVTLSCert: "cert.pem", WebDAVTLSKey: "key.pem", ACMEDomains: []string{"dav.example.com"}, ACMEEmail: "ops@example.com", ACMEAgree: true}
	if err := validateProtocol(cfg); err == nil {
		t.Fatal("mixed manual TLS and ACME accepted")
	}
}
