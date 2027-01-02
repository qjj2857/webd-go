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

func TestPrepareTLSConfigForSaveDropsLegacySettings(t *testing.T) {
	httpsCfg := &Config{
		Protocol: "https", Listen: []string{"0.0.0.0:8443"},
		WebDAV: true, WebDAVHosts: []string{"dav.example.com"},
		WebDAVListen: []string{"0.0.0.0:9193"},
		ACMEDomains:  []string{"dav.example.com"}, ACMEEmail: "ops@example.com", ACMEAgree: true,
	}
	prepareTLSConfigForSave(httpsCfg)
	if len(httpsCfg.WebDAVListen) != 0 {
		t.Fatalf("HTTPS kept legacy WebDAV listener: %v", httpsCfg.WebDAVListen)
	}
	if err := validateProtocol(httpsCfg); err != nil {
		t.Fatalf("HTTPS config should validate after normalization: %v", err)
	}

	httpCfg := &Config{
		Protocol: "http", Listen: []string{"0.0.0.0:8080"}, WebDAV: true,
		WebDAVListen: []string{"0.0.0.0:9193"},
		ACMEDomains:  []string{"dav.example.com"}, ACMEEmail: "ops@example.com",
		ACMEStaging: true, ACMEAgree: true,
		WebDAVTLSCert: "cert.pem", WebDAVTLSKey: "key.pem",
	}
	prepareTLSConfigForSave(httpCfg)
	if len(httpCfg.WebDAVListen) != 0 || len(httpCfg.ACMEDomains) != 0 || httpCfg.ACMEEmail != "" ||
		httpCfg.ACMEStaging || httpCfg.ACMEAgree || httpCfg.WebDAVTLSCert != "" || httpCfg.WebDAVTLSKey != "" {
		t.Fatalf("HTTP kept TLS-only settings: %+v", httpCfg)
	}
	if err := validateProtocol(httpCfg); err != nil {
		t.Fatalf("HTTP config should validate after normalization: %v", err)
	}

	compatCfg := &Config{Protocol: "", Listen: []string{"0.0.0.0:9192"}, WebDAV: true, WebDAVListen: []string{"0.0.0.0:9193"}}
	prepareTLSConfigForSave(compatCfg)
	if len(compatCfg.WebDAVListen) != 1 {
		t.Fatalf("compat mode lost WebDAV listener: %v", compatCfg.WebDAVListen)
	}
}
