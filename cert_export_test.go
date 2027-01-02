package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"software.sslmate.com/src/go-pkcs12"
)

func TestAccessURLsUsesHTTPSForProtocolMode(t *testing.T) {
	c := &Config{Protocol: "https", Listen: []string{"127.0.0.1:9192"}}
	got := accessURLs(c)
	if len(got) != 1 || got[0] != "https://127.0.0.1:9192/" {
		t.Fatalf("https urls: %v", got)
	}
	c.Protocol = "http"
	got = accessURLs(c)
	if len(got) != 1 || got[0] != "http://127.0.0.1:9192/" {
		t.Fatalf("http urls: %v", got)
	}
}

func TestACMEBundleExportAndDisplayStatus(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		Path: filepath.Join(dir, "web-go.conf"), Root: t.TempDir(),
		Protocol: "https", Listen: []string{"0.0.0.0:9192"},
		WebDAV: true, WebDAVHosts: []string{"dav.example.com"},
		ACMEDomains: []string{"dav.example.com"}, ACMEStaging: true,
	}
	pair := testPair(t, 30)
	state := acmeState{AccountKey: []byte("account-key"), Chain: pair.Certificate, Key: pair.PrivateKey}
	raw, err := json.Marshal(state)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := protectState(raw, false)
	if err != nil {
		t.Fatal(err)
	}
	statePath, err := acmeStatePath(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(statePath) != "web-go.conf.acme-staging" {
		t.Fatalf("state path = %s", statePath)
	}
	if err := os.WriteFile(statePath, enc, 0600); err != nil {
		t.Fatal(err)
	}

	bundle, err := loadCertificateBundle(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Source != "ACME 测试证书" || !bundle.Staging {
		t.Fatalf("bundle source = %+v", bundle.Source)
	}
	if !bytes.Equal(bundle.Chain, pair.Certificate) || !bytes.Equal(bundle.Key, pair.PrivateKey) {
		t.Fatal("exported PEM differs from saved certificate")
	}

	info := describeTLSCertificate(cfg)
	if !info.Configured || info.Source != "ACME 测试证书" || !info.Staging || info.Error != "" {
		t.Fatalf("display info = %+v", info)
	}
	if len(info.Names) != 2 || info.Names[0] != "dav.example.com" || info.NotAfter.IsZero() {
		t.Fatalf("display names/expiry = %+v", info)
	}

	urls := webDAVDisplayURLs(cfg)
	if len(urls) != 1 || urls[0] != "https://dav.example.com:9192/" {
		t.Fatalf("webdav urls = %v", urls)
	}
	lines := tlsStatusLines(cfg)
	if !strings.Contains(lines[0], "测试证书") || !strings.Contains(lines[0], "不受信任") {
		t.Fatalf("certificate status line = %q", lines[0])
	}
	if !strings.Contains(lines[1], "dav.example.com") || !strings.Contains(lines[1], "有效至") {
		t.Fatalf("domain status line = %q", lines[1])
	}
	if !strings.Contains(lines[2], "已启用") || !strings.Contains(lines[2], "dav.example.com") || !strings.Contains(lines[2], "https://") {
		t.Fatalf("webdav status line = %q", lines[2])
	}
}

func TestManualCertificateBundleExport(t *testing.T) {
	dir := t.TempDir()
	pair := testPair(t, 20)
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), pair.Certificate, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), pair.PrivateKey, 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Path: filepath.Join(dir, "web-go.conf"), WebDAVTLSCert: "cert.pem", WebDAVTLSKey: "key.pem"}
	bundle, err := loadCertificateBundle(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Source != "手动证书" || !bytes.Equal(bundle.Chain, pair.Certificate) || !bytes.Equal(bundle.Key, pair.PrivateKey) {
		t.Fatal("manual export mismatch")
	}
	if got := pairedKeyPath(filepath.Join(dir, "dav.example.com.crt.pem")); got != filepath.Join(dir, "dav.example.com.key.pem") {
		t.Fatalf("paired key path = %s", got)
	}
}

func TestBuildPKCS12(t *testing.T) {
	pair := testPair(t, 30)
	bundle := certificateBundle{Chain: pair.Certificate, Key: pair.PrivateKey, Source: "test"}
	data, err := buildPKCS12(bundle, "test-pass")
	if err != nil {
		t.Fatal(err)
	}
	key, cert, cas, err := pkcs12.DecodeChain(data, "test-pass")
	if err != nil {
		t.Fatal(err)
	}
	if key == nil || cert == nil || cert.Subject.CommonName != "" || len(cert.DNSNames) != 2 {
		t.Fatalf("decoded pkcs12 cert=%+v cas=%d", cert, len(cas))
	}
	if _, _, _, err := pkcs12.DecodeChain(data, "wrong-pass"); err == nil {
		t.Fatal("wrong password decoded PKCS#12")
	}
}
