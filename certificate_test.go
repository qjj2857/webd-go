package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"github.com/go-acme/lego/v4/certificate"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func testPair(t *testing.T, days int) *certificate.Resource {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	leaf := &x509.Certificate{DNSNames: []string{"dav.example.com", "*.example.com"}, SerialNumber: big.NewInt(int64(days)), NotBefore: now.Add(-60 * 24 * time.Hour), NotAfter: now.Add(time.Duration(days) * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return &certificate.Resource{Certificate: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), PrivateKey: pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: key})}
}
func TestACMERenewal(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{Path: filepath.Join(dir, "webd.conf"), Root: t.TempDir()}
	if err := os.WriteFile(cfg.Path, []byte("Webd.ACME.Domains dav.example.com *.example.com\nWebd.ACME.Email ops@example.com\nWebd.ACME.Staging true\nWebd.ACME.AgreeTOS true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := loadConfigFile(cfg, cfg.Path); err != nil {
		t.Fatal(err)
	}
	if !cfg.ACMEStaging || len(cfg.ACMEDomains) != 2 {
		t.Fatal("config")
	}
	if err := validateACME(cfg); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEBD_ALI_ACCESS_KEY_ID", "")
	t.Setenv("WEBD_ALI_ACCESS_KEY_SECRET", "")
	m := &certManager{cfg: cfg, file: cfg.Path + ".acme-staging"}
	old := testPair(t, 1)
	m.issue = func(*certManager) (*certificate.Resource, error) { return old, nil }
	if err := m.refresh(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(m.file)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" && bytes.Contains(data, []byte("AccountKey")) {
		t.Fatal("unencrypted state")
	}
	m, err = newCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	before := m.active.Load()
	m.issue = func(*certManager) (*certificate.Resource, error) { return nil, errors.New("offline") }
	if m.refresh() == nil || m.active.Load() != before {
		t.Fatal("discarded active pair")
	}
	next := testPair(t, 90)
	m.issue = func(*certManager) (*certificate.Resource, error) { return next, nil }
	file := m.file
	m.file = filepath.Join(dir, "missing", "x")
	if m.refresh() == nil || m.active.Load() != before {
		t.Fatal("published before save")
	}
	m.file = file
	if err = m.refresh(); err != nil || m.active.Load() == before {
		t.Fatal("renewal", err)
	}
	m.issue = nil
	if err = m.refresh(); err != nil {
		t.Fatal(err)
	}
	cfg.ACMEStaging = false
	if _, err = newCertManager(cfg); err == nil {
		t.Fatal("production reused staging")
	}
	cfg.Root = dir
	if _, err = newCertManager(cfg); err == nil || !bytes.Contains([]byte(err.Error()), []byte("outside")) {
		t.Fatal(err)
	}
}
func TestACMEValidation(t *testing.T) {
	cfg := &Config{ACMEEmail: "a@example.com", ACMEAgree: true}
	for _, name := range []string{"bad", "*.*.example.com", "a..com", "-a.com", "127.0.0.1", "x/y.com"} {
		cfg.ACMEDomains = []string{name}
		if validateACME(cfg) == nil {
			t.Error(name)
		}
	}
	cfg.ACMEDomains = []string{"dav.example.com"}
	cfg.ACMEAgree = false
	if validateACME(cfg) == nil {
		t.Fatal("missing consent")
	}
}
func TestWebDAVManualTLS(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{Path: filepath.Join(dir, "webd.conf"), WebDAVTLSCert: "cert.pem", WebDAVTLSKey: "key.pem"}
	cert, key := webDAVTLSFiles(cfg)
	write := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	first := testPair(t, 2)
	second := testPair(t, 3)
	write(cert, first.Certificate)
	write(key, first.PrivateKey)
	m, err := newCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = m.tlsConfig()
	srv.StartTLS()
	defer srv.Close()
	check := func(pair *certificate.Resource) {
		t.Helper()
		roots := x509.NewCertPool()
		roots.AppendCertsFromPEM(pair.Certificate)
		conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{RootCAs: roots, ServerName: "dav.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
	}
	check(first)
	write(cert, second.Certificate)
	if m.manual(cert, key) == nil {
		t.Fatal("mismatched key")
	}
	check(first)
	write(key, second.PrivateKey)
	if err = m.manual(cert, key); err != nil {
		t.Fatal(err)
	}
	check(second)
}

func TestTransientACMEErrorDetection(t *testing.T) {
	if !transientACMEError(errors.New("Get https://acme-v02.api.letsencrypt.org/directory: net/http: TLS handshake timeout")) {
		t.Fatal("TLS handshake timeout not classified as transient")
	}
	if !transientACMEError(errors.New("Post authz: net/http: timeout awaiting response headers")) {
		t.Fatal("response header timeout not classified as transient")
	}
	if transientACMEError(errors.New("missing AliDNS process credentials")) {
		t.Fatal("missing credentials classified as transient")
	}
	if transientACMEError(errors.New("manual certificate does not cover WebDAV Host")) {
		t.Fatal("configuration error classified as transient")
	}
	if c := acmeHTTPClient(); c.Timeout < 2*time.Minute || c.Transport == nil {
		t.Fatal("ACME HTTP client timeout too short")
	}
}

func TestLoadCertManagerDoesNotIssueNetworkCertificate(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		Path: filepath.Join(dir, "web-go.conf"), Root: t.TempDir(), WebDAV: true,
		ACMEDomains: []string{"dav.example.com"}, ACMEEmail: "ops@example.com",
		ACMEStaging: true, ACMEAgree: true,
	}
	t.Setenv("WEBD_ALI_ACCESS_KEY_ID", "")
	t.Setenv("WEBD_ALI_ACCESS_KEY_SECRET", "")
	m, err := loadCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if m == nil || m.active.Load() != nil {
		t.Fatalf("loadCertManager should return a pending manager: %#v", m)
	}
	if _, err = newCertManager(cfg); err == nil || !bytes.Contains([]byte(err.Error()), []byte("missing AliDNS")) {
		t.Fatalf("newCertManager should still attempt issuance: %v", err)
	}
}

func TestACMEExportPEMAndSecondaryImport(t *testing.T) {
	dir := t.TempDir()
	root := t.TempDir()
	cfgPath := filepath.Join(dir, "web-go.conf")
	cfg := &Config{
		Path: cfgPath, Root: root,
		WebDAV: true, ACMEDomains: []string{"dav.example.com", "*.example.com"},
		ACMEEmail: "ops@example.com", ACMEStaging: true, ACMEAgree: true,
		ACMEExportPEM: true,
	}
	t.Setenv("WEBD_ALI_ACCESS_KEY_ID", "")
	t.Setenv("WEBD_ALI_ACCESS_KEY_SECRET", "")
	first := testPair(t, 60)
	primary := &certManager{cfg: cfg, file: cfgPath + ".acme-staging"}
	if err := primary.save(acmeState{Chain: first.Certificate, Key: first.PrivateKey}); err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := exportedCertificatePaths(cfg)
	if certPath != cfgPath+".crt.pem" || keyPath != cfgPath+".key.pem" {
		t.Fatalf("export paths = %q %q", certPath, keyPath)
	}
	if got, err := os.ReadFile(certPath); err != nil || !bytes.Equal(got, first.Certificate) {
		t.Fatalf("exported cert = %v err=%v", len(got), err)
	}
	if got, err := os.ReadFile(keyPath); err != nil || !bytes.Equal(got, first.PrivateKey) {
		t.Fatalf("exported key = %v err=%v", len(got), err)
	}

	// Simulate the secondary machine: no local ACME state/credentials, only
	// the synced exported PEM files. It must load the certificate without
	// initiating ACME issuance.
	if err := os.Remove(primary.file); err != nil {
		t.Fatal(err)
	}
	secondary, err := loadCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if secondary == nil || secondary.active.Load() == nil || !secondary.imported {
		t.Fatalf("secondary did not import exported certificate: %+v", secondary)
	}
	if secondary.active.Load().Leaf == nil || !slices.Contains(secondary.active.Load().Leaf.DNSNames, "dav.example.com") {
		t.Fatal("imported leaf names missing")
	}
	bundle, err := loadCertificateBundle(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(bundle.Source, "导入") || !bytes.Equal(bundle.Chain, first.Certificate) {
		t.Fatalf("imported bundle = %q %d", bundle.Source, len(bundle.Chain))
	}

	// Primary renews and replaces the exported files; the secondary watch
	// path must pick them up without restarting.
	second := testPair(t, 90)
	if err := primary.save(acmeState{Chain: second.Certificate, Key: second.PrivateKey}); err != nil {
		t.Fatal(err)
	}
	if err := secondary.loadImported(); err != nil {
		t.Fatal(err)
	}
	renewed, err := loadCertificateBundle(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(renewed.Chain, second.Certificate) {
		t.Fatal("secondary did not reload renewed exported certificate")
	}
}

func TestRewritePreservesACMEExportPEM(t *testing.T) {
	old := []byte("Webd.ACME.ExportPEM true\nWebd.Protocol https\nWebd.Listen 0.0.0.0:443\nWebd.WebDAV.Host dav.example.com\n")
	cfg := &Config{Protocol: "https", Listen: []string{"0.0.0.0:443"}, WebDAV: true, WebDAVHosts: []string{"dav.example.com"}, ACMEDomains: []string{"dav.example.com"}, ACMEEmail: "a@example.com", ACMEAgree: true, ACMEExportPEM: true}
	out := rewriteTLSConfig(old, cfg)
	if !bytes.Contains(out, []byte("Webd.ACME.ExportPEM true")) {
		t.Fatalf("export option lost: %s", out)
	}
}

func TestForeignACMEStateTreatedAsSecondaryHost(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{
		Path: filepath.Join(dir, "web-go.conf"), Root: t.TempDir(), WebDAV: true,
		ACMEDomains: []string{"dav.example.com"}, ACMEEmail: "ops@example.com",
		ACMEStaging: true, ACMEAgree: true, ACMEExportPEM: true,
	}
	t.Setenv("WEBD_ALI_ACCESS_KEY_ID", "")
	t.Setenv("WEBD_ALI_ACCESS_KEY_SECRET", "")
	statePath, err := acmeStatePath(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Garbage state file simulates a DPAPI state synced from another machine.
	if err := os.WriteFile(statePath, []byte("foreign-dpapi-state"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = loadCertManager(cfg); err == nil || !strings.Contains(err.Error(), "从机") {
		t.Fatalf("foreign state without imported PEM = %v", err)
	}

	pair := testPair(t, 30)
	certPath, keyPath := exportedCertificatePaths(cfg)
	if err := os.WriteFile(certPath, pair.Certificate, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pair.PrivateKey, 0600); err != nil {
		t.Fatal(err)
	}
	m, err := loadCertManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if m == nil || !m.imported || m.active.Load() == nil {
		t.Fatalf("secondary did not import certificate: %+v", m)
	}
}
