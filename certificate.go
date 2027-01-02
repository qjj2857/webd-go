package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/providers/dns/alidns"
	"github.com/go-acme/lego/v4/registration"
)

var errACMEForeignState = errors.New("ACME state belongs to another Windows machine/user")

// One atomic state file keeps the certificate and its matching private key together.
type acmeState struct {
	AccountKey   []byte
	Registration *registration.Resource
	Chain, Key   []byte
}
type certUser struct {
	email string
	key   *ecdsa.PrivateKey
	reg   *registration.Resource
}

func (u *certUser) GetEmail() string                        { return u.email }
func (u *certUser) GetRegistration() *registration.Resource { return u.reg }
func (u *certUser) GetPrivateKey() crypto.PrivateKey        { return u.key }

type certManager struct {
	cfg      *Config
	file     string
	state    acmeState
	active   atomic.Pointer[tls.Certificate]
	imported bool
	issue    func(*certManager) (*certificate.Resource, error)
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validateACME(cfg *Config) error {
	if !cfg.ACMEAgree {
		return errors.New("Webd.ACME.AgreeTOS must explicitly accept Let's Encrypt terms")
	}
	if cfg.WebDAVTLSCert != "" || cfg.WebDAVTLSKey != "" {
		return errors.New("choose either manual TLS or ACME")
	}
	addr, err := mail.ParseAddress(cfg.ACMEEmail)
	if err != nil || addr.Address != cfg.ACMEEmail {
		return errors.New("invalid ACME email")
	}
	if len(cfg.ACMEDomains) == 0 || len(cfg.ACMEDomains) > 100 {
		return errors.New("expected 1 to 100 ACME names")
	}
	seen := map[string]bool{}
	for _, name := range cfg.ACMEDomains {
		host := strings.TrimPrefix(name, "*.")
		if seen[name] || len(name) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
			return errors.New("invalid or duplicate ACME name")
		}
		seen[name] = true
		for _, label := range strings.Split(host, ".") {
			if !dnsLabel.MatchString(label) {
				return errors.New("expected lowercase ASCII DNS names")
			}
		}
	}
	return nil
}
func (m *certManager) save(state acmeState) error {
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	data, err = protectState(data, false)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(m.file), ".acme-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), m.file); err != nil {
		return err
	}
	m.state = state
	if m.cfg.ACMEExportPEM && len(state.Chain) > 0 && len(state.Key) > 0 {
		if exportErr := m.writeExportedPEM(state); exportErr != nil {
			dlog("ACME PEM export failed: %v", exportErr)
		}
	}
	return nil
}

func (m *certManager) writeExportedPEM(state acmeState) error {
	certPath, keyPath := exportedCertificatePaths(m.cfg)
	if certPath == "" || keyPath == "" {
		return errors.New("missing config file path")
	}
	if err := atomicConfigReplaceNoBackup(certPath, state.Chain); err != nil {
		return err
	}
	if err := atomicConfigReplaceNoBackup(keyPath, state.Key); err != nil {
		return err
	}
	dlog("exported ACME certificate PEM: cert=%s key=%s", certPath, keyPath)
	return nil
}

func (m *certManager) loadImported() error {
	certPath, keyPath := exportedCertificatePaths(m.cfg)
	if certPath == "" || keyPath == "" {
		return errors.New("missing config file path")
	}
	chain, err := os.ReadFile(certPath)
	if err != nil {
		return err
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil {
		return err
	}
	if !m.usable(&pair) {
		return errors.New("exported certificate is expired or does not cover ACME domains")
	}
	m.active.Store(&pair)
	return nil
}
func (m *certManager) load() error {
	data, err := os.ReadFile(m.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	data, err = protectState(data, true)
	if err != nil {
		return fmt.Errorf("%w: %v", errACMEForeignState, err)
	}
	if err = json.Unmarshal(data, &m.state); err != nil {
		return err
	}
	if len(m.state.Chain) > 0 {
		pair, err := tls.X509KeyPair(m.state.Chain, m.state.Key)
		if err != nil {
			return err
		}
		if m.usable(&pair) {
			m.active.Store(&pair)
		}
	}
	return nil
}
func (m *certManager) usable(pair *tls.Certificate) bool {
	leaf := pair.Leaf
	now := time.Now()
	if leaf == nil || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return false
	}
	for _, name := range m.cfg.ACMEDomains {
		if !slices.Contains(leaf.DNSNames, name) {
			return false
		}
	}
	return true
}
func (m *certManager) refresh() error {
	if old := m.active.Load(); old != nil && m.usable(old) {
		lifetime := old.Leaf.NotAfter.Sub(old.Leaf.NotBefore)
		if time.Until(old.Leaf.NotAfter) > min(30*24*time.Hour, lifetime/3) {
			return nil
		}
	}
	res, err := m.issue(m)
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(res.Certificate, res.PrivateKey)
	if err != nil || !m.usable(&pair) {
		return errors.New("invalid ACME certificate or names")
	}
	next := m.state
	next.Chain = res.Certificate
	next.Key = res.PrivateKey
	if err = m.save(next); err != nil {
		return err
	}
	m.active.Store(&pair)
	return nil
}
func configDiskPath(cfg *Config) string {
	if cfg == nil {
		return ""
	}
	if cfg.configAbsPath != "" {
		return cfg.configAbsPath
	}
	if cfg.Path == "" {
		return ""
	}
	if abs, err := filepath.Abs(cfg.Path); err == nil {
		return abs
	}
	return cfg.Path
}

func acmeHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 3 * time.Minute,
		Transport: &http.Transport{
			Proxy: http.ProxyFromEnvironment,
			DialContext: (&net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout:   90 * time.Second,
			ResponseHeaderTimeout: 90 * time.Second,
			IdleConnTimeout:       90 * time.Second,
			ExpectContinueTimeout: time.Second,
		},
	}
}

func transientACMEError(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && (ne.Timeout() || ne.Temporary()) {
		return true
	}
	s := strings.ToLower(err.Error())
	for _, part := range []string{
		"timeout", "timed out", "tls handshake", "connection reset",
		"connection refused", "unexpected eof", "temporary failure",
		"server misbehaving", "network is unreachable", "no such host",
		"context deadline exceeded",
	} {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

func obtainAliyunCertificate(m *certManager) (*certificate.Resource, error) {
	cfg := m.cfg
	dns := alidns.NewDefaultConfig()
	dns.APIKey = os.Getenv("WEBD_ALI_ACCESS_KEY_ID")
	dns.SecretKey = os.Getenv("WEBD_ALI_ACCESS_KEY_SECRET")
	if dns.APIKey == "" || dns.SecretKey == "" {
		if id, secret, err := loadAliCredentials(configDiskPath(cfg)); err == nil {
			dns.APIKey, dns.SecretKey = id, secret
		}
	}
	if dns.APIKey == "" || dns.SecretKey == "" {
		return nil, errors.New("missing AliDNS process credentials")
	}
	provider, err := alidns.NewDNSProviderConfig(dns)
	if err != nil {
		return nil, fmt.Errorf("AliDNS setup failed: %w", err)
	}
	if len(m.state.AccountKey) == 0 {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		next := m.state
		next.AccountKey, err = x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		next.Registration = nil
		if err = m.save(next); err != nil {
			return nil, err
		}
	}
	key, err := x509.ParseECPrivateKey(m.state.AccountKey)
	if err != nil {
		return nil, err
	}
	user := &certUser{cfg.ACMEEmail, key, m.state.Registration}
	opts := lego.NewConfig(user)
	opts.HTTPClient = acmeHTTPClient()
	if cfg.ACMEStaging {
		opts.CADirURL = lego.LEDirectoryStaging
	}
	client, err := lego.NewClient(opts)
	if err != nil {
		return nil, fmt.Errorf("ACME client setup failed: %w", err)
	}
	if user.reg == nil {
		user.reg, err = client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: cfg.ACMEAgree})
		if err != nil {
			return nil, fmt.Errorf("ACME registration failed: %w", err)
		}
		next := m.state
		next.Registration = user.reg
		if err = m.save(next); err != nil {
			return nil, err
		}
	}
	if err = client.Challenge.SetDNS01Provider(provider); err != nil {
		return nil, fmt.Errorf("DNS challenge setup failed: %w", err)
	}
	result, err := client.Certificate.Obtain(certificate.ObtainRequest{Domains: cfg.ACMEDomains, Bundle: true})
	if err != nil {
		return nil, fmt.Errorf("ACME DNS-01 issuance failed: %w", err)
	}
	return result, nil
}

func newCertManager(cfg *Config) (*certManager, error) {
	return newCertManagerMode(cfg, true)
}

// loadCertManager loads manual certificates or cached ACME state without
// initiating network issuance.
func loadCertManager(cfg *Config) (*certManager, error) {
	return newCertManagerMode(cfg, false)
}

func newCertManagerMode(cfg *Config, issueNow bool) (*certManager, error) {
	m := &certManager{cfg: cfg, issue: obtainAliyunCertificate}
	if len(cfg.ACMEDomains) == 0 {
		cert, key := webDAVTLSFiles(cfg)
		if cert == "" && key == "" {
			return nil, nil
		}
		if err := m.manual(cert, key); err != nil {
			return nil, err
		}
		for _, host := range cfg.WebDAVHosts {
			if err := m.active.Load().Leaf.VerifyHostname(hostOnly(host)); err != nil {
				return nil, errors.New("manual certificate does not cover WebDAV Host")
			}
		}
		return m, nil
	}
	if err := validateACME(cfg); err != nil {
		return nil, err
	}
	abs := configDiskPath(cfg)
	if abs == "" {
		return nil, errors.New("missing config file path")
	}
	dir, err := resolvedFilePath(filepath.Dir(abs))
	if err != nil {
		return nil, err
	}
	root, err := resolvedFilePath(cfg.Root)
	if err != nil {
		return nil, err
	}
	if rel, err := filepath.Rel(root, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, errors.New("ACME configuration directory must be outside shared root")
	}
	m.file, err = acmeStatePath(cfg)
	if err != nil {
		return nil, err
	}
	loadErr := m.load()
	foreignState := errors.Is(loadErr, errACMEForeignState)
	if loadErr != nil {
		if !foreignState {
			return nil, loadErr
		}
		if !cfg.ACMEExportPEM {
			return nil, errors.New("检测到本机无法解密 ACME 状态，已判定为从机；请开启 Webd.ACME.ExportPEM 并同步导入证书，或删除本机 .acme 文件后重新签发")
		}
		dlog("ACME state decrypt failed: treating this machine as secondary/import host")
	}
	if m.active.Load() == nil && cfg.ACMEExportPEM {
		if importErr := m.loadImported(); importErr == nil {
			m.imported = true
			certPath, _ := exportedCertificatePaths(cfg)
			dlog("loaded imported ACME certificate: %s", certPath)
		} else if foreignState {
			return nil, fmt.Errorf("检测到本机无法解密 ACME 状态，已判定为从机；导入证书不可用: %v", importErr)
		} else if !os.IsNotExist(importErr) {
			dlog("imported ACME certificate unavailable: %v", importErr)
		}
	}
	if m.active.Load() == nil && issueNow {
		if err = issueInitialCertificate(m, nil); err != nil {
			return nil, err
		}
	}
	if !m.imported && m.active.Load() != nil && cfg.ACMEExportPEM && len(m.state.Chain) > 0 && len(m.state.Key) > 0 {
		if exportErr := m.writeExportedPEM(m.state); exportErr != nil {
			dlog("ACME PEM export failed: %v", exportErr)
		}
	}
	return m, nil
}
func issueInitialCertificate(m *certManager, notify func(string)) error {
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		err = m.refresh()
		if err == nil {
			return nil
		}
		if attempt == 3 || !transientACMEError(err) {
			return err
		}
		msg := fmt.Sprintf("TLS certificate issuance attempt %d/3 failed: %v; retrying in %ds", attempt, err, attempt*5)
		dlog("%s", msg)
		if notify != nil {
			notify(msg)
		}
		time.Sleep(time.Duration(attempt*5) * time.Second)
	}
	return err
}

func (m *certManager) manual(cert, key string) error {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return err
	}
	if !m.usable(&pair) {
		return errors.New("certificate outside validity period")
	}
	m.active.Store(&pair)
	return nil
}
func (m *certManager) tlsConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return m.active.Load(), nil }}
}
func (m *certManager) watch(done <-chan struct{}) {
	interval := time.Minute
	if m.file != "" && !m.imported {
		interval = 12 * time.Hour
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-done:
			return
		case <-timer.C:
			var err error
			switch {
			case m.imported:
				err = m.loadImported()
			case m.file != "":
				err = m.refresh()
			default:
				err = m.manual(webDAVTLSFiles(m.cfg))
			}
			if err != nil {
				log.Printf("WebDAV TLS: keeping previous certificate: %v", err)
			}
			if pair := m.active.Load(); pair != nil && pair.Leaf != nil && time.Until(pair.Leaf.NotAfter) < 7*24*time.Hour {
				log.Printf("WebDAV TLS expires %s", pair.Leaf.NotAfter)
			}
			timer.Reset(interval)
		}
	}
}
