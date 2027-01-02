package main

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func exportedCertificatePaths(cfg *Config) (cert, key string) {
	base := configDiskPath(cfg)
	if base == "" {
		return "", ""
	}
	return base + ".crt.pem", base + ".key.pem"
}

// certificateBundle is the PEM material exported for use by other programs.
type certificateBundle struct {
	Chain   []byte
	Key     []byte
	Source  string
	Staging bool
}

func acmeStatePath(cfg *Config) (string, error) {
	abs := configDiskPath(cfg)
	if abs == "" {
		return "", errors.New("missing config file path")
	}
	dir, err := resolvedFilePath(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	suffix := ".acme"
	if cfg.ACMEStaging {
		suffix += "-staging"
	}
	return filepath.Join(dir, filepath.Base(abs)+suffix), nil
}

// loadCertificateBundle returns the currently saved certificate chain and
// private key for manual or ACME configurations. It never initiates issuance.
func loadCertificateBundle(cfg *Config) (certificateBundle, error) {
	if cfg == nil {
		return certificateBundle{}, errors.New("缺少配置")
	}
	if len(cfg.ACMEDomains) > 0 {
		source := "ACME 正式证书"
		if cfg.ACMEStaging {
			source = "ACME 测试证书"
		}
		var stateErr error
		file, err := acmeStatePath(cfg)
		if err != nil {
			stateErr = err
		} else {
			data, readErr := os.ReadFile(file)
			if readErr != nil {
				stateErr = readErr
			} else {
				raw, decryptErr := protectState(data, true)
				if decryptErr != nil {
					stateErr = errors.New("无法解密 ACME 证书状态（请使用保存凭据的同一 Windows 账号）")
				} else {
					var state acmeState
					if unmarshalErr := json.Unmarshal(raw, &state); unmarshalErr != nil {
						stateErr = errors.New("ACME 证书状态文件格式无效")
					} else if len(state.Chain) == 0 || len(state.Key) == 0 {
						stateErr = errors.New("ACME 证书尚未签发完成")
					} else if _, pairErr := tls.X509KeyPair(state.Chain, state.Key); pairErr != nil {
						stateErr = fmt.Errorf("ACME 证书与私钥不匹配: %w", pairErr)
					} else {
						return certificateBundle{Chain: state.Chain, Key: state.Key, Source: source, Staging: cfg.ACMEStaging}, nil
					}
				}
			}
		}
		if cfg.ACMEExportPEM {
			certPath, keyPath := exportedCertificatePaths(cfg)
			if chain, certErr := os.ReadFile(certPath); certErr == nil {
				if key, keyErr := os.ReadFile(keyPath); keyErr == nil {
					if _, pairErr := tls.X509KeyPair(chain, key); pairErr == nil {
						return certificateBundle{Chain: chain, Key: key, Source: source + "（导入）", Staging: cfg.ACMEStaging}, nil
					}
				}
			}
		}
		if stateErr == nil || os.IsNotExist(stateErr) {
			return certificateBundle{}, errors.New("尚未签发 ACME 证书")
		}
		return certificateBundle{}, stateErr
	}

	certPath, keyPath := webDAVTLSFiles(cfg)
	if certPath == "" || keyPath == "" {
		return certificateBundle{}, errors.New("尚未配置证书和私钥")
	}
	chain, err := os.ReadFile(certPath)
	if err != nil {
		return certificateBundle{}, fmt.Errorf("读取证书失败: %w", err)
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return certificateBundle{}, fmt.Errorf("读取私钥失败: %w", err)
	}
	if _, err := tls.X509KeyPair(chain, key); err != nil {
		return certificateBundle{}, fmt.Errorf("证书与私钥不匹配: %w", err)
	}
	return certificateBundle{Chain: chain, Key: key, Source: "手动证书"}, nil
}

func buildPKCS12(bundle certificateBundle, password string) ([]byte, error) {
	pair, err := tls.X509KeyPair(bundle.Chain, bundle.Key)
	if err != nil {
		return nil, fmt.Errorf("证书与私钥不匹配: %w", err)
	}
	var certs []*x509.Certificate
	rest := bundle.Chain
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("解析证书链失败: %w", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, errors.New("证书链中没有有效证书")
	}
	return pkcs12.Modern2023.Encode(pair.PrivateKey, certs[0], certs[1:], password)
}

func (b certificateBundle) leaf() (*x509.Certificate, error) {
	block, _ := pem.Decode(b.Chain)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("证书文件中没有有效的 CERTIFICATE PEM 块")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}
	return leaf, nil
}

func tlsConfiguredForDisplay(cfg *Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.Protocol == "https" {
		return true
	}
	if cfg.Protocol == "" && (len(cfg.ACMEDomains) > 0 || cfg.WebDAVTLSCert != "" || cfg.WebDAVTLSKey != "") {
		return true
	}
	return false
}

type tlsDisplayInfo struct {
	Configured bool
	Source     string
	Issuer     string
	Names      []string
	NotAfter   time.Time
	Staging    bool
	Error      string
}

func describeTLSCertificate(cfg *Config) tlsDisplayInfo {
	if !tlsConfiguredForDisplay(cfg) {
		return tlsDisplayInfo{}
	}
	info := tlsDisplayInfo{Configured: true}
	bundle, err := loadCertificateBundle(cfg)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	leaf, err := bundle.leaf()
	if err != nil {
		info.Error = err.Error()
		return info
	}
	info.Source = bundle.Source
	info.Staging = bundle.Staging
	info.Issuer = leaf.Issuer.CommonName
	if info.Issuer == "" && len(leaf.Issuer.Organization) > 0 {
		info.Issuer = leaf.Issuer.Organization[0]
	}
	info.Names = append([]string(nil), leaf.DNSNames...)
	if len(info.Names) == 0 && leaf.Subject.CommonName != "" {
		info.Names = []string{leaf.Subject.CommonName}
	}
	info.NotAfter = leaf.NotAfter
	return info
}

func webDAVScheme(cfg *Config) string {
	if cfg != nil && (cfg.Protocol == "https" || cfg.Protocol == "" && tlsConfiguredForDisplay(cfg)) {
		return "https"
	}
	return "http"
}

// webDAVDisplayURLs returns the URLs users should enter in WebDAV clients.
func webDAVDisplayURLs(cfg *Config) []string {
	if cfg == nil || !cfg.WebDAV {
		return nil
	}
	scheme := webDAVScheme(cfg)
	specs := cfg.WebDAVListen
	if cfg.Protocol != "" {
		specs = cfg.Listen
	}
	if len(specs) == 0 {
		specs = []string{cfg.listenPort()}
	}
	hosts := cfg.WebDAVHosts
	if len(hosts) == 0 {
		for _, spec := range specs {
			host, port, err := net.SplitHostPort(normalizeListen(spec))
			if err != nil {
				host, port = "", cfg.listenPort()
			}
			if port == "" {
				port = cfg.listenPort()
			}
			switch {
			case host == "" || host == "0.0.0.0" || host == "::":
				hosts = append(hosts, localIP(), "127.0.0.1")
			case strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback():
				hosts = append(hosts, "127.0.0.1")
			default:
				hosts = append(hosts, host)
			}
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, host := range hosts {
		host = hostOnly(host)
		for _, spec := range specs {
			_, port, err := net.SplitHostPort(normalizeListen(spec))
			if err != nil || port == "" {
				port = cfg.listenPort()
			}
			u := scheme + "://" + net.JoinHostPort(host, port) + "/"
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	return out
}

func tlsStatusLines(cfg *Config) [3]string {
	var lines [3]string
	lines[0] = "未启用（HTTP 明文）"
	lines[1] = "—"
	info := describeTLSCertificate(cfg)
	if info.Configured {
		if info.Error != "" {
			lines[0] = "读取失败：" + info.Error
		} else {
			label := info.Source
			if info.Staging {
				label += "（不受信任）"
			}
			if info.Issuer != "" {
				label += " · " + info.Issuer
			}
			lines[0] = label
			names := strings.Join(info.Names, ", ")
			if names == "" {
				names = "未包含域名"
			}
			lines[1] = fmt.Sprintf("%s · 有效至 %s", names, info.NotAfter.Local().Format("2006-01-02"))
		}
	}
	if cfg != nil && cfg.WebDAV {
		urls := webDAVDisplayURLs(cfg)
		if len(urls) == 0 {
			lines[2] = "已启用（未找到监听地址）"
		} else {
			hostText := strings.Join(cfg.WebDAVHosts, ", ")
			if hostText == "" {
				lines[2] = "已启用 · " + strings.Join(urls, "  ")
			} else {
				lines[2] = "已启用 · " + hostText + " · " + strings.Join(urls, "  ")
			}
		}
	} else {
		lines[2] = "未启用"
	}
	return lines
}
