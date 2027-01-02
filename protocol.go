package main

import (
	"errors"
	"net/http"
	"strings"
)

func validateProtocol(cfg *Config) error {
	if cfg.Protocol == "" {
		return nil
	}
	if cfg.Protocol != "http" && cfg.Protocol != "https" {
		return errors.New("Webd.Protocol 必须是 http 或 https")
	}
	if cfg.Protocol == "http" {
		if len(cfg.ACMEDomains) > 0 || cfg.WebDAVTLSCert != "" || cfg.WebDAVTLSKey != "" {
			return errors.New("HTTP 明文模式不能同时配置 TLS 证书或 ACME")
		}
		return nil
	}
	if len(cfg.WebDAVListen) > 0 {
		return errors.New("统一协议模式使用 Webd.Listen 同时提供网页和 WebDAV，请删除 Webd.WebDAV.Listen（在 TLS 配置窗口保存会自动清理旧监听项）")
	}
	if cfg.WebDAV && len(cfg.WebDAVHosts) == 0 {
		return errors.New("统一协议模式启用 WebDAV 时必须配置 Webd.WebDAV.Host")
	}
	if (cfg.WebDAVTLSCert == "") != (cfg.WebDAVTLSKey == "") {
		return errors.New("Webd.WebDAV.TLSCert 和 Webd.WebDAV.TLSKey 必须同时配置")
	}
	if cfg.WebDAVTLSCert != "" && len(cfg.ACMEDomains) > 0 {
		return errors.New("手动证书与 ACME 自动证书只能二选一")
	}
	if cfg.WebDAVTLSCert == "" {
		if len(cfg.ACMEDomains) == 0 {
			return errors.New("HTTPS 模式需要配置 Webd.ACME.Domains，或同时配置手动证书和私钥")
		}
		if err := validateACME(cfg); err != nil {
			return err
		}
		for _, host := range cfg.WebDAVHosts {
			if !acmeCoversHost(cfg.ACMEDomains, host) {
				return errors.New("ACME 证书域名必须覆盖每个 Webd.WebDAV.Host")
			}
		}
	}
	return nil
}
func acmeCoversHost(domains []string, host string) bool {
	host = strings.ToLower(hostOnly(host))
	for _, d := range domains {
		d = strings.ToLower(d)
		if host == d || strings.HasPrefix(d, "*.") && strings.HasSuffix(host, d[1:]) && len(host) > len(d)-1 {
			return true
		}
	}
	return false
}
func protocolMux(web, dav http.Handler, hosts []string) http.Handler {
	if dav == nil {
		return web
	}
	allowed := map[string]bool{}
	for _, h := range hosts {
		allowed[strings.ToLower(hostOnly(h))] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if allowed[strings.ToLower(hostOnly(r.Host))] {
			dav.ServeHTTP(w, r)
			return
		}
		web.ServeHTTP(w, r)
	})
}
