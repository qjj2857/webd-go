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
		return errors.New("Webd.Protocol must be http or https")
	}
	if cfg.Protocol == "http" {
		if len(cfg.ACMEDomains) > 0 || cfg.WebDAVTLSCert != "" || cfg.WebDAVTLSKey != "" {
			return errors.New("HTTP protocol cannot be combined with TLS certificate configuration")
		}
		return nil
	}
	if len(cfg.WebDAVListen) > 0 {
		return errors.New("protocol mode uses Webd.Listen for web and WebDAV; remove Webd.WebDAV.Listen")
	}
	if cfg.WebDAV && len(cfg.WebDAVHosts) == 0 {
		return errors.New("protocol mode with WebDAV requires Webd.WebDAV.Host")
	}
	if (cfg.WebDAVTLSCert == "") != (cfg.WebDAVTLSKey == "") {
		return errors.New("Webd.WebDAV.TLSCert and TLSKey must be configured together")
	}
	if cfg.WebDAVTLSCert != "" && len(cfg.ACMEDomains) > 0 {
		return errors.New("choose either manual TLS or ACME")
	}
	if cfg.WebDAVTLSCert == "" {
		if len(cfg.ACMEDomains) == 0 {
			return errors.New("HTTPS protocol requires Webd.ACME.Domains or paired manual certificate files")
		}
		if err := validateACME(cfg); err != nil {
			return err
		}
		for _, host := range cfg.WebDAVHosts {
			if !acmeCoversHost(cfg.ACMEDomains, host) {
				return errors.New("ACME certificate domains must cover every Webd.WebDAV.Host")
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
