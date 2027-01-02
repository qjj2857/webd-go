package main

import "strings"

func splitConfigList(v string) []string {
	var out []string
	start := 0
	for i := 0; i < len(v); i++ {
		if v[i] == ' ' || v[i] == '\t' || v[i] == '\r' || v[i] == '\n' {
			if token := strings.TrimSpace(v[start:i]); token != "" {
				out = append(out, token)
			}
			start = i + 1
			continue
		}
		if v[i] != ',' {
			continue
		}
		j := i + 1
		for j < len(v) && (v[j] == ' ' || v[j] == '\t') {
			j++
		}
		end := j
		for end < len(v) && v[end] != ',' && v[end] != ' ' && v[end] != '\t' && v[end] != '\r' && v[end] != '\n' {
			end++
		}
		candidate := v[j:end]
		if strings.EqualFold(candidate, "dual") {
			continue
		}
		if strings.HasPrefix(candidate, "[") || strings.Count(candidate, ":") == 1 {
			if token := strings.TrimSpace(v[start:i]); token != "" {
				out = append(out, token)
			}
			start = i + 1
		}
	}
	if token := strings.TrimSpace(v[start:]); token != "" {
		out = append(out, token)
	}
	return out
}

// prepareTLSConfigForSave removes settings that are not used by the selected
// protocol mode. In unified protocol mode Webd.Listen serves both the web UI
// and WebDAV, so a legacy Webd.WebDAV.Listen left in the GUI must not block
// saving. Plain HTTP cannot carry certificate/ACME settings.
func prepareTLSConfigForSave(cfg *Config) {
	if cfg.Protocol != "" {
		cfg.WebDAVListen = nil
	}
	if cfg.Protocol == "http" {
		cfg.ACMEDomains = nil
		cfg.ACMEEmail = ""
		cfg.ACMEStaging = false
		cfg.ACMEAgree = false
		cfg.WebDAVTLSCert = ""
		cfg.WebDAVTLSKey = ""
	}
}

func rewriteTLSConfig(old []byte, cfg *Config) []byte {
	var kept []string
	for _, line := range strings.Split(strings.ReplaceAll(string(old), "\r\n", "\n"), "\n") {
		f := splitLine(strings.TrimSpace(line))
		if len(f) == 0 {
			kept = append(kept, line)
			continue
		}
		switch strings.ToLower(f[0]) {
		case "webd.protocol", "webd.listen", "webd.webdav", "webd.webdav.host", "webd.webdav.listen", "webd.acme.domains", "webd.acme.email", "webd.acme.staging", "webd.acme.agreetos", "webd.webdav.tlscert", "webd.webdav.tlskey":
			continue
		}
		kept = append(kept, line)
	}
	for len(kept) > 0 && strings.TrimSpace(kept[len(kept)-1]) == "" {
		kept = kept[:len(kept)-1]
	}
	if cfg.Protocol != "" {
		kept = append(kept, "Webd.Protocol "+cfg.Protocol)
	}
	for _, v := range cfg.Listen {
		kept = append(kept, "Webd.Listen "+quoteConfig(v))
	}
	if len(cfg.WebDAVHosts) > 0 {
		kept = append(kept, "Webd.WebDAV.Host "+strings.Join(cfg.WebDAVHosts, " "))
	}
	if len(cfg.ACMEDomains) > 0 {
		kept = append(kept, "Webd.ACME.Domains "+strings.Join(cfg.ACMEDomains, " "))
	}
	if cfg.ACMEEmail != "" {
		kept = append(kept, "Webd.ACME.Email "+quoteConfig(cfg.ACMEEmail))
	}
	if cfg.ACMEStaging {
		kept = append(kept, "Webd.ACME.Staging true")
	}
	if cfg.ACMEAgree {
		kept = append(kept, "Webd.ACME.AgreeTOS true")
	}
	if cfg.WebDAVTLSCert != "" {
		kept = append(kept, "Webd.WebDAV.TLSCert "+quoteConfig(cfg.WebDAVTLSCert))
	}
	if cfg.WebDAV {
		kept = append(kept, "Webd.WebDAV true")
	}
	if cfg.Protocol == "" && cfg.WebDAV {
		for _, v := range cfg.WebDAVListen {
			kept = append(kept, "Webd.WebDAV.Listen "+quoteConfig(v))
		}
	}
	if cfg.WebDAVTLSKey != "" {
		kept = append(kept, "Webd.WebDAV.TLSKey "+quoteConfig(cfg.WebDAVTLSKey))
	}
	return []byte(strings.TrimRight(strings.Join(kept, "\n"), "\n") + "\n")
}
