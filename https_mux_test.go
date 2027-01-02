package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProtocolMuxDispatchesConfiguredHosts(t *testing.T) {
	web := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("web")) })
	dav := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("dav")) })
	h := protocolMux(web, dav, []string{"dav.example.com:8443", "files.example.com"})
	for host, want := range map[string]string{"dav.example.com": "dav", "dav.example.com:8443": "dav", "files.example.com": "dav", "web.example.com": "web"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if strings.TrimSpace(w.Body.String()) != want {
			t.Errorf("%s: %q", host, w.Body.String())
		}
	}
}
func TestUnifiedProtocolConfigParsing(t *testing.T) {
	cfg := &Config{}
	raw := "Webd.Protocol https\nWebd.Listen 127.0.0.1:18443\nWebd.WebDAV true\nWebd.WebDAV.Host dav.example.com files.example.com\nWebd.ACME.Domains web.example.com dav.example.com files.example.com\nWebd.ACME.Email ops@example.com\nWebd.ACME.AgreeTOS true\n"
	if e := loadConfigReader(cfg, strings.NewReader(raw)); e != nil {
		t.Fatal(e)
	}
	if cfg.Protocol != "https" || len(cfg.Listen) != 1 || len(cfg.WebDAVHosts) != 2 || validateProtocol(cfg) != nil {
		t.Fatalf("config %+v error=%v", cfg, validateProtocol(cfg))
	}
}
