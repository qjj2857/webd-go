package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestHTTPSMuxDispatchesConfiguredHosts(t *testing.T) {
	web := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("web")) })
	dav := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("dav")) })
	h := httpsMux(web, dav, []string{"dav.example.com:8443", "files.example.com"})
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
func TestHTTPSConfigParsing(t *testing.T) {
	cfg := &Config{}
	raw := "Webd.Listen 127.0.0.1:18212\nWebd.HTTPS.Listen 127.0.0.1:18443\nWebd.HTTPS.Listen [::1]:19443\nWebd.HTTPS.WebDAVHost dav.example.com files.example.com\n"
	if e := loadConfigReader(cfg, strings.NewReader(raw)); e != nil {
		t.Fatal(e)
	}
	if len(cfg.Listen) != 1 || len(cfg.HTTPSListen) != 2 || cfg.HTTPSListen[0] != "127.0.0.1:18443" || len(cfg.HTTPSWebDAVHosts) != 2 {
		t.Fatalf("config %+v", cfg)
	}
}
