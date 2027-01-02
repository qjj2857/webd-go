package main

import (
	"net/http"
	"strings"
)

func httpsMux(web, dav http.Handler, davHosts []string) http.Handler {
	if dav == nil || len(davHosts) == 0 {
		return web
	}
	hosts := make(map[string]bool, len(davHosts))
	for _, h := range davHosts {
		hosts[hostOnly(h)] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hosts[strings.ToLower(hostOnly(r.Host))] {
			dav.ServeHTTP(w, r)
			return
		}
		web.ServeHTTP(w, r)
	})
}
