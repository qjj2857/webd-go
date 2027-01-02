package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "webd-go:", err)
	os.Exit(1)
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		if errors.Is(err, errHelp) {
			os.Exit(0)
		}
		fatal(err)
	}
	initDebug(cfg)
	dlog("startup: root=%s listen=%v users=%d guest=%s maxSpeed=%d maxConnSpeed=%d",
		cfg.Root, cfg.Listen, len(cfg.Users), cfg.Guest, cfg.MaxSpeed, cfg.MaxConnSpeed)
	startedAt := time.Now()
	_ = os.MkdirAll(filepath.Join(cfg.Root, ".Trash"), 0755)
	// Clean leftovers from a previous crash in the background so a huge or
	// network-mounted share tree does not delay the listener. Only files older
	// than this process start are removed, so an upload already in progress on
	// this run can never be touched.
	go func() {
		if n := cleanTempUploadsBefore(cfg.Root, startedAt); n > 0 {
			fmt.Printf("webd-go: cleaned %d leftover upload temp file(s)\n", n)
			dlog("cleaned %d leftover upload temp file(s)", n)
		}
	}()

	srv := newServer(cfg)
	srv.search.start()
	go srv.stats.run()
	var srvs []*http.Server
	for _, spec := range cfg.Listen {
		ln, err := net.Listen("tcp", normalizeListen(spec))
		if err != nil {
			fatal(err)
		}
		hs := &http.Server{Handler: srv, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second}
		srvs = append(srvs, hs)
		go func() {
			if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
				fmt.Fprintln(os.Stderr, "webd-go:", err)
			}
		}()
		fmt.Printf("webd-go: listening on %s (root: %s)\n", ln.Addr(), cfg.Root)
		dlog("listening on %s", ln.Addr())
	}
	if cfg.WebDAV {
		cert, key := webDAVTLSFiles(cfg)
		if (cert == "") != (key == "") {
			fatal(fmt.Errorf("WebDAV TLS requires both Webd.WebDAV.TLSCert and Webd.WebDAV.TLSKey"))
		}
		if cert != "" {
			if _, err := os.Stat(cert); err != nil {
				fatal(fmt.Errorf("WebDAV TLS certificate: %w", err))
			}
			if _, err := os.Stat(key); err != nil {
				fatal(fmt.Errorf("WebDAV TLS private key: %w", err))
			}
		}
		for _, spec := range cfg.WebDAVListen {
			ln, err := net.Listen("tcp", normalizeListen(spec))
			if err != nil {
				fatal(err)
			}
			hs := &http.Server{Handler: srv.webDAVHandler(), ReadHeaderTimeout: 15 * time.Second, IdleTimeout: 120 * time.Second}
			srvs = append(srvs, hs)
			go func() {
				var err error
				if cert != "" {
					err = hs.ServeTLS(ln, cert, key)
				} else {
					err = hs.Serve(ln)
				}
				if err != nil && err != http.ErrServerClosed {
					fmt.Fprintln(os.Stderr, "webd-go:", err)
				}
			}()
			protocol := "http"
			if cert != "" {
				protocol = "https"
			}
			fmt.Printf("webd-go: WebDAV listening on %s://%s\n", protocol, ln.Addr())
			dlog("WebDAV listening on %s://%s", protocol, ln.Addr())
		}
	}

	stop := func() {
		dlog("shutting down")
		if srv.search != nil {
			srv.search.stop()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		for _, hs := range srvs {
			_ = hs.Shutdown(ctx)
		}
	}
	runPlatform(cfg, srv, accessURLs(cfg), stop)
}
