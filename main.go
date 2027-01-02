package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

func fatal(err error) { fmt.Fprintln(os.Stderr, "webd-go:", err); os.Exit(1) }
func main() {
	if command, ok, err := parseServiceArgs(os.Args[1:]); ok {
		if err == nil {
			err = runServiceCommand(command)
		}
		if err != nil {
			fatal(err)
		}
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "-service-run" {
		if err := runServiceEntrypoint(os.Args[2:]); err != nil {
			fatal(err)
		}
		return
	}
	cfg, err := loadConfig()
	if err != nil {
		if errors.Is(err, errHelp) {
			os.Exit(0)
		}
		fatal(err)
	}
	if err = runServer(cfg, func(s *Server, stop func()) { runPlatform(cfg, s, accessURLs(cfg), stop) }); err != nil {
		fatal(err)
	}
}

type boundHTTP struct {
	server    *http.Server
	listener  net.Listener
	tlsConfig *tls.Config
}

func runServer(cfg *Config, runUI func(*Server, func())) error {
	initDebug(cfg)
	dlog("startup: root=%s listen=%v users=%d guest=%s maxSpeed=%d maxConnSpeed=%d", cfg.Root, cfg.Listen, len(cfg.Users), cfg.Guest, cfg.MaxSpeed, cfg.MaxConnSpeed)
	started := time.Now()
	if err := os.MkdirAll(filepath.Join(cfg.Root, ".Trash"), 0755); err != nil {
		return err
	}
	go func() {
		if n := cleanTempUploadsBefore(cfg.Root, started); n > 0 {
			dlog("cleaned %d leftover upload temp file(s)", n)
		}
	}()
	srv := newServer(cfg)
	srv.pruneTrash()
	srv.pruneVersions()
	srv.search.start()
	go srv.stats.run()
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				srv.pruneVersions()
				srv.pruneTrash()
			}
		}
	}()
	var listeners []boundHTTP
	var manager *certManager
	var err error
	if cfg.WebDAV {
		manager, err = newCertManager(cfg)
		if err != nil {
			srv.search.stop()
			return fmt.Errorf("WebDAV TLS: %w", err)
		}
		if manager != nil {
			go manager.watch(done)
		}
	}
	add := func(addr string, handler http.Handler, idle time.Duration, tm *tls.Config) error {
		ln, e := net.Listen("tcp", normalizeListen(addr))
		if e != nil {
			return e
		}
		listeners = append(listeners, boundHTTP{server: &http.Server{Handler: handler, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: idle, TLSConfig: tm}, listener: ln, tlsConfig: tm})
		return nil
	}
	for _, spec := range cfg.Listen {
		if err = add(spec, srv, 60*time.Second, nil); err != nil {
			break
		}
	}
	if err == nil && cfg.WebDAV {
		var tc *tls.Config
		if manager != nil {
			tc = manager.tlsConfig()
		}
		handler := srv.webDAVHandler()
		for _, spec := range cfg.WebDAVListen {
			if err = add(spec, handler, 120*time.Second, tc); err != nil {
				break
			}
		}
	}
	if err != nil {
		close(done)
		for _, b := range listeners {
			_ = b.listener.Close()
		}
		srv.search.stop()
		return err
	}
	var once sync.Once
	stop := func() {
		once.Do(func() {
			close(done)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			for _, b := range listeners {
				_ = b.server.Shutdown(ctx)
			}
			srv.search.stop()
		})
	}
	for _, b := range listeners {
		ln, hs := b.listener, b.server
		go func() {
			var e error
			if hs.TLSConfig != nil {
				e = hs.ServeTLS(ln, "", "")
			} else {
				e = hs.Serve(ln)
			}
			if e != nil && e != http.ErrServerClosed {
				fmt.Fprintln(os.Stderr, "webd-go:", e)
			}
		}()
		scheme := "http"
		if hs.TLSConfig != nil {
			scheme = "https"
		}
		if cfg.WebDAV {
			dlog("listener started: %s://%s", scheme, ln.Addr())
		} else {
			fmt.Printf("webd-go: listening on %s (root: %s)\n", ln.Addr(), cfg.Root)
		}
	}
	runUI(srv, stop)
	stop()
	return nil
}
