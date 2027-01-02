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

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "webd-go:", err)
	showFatalMessage(err)
	os.Exit(1)
}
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
	dlog("startup: config=%s root=%s listen=%v users=%d guest=%s maxSpeed=%d maxConnSpeed=%d", configDiskPath(cfg), cfg.Root, cfg.Listen, len(cfg.Users), cfg.Guest, cfg.MaxSpeed, cfg.MaxConnSpeed)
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
	done := make(chan struct{})
	var listeners []boundHTTP
	var manager *certManager
	var err error
	prepareTLS := func() (bool, error) {
		if err := validateProtocol(cfg); err != nil {
			return false, err
		}
		manager = nil
		if cfg.Protocol == "https" || cfg.Protocol == "" && cfg.WebDAV {
			m, e := loadCertManager(cfg)
			if e != nil {
				return false, fmt.Errorf("TLS certificate setup: %w", e)
			}
			if cfg.Protocol == "https" && m == nil {
				return false, errors.New("Webd.Protocol https requires a TLS certificate or ACME configuration")
			}
			manager = m
			if manager != nil && manager.active.Load() == nil {
				return true, nil
			}
		}
		return false, nil
	}
	reloadTLS := func() error {
		cp := configDiskPath(cfg)
		if cp == "" {
			return errors.New("缺少配置文件路径")
		}
		raw, e := readConfigStable(cp)
		if e != nil {
			return e
		}
		fresh, e := loadConfigForReload(raw, cfg.cli)
		if e != nil {
			return e
		}
		fresh.Path = cfg.Path
		fresh.configAbsPath = cp
		*cfg = *fresh
		srv.cfg = cfg
		srv.live.Store(liveConfigFrom(cfg))
		return nil
	}
	needIssue, tlsErr := prepareTLS()
	if tlsErr != nil || needIssue {
		if e := startupTLSFlow(cfg, srv, tlsErr, needIssue, reloadTLS, prepareTLS, func() error {
			if manager == nil {
				return errors.New("TLS 证书管理器未初始化")
			}
			return issueInitialCertificate(manager, nil)
		}); e != nil {
			dlog("TLS certificate setup failed: %v", e)
			return fmt.Errorf("TLS certificate setup: %w", e)
		}
	}
	if manager != nil {
		go manager.watch(done)
	}
	add := func(addr string, handler http.Handler, idle time.Duration, tm *tls.Config) error {
		ln, e := net.Listen("tcp", normalizeListen(addr))
		if e != nil {
			return e
		}
		listeners = append(listeners, boundHTTP{server: &http.Server{Handler: handler, ReadHeaderTimeout: 15 * time.Second, IdleTimeout: idle, TLSConfig: tm}, listener: ln, tlsConfig: tm})
		return nil
	}
	var webHandler http.Handler = srv
	var webTLS *tls.Config
	if cfg.Protocol != "" {
		if cfg.Protocol == "https" {
			webTLS = manager.tlsConfig()
		}
		var davHandler http.Handler
		if cfg.WebDAV {
			davHandler = srv.webDAVHandler()
		}
		webHandler = protocolMux(srv, davHandler, cfg.WebDAVHosts)
	}
	for _, spec := range cfg.Listen {
		if err = add(spec, webHandler, 60*time.Second, webTLS); err != nil {
			break
		}
	}
	if err == nil && cfg.WebDAV && cfg.Protocol == "" {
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
		return err
	}
	srv.search.start()
	go srv.stats.run()
	go func() {
		srv.pruneTrash()
		srv.pruneVersions()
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
