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
	_ = os.MkdirAll(filepath.Join(cfg.Root, ".Trash"), 0755)
	if n := cleanTempUploads(cfg.Root); n > 0 {
		fmt.Printf("webd-go: cleaned %d leftover upload temp file(s)\n", n)
		dlog("cleaned %d leftover upload temp file(s)", n)
	}

	srv := newServer(cfg)
	go srv.stats.run()
	var srvs []*http.Server
	for _, spec := range cfg.Listen {
		ln, err := net.Listen("tcp", normalizeListen(spec))
		if err != nil {
			fatal(err)
		}
		hs := &http.Server{Handler: srv, ReadHeaderTimeout: 15 * time.Second}
		srvs = append(srvs, hs)
		go func() {
			if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
				fmt.Fprintln(os.Stderr, "webd-go:", err)
			}
		}()
		fmt.Printf("webd-go: listening on %s (root: %s)\n", ln.Addr(), cfg.Root)
		dlog("listening on %s", ln.Addr())
	}

	stop := func() {
		dlog("shutting down")
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		for _, hs := range srvs {
			_ = hs.Shutdown(ctx)
		}
	}
	runPlatform(cfg, srv, accessURLs(cfg), stop)
}
