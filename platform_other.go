//go:build !windows

package main

import (
	"os"
	"os/signal"
	"syscall"
)

func runPlatform(cfg *Config, s *Server, urls []string, stop func()) {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	stop()
}

func showFatalMessage(error) {}
