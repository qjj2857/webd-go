package main

import (
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
)

var debugLog *log.Logger

// initDebug opens webd.log next to the config file when debug mode is enabled.
// In debug mode logs go to both the log file and stderr (console build shows them live).
func initDebug(cfg *Config) {
	if !cfg.Debug {
		return
	}
	logPath := filepath.Join(filepath.Dir(cfg.Path), "webd.log")
	var w io.Writer = os.Stderr
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		// File first so a missing console (GUI build) cannot block file writes.
		w = io.MultiWriter(f, os.Stderr)
	}
	debugLog = log.New(w, "", log.LstdFlags|log.Lmicroseconds)
	dlog("--- debug mode enabled, log file: %s", logPath)
}

func dlog(format string, args ...any) {
	if debugLog != nil {
		debugLog.Printf(format, args...)
	}
}

// logWriter records status code and bytes for the request log.
type logWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (l *logWriter) WriteHeader(code int) {
	if l.status == 0 {
		l.status = code
	}
	l.ResponseWriter.WriteHeader(code)
}

func (l *logWriter) Write(b []byte) (int, error) {
	if l.status == 0 {
		l.status = 200
	}
	n, err := l.ResponseWriter.Write(b)
	l.bytes += int64(n)
	return n, err
}
