package main

import (
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sync"
)

// Debug logging can be toggled at runtime by a config reload, so access to the
// logger and its file is synchronized. dlog is on the hot path only when debug
// logging is enabled; the read lock keeps a reload from closing a file while a
// log write is in progress.
var (
	debugMu   sync.RWMutex
	debugLog  *log.Logger
	debugFile *os.File
)

// debugReqInfo captures the authenticated identity for the request log line.
// It is only attached to requests while debug logging is enabled.
type debugReqInfo struct {
	user  string
	perms Perm
}

type debugReqKey struct{}

func debugSetIdentity(r *http.Request, perms Perm, user string) {
	if r == nil {
		return
	}
	if info, ok := r.Context().Value(debugReqKey{}).(*debugReqInfo); ok {
		info.user = user
		info.perms = perms
	}
}

// configureDebug enables or disables debug logging. When enabled it opens
// webd.log next to the config file (append mode); the console build also
// mirrors output to stderr. Calling it with the current state is a no-op.
func configureDebug(enabled bool, confPath string) {
	debugMu.Lock()
	defer debugMu.Unlock()
	if !enabled {
		if debugLog != nil {
			debugLog.Printf("--- debug mode disabled")
			debugLog = nil
			if debugFile != nil {
				_ = debugFile.Close()
				debugFile = nil
			}
		}
		return
	}
	if debugLog != nil {
		return
	}
	logPath := filepath.Join(filepath.Dir(confPath), "webd.log")
	var w io.Writer = os.Stderr
	if f, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644); err == nil {
		// File first so a missing console (GUI build) cannot block file writes.
		w = io.MultiWriter(f, os.Stderr)
		debugFile = f
	}
	debugLog = log.New(w, "", log.LstdFlags|log.Lmicroseconds)
	debugLog.Printf("--- debug mode enabled, log file: %s", logPath)
}

// initDebug opens webd.log at startup when debug mode is configured.
func initDebug(cfg *Config) {
	configureDebug(cfg.Debug, configDiskPath(cfg))
}

func debugEnabled() bool {
	debugMu.RLock()
	defer debugMu.RUnlock()
	return debugLog != nil
}

func dlog(format string, args ...any) {
	debugMu.RLock()
	l := debugLog
	if l != nil {
		l.Printf(format, args...)
	}
	debugMu.RUnlock()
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
