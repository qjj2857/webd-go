package main

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnifiedHTTPSCertificateFailureRejectsStartup(t *testing.T) {
	root := t.TempDir()
	probe, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := probe.Addr().String()
	probe.Close()
	cfg := &Config{Root: root, Protocol: "https", Listen: []string{addr}, WebDAV: true, WebDAVHosts: []string{"dav.example.com"}, WebDAVTLSCert: filepath.Join(root, "missing.pem"), WebDAVTLSKey: filepath.Join(root, "missing.key")}
	if e = os.MkdirAll(root, 0700); e != nil {
		t.Fatal(e)
	}
	called := false
	done := make(chan error, 1)
	go func() { done <- runServer(cfg, func(_ *Server, _ func()) { called = true }) }()
	select {
	case e = <-done:
		if e == nil {
			t.Fatal("HTTPS started without certificate")
		}
		if called {
			t.Fatal("service callback ran despite certificate failure")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("startup did not reject invalid certificate")
	}
}
func TestProtocolHTTPRequiresExplicitHTTPMode(t *testing.T) {
	root := t.TempDir()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := ln.Addr().String()
	ln.Close()
	if e = os.MkdirAll(root, 0700); e != nil {
		t.Fatal(e)
	}
	cfg := &Config{Root: root, Protocol: "http", Listen: []string{addr}, WebDAV: true, WebDAVHosts: []string{"dav.example.com"}, Guest: PermR | PermL, Users: []User{{Name: "u", Pass: "pw", Perms: PermR | PermL | PermU}}}
	ready := make(chan func(), 1)
	hold := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- runServer(cfg, func(_ *Server, stop func()) { ready <- stop; <-hold }) }()
	select {
	case stop := <-ready:
		req, _ := http.NewRequest("PROPFIND", "http://"+addr+"/", nil)
		req.Host = "dav.example.com"
		req.Header.Set("Depth", "0")
		req.SetBasicAuth("u", "pw")
		var resp *http.Response
		var err error
		deadline := time.Now().Add(time.Second)
		for {
			resp, err = http.DefaultClient.Do(req)
			if err == nil || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if err != nil {
			stop()
			t.Fatal(err)
		}
		if resp.StatusCode != 207 {
			resp.Body.Close()
			stop()
			b, _ := io.ReadAll(resp.Body)
			t.Fatalf("DAV route status=%d headers=%v body=%s", resp.StatusCode, resp.Header, b)
		}
		resp.Body.Close()
		close(hold)
		stop()
	case err := <-done:
		t.Fatalf("HTTP mode failed: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("HTTP listener did not start")
	}
}
