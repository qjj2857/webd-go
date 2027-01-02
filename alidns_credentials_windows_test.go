//go:build windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestAliDNSCredentialsDPAPI(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "web-go.conf")
	if err := os.WriteFile(cfgPath, []byte("Webd.Listen 127.0.0.1:0\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if aliCredentialsConfigured(cfgPath) {
		t.Fatal("credentials unexpectedly configured")
	}
	if err := saveAliCredentials(cfgPath, "", "secret"); err == nil {
		t.Fatal("empty id accepted")
	}
	if err := saveAliCredentials(cfgPath, "LTAI-test-id", "test-secret-value"); err != nil {
		t.Fatal(err)
	}
	if !aliCredentialsConfigured(cfgPath) {
		t.Fatal("saved credentials not detected")
	}
	id, secret, err := loadAliCredentials(cfgPath)
	if err != nil || id != "LTAI-test-id" || secret != "test-secret-value" {
		t.Fatalf("load=%q,%q,%v", id, secret, err)
	}
	raw, err := os.ReadFile(aliCredentialsPath(cfgPath))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("LTAI-test-id")) || bytes.Contains(raw, []byte("test-secret-value")) {
		t.Fatal("credentials stored in plaintext")
	}
	cfgRaw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(cfgRaw, []byte("LTAI-test-id")) || bytes.Contains(cfgRaw, []byte("test-secret-value")) {
		t.Fatal("credentials written to config file")
	}
}
