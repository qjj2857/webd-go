//go:build !windows

package main

// State files on Unix are private (0600), not encrypted.
func protectState(data []byte, _ bool) ([]byte, error) { return data, nil }
