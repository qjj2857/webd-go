//go:build !windows

package main

func loadAliCredentials(string) (string, string, error) { return "", "", nil }
func aliCredentialsConfigured(string) bool              { return false }
