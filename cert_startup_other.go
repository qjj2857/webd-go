//go:build !windows

package main

import (
	"fmt"
	"os"
)

func issueInitialCertificateStartup(m *certManager) error {
	return issueInitialCertificate(m, func(msg string) { fmt.Fprintln(os.Stderr, msg) })
}
