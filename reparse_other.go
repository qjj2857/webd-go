//go:build !windows

package main

import (
	"os"
	"path/filepath"
)

func isReparsePoint(info os.FileInfo) bool {
	return info != nil && info.Mode()&os.ModeSymlink != 0
}

func resolvedFilePath(name string) (string, error) {
	return filepath.EvalSymlinks(name)
}
