//go:build !linux && !windows

package main

import "os"

// Without atomic no-replace rename, support regular files only.
func restoreNoReplace(src, dst string) error {
	if e := os.Link(src, dst); e != nil {
		return e
	}
	return os.Remove(src)
}
