//go:build !windows

package main

import (
	"os"
	"path/filepath"
)

func replaceConfigFile(src, dst string) error { return os.Rename(src, dst) }
func atomicConfigReplaceNoBackup(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".webd-config-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	if err != nil {
		return err
	}
	return replaceConfigFile(tmp, path)
}
