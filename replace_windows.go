//go:build windows

package main

import (
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
)

func replaceConfigFile(src, dst string) error {
	s, e := windows.UTF16PtrFromString(src)
	if e != nil {
		return e
	}
	d, e := windows.UTF16PtrFromString(dst)
	if e != nil {
		return e
	}
	return windows.MoveFileEx(s, d, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
}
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
