//go:build windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"
)

const (
	fileAttributeReparsePoint = 0x400
	fileReadAttributes        = 0x80
	fileFlagBackupSemantics   = 0x02000000
)

var (
	reparseKernel32       = syscall.NewLazyDLL("kernel32.dll")
	procFinalPathByHandle = reparseKernel32.NewProc("GetFinalPathNameByHandleW")
)

func isReparsePoint(info os.FileInfo) bool {
	if info == nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return true
	}
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	return ok && data.FileAttributes&fileAttributeReparsePoint != 0
}

func resolvedFilePath(name string) (string, error) {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return "", err
	}
	h, err := syscall.CreateFile(p, fileReadAttributes,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE|syscall.FILE_SHARE_DELETE,
		nil, syscall.OPEN_EXISTING, fileFlagBackupSemantics, 0)
	if err != nil {
		return "", err
	}
	defer syscall.CloseHandle(h)
	buf := make([]uint16, 32768)
	n, _, callErr := procFinalPathByHandle.Call(uintptr(h), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
	if n == 0 || n >= uintptr(len(buf)) {
		return "", callErr
	}
	out := syscall.UTF16ToString(buf[:n])
	out = strings.TrimPrefix(out, `\\?\UNC\`)
	if strings.HasPrefix(strings.ToLower(out), `unc\`) {
		out = `\` + out[4:]
	} else {
		out = strings.TrimPrefix(out, `\\?\`)
	}
	return filepath.Clean(out), nil
}
