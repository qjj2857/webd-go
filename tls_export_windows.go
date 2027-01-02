//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	u16 "unicode/utf16"
	"unsafe"
)

var tlsSaveFileProc = syscall.NewLazyDLL("comdlg32.dll").NewProc("GetSaveFileNameW")

func tlsSaveFile(owner uintptr, title, initialDir, defaultName string) string {
	buf := make([]uint16, 32768)
	for i, r := range u16.Encode([]rune(defaultName)) {
		if i+1 >= len(buf) {
			break
		}
		buf[i] = r
	}
	filter := u16.Encode([]rune("PEM 文件 (*.pem)\x00*.pem\x00所有文件 (*.*)\x00*.*\x00"))
	filter = append(filter, 0)
	defExt := u16.Encode([]rune("pem"))
	defExt = append(defExt, 0)
	of := openFileNameW{
		StructSize:  uint32(unsafe.Sizeof(openFileNameW{})),
		Owner:       owner,
		Filter:      &filter[0],
		FilterIndex: 1,
		File:        &buf[0],
		MaxFile:     uint32(len(buf)),
		InitialDir:  utf16(initialDir),
		Title:       utf16(title),
		Flags:       0x0008080E, // overwrite prompt, no cwd change, path must exist, explorer, hide read-only
		DefExt:      &defExt[0],
	}
	r, _, _ := tlsSaveFileProc.Call(uintptr(unsafe.Pointer(&of)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}

func pairedKeyPath(certPath string) string {
	lower := strings.ToLower(certPath)
	for _, suffix := range []string{".fullchain.pem", ".crt.pem", ".cert.pem"} {
		if strings.HasSuffix(lower, suffix) {
			return certPath[:len(certPath)-len(suffix)] + ".key.pem"
		}
	}
	if strings.HasSuffix(lower, ".pem") {
		return certPath[:len(certPath)-len(".pem")] + ".key.pem"
	}
	return certPath + ".key.pem"
}

func safeExportBase(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch r {
		case '<', '>', ':', '"', '/', '\\', '|', '?', '*':
			b.WriteByte('_')
		default:
			if r >= 0x20 {
				b.WriteRune(r)
			}
		}
	}
	out := strings.Trim(strings.TrimSpace(b.String()), ". ")
	if out == "" {
		out = "webd-go"
	}
	return out
}

func tlsCurrentExportConfig() *Config {
	cfg := guiSrv.cfg
	if cfg == nil {
		return nil
	}
	if cp := configDiskPath(cfg); cp != "" {
		if data, err := os.ReadFile(cp); err == nil {
			if disk, err := loadConfigForReload(data, cfg.cli); err == nil {
				disk.Path = cp
				return disk
			}
		}
	}
	return cfg
}

func tlsExportCurrentCertificate(owner uintptr) (string, string, error) {
	cfg := tlsCurrentExportConfig()
	if cfg == nil {
		return "", "", fmt.Errorf("缺少配置")
	}
	bundle, err := loadCertificateBundle(cfg)
	if err != nil {
		return "", "", err
	}
	leaf, err := bundle.leaf()
	if err != nil {
		return "", "", err
	}
	base := ""
	if len(leaf.DNSNames) > 0 {
		base = leaf.DNSNames[0]
	} else if leaf.Subject.CommonName != "" {
		base = leaf.Subject.CommonName
	}
	if strings.HasPrefix(base, "*.") {
		base = "wildcard." + strings.TrimPrefix(base, "*.")
	}
	if base == "" {
		base = "webd-go"
	}
	initialDir := ""
	if cp := configDiskPath(cfg); cp != "" {
		initialDir = filepath.Dir(cp)
	}
	certPath := tlsSaveFile(owner, "导出证书链（同时生成同名私钥文件）", initialDir, safeExportBase(base)+".crt.pem")
	if certPath == "" {
		return "", "", nil
	}
	keyPath := pairedKeyPath(certPath)
	if strings.EqualFold(filepath.Clean(keyPath), filepath.Clean(certPath)) {
		keyPath += ".key.pem"
	}
	if _, err := os.Stat(keyPath); err == nil {
		msg := "私钥文件已存在：\n" + keyPath + "\n\n是否覆盖？"
		r, _, _ := procMessageBox.Call(owner,
			uintptr(unsafe.Pointer(utf16(msg))),
			uintptr(unsafe.Pointer(utf16("导出证书/私钥"))), 0x34) // MB_YESNO | MB_ICONWARNING
		if r != 6 { // IDYES
			return "", "", nil
		}
	}
	if err := os.WriteFile(certPath, bundle.Chain, 0644); err != nil {
		return "", "", fmt.Errorf("写入证书失败：%w", err)
	}
	if err := os.WriteFile(keyPath, bundle.Key, 0600); err != nil {
		return certPath, "", fmt.Errorf("证书已写入，但写入私钥失败：%w", err)
	}
	dlog("exported certificate bundle: source=%s cert=%s key=%s", bundle.Source, certPath, keyPath)
	return certPath, keyPath, nil
}
