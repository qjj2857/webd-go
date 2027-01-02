//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	u16 "unicode/utf16"
	"unsafe"
)

var tlsSaveFileProc = syscall.NewLazyDLL("comdlg32.dll").NewProc("GetSaveFileNameW")

func tlsSaveFile(owner uintptr, title, initialDir, defaultName string) string {
	return tlsSaveFileFilter(owner, title, initialDir, defaultName,
		"PEM 文件 (*.pem)\x00*.pem\x00所有文件 (*.*)\x00*.*\x00", "pem")
}

func tlsSaveFileFilter(owner uintptr, title, initialDir, defaultName, filterText, extension string) string {
	buf := make([]uint16, 32768)
	for i, r := range u16.Encode([]rune(defaultName)) {
		if i+1 >= len(buf) {
			break
		}
		buf[i] = r
	}
	filter := u16.Encode([]rune(filterText))
	filter = append(filter, 0)
	defExt := u16.Encode([]rune(extension))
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

func tlsExportBaseName(bundle certificateBundle) string {
	leaf, err := bundle.leaf()
	if err != nil {
		return "webd-go"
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
	return safeExportBase(base)
}

func tlsExportCurrentPKCS12(owner uintptr) (string, error) {
	cfg := tlsCurrentExportConfig()
	if cfg == nil {
		return "", fmt.Errorf("缺少配置")
	}
	bundle, err := loadCertificateBundle(cfg)
	if err != nil {
		return "", err
	}
	initialDir := ""
	if cp := configDiskPath(cfg); cp != "" {
		initialDir = filepath.Dir(cp)
	}
	path := tlsSaveFileFilter(owner, "导出 PKCS#12 证书", initialDir, tlsExportBaseName(bundle)+".p12",
		"PKCS#12 文件 (*.p12;*.pfx)\x00*.p12;*.pfx\x00所有文件 (*.*)\x00*.*\x00", "p12")
	if path == "" {
		return "", nil
	}
	password, ok := showP12PasswordDialog(owner)
	if !ok {
		return "", nil
	}
	data, err := buildPKCS12(bundle, password)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		return "", fmt.Errorf("写入 PKCS#12 文件失败：%w", err)
	}
	dlog("exported PKCS#12 certificate: source=%s path=%s", bundle.Source, path)
	return path, nil
}

const (
	p12PassClass    = "WebdGoP12PassClass"
	idP12PassOK     = 9201
	idP12PassCancel = 9202
)

var (
	p12PassWindow uintptr
	p12PassEdit1  uintptr
	p12PassEdit2  uintptr
	p12PassResult string
	p12PassOK     bool
	p12PassProcCb = syscall.NewCallback(p12PassWndProc)
)

func p12PassWndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case 0x0010: // WM_CLOSE
		procDestroyWin.Call(hwnd)
		return 0
	case 0x0111: // WM_COMMAND
		switch int(wParam & 0xffff) {
		case idP12PassOK:
			p := tlsText(p12PassEdit1)
			q := tlsText(p12PassEdit2)
			if p == "" {
				procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(utf16("密码不能为空"))), uintptr(unsafe.Pointer(utf16("PKCS#12 导出"))), 0x30)
				return 0
			}
			if p != q {
				procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(utf16("两次输入的密码不一致"))), uintptr(unsafe.Pointer(utf16("PKCS#12 导出"))), 0x30)
				return 0
			}
			p12PassResult = p
			p12PassOK = true
			procDestroyWin.Call(hwnd)
		case idP12PassCancel:
			procDestroyWin.Call(hwnd)
		}
		return 0
	case 0x0002: // WM_DESTROY
		p12PassWindow = 0
		procPostQuit.Call(0)
		return 0
	}
	r, _, _ := procDefProc.Call(hwnd, message, wParam, lParam)
	return r
}

func showP12PasswordDialog(owner uintptr) (string, bool) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	inst, _, _ := procModule.Call(0)
	brush, _, _ := procSolidBrush.Call(uintptr(colBg))
	cursor, _, _ := procLoadCursor.Call(0, 32512)
	class := wndClassEx{
		CbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		LpfnWndProc:   p12PassProcCb,
		HInstance:     inst,
		HCursor:       cursor,
		HbrBackground: brush,
		LpszClassName: utf16(p12PassClass),
	}
	procRegister.Call(uintptr(unsafe.Pointer(&class)))
	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsVisible)
	wr := rect{0, 0, s(430), s(220)}
	procAdjustRect.Call(uintptr(unsafe.Pointer(&wr)), style, 0, 0)
	owl, oht := wr.R-wr.L, wr.B-wr.T
	var wa rect
	procSysParams.Call(0x0030, 0, uintptr(unsafe.Pointer(&wa)), 0)
	workW, workH := wa.R-wa.L, wa.B-wa.T
	if workW > 0 && owl > workW {
		owl = workW
	}
	if workH > 0 && oht > workH {
		oht = workH
	}
	x, y := wa.L+(workW-owl)/2, wa.T+(workH-oht)/2
	hwnd, _, _ := procCreateWin.Call(0,
		uintptr(unsafe.Pointer(utf16(p12PassClass))),
		uintptr(unsafe.Pointer(utf16("导出 PKCS#12 - 设置密码"))),
		style, uintptr(x), uintptr(y), uintptr(owl), uintptr(oht), owner, 0, inst, 0)
	if hwnd == 0 {
		return "", false
	}
	p12PassWindow = hwnd
	p12PassResult = ""
	p12PassOK = false
	font := guiMakeFont(13, 400)
	btnFont := guiMakeFont(13, 600)
	label := func(text string, yy int) uintptr {
		h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("STATIC"))), uintptr(unsafe.Pointer(utf16(text))),
			uintptr(wsChildTLS|wsVisibleTLS), uintptr(s(24)), uintptr(s(yy)), uintptr(s(382)), uintptr(s(22)), hwnd, 0, inst, 0)
		tlsSendProc.Call(h, wmSetFontTLS, font, 1)
		return h
	}
	edit := func(yy int) uintptr {
		h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("EDIT"))), 0,
			uintptr(wsChildTLS|wsVisibleTLS|wsTabStopTLS|wsBorderTLS|esAutoHScrollTLS|esPasswordTLS),
			uintptr(s(24)), uintptr(s(yy)), uintptr(s(382)), uintptr(s(28)), hwnd, 0, inst, 0)
		tlsSendProc.Call(h, wmSetFontTLS, font, 1)
		return h
	}
	label("设置 PKCS#12 密码（导入其他程序时使用）：", 18)
	p12PassEdit1 = edit(48)
	label("确认密码：", 86)
	p12PassEdit2 = edit(112)
	okBtn, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("BUTTON"))), uintptr(unsafe.Pointer(utf16("确定"))),
		uintptr(wsChildTLS|wsVisibleTLS|wsTabStopTLS|1), uintptr(s(216)), uintptr(s(156)), uintptr(s(90)), uintptr(s(32)), hwnd, uintptr(idP12PassOK), inst, 0)
	tlsSendProc.Call(okBtn, wmSetFontTLS, btnFont, 1)
	cancelBtn, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("BUTTON"))), uintptr(unsafe.Pointer(utf16("取消"))),
		uintptr(wsChildTLS|wsVisibleTLS|wsTabStopTLS), uintptr(s(316)), uintptr(s(156)), uintptr(s(90)), uintptr(s(32)), hwnd, uintptr(idP12PassCancel), inst, 0)
	tlsSendProc.Call(cancelBtn, wmSetFontTLS, btnFont, 1)
	if owner != 0 {
		procEnableWindow.Call(owner, 0)
	}
	procShowWin.Call(hwnd, swShowNormal)
	procUpdateWin.Call(hwnd)
	procSetFgWin.Call(hwnd)
	procSetFocus.Call(p12PassEdit1)
	var m msg
	for {
		r, _, _ := procGetMsg.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslate.Call(uintptr(unsafe.Pointer(&m)))
		procDispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
	if owner != 0 {
		procEnableWindow.Call(owner, 1)
		procSetFgWin.Call(owner)
	}
	return p12PassResult, p12PassOK
}
