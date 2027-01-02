//go:build windows

package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	unicodeutf16 "unicode/utf16"
	"unsafe"
)

const (
	wmTLSInit             = 0x8000 + 40
	wmTLSBrowse           = 0x8000 + 41
	wmTLSSave             = 0x8000 + 42
	wmTLSCancel           = 0x8000 + 43
	wsChildTLS            = 0x40000000
	wsVisibleTLS          = 0x10000000
	wsTabStopTLS          = 0x00010000
	wsBorderTLS           = 0x00800000
	wsVScrollTLS          = 0x00200000
	esAutoHScrollTLS      = 0x0080
	bsPushButtonTLS       = 0
	bsAutoCheckTLS        = 3
	esPasswordTLS         = 0x0020
	cbDropDownListTLS     = 3
	cbAddStringTLS        = 0x0143
	cbSetCurSelTLS        = 0x014E
	cbGetCurSelTLS        = 0x0147
	bmGetCheckTLS         = 0x00F0
	bmSetCheckTLS         = 0x00F1
	idTLSProtocol         = 4001
	idTLSListen           = 4002
	idTLSHosts            = 4003
	idTLSDomains          = 4004
	idTLSEmail            = 4005
	idTLSStage            = 4006
	idTLSAgree            = 4007
	idTLSWebDAV           = 4014
	idTLSCert             = 4008
	idTLSKey              = 4009
	idTLSBrowseCert       = 4010
	idTLSBrowseKey        = 4011
	idTLSSave             = 4012
	idTLSCancel           = 4013
	idTLSAccessID         = 4015
	idTLSAccessSecret     = 4016
	idTLSCredentialStatus = 4017
	idTLSDAVListen        = 4018
)

type openFileNameW struct {
	StructSize    uint32
	Owner         uintptr
	Instance      uintptr
	Filter        *uint16
	CustomFilter  *uint16
	MaxCustFilter uint32
	FilterIndex   uint32
	File          *uint16
	MaxFile       uint32
	FileTitle     *uint16
	MaxFileTitle  uint32
	InitialDir    *uint16
	Title         *uint16
	Flags         uint32
	FileOffset    uint16
	FileExtension uint16
	DefExt        *uint16
	CustData      uintptr
	Hook          uintptr
	TemplateName  *uint16
	Reserved      *uint16
	Reserved2     uint32
	FlagsEx       uint32
}

var (
	tlsGuiClass     = "WebdGoTLSConfigClass"
	tlsGuiVersion   string
	tlsGuiWindow    uintptr
	tlsGuiControls  = map[int]uintptr{}
	tlsGuiProc      = syscall.NewLazyDLL("user32.dll").NewProc("GetWindowTextW")
	tlsSetTextProc  = syscall.NewLazyDLL("user32.dll").NewProc("SetWindowTextW")
	tlsSendProc     = syscall.NewLazyDLL("user32.dll").NewProc("SendMessageW")
	tlsOpenFileProc = syscall.NewLazyDLL("comdlg32.dll").NewProc("GetOpenFileNameW")
	tlsInstProc     = syscall.NewLazyDLL("kernel32.dll").NewProc("GetModuleHandleW")
)

func tlsText(hwnd uintptr) string {
	buf := make([]uint16, 4096)
	n, _, _ := tlsGuiProc.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf[:n])
}
func tlsSetText(hwnd uintptr, value string) {
	tlsSetTextProc.Call(hwnd, uintptr(unsafe.Pointer(utf16(value))))
}
func tlsEdit(parent uintptr, id int, label string, x, y, w int) uintptr {
	return tlsEditStyle(parent, id, label, x, y, w, 0)
}
func tlsEditStyle(parent uintptr, id int, label string, x, y, w int, extra uintptr) uintptr {
	create := func(class, text string, style uintptr, cx int) uintptr {
		h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16(class))), uintptr(unsafe.Pointer(utf16(text))), wsChildTLS|wsVisibleTLS|style, uintptr(x), uintptr(y), uintptr(cx), 26, parent, uintptr(id), 0, 0)
		return h
	}
	create("STATIC", label, 0, 132)
	x += 142
	h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("EDIT"))), 0, wsChildTLS|wsVisibleTLS|wsTabStopTLS|wsBorderTLS|esAutoHScrollTLS|extra, uintptr(x), uintptr(y), uintptr(w-142), 26, parent, uintptr(id), 0, 0)
	tlsGuiControls[id] = h
	return h
}
func tlsCheck(parent uintptr, id int, label string, x, y int) uintptr {
	h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("BUTTON"))), uintptr(unsafe.Pointer(utf16(label))), wsChildTLS|wsVisibleTLS|wsTabStopTLS|bsAutoCheckTLS, uintptr(x), uintptr(y), 520, 26, parent, uintptr(id), 0, 0)
	tlsGuiControls[id] = h
	return h
}
func tlsButton(parent uintptr, id int, label string, x, y, w int) uintptr {
	h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("BUTTON"))), uintptr(unsafe.Pointer(utf16(label))), wsChildTLS|wsVisibleTLS|wsTabStopTLS|bsPushButtonTLS, uintptr(x), uintptr(y), uintptr(w), 30, parent, uintptr(id), 0, 0)
	tlsGuiControls[id] = h
	return h
}
func tlsCombo(parent uintptr, id int, items []string, x, y, w int) uintptr {
	h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("COMBOBOX"))), 0, wsChildTLS|wsVisibleTLS|wsTabStopTLS|cbDropDownListTLS, uintptr(x), uintptr(y), uintptr(w), 160, parent, uintptr(id), 0, 0)
	for _, item := range items {
		tlsSendProc.Call(h, cbAddStringTLS, 0, uintptr(unsafe.Pointer(utf16(item))))
	}
	tlsGuiControls[id] = h
	return h
}
func tlsSelectFile(owner uintptr, title string) string {
	buf := make([]uint16, 32768)
	filter := unicodeutf16.Encode([]rune("PEM / 证书文件\x00*.pem;*.crt;*.cer;*.key\x00所有文件\x00*.*\x00"))
	filter = append(filter, 0)
	of := openFileNameW{StructSize: uint32(unsafe.Sizeof(openFileNameW{})), Owner: owner, Filter: &filter[0], FilterIndex: 1, File: &buf[0], MaxFile: uint32(len(buf)), Title: utf16(title), Flags: 0x00081000 | 0x00000800 | 0x00000008}
	r, _, _ := tlsOpenFileProc.Call(uintptr(unsafe.Pointer(&of)))
	if r == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf)
}
func tlsGuiWndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case wmTLSInit:
		return 0
	case wmCommand:
		id := int(wParam & 0xffff)
		switch id {
		case idTLSBrowseCert, idTLSBrowseKey:
			label := "选择 PEM 证书文件"
			if id == idTLSBrowseKey {
				label = "选择 PEM 私钥文件"
			}
			if value := tlsSelectFile(hwnd, label); value != "" {
				target := idTLSCert
				if id == idTLSBrowseKey {
					target = idTLSKey
				}
				tlsSetText(tlsGuiControls[target], value)
			}
		case idTLSSave:
			if err := guiSaveTLSConfig(); err != nil {
				procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(utf16(err.Error()))), uintptr(unsafe.Pointer(utf16("TLS 配置无效"))), 0x10)
				return 0
			}
			procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(utf16("TLS 配置已保存。协议、监听地址和证书变更需要重启服务后生效。"))), uintptr(unsafe.Pointer(utf16("webd-go"))), 0x40)
			procDestroyWin.Call(hwnd)
		case idTLSCancel:
			procDestroyWin.Call(hwnd)
		}
		return 0
	case wmClose:
		procDestroyWin.Call(hwnd)
		return 0
	case wmDestroy:
		tlsGuiWindow = 0
		tlsGuiControls = map[int]uintptr{}
		return 0
	}
	r, _, _ := procDefProc.Call(hwnd, message, wParam, lParam)
	return r
}

var tlsGuiWndProcCb = syscall.NewCallback(tlsGuiWndProc)

func guiTLSConfigDialog() {
	if guiSrv == nil || guiSrv.cfg.Path == "" {
		return
	}
	if tlsGuiWindow != 0 {
		procShowWin.Call(tlsGuiWindow, swShowNormal)
		procSetFgWin.Call(tlsGuiWindow)
		return
	}
	inst, _, _ := tlsInstProc.Call(0)
	class := wndClassEx{CbSize: uint32(unsafe.Sizeof(wndClassEx{})), LpfnWndProc: tlsGuiWndProcCb, HInstance: inst, HCursor: guiHand, HbrBackground: 6, LpszClassName: utf16(tlsGuiClass)}
	procRegister.Call(uintptr(unsafe.Pointer(&class)))
	hwnd, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16(tlsGuiClass))), uintptr(unsafe.Pointer(utf16("TLS / HTTPS 与证书配置"))), wsCaption|wsSysMenu, 0x80000000, 0x80000000, 700, 650, guiHWnd, 0, inst, 0)
	if hwnd == 0 {
		return
	}
	tlsGuiWindow = hwnd
	tlsGuiControls = map[int]uintptr{}
	tlsGuiVersion = ""
	tlsCombo(hwnd, idTLSProtocol, []string{"兼容模式", "HTTP", "HTTPS"}, 18, 18, 210)
	tlsEdit(hwnd, idTLSListen, "网页监听地址", 18, 58, 640)
	tlsEdit(hwnd, idTLSDAVListen, "旧模式 DAV 监听", 18, 98, 640)
	tlsEdit(hwnd, idTLSHosts, "统一模式 DAV Host", 18, 138, 640)
	tlsEdit(hwnd, idTLSDomains, "ACME 域名（空格分隔）", 18, 178, 640)
	tlsEdit(hwnd, idTLSEmail, "ACME 联系邮箱", 18, 218, 640)
	tlsCheck(hwnd, idTLSStage, "使用 Let's Encrypt staging 测试环境", 18, 252)
	tlsCheck(hwnd, idTLSAgree, "我已阅读并同意 Let's Encrypt 服务条款", 18, 282)
	tlsCheck(hwnd, idTLSWebDAV, "启用 WebDAV", 18, 312)
	tlsEdit(hwnd, idTLSCert, "手动证书 PEM", 18, 354, 520)
	tlsButton(hwnd, idTLSBrowseCert, "浏览…", 574, 352, 84)
	tlsEdit(hwnd, idTLSKey, "手动私钥 PEM", 18, 394, 520)
	tlsButton(hwnd, idTLSBrowseKey, "浏览…", 574, 392, 84)
	tlsEdit(hwnd, idTLSAccessID, "AliDNS AccessKey ID", 18, 436, 640)
	tlsEditStyle(hwnd, idTLSAccessSecret, "AliDNS AccessKey Secret", 18, 476, 640, esPasswordTLS)
	status := "AliDNS AccessKey 尚未保存"
	if aliCredentialsConfigured(configDiskPath(guiSrv.cfg)) {
		status = "AliDNS AccessKey 已使用当前 Windows 账号 DPAPI 加密保存；留空可继续使用现有凭据。"
	}
	lab, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("STATIC"))), uintptr(unsafe.Pointer(utf16(status))), wsChildTLS|wsVisibleTLS, 18, 516, 640, 30, hwnd, 0, inst, 0)
	_ = lab
	tlsButton(hwnd, idTLSSave, "保存配置和凭据", 420, 578, 138)
	tlsButton(hwnd, idTLSCancel, "取消", 566, 578, 92)
	guiLoadTLSControls()
	procShowWin.Call(hwnd, swShowNormal)
	procSetFgWin.Call(hwnd)
}

func guiLoadTLSControls() {
	cfg := guiSrv.cfg
	configPath := configDiskPath(cfg)
	if data, err := os.ReadFile(configPath); err == nil {
		sum := sha256.Sum256(data)
		tlsGuiVersion = hex.EncodeToString(sum[:])
		if disk, parseErr := loadConfigForReload(data, cfg.cli); parseErr == nil {
			cfg = disk
		}
	} else if os.IsNotExist(err) {
		tlsGuiVersion = "missing"
	}
	idx := 0
	if cfg.Protocol == "http" {
		idx = 1
	}
	if cfg.Protocol == "https" {
		idx = 2
	}
	tlsSendProc.Call(tlsGuiControls[idTLSProtocol], cbSetCurSelTLS, uintptr(idx), 0)
	set := func(id int, v string) { tlsSetText(tlsGuiControls[id], v) }
	set(idTLSListen, strings.Join(cfg.Listen, ","))
	set(idTLSDAVListen, strings.Join(cfg.WebDAVListen, ","))
	set(idTLSHosts, strings.Join(cfg.WebDAVHosts, " "))
	set(idTLSDomains, strings.Join(cfg.ACMEDomains, " "))
	set(idTLSEmail, cfg.ACMEEmail)
	set(idTLSCert, cfg.WebDAVTLSCert)
	set(idTLSKey, cfg.WebDAVTLSKey)
	if cfg.WebDAV {
		tlsSendProc.Call(tlsGuiControls[idTLSWebDAV], bmSetCheckTLS, 1, 0)
	}
	if cfg.ACMEStaging {
		tlsSendProc.Call(tlsGuiControls[idTLSStage], bmSetCheckTLS, 1, 0)
	}
	if cfg.ACMEAgree {
		tlsSendProc.Call(tlsGuiControls[idTLSAgree], bmSetCheckTLS, 1, 0)
	}
}
func guiSaveTLSConfig() error {
	cfg := *guiSrv.cfg
	idx, _, _ := tlsSendProc.Call(tlsGuiControls[idTLSProtocol], cbGetCurSelTLS, 0, 0)
	cfg.Protocol = ""
	if idx == 1 {
		cfg.Protocol = "http"
	}
	if idx == 2 {
		cfg.Protocol = "https"
	}
	get := func(id int) string { return strings.TrimSpace(tlsText(tlsGuiControls[id])) }
	safe := func(label, value string) error {
		if strings.ContainsAny(value, "\r\n\x00\"") {
			return fmt.Errorf("%s 不能包含换行、引号或控制字符", label)
		}
		return nil
	}
	cfg.Listen = splitConfigList(get(idTLSListen))
	cfg.WebDAVListen = splitConfigList(get(idTLSDAVListen))
	cfg.WebDAVHosts = splitConfigList(get(idTLSHosts))
	cfg.ACMEDomains = splitConfigList(get(idTLSDomains))
	cfg.ACMEEmail = get(idTLSEmail)
	webdav, _, _ := tlsSendProc.Call(tlsGuiControls[idTLSWebDAV], bmGetCheckTLS, 0, 0)
	cfg.WebDAV = webdav != 0
	cfg.WebDAVTLSCert = get(idTLSCert)
	cfg.WebDAVTLSKey = get(idTLSKey)
	for label, value := range map[string]string{
		"ACME 邮箱": cfg.ACMEEmail, "手动证书路径": cfg.WebDAVTLSCert, "手动私钥路径": cfg.WebDAVTLSKey,
	} {
		if err := safe(label, value); err != nil {
			return err
		}
	}
	for label, values := range map[string][]string{
		"监听地址": cfg.Listen, "WebDAV 监听地址": cfg.WebDAVListen, "WebDAV Host": cfg.WebDAVHosts, "ACME 域名": cfg.ACMEDomains,
	} {
		for _, value := range values {
			if err := safe(label, value); err != nil {
				return err
			}
		}
	}
	stage, _, _ := tlsSendProc.Call(tlsGuiControls[idTLSStage], bmGetCheckTLS, 0, 0)
	agree, _, _ := tlsSendProc.Call(tlsGuiControls[idTLSAgree], bmGetCheckTLS, 0, 0)
	cfg.ACMEStaging = stage != 0
	cfg.ACMEAgree = agree != 0
	if err := validateProtocol(&cfg); err != nil {
		return err
	}
	if len(cfg.Listen) == 0 {
		return fmt.Errorf("至少填写一个监听地址")
	}
	checkListen := func(label string, specs []string) error {
		for _, spec := range specs {
			if _, port, err := net.SplitHostPort(normalizeListen(spec)); err != nil {
				return fmt.Errorf("%s %q 无效", label, spec)
			} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
				return fmt.Errorf("%s端口 %q 必须在 1–65535 之间", label, port)
			}
		}
		return nil
	}
	if err := checkListen("监听地址", cfg.Listen); err != nil {
		return err
	}
	if cfg.WebDAV && len(cfg.WebDAVListen) > 0 {
		if err := checkListen("WebDAV 监听地址", cfg.WebDAVListen); err != nil {
			return err
		}
	}
	if cfg.Protocol == "https" {
		if cfg.WebDAV && len(cfg.WebDAVHosts) == 0 {
			return fmt.Errorf("启用 WebDAV 时必须填写 WebDAV Host")
		}
		if cfg.WebDAVTLSCert != "" {
			base := configDiskPath(guiSrv.cfg)
			certPath, keyPath := cfg.WebDAVTLSCert, cfg.WebDAVTLSKey
			if !filepath.IsAbs(certPath) {
				certPath = filepath.Join(filepath.Dir(base), certPath)
			}
			if !filepath.IsAbs(keyPath) {
				keyPath = filepath.Join(filepath.Dir(base), keyPath)
			}
			pair, err := tls.LoadX509KeyPair(certPath, keyPath)
			if err != nil {
				return fmt.Errorf("手动证书/私钥无效：%w", err)
			}
			if pair.Leaf == nil {
				return fmt.Errorf("无法读取证书主体")
			}
			for _, host := range cfg.WebDAVHosts {
				if err := pair.Leaf.VerifyHostname(hostOnly(host)); err != nil {
					return fmt.Errorf("证书不覆盖 WebDAV Host %s", host)
				}
			}
		}
	}
	id, secret := strings.TrimSpace(tlsText(tlsGuiControls[idTLSAccessID])), tlsText(tlsGuiControls[idTLSAccessSecret])
	if (id == "") != (secret == "") {
		return fmt.Errorf("AccessKey ID 和 Secret 必须同时填写")
	}
	hasSaved := aliCredentialsConfigured(configDiskPath(guiSrv.cfg)) || os.Getenv("WEBD_ALI_ACCESS_KEY_ID") != "" && os.Getenv("WEBD_ALI_ACCESS_KEY_SECRET") != ""
	if cfg.Protocol == "https" && len(cfg.ACMEDomains) > 0 && !hasSaved && (id == "" || secret == "") {
		return fmt.Errorf("HTTPS 自动证书需要 AliDNS AccessKey；请填写 ID 和 Secret")
	}
	guiSrv.adminConfigMu.Lock()
	defer guiSrv.adminConfigMu.Unlock()
	guiSrv.confMu.Lock()
	defer guiSrv.confMu.Unlock()
	configPath := configDiskPath(guiSrv.cfg)
	if configPath == "" {
		return fmt.Errorf("缺少配置文件路径")
	}
	var data []byte
	if tlsGuiVersion == "missing" {
		if _, statErr := os.Stat(configPath); statErr == nil {
			return fmt.Errorf("配置文件已在窗口打开期间被创建，请关闭后重新打开 TLS 配置")
		} else if !os.IsNotExist(statErr) {
			return statErr
		}
	} else {
		var err error
		data, err = os.ReadFile(configPath)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		if tlsGuiVersion == "" || hex.EncodeToString(sum[:]) != tlsGuiVersion {
			return fmt.Errorf("配置文件已在窗口打开期间被修改，请关闭后重新打开 TLS 配置")
		}
	}
	updated := rewriteTLSConfig(data, &cfg)
	if id != "" {
		if err := saveAliCredentials(configPath, id, secret); err != nil {
			return fmt.Errorf("保存 DPAPI 加密凭据失败：%w", err)
		}
	}
	if err := atomicConfigReplace(configPath, updated); err != nil {
		return err
	}
	return nil
}
