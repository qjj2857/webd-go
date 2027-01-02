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
	wsChildTLS        = 0x40000000
	wsVisibleTLS      = 0x10000000
	wsTabStopTLS      = 0x00010000
	wsBorderTLS       = 0x00800000
	wsClipChildrenTLS = 0x02000000
	wsVScrollTLS      = 0x00200000
	esAutoHScrollTLS  = 0x0080
	esPasswordTLS     = 0x0020
	bsPushButtonTLS   = 0
	bsAutoCheckTLS    = 3
	bsOwnerDrawTLS    = 0x0000000B
	cbDropDownListTLS = 3
	cbAddStringTLS    = 0x0143
	cbSetCurSelTLS    = 0x014E
	cbGetCurSelTLS    = 0x0147
	bmGetCheckTLS     = 0x00F0
	bmSetCheckTLS     = 0x00F1
	ssCenterImageTLS  = 0x0200
	wmDrawItemTLS     = 0x002B
	wmCtlColorEdit    = 0x0133
	wmCtlColorListBox = 0x0134
	wmCtlColorBtn     = 0x0135
	wmCtlColorStatic  = 0x0138
	odtButtonTLS      = 4
	odsSelectedTLS    = 0x0001
	odsDisabledTLS    = 0x0004
	wmSetFontTLS      = 0x0030

	idTLSProtocol         = 4001
	idTLSListen           = 4002
	idTLSHosts            = 4003
	idTLSDomains          = 4004
	idTLSEmail            = 4005
	idTLSStage            = 4006
	idTLSAgree            = 4007
	idTLSCert             = 4008
	idTLSKey              = 4009
	idTLSBrowseCert       = 4010
	idTLSBrowseKey        = 4011
	idTLSSave             = 4012
	idTLSCancel           = 4013
	idTLSWebDAV           = 4014
	idTLSAccessID         = 4015
	idTLSAccessSecret     = 4016
	idTLSCredentialStatus = 4017
	idTLSDAVListen        = 4018
	idTLSExport           = 4019
	idTLSExportP12        = 4020
)

const (
	tlsClientW      = 880
	tlsClientH      = 654
	tlsCardX        = 24
	tlsCardW        = 832
	tlsLabelX       = 44
	tlsFieldX       = 224
	tlsFieldW       = 612
	tlsBrowseFieldW = 540
	tlsBrowseBtnX   = 776
	tlsBrowseBtnW   = 60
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

type drawItemStructTLS struct {
	CtlType    uint32
	CtlID      uint32
	ItemID     uint32
	ItemAction uint32
	ItemState  uint32
	HwndItem   uintptr
	HDC        uintptr
	RcItem     rect
	ItemData   uintptr
}

var (
	tlsGuiClass     = "WebdGoTLSConfigClass"
	tlsGuiVersion   string
	tlsConfigSaved  bool
	tlsGuiWindow    uintptr
	tlsGuiControls  = map[int]uintptr{}
	tlsStatusText   string
	tlsGuiProc      = syscall.NewLazyDLL("user32.dll").NewProc("GetWindowTextW")
	tlsSetTextProc  = syscall.NewLazyDLL("user32.dll").NewProc("SetWindowTextW")
	tlsSendProc     = syscall.NewLazyDLL("user32.dll").NewProc("SendMessageW")
	tlsOpenFileProc = syscall.NewLazyDLL("comdlg32.dll").NewProc("GetOpenFileNameW")
	tlsInstProc     = syscall.NewLazyDLL("kernel32.dll").NewProc("GetModuleHandleW")
	tlsBgBrush      uintptr
	tlsCardBrush    uintptr
	tlsFontTitle    uintptr
	tlsFontSub      uintptr
	tlsFontSection  uintptr
	tlsFontLabel    uintptr
	tlsFontInput    uintptr
	tlsFontBtn      uintptr
	tlsFontSmall    uintptr
	tlsFontCheck    uintptr
)

func tlsEnsureResources() {
	if tlsBgBrush == 0 {
		tlsBgBrush, _, _ = procSolidBrush.Call(uintptr(colBg))
	}
	if tlsCardBrush == 0 {
		tlsCardBrush, _, _ = procSolidBrush.Call(uintptr(colCard))
	}
	if tlsFontInput == 0 {
		tlsFontTitle = guiMakeFont(18, 700)
		tlsFontSub = guiMakeFont(12, 400)
		tlsFontSection = guiMakeFont(14, 700)
		tlsFontLabel = guiMakeFont(13, 400)
		tlsFontInput = guiMakeFont(13, 400)
		tlsFontBtn = guiMakeFont(13, 700)
		tlsFontSmall = guiMakeFont(11, 400)
		tlsFontCheck = guiMakeFont(12, 400)
	}
}

func tlsSetFont(hwnd, font uintptr) {
	tlsSendProc.Call(hwnd, wmSetFontTLS, font, 1)
}

func tlsText(hwnd uintptr) string {
	buf := make([]uint16, 4096)
	n, _, _ := tlsGuiProc.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf[:n])
}
func tlsSetText(hwnd uintptr, value string) {
	tlsSetTextProc.Call(hwnd, uintptr(unsafe.Pointer(utf16(value))))
}

func tlsEditModern(parent uintptr, id int, x, y, w int, password bool) uintptr {
	style := uintptr(wsChildTLS | wsVisibleTLS | wsTabStopTLS | wsBorderTLS | esAutoHScrollTLS)
	if password {
		style |= esPasswordTLS
	}
	h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("EDIT"))), 0, style, uintptr(s(x)), uintptr(s(y)), uintptr(s(w)), uintptr(s(28)), parent, uintptr(id), 0, 0)
	tlsSetFont(h, tlsFontInput)
	tlsGuiControls[id] = h
	return h
}

func tlsCheckModern(parent uintptr, id int, label string, x, y, w int) uintptr {
	h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("BUTTON"))), uintptr(unsafe.Pointer(utf16(label))), wsChildTLS|wsVisibleTLS|wsTabStopTLS|bsAutoCheckTLS, uintptr(s(x)), uintptr(s(y)), uintptr(s(w)), uintptr(s(22)), parent, uintptr(id), 0, 0)
	tlsSetFont(h, tlsFontCheck)
	tlsGuiControls[id] = h
	return h
}

func tlsButtonModern(parent uintptr, id int, label string, x, y, w, h int, font uintptr) uintptr {
	btn, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("BUTTON"))), uintptr(unsafe.Pointer(utf16(label))), wsChildTLS|wsVisibleTLS|wsTabStopTLS|bsOwnerDrawTLS, uintptr(s(x)), uintptr(s(y)), uintptr(s(w)), uintptr(s(h)), parent, uintptr(id), 0, 0)
	tlsSetFont(btn, font)
	tlsGuiControls[id] = btn
	return btn
}

func tlsComboModern(parent uintptr, id int, items []string, x, y, w int) uintptr {
	h, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16("COMBOBOX"))), 0, wsChildTLS|wsVisibleTLS|wsTabStopTLS|wsVScrollTLS|cbDropDownListTLS, uintptr(s(x)), uintptr(s(y)), uintptr(s(w)), uintptr(s(160)), parent, uintptr(id), 0, 0)
	tlsSetFont(h, tlsFontInput)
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

func tlsLabel(hdc uintptr, text string, x, y, w, h int) {
	guiText(hdc, text, sr(x, y, w, h), tlsFontLabel, colText, dtSingleLine|dtVCenter|dtEndEllipsis|dtNoPrefix)
}

func tlsSection(hdc uintptr, x, y, w, h int, title, hint string) {
	guiRoundFill(hdc, sr(x, y, w, h), s(14), colCard, colBorder)
	guiText(hdc, title, sr(x+20, y+10, w-40, 18), tlsFontSection, colText, dtSingleLine|dtVCenter|dtNoPrefix)
	if hint != "" {
		guiText(hdc, hint, sr(x+340, y+10, w-360, 18), tlsFontSmall, colMuted, dtRight|dtSingleLine|dtVCenter|dtNoPrefix)
	}
}

func tlsPaint(hwnd uintptr) {
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	var client rect
	procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&client)))
	guiFill(hdc, client, colBg)

	// header
	guiRoundFill(hdc, sr(24, 14, 5, 38), s(3), colAccent, 0)
	guiText(hdc, "TLS / HTTPS 与证书配置", sr(42, 8, 760, 32), tlsFontTitle, colText, dtSingleLine|dtVCenter|dtNoPrefix)
	guiText(hdc, "配置网页与 WebDAV 的协议、监听地址、证书和阿里云自动签发", sr(42, 38, 760, 18), tlsFontSub, colMuted, dtSingleLine|dtVCenter|dtNoPrefix)

	tlsSection(hdc, tlsCardX, 58, tlsCardW, 166, "协议与监听", "多个地址用逗号分隔；兼容模式使用独立 WebDAV 监听")
	tlsLabel(hdc, "运行模式", tlsLabelX, 90, 170, 28)
	tlsLabel(hdc, "网页监听地址", tlsLabelX, 123, 170, 28)
	tlsLabel(hdc, "旧模式 DAV 监听", tlsLabelX, 156, 170, 28)
	tlsLabel(hdc, "WebDAV Host", tlsLabelX, 189, 170, 28)

	tlsSection(hdc, tlsCardX, 232, tlsCardW, 150, "自动证书（Let's Encrypt + AliDNS）", "与手动证书二选一")
	tlsLabel(hdc, "ACME 域名", tlsLabelX, 264, 170, 28)
	tlsLabel(hdc, "联系邮箱", tlsLabelX, 297, 170, 28)

	tlsSection(hdc, tlsCardX, 390, tlsCardW, 100, "手动 PEM 证书", "与自动证书二选一")
	tlsLabel(hdc, "证书文件", tlsLabelX, 422, 170, 28)
	tlsLabel(hdc, "私钥文件", tlsLabelX, 455, 170, 28)

	tlsSection(hdc, tlsCardX, 498, tlsCardW, 108, "AliDNS AccessKey 凭据", "DPAPI 加密保存在配置旁")
	tlsLabel(hdc, "AccessKey ID", tlsLabelX, 530, 170, 28)
	tlsLabel(hdc, "AccessKey Secret", tlsLabelX, 560, 170, 28)
	if tlsStatusText != "" {
		guiText(hdc, tlsStatusText, sr(tlsFieldX, 591, tlsFieldW, 13), tlsFontSmall, colMuted, dtSingleLine|dtVCenter|dtEndEllipsis|dtNoPrefix)
	}

	guiText(hdc, "保存后需重启生效", sr(28, 614, 260, 32), tlsFontSmall, colMuted, dtSingleLine|dtVCenter|dtNoPrefix)

	procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
}

func tlsParamPointer(v uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&v))
}

func tlsDrawButton(dis *drawItemStructTLS) {
	if dis == nil || dis.HDC == 0 || dis.CtlType != odtButtonTLS {
		return
	}
	id := int(dis.CtlID)
	r := dis.RcItem
	disabled := dis.ItemState&odsDisabledTLS != 0
	selected := dis.ItemState&odsSelectedTLS != 0
	switch id {
	case idTLSSave:
		guiFill(dis.HDC, r, colBg)
		switch {
		case disabled:
			guiRoundFill(dis.HDC, r, s(10), colBorder, 0)
			guiText(dis.HDC, "保存配置", r, tlsFontBtn, colMuted, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
		case selected:
			guiRoundFill(dis.HDC, r, s(10), colAccentD, 0)
			guiText(dis.HDC, "保存配置", r, tlsFontBtn, colCard, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
		default:
			guiGradBtn(dis.HDC, r, s(10), 0x5B5BF0, 0x4F46E5, "保存配置")
		}
	case idTLSCancel:
		guiFill(dis.HDC, r, colBg)
		guiRoundFill(dis.HDC, r, s(10), colCard, colBorder)
		guiText(dis.HDC, "取消", r, tlsFontBtn, colText, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
	case idTLSBrowseCert, idTLSBrowseKey:
		guiFill(dis.HDC, r, colCard)
		guiRoundFill(dis.HDC, r, s(8), colRow, colBorder)
		guiText(dis.HDC, "选择", r, tlsFontLabel, colAccentD, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
	case idTLSExport:
		guiFill(dis.HDC, r, colBg)
		guiRoundFill(dis.HDC, r, s(10), colCard, colBorder)
		guiText(dis.HDC, "导出 PEM", r, tlsFontBtn, colAccentD, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
	case idTLSExportP12:
		guiFill(dis.HDC, r, colBg)
		guiRoundFill(dis.HDC, r, s(10), colCard, colBorder)
		guiText(dis.HDC, "导出 P12", r, tlsFontBtn, colAccentD, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
	}
}

func tlsGuiWndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case wmEraseBkgnd:
		return 1
	case wmPaint:
		tlsPaint(hwnd)
		return 0
	case wmCtlColorEdit, wmCtlColorListBox:
		procSetTextCol.Call(wParam, uintptr(colText))
		return tlsCardBrush
	case wmCtlColorStatic:
		procSetBkMode.Call(wParam, 1)
		procSetTextCol.Call(wParam, uintptr(colText))
		return tlsCardBrush
	case wmCtlColorBtn:
		return tlsCardBrush
	case wmDrawItemTLS:
		if lParam != 0 {
			tlsDrawButton((*drawItemStructTLS)(tlsParamPointer(lParam)))
		}
		return 1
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
		case idTLSExport:
			certPath, keyPath, err := tlsExportCurrentCertificate(hwnd)
			if err != nil {
				procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(utf16("导出失败：\n"+err.Error()))), uintptr(unsafe.Pointer(utf16("导出证书/私钥"))), 0x10)
				return 0
			}
			if certPath != "" {
				msg := "已导出当前证书和私钥：\n\n证书链：" + certPath + "\n私钥：" + keyPath + "\n\n请妥善保管私钥，不要发送给不可信的人。"
				procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(utf16(msg))), uintptr(unsafe.Pointer(utf16("导出成功"))), 0x40)
			}
		case idTLSExportP12:
			p12Path, err := tlsExportCurrentPKCS12(hwnd)
			if err != nil {
				procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(utf16("导出 PKCS#12 失败：\n"+err.Error()))), uintptr(unsafe.Pointer(utf16("导出 P12"))), 0x10)
				return 0
			}
			if p12Path != "" {
				msg := "已导出 PKCS#12 文件：\n\n" + p12Path + "\n\n请使用刚才设置的密码导入，并妥善保管该文件。"
				procMessageBox.Call(hwnd, uintptr(unsafe.Pointer(utf16(msg))), uintptr(unsafe.Pointer(utf16("导出成功"))), 0x40)
			}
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
	tlsEnsureResources()
	inst, _, _ := tlsInstProc.Call(0)
	class := wndClassEx{CbSize: uint32(unsafe.Sizeof(wndClassEx{})), LpfnWndProc: tlsGuiWndProcCb, HInstance: inst, HCursor: guiHand, HbrBackground: tlsBgBrush, LpszClassName: utf16(tlsGuiClass)}
	procRegister.Call(uintptr(unsafe.Pointer(&class)))
	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsVisible | wsClipChildrenTLS)
	wr := rect{0, 0, s(tlsClientW), s(tlsClientH)}
	procAdjustRect.Call(uintptr(unsafe.Pointer(&wr)), style, 0, 0)
	owl, oht := wr.R-wr.L, wr.B-wr.T
	var wa rect
	procSysParams.Call(0x0030, 0, uintptr(unsafe.Pointer(&wa)), 0)
	x, y := wa.L+(wa.R-wa.L-owl)/2, wa.T+(wa.B-wa.T-oht)/2
	if x < 0 {
		x = 0
	}
	if y < 0 {
		y = 0
	}
	hwnd, _, _ := procCreateWin.Call(0, uintptr(unsafe.Pointer(utf16(tlsGuiClass))), uintptr(unsafe.Pointer(utf16("TLS / HTTPS 与证书配置"))), style, uintptr(x), uintptr(y), uintptr(owl), uintptr(oht), guiHWnd, 0, inst, 0)
	if hwnd == 0 {
		return
	}
	tlsGuiWindow = hwnd
	tlsGuiControls = map[int]uintptr{}
	tlsGuiVersion = ""

	// Tab order follows creation order.
	tlsComboModern(hwnd, idTLSProtocol, []string{"兼容模式（Protocol 留空）", "HTTP（明文）", "HTTPS"}, tlsFieldX, 90, 220)
	tlsCheckModern(hwnd, idTLSWebDAV, "启用 WebDAV", 470, 93, 360)
	tlsEditModern(hwnd, idTLSListen, tlsFieldX, 123, tlsFieldW, false)
	tlsEditModern(hwnd, idTLSDAVListen, tlsFieldX, 156, tlsFieldW, false)
	tlsEditModern(hwnd, idTLSHosts, tlsFieldX, 189, tlsFieldW, false)

	tlsEditModern(hwnd, idTLSDomains, tlsFieldX, 264, tlsFieldW, false)
	tlsEditModern(hwnd, idTLSEmail, tlsFieldX, 297, tlsFieldW, false)
	tlsCheckModern(hwnd, idTLSStage, "使用 Let's Encrypt staging 测试环境（证书不受 Windows 信任）", tlsFieldX, 329, tlsFieldW)
	tlsCheckModern(hwnd, idTLSAgree, "我已阅读并同意 Let's Encrypt 服务条款", tlsFieldX, 352, tlsFieldW)

	tlsEditModern(hwnd, idTLSCert, tlsFieldX, 422, tlsBrowseFieldW, false)
	tlsButtonModern(hwnd, idTLSBrowseCert, "选择", tlsBrowseBtnX, 422, tlsBrowseBtnW, 28, tlsFontLabel)
	tlsEditModern(hwnd, idTLSKey, tlsFieldX, 455, tlsBrowseFieldW, false)
	tlsButtonModern(hwnd, idTLSBrowseKey, "选择", tlsBrowseBtnX, 455, tlsBrowseBtnW, 28, tlsFontLabel)

	tlsEditModern(hwnd, idTLSAccessID, tlsFieldX, 530, tlsFieldW, false)
	tlsEditModern(hwnd, idTLSAccessSecret, tlsFieldX, 560, tlsFieldW, true)
	tlsStatusText = "尚未保存 AliDNS AccessKey；填写 ID 和 Secret 后将使用当前 Windows 账号 DPAPI 加密保存。"
	if aliCredentialsConfigured(configDiskPath(guiSrv.cfg)) {
		tlsStatusText = "已使用当前 Windows 账号 DPAPI 加密保存；留空可继续使用现有凭据。"
	} else if os.Getenv("WEBD_ALI_ACCESS_KEY_ID") != "" && os.Getenv("WEBD_ALI_ACCESS_KEY_SECRET") != "" {
		tlsStatusText = "当前使用进程环境变量中的 AliDNS 凭据；填写后可改用 DPAPI 保存。"
	}

	tlsButtonModern(hwnd, idTLSExport, "导出 PEM", 316, 614, 118, 32, tlsFontBtn)
	tlsButtonModern(hwnd, idTLSExportP12, "导出 P12", 440, 614, 118, 32, tlsFontBtn)
	tlsButtonModern(hwnd, idTLSCancel, "取消", 596, 614, 100, 32, tlsFontBtn)
	tlsButtonModern(hwnd, idTLSSave, "保存配置", 708, 614, 148, 32, tlsFontBtn)
	guiLoadTLSControls()
	procShowWin.Call(hwnd, swShowNormal)
	procUpdateWin.Call(hwnd)
	procSetFgWin.Call(hwnd)
	if h := tlsGuiControls[idTLSListen]; h != 0 {
		procSetFocus.Call(h)
	}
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
	check := func(id int, on bool) {
		v := uintptr(0)
		if on {
			v = 1
		}
		tlsSendProc.Call(tlsGuiControls[id], bmSetCheckTLS, v, 0)
	}
	check(idTLSWebDAV, cfg.WebDAV)
	check(idTLSStage, cfg.ACMEStaging)
	check(idTLSAgree, cfg.ACMEAgree)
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
	prepareTLSConfigForSave(&cfg)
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
	tlsConfigSaved = true
	return nil
}
