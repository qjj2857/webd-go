//go:build windows

package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const (
	certWaitClass    = "WebdGoCertWaitClass"
	idCertWaitCancel = 9101
)

var (
	certWaitWindow uintptr
	certWaitCancel bool
	certWaitProcCb = syscall.NewCallback(certWaitWndProc)
)

func issueInitialCertificateStartup(m *certManager) error {
	if len(os.Args) > 1 && os.Args[1] == "-service-run" {
		return issueInitialCertificate(m, func(msg string) { fmt.Fprintln(os.Stderr, msg) })
	}
	if h, _, _ := procGetConsoleWin.Call(); h != 0 {
		dlog("certificate wait: console window detected (%d), running without progress dialog", h)
		return issueInitialCertificate(m, func(msg string) { fmt.Fprintln(os.Stderr, msg) })
	}
	return showCertWaitDialog(m)
}

func certWaitWndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case 0x0010: // WM_CLOSE
		certWaitCancel = true
		procDestroyWin.Call(hwnd)
		return 0
	case 0x0111: // WM_COMMAND
		if int(wParam&0xffff) == idCertWaitCancel {
			certWaitCancel = true
			procDestroyWin.Call(hwnd)
		}
		return 0
	case 0x0002: // WM_DESTROY
		certWaitWindow = 0
		return 0
	}
	r, _, _ := procDefProc.Call(hwnd, message, wParam, lParam)
	return r
}

func showCertWaitDialog(m *certManager) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if dpi, _, _ := procDpiForSys.Call(); dpi != 0 {
		guiDpi = float64(dpi) / 96.0
	}
	inst, _, _ := procModule.Call(0)
	brush, _, _ := procSolidBrush.Call(uintptr(colBg))
	cursor, _, _ := procLoadCursor.Call(0, 32512)
	class := wndClassEx{
		CbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		LpfnWndProc:   certWaitProcCb,
		HInstance:     inst,
		HCursor:       cursor,
		HbrBackground: brush,
		LpszClassName: utf16(certWaitClass),
	}
	procRegister.Call(uintptr(unsafe.Pointer(&class)))
	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsVisible)
	wr := rect{0, 0, s(540), s(230)}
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
		uintptr(unsafe.Pointer(utf16(certWaitClass))),
		uintptr(unsafe.Pointer(utf16("webd-go - 正在申请 HTTPS 证书"))),
		style, uintptr(x), uintptr(y), uintptr(owl), uintptr(oht), 0, 0, inst, 0)
	if hwnd == 0 {
		dlog("certificate wait: failed to create progress window")
		return issueInitialCertificate(m, nil)
	}
	dlog("certificate wait: progress window opened")
	certWaitWindow = hwnd
	certWaitCancel = false
	label := "正在向 Let's Encrypt 申请 HTTPS 证书...\r\n\r\n" +
		"首次申请可能需要 1–3 分钟；网络超时会自动重试。\r\n" +
		"如果长时间没有响应，可以点击下方按钮取消并退出程序，\r\n" +
		"退出后 EXE 文件即可正常替换。"
	font := guiMakeFont(13, 400)
	btnFont := guiMakeFont(13, 600)
	static, _, _ := procCreateWin.Call(0,
		uintptr(unsafe.Pointer(utf16("STATIC"))),
		uintptr(unsafe.Pointer(utf16(label))),
		uintptr(wsChildTLS|wsVisibleTLS),
		uintptr(s(26)), uintptr(s(22)), uintptr(s(488)), uintptr(s(120)),
		hwnd, 0, inst, 0)
	tlsSendProc.Call(static, wmSetFontTLS, font, 1)
	btn, _, _ := procCreateWin.Call(0,
		uintptr(unsafe.Pointer(utf16("BUTTON"))),
		uintptr(unsafe.Pointer(utf16("取消并退出"))),
		uintptr(wsChildTLS|wsVisibleTLS|wsTabStopTLS|bsPushButtonTLS),
		uintptr(s(392)), uintptr(s(158)), uintptr(s(130)), uintptr(s(32)),
		hwnd, uintptr(idCertWaitCancel), inst, 0)
	tlsSendProc.Call(btn, wmSetFontTLS, btnFont, 1)
	procShowWin.Call(hwnd, swShowNormal)
	procUpdateWin.Call(hwnd)
	procSetFgWin.Call(hwnd)
	procSetFocus.Call(btn)

	done := make(chan error, 1)
	go func() { done <- issueInitialCertificate(m, nil) }()
	var msg msg
	for {
		for {
			r, _, _ := procPeekMsg.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0, 1)
			if r == 0 {
				break
			}
			procTranslate.Call(uintptr(unsafe.Pointer(&msg)))
			procDispatch.Call(uintptr(unsafe.Pointer(&msg)))
		}
		select {
		case err := <-done:
			if certWaitWindow != 0 {
				procDestroyWin.Call(certWaitWindow)
			}
			return err
		default:
			if certWaitCancel || certWaitWindow == 0 {
				if certWaitWindow != 0 {
					procDestroyWin.Call(certWaitWindow)
				}
				os.Exit(0)
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
}
