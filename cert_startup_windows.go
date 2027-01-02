//go:build windows

package main

import (
	"os"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	certWaitClass    = "WebdGoCertWaitClass"
	idCertWaitCancel = 9101
	idCertWaitRetry  = 9102
	idCertWaitModify = 9103
)

var (
	certWaitWindow          uintptr
	certWaitCancel          bool
	certWaitRetryRequested  bool
	certWaitModifyRequested bool
	certWaitProcCb          = syscall.NewCallback(certWaitWndProc)
	procEnableWindow        = user32.NewProc("EnableWindow")
	procSetWindowText       = user32.NewProc("SetWindowTextW")
)

func startupTLSFlow(cfg *Config, srv *Server, initialErr error, needIssue bool, reload func() error, prepare func() (bool, error), issue func() error) error {
	for _, arg := range os.Args[1:] {
		if strings.HasPrefix(arg, "-test.") {
			if initialErr != nil {
				return initialErr
			}
			if needIssue {
				return issue()
			}
			return nil
		}
	}
	if len(os.Args) > 1 && os.Args[1] == "-service-run" {
		if initialErr != nil {
			return initialErr
		}
		if needIssue {
			return issue()
		}
		return nil
	}
	if h, _, _ := procGetConsoleWin.Call(); h != 0 {
		if initialErr != nil {
			return initialErr
		}
		if needIssue {
			return issue()
		}
		return nil
	}
	return showCertWaitDialog(cfg, srv, initialErr, needIssue, reload, prepare, issue)
}

func certWaitWndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case 0x0010: // WM_CLOSE
		certWaitCancel = true
		procDestroyWin.Call(hwnd)
		return 0
	case 0x0111: // WM_COMMAND
		switch int(wParam & 0xffff) {
		case idCertWaitCancel:
			certWaitCancel = true
			procDestroyWin.Call(hwnd)
		case idCertWaitRetry:
			certWaitRetryRequested = true
			if lParam != 0 {
				procEnableWindow.Call(lParam, 0)
			}
		case idCertWaitModify:
			certWaitModifyRequested = true
			if lParam != 0 {
				procEnableWindow.Call(lParam, 0)
			}
		}
		return 0
	case 0x0002: // WM_DESTROY
		certWaitWindow = 0
		return 0
	}
	r, _, _ := procDefProc.Call(hwnd, message, wParam, lParam)
	return r
}

func showCertWaitDialog(cfg *Config, srv *Server, initialErr error, needIssue bool, reload func() error, prepare func() (bool, error), issue func() error) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	guiSrv = srv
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
	wr := rect{0, 0, s(580), s(290)}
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
		uintptr(unsafe.Pointer(utf16("webd-go - HTTPS 证书申请"))),
		style, uintptr(x), uintptr(y), uintptr(owl), uintptr(oht), 0, 0, inst, 0)
	if hwnd == 0 {
		dlog("certificate wait: failed to create progress window")
		if initialErr != nil {
			return initialErr
		}
		return issue()
	}
	dlog("certificate wait: progress window opened")
	certWaitWindow = hwnd
	certWaitCancel = false
	certWaitRetryRequested = false
	certWaitModifyRequested = false
	baseLabel := "正在向 Let's Encrypt 申请 HTTPS 证书...\r\n\r\n" +
		"首次申请可能需要 1–3 分钟；网络超时会自动重试。\r\n" +
		"如果长时间没有响应，可以点击下方按钮取消并退出程序。"
	font := guiMakeFont(13, 400)
	btnFont := guiMakeFont(13, 600)
	static, _, _ := procCreateWin.Call(0,
		uintptr(unsafe.Pointer(utf16("STATIC"))),
		uintptr(unsafe.Pointer(utf16(baseLabel))),
		uintptr(wsChildTLS|wsVisibleTLS),
		uintptr(s(26)), uintptr(s(20)), uintptr(s(528)), uintptr(s(166)),
		hwnd, 0, inst, 0)
	tlsSendProc.Call(static, wmSetFontTLS, font, 1)
	retryBtn, _, _ := procCreateWin.Call(0,
		uintptr(unsafe.Pointer(utf16("BUTTON"))),
		uintptr(unsafe.Pointer(utf16("重试申请"))),
		uintptr(wsChildTLS|wsVisibleTLS|wsTabStopTLS|bsPushButtonTLS),
		uintptr(s(150)), uintptr(s(218)), uintptr(s(130)), uintptr(s(32)),
		hwnd, uintptr(idCertWaitRetry), inst, 0)
	tlsSendProc.Call(retryBtn, wmSetFontTLS, btnFont, 1)
	procEnableWindow.Call(retryBtn, 0)
	modifyBtn, _, _ := procCreateWin.Call(0,
		uintptr(unsafe.Pointer(utf16("BUTTON"))),
		uintptr(unsafe.Pointer(utf16("修改 TLS 配置"))),
		uintptr(wsChildTLS|wsVisibleTLS|wsTabStopTLS|bsPushButtonTLS),
		uintptr(s(290)), uintptr(s(218)), uintptr(s(150)), uintptr(s(32)),
		hwnd, uintptr(idCertWaitModify), inst, 0)
	tlsSendProc.Call(modifyBtn, wmSetFontTLS, btnFont, 1)
	procEnableWindow.Call(modifyBtn, 0)
	cancelBtn, _, _ := procCreateWin.Call(0,
		uintptr(unsafe.Pointer(utf16("BUTTON"))),
		uintptr(unsafe.Pointer(utf16("退出"))),
		uintptr(wsChildTLS|wsVisibleTLS|wsTabStopTLS|bsPushButtonTLS),
		uintptr(s(450)), uintptr(s(218)), uintptr(s(104)), uintptr(s(32)),
		hwnd, uintptr(idCertWaitCancel), inst, 0)
	tlsSendProc.Call(cancelBtn, wmSetFontTLS, btnFont, 1)
	procShowWin.Call(hwnd, swShowNormal)
	procUpdateWin.Call(hwnd)
	procSetFgWin.Call(hwnd)
	procSetFocus.Call(cancelBtn)

	done := make(chan error, 1)
	issuing := false
	tlsWindowOpen := false
	showError := func(err error) {
		text := "HTTPS/TLS 启动失败：\r\n\r\n" + err.Error() +
			"\r\n\r\n可以点击“修改 TLS 配置”改正配置，或点击“重试申请”。"
		procSetWindowText.Call(static, uintptr(unsafe.Pointer(utf16(text))))
		procEnableWindow.Call(retryBtn, 1)
		procEnableWindow.Call(modifyBtn, 1)
		procSetFocus.Call(modifyBtn)
		dlog("certificate wait: TLS failure shown, user may retry or edit TLS config: %v", err)
	}
	startAttempt := func() {
		issuing = true
		procEnableWindow.Call(retryBtn, 0)
		procEnableWindow.Call(modifyBtn, 0)
		procSetWindowText.Call(static, uintptr(unsafe.Pointer(utf16(baseLabel))))
		go func() { done <- issue() }()
	}
	applyConfigAndContinue := func() (bool, error) {
		if err := reload(); err != nil {
			return false, err
		}
		need, err := prepare()
		if err != nil {
			return false, err
		}
		if !need {
			return true, nil
		}
		startAttempt()
		return false, nil
	}

	if initialErr != nil {
		showError(initialErr)
	} else if needIssue {
		startAttempt()
	} else {
		procDestroyWin.Call(hwnd)
		return nil
	}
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
			issuing = false
			if err == nil {
				if certWaitWindow != 0 {
					procDestroyWin.Call(certWaitWindow)
				}
				return nil
			}
			showError(err)
		default:
			if certWaitCancel || certWaitWindow == 0 {
				if certWaitWindow != 0 {
					procDestroyWin.Call(certWaitWindow)
				}
				os.Exit(0)
			}
			if tlsWindowOpen && tlsGuiWindow == 0 {
				tlsWindowOpen = false
				if certWaitWindow != 0 {
					procEnableWindow.Call(certWaitWindow, 1)
					procSetFgWin.Call(certWaitWindow)
				}
				if tlsConfigSaved {
					doneCfg, err := applyConfigAndContinue()
					if err != nil {
						showError(err)
					} else if doneCfg {
						if certWaitWindow != 0 {
							procDestroyWin.Call(certWaitWindow)
						}
						return nil
					}
				} else if !issuing {
					procEnableWindow.Call(retryBtn, 1)
					procEnableWindow.Call(modifyBtn, 1)
				}
			}
			if certWaitRetryRequested && !issuing && !tlsWindowOpen {
				certWaitRetryRequested = false
				doneCfg, err := applyConfigAndContinue()
				if err != nil {
					showError(err)
				} else if doneCfg {
					if certWaitWindow != 0 {
						procDestroyWin.Call(certWaitWindow)
					}
					return nil
				}
			}
			if certWaitModifyRequested && !issuing && !tlsWindowOpen {
				certWaitModifyRequested = false
				tlsConfigSaved = false
				guiSrv = srv
				guiTLSConfigDialog()
				if tlsGuiWindow != 0 {
					tlsWindowOpen = true
					if certWaitWindow != 0 {
						procEnableWindow.Call(certWaitWindow, 0)
					}
				} else if !issuing {
					procEnableWindow.Call(retryBtn, 1)
					procEnableWindow.Call(modifyBtn, 1)
				}
			}
			time.Sleep(40 * time.Millisecond)
		}
	}
}
