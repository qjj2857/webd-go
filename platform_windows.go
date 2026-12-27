//go:build windows

package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

const (
	wsOverlapped  = 0x00000000
	wsCaption     = 0x00C00000
	wsSysMenu     = 0x00080000
	wsMinimizeBox = 0x00020000
	wsVisible     = 0x10000000

	swHide       = 0
	swShowNormal = 1

	wmDestroy     = 0x0002
	wmSize        = 0x0005
	wmPaint       = 0x000F
	wmClose       = 0x0010
	wmEraseBkgnd  = 0x0014
	wmSetCursor   = 0x0020
	wmCommand     = 0x0111
	wmTimer       = 0x0113
	wmMouseMove   = 0x0200
	wmLButtonDown = 0x0201
	wmLButtonUp   = 0x0202
	wmLButtonDbl  = 0x0203
	wmRButtonUp   = 0x0205
	wmMouseLeave  = 0x02A3
	wmApp         = 0x8000
	wmTray        = wmApp + 1
	sizeMinimized = 1

	nimAdd    = 0
	nimDelete = 2
	nifMsg    = 1
	nifIcon   = 2
	nifTip    = 4

	mfString       = 0
	tpmReturnCmd   = 0x0100
	tpmRightButton = 0x0002

	cwUseDefault = 0x80000000

	dtCenter      = 0x0001
	dtRight       = 0x0002
	dtVCenter     = 0x0004
	dtSingleLine  = 0x0020
	dtNoPrefix    = 0x0800
	dtEndEllipsis = 0x8000

	nullPen = 8

	idOpen   = 101
	idFolder = 102
	idExit   = 103
	idShow   = 104
	idReload = 105
	idCopy   = 200
)

func cr(v uint32) uint32 { return (v&0xFF)<<16 | v&0xFF00 | (v>>16)&0xFF }

var (
	colBg      = cr(0xF4F5FA)
	colCard    = cr(0xFFFFFF)
	colBorder  = cr(0xE6E8F2)
	colText    = cr(0x1C2136)
	colMuted   = cr(0x7B8299)
	colLabel   = cr(0x8A90A6)
	colAccent  = cr(0x5B5BF0)
	colAccentD = cr(0x4F46E5)
	colRow     = cr(0xF5F6FB)
	colPill    = cr(0xECEDFC)
	colPillHov = cr(0xDFE0FB)
	colGreen   = cr(0x16A34A)
	colGreenBg = cr(0xDCFCE7)
	colRed     = cr(0xDC2626)
	colRedBg   = cr(0xFDECEC)
	colBtn2    = cr(0xD9DCEA)
	colBtn2Hov = cr(0xF0F1FE)
	colArea    = cr(0xE6E6FD)
)

type rect struct{ L, T, R, B int32 }

type point struct{ X, Y int32 }

type size struct{ Cx, Cy int32 }

type wndClassEx struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type msg struct {
	HWnd     uintptr
	Message  uint32
	WParam   uintptr
	LParam   uintptr
	Time     uint32
	Pt       point
	LPrivate uint32
}

type paintStruct struct {
	Hdc        uintptr
	FErase     int32
	RcPaint    rect
	FRestore   int32
	FIncUpdate int32
	Reserved   [32]byte
}

type trackMouseEvent struct {
	CbSize      uint32
	DwFlags     uint32
	HWnd        uintptr
	DwHoverTime uint32
}

type triVertex struct {
	X, Y                int32
	Red, Green, Blue, A uint16
}

type gradRect struct{ UpperLeft, LowerRight uint32 }

type notifyIconData struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

var (
	user32          = syscall.NewLazyDLL("user32.dll")
	shell32         = syscall.NewLazyDLL("shell32.dll")
	kernel32        = syscall.NewLazyDLL("kernel32.dll")
	gdi32           = syscall.NewLazyDLL("gdi32.dll")
	msimg32         = syscall.NewLazyDLL("msimg32.dll")
	procRegister    = user32.NewProc("RegisterClassExW")
	procCreateWin   = user32.NewProc("CreateWindowExW")
	procDefProc     = user32.NewProc("DefWindowProcW")
	procShowWin     = user32.NewProc("ShowWindow")
	procIsIconic    = user32.NewProc("IsIconic")
	procUpdateWin   = user32.NewProc("UpdateWindow")
	procGetMsg      = user32.NewProc("GetMessageW")
	procTranslate   = user32.NewProc("TranslateMessage")
	procDispatch    = user32.NewProc("DispatchMessageW")
	procPostQuit    = user32.NewProc("PostQuitMessage")
	procDestroyWin  = user32.NewProc("DestroyWindow")
	procLoadIcon    = user32.NewProc("LoadIconW")
	procLoadImage   = user32.NewProc("LoadImageW")
	procLoadCursor  = user32.NewProc("LoadCursorW")
	procSetCursor   = user32.NewProc("SetCursor")
	procSetFgWin    = user32.NewProc("SetForegroundWindow")
	procPostMsg     = user32.NewProc("PostMessageW")
	procCreateMenu  = user32.NewProc("CreatePopupMenu")
	procAppendMenu  = user32.NewProc("AppendMenuW")
	procTrackMenu   = user32.NewProc("TrackPopupMenu")
	procDestroyMenu = user32.NewProc("DestroyMenu")
	procGetCursor   = user32.NewProc("GetCursorPos")
	procShellExec   = shell32.NewProc("ShellExecuteW")
	procNotifyIcon  = shell32.NewProc("Shell_NotifyIconW")
	procModule      = kernel32.NewProc("GetModuleHandleW")
	procBeginPaint  = user32.NewProc("BeginPaint")
	procEndPaint    = user32.NewProc("EndPaint")
	procInvalidate  = user32.NewProc("InvalidateRect")
	procFillRect    = user32.NewProc("FillRect")
	procDrawText    = user32.NewProc("DrawTextW")
	procDrawIconEx  = user32.NewProc("DrawIconEx")
	procTrackMouse  = user32.NewProc("TrackMouseEvent")
	procSetTimer    = user32.NewProc("SetTimer")
	procKillTimer   = user32.NewProc("KillTimer")
	procOpenClip    = user32.NewProc("OpenClipboard")
	procEmptyClip   = user32.NewProc("EmptyClipboard")
	procSetClipData = user32.NewProc("SetClipboardData")
	procCloseClip   = user32.NewProc("CloseClipboard")
	procDpiForSys   = user32.NewProc("GetDpiForSystem")
	procSetDpiAware = user32.NewProc("SetProcessDPIAware")
	procAdjustRect  = user32.NewProc("AdjustWindowRectEx")
	procSysParams   = user32.NewProc("SystemParametersInfoW")
	procSolidBrush  = gdi32.NewProc("CreateSolidBrush")
	procCreatePen   = gdi32.NewProc("CreatePen")
	procCreateFont  = gdi32.NewProc("CreateFontW")
	procSelectObj   = gdi32.NewProc("SelectObject")
	procDeleteObj   = gdi32.NewProc("DeleteObject")
	procRoundRect   = gdi32.NewProc("RoundRect")
	procEllipse     = gdi32.NewProc("Ellipse")
	procSetBkMode   = gdi32.NewProc("SetBkMode")
	procSetTextCol  = gdi32.NewProc("SetTextColor")
	procCreateDC    = gdi32.NewProc("CreateCompatibleDC")
	procCreateBmp   = gdi32.NewProc("CreateCompatibleBitmap")
	procDeleteDC    = gdi32.NewProc("DeleteDC")
	procBitBlt      = gdi32.NewProc("BitBlt")
	procStockObj    = gdi32.NewProc("GetStockObject")
	procRoundRgn    = gdi32.NewProc("CreateRoundRectRgn")
	procSelectClip  = gdi32.NewProc("SelectClipRgn")
	procTextExtent  = gdi32.NewProc("GetTextExtentPoint32W")
	procGradient    = msimg32.NewProc("GradientFill")
	procGlobalAlloc = kernel32.NewProc("GlobalAlloc")
	procGlobalLock  = kernel32.NewProc("GlobalLock")
	procGlobalUnlk  = kernel32.NewProc("GlobalUnlock")
	procMoveMemory  = kernel32.NewProc("RtlMoveMemory")
	procEnumWin     = user32.NewProc("EnumWindows")
	procIsVisWin    = user32.NewProc("IsWindowVisible")
	procWinPid      = user32.NewProc("GetWindowThreadProcessId")
	procOpenProc    = kernel32.NewProc("OpenProcess")
	procQueryExe    = kernel32.NewProc("QueryFullProcessImageNameW")
	procCloseH      = kernel32.NewProc("CloseHandle")
	procGetFgWin    = user32.NewProc("GetForegroundWindow")
	procGetCurTid   = kernel32.NewProc("GetCurrentThreadId")
	procAttachInput = user32.NewProc("AttachThreadInput")
	procBringTop    = user32.NewProc("BringWindowToTop")
	procSetFocus    = user32.NewProc("SetFocus")
	procPolyline    = gdi32.NewProc("Polyline")
	procPolygon     = gdi32.NewProc("Polygon")
	procMessageBox  = user32.NewProc("MessageBoxW")

	guiHWnd    uintptr
	guiURL     string
	guiURLs    []string
	guiRoot    string
	guiBrowser string
	guiStop    func()
	guiNid     notifyIconData
	guiClass   = "WebdGoWindowClass"
	guiIcon    uintptr
	guiHand    uintptr
	guiDpi     = 1.0
	guiVals    [3]string
	guiHover   int
	guiDown    int
	guiCopied  = -1
	guiStats   *tracker
	guiSrv     *Server
	guiMsg     string
	guiMsgErr  bool
	guiHits    []hitItem
	guiL       guiLayout

	fontTitle, fontSub, fontSubB, fontSec, fontUrl, fontBody, fontPill, fontBtn uintptr
	fontRow, fontRowB, fontTiny                                                 uintptr
)

type hitItem struct {
	id int
	rc rect
}

type guiLayout struct {
	w, h                                   int32
	icon                                   rect
	title, subGreen, subMuted              rect
	dotHalo, dotCore                       rect
	card1, card2, card3                    rect
	sec1, sec2, sec3, total3               rect
	chart                                  rect
	rows, pills                            []rect
	connRows                               [3]rect
	labels, values                         [3]rect
	btnOpen, btnFolder, btnReload, btnExit rect
}

var guiLabels = [3]string{"共享目录", "下载限速", "上传速度"}

func utf16(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func s(v int) int32 { return int32(float64(v)*guiDpi + 0.5) }

func sr(x, y, w, h int) rect { return rect{s(x), s(y), s(x + w), s(y + h)} }

// guiBrowserExe resolves the default browser executable (or Webd.Browser) so its window can be raised.
func guiBrowserExe() string {
	if guiBrowser != "" {
		return strings.ToLower(guiBrowser)
	}
	adv := syscall.NewLazyDLL("advapi32.dll")
	open := adv.NewProc("RegOpenKeyExW")
	query := adv.NewProc("RegQueryValueExW")
	closek := adv.NewProc("RegCloseKey")
	readStr := func(root uintptr, sub, val string) string {
		var h uintptr
		if r, _, _ := open.Call(root, uintptr(unsafe.Pointer(utf16(sub))), 0, 0x20019, uintptr(unsafe.Pointer(&h))); r != 0 {
			return ""
		}
		defer closek.Call(h)
		vp := utf16(val)
		var typ, n uint32
		if r, _, _ := query.Call(h, uintptr(unsafe.Pointer(vp)), 0, uintptr(unsafe.Pointer(&typ)), 0, uintptr(unsafe.Pointer(&n))); r != 0 || n == 0 {
			return ""
		}
		buf := make([]uint16, n/2+1)
		if r, _, _ := query.Call(h, uintptr(unsafe.Pointer(vp)), 0, uintptr(unsafe.Pointer(&typ)), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n))); r != 0 {
			return ""
		}
		return syscall.UTF16ToString(buf)
	}
	prog := readStr(0x80000001, `Software\Microsoft\Windows\Shell\Associations\UrlAssociations\http\UserChoice`, "ProgId")
	if prog == "" {
		return ""
	}
	cmd := strings.TrimSpace(readStr(0x80000000, prog+`\shell\open\command`, ""))
	if strings.HasPrefix(cmd, `"`) {
		if i := strings.Index(cmd[1:], `"`); i >= 0 {
			return strings.ToLower(cmd[1 : i+1])
		}
	}
	if i := strings.Index(strings.ToLower(cmd), ".exe"); i >= 0 {
		return strings.ToLower(cmd[:i+4])
	}
	return ""
}

var guiFocusExe string

var guiEnumCb = syscall.NewCallback(func(h, l uintptr) uintptr {
	if v, _, _ := procIsVisWin.Call(h); v == 0 {
		return 1
	}
	var pid uint32
	procWinPid.Call(h, uintptr(unsafe.Pointer(&pid)))
	hp, _, _ := procOpenProc.Call(0x1000, 0, uintptr(pid))
	if hp == 0 {
		return 1
	}
	buf := make([]uint16, 520)
	n := uint32(len(buf))
	ok, _, _ := procQueryExe.Call(hp, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)))
	procCloseH.Call(hp)
	if ok == 0 || strings.ToLower(syscall.UTF16ToString(buf[:n])) != guiFocusExe {
		return 1
	}
	fg, _, _ := procGetFgWin.Call()
	cur, _, _ := procGetCurTid.Call()
	var fgThread uintptr
	if fg != 0 {
		var pid uint32
		fgThread, _, _ = procWinPid.Call(fg, uintptr(unsafe.Pointer(&pid)))
	}
	if fgThread != 0 && fgThread != cur {
		procAttachInput.Call(cur, fgThread, 1)
	}
	if ic, _, _ := procIsIconic.Call(h); ic != 0 {
		procShowWin.Call(h, 9) // SW_RESTORE only when minimized (keeps maximized windows maximized)
	}
	procBringTop.Call(h)
	procSetFgWin.Call(h)
	procSetFocus.Call(h)
	if fgThread != 0 && fgThread != cur {
		procAttachInput.Call(cur, fgThread, 0)
	}
	return 0
})

func guiRaiseBrowser() {
	if guiFocusExe = guiBrowserExe(); guiFocusExe != "" {
		procEnumWin.Call(guiEnumCb, 0)
	}
}

func openURL(url string) {
	if guiBrowser != "" {
		if err := exec.Command(guiBrowser, url).Start(); err == nil {
			guiRaiseBrowser()
			return
		}
	}
	procShellExec.Call(0, uintptr(unsafe.Pointer(utf16("open"))), uintptr(unsafe.Pointer(utf16(url))), 0, 0, swShowNormal)
	guiRaiseBrowser()
}

func openFolder() {
	procShellExec.Call(0, uintptr(unsafe.Pointer(utf16("open"))), uintptr(unsafe.Pointer(utf16(guiRoot))), 0, 0, swShowNormal)
}

func quitGUI() {
	procNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&guiNid)))
	if guiStop != nil {
		guiStop()
	}
	procDestroyWin.Call(guiHWnd)
}

func showTrayMenu() {
	hmenu, _, _ := procCreateMenu.Call()
	procAppendMenu.Call(hmenu, mfString, idOpen, uintptr(unsafe.Pointer(utf16("打开网盘"))))
	procAppendMenu.Call(hmenu, mfString, idShow, uintptr(unsafe.Pointer(utf16("显示窗口"))))
	procAppendMenu.Call(hmenu, mfString, idReload, uintptr(unsafe.Pointer(utf16("重载配置"))))
	procAppendMenu.Call(hmenu, mfString, idExit, uintptr(unsafe.Pointer(utf16("退出"))))
	var pt point
	procGetCursor.Call(uintptr(unsafe.Pointer(&pt)))
	procSetFgWin.Call(guiHWnd)
	cmd, _, _ := procTrackMenu.Call(hmenu, tpmReturnCmd|tpmRightButton, uintptr(pt.X), uintptr(pt.Y), 0, guiHWnd, 0)
	procDestroyMenu.Call(hmenu)
	procPostMsg.Call(guiHWnd, 0, 0, 0) // WM_NULL
	switch cmd {
	case idOpen:
		openURL(guiURL)
	case idShow:
		procShowWin.Call(guiHWnd, swShowNormal)
	case idReload:
		guiReloadConfig()
	case idExit:
		quitGUI()
	}
}

/* ---------- drawing helpers ---------- */

func guiFill(hdc uintptr, r rect, color uint32) {
	br, _, _ := procSolidBrush.Call(uintptr(color))
	procFillRect.Call(hdc, uintptr(unsafe.Pointer(&r)), br)
	procDeleteObj.Call(br)
}

func guiRoundFill(hdc uintptr, r rect, rad int32, fill, border uint32) {
	br, _, _ := procSolidBrush.Call(uintptr(fill))
	oldBr, _, _ := procSelectObj.Call(hdc, br)
	var pen, oldPen uintptr
	if border != 0 {
		pen, _, _ = procCreatePen.Call(0, 1, uintptr(border))
	} else {
		pen, _, _ = procStockObj.Call(nullPen)
	}
	oldPen, _, _ = procSelectObj.Call(hdc, pen)
	procRoundRect.Call(hdc, uintptr(r.L), uintptr(r.T), uintptr(r.R), uintptr(r.B), uintptr(rad*2), uintptr(rad*2))
	procSelectObj.Call(hdc, oldPen)
	procSelectObj.Call(hdc, oldBr)
	procDeleteObj.Call(br)
	if border != 0 {
		procDeleteObj.Call(pen)
	}
}

func guiCircle(hdc uintptr, r rect, color uint32) {
	br, _, _ := procSolidBrush.Call(uintptr(color))
	oldBr, _, _ := procSelectObj.Call(hdc, br)
	pen, _, _ := procStockObj.Call(nullPen)
	oldPen, _, _ := procSelectObj.Call(hdc, pen)
	procEllipse.Call(hdc, uintptr(r.L), uintptr(r.T), uintptr(r.R), uintptr(r.B))
	procSelectObj.Call(hdc, oldPen)
	procSelectObj.Call(hdc, oldBr)
	procDeleteObj.Call(br)
}

func guiText(hdc uintptr, text string, r rect, font uintptr, color uint32, flags uint32) {
	procSelectObj.Call(hdc, font)
	procSetBkMode.Call(hdc, 1)
	procSetTextCol.Call(hdc, uintptr(color))
	p := utf16(text)
	rr := r
	procDrawText.Call(hdc, uintptr(unsafe.Pointer(p)), ^uintptr(0), uintptr(unsafe.Pointer(&rr)), uintptr(flags))
}

func guiTextW(hdc uintptr, text string, font uintptr) int32 {
	procSelectObj.Call(hdc, font)
	u := syscall.StringToUTF16(text)
	var sz size
	procTextExtent.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&sz)))
	return sz.Cx
}

func guiGradBtn(hdc uintptr, r rect, rad int32, c1, c2 uint32, label string) {
	rgn, _, _ := procRoundRgn.Call(uintptr(r.L), uintptr(r.T), uintptr(r.R), uintptr(r.B), uintptr(rad*2), uintptr(rad*2))
	procSelectClip.Call(hdc, rgn)
	r1, g1, b1 := uint16((c1>>16)&0xff)<<8, uint16((c1>>8)&0xff)<<8, uint16(c1&0xff)<<8
	r2, g2, b2 := uint16((c2>>16)&0xff)<<8, uint16((c2>>8)&0xff)<<8, uint16(c2&0xff)<<8
	v := [2]triVertex{{r.L, r.T, r1, g1, b1, 0}, {r.R, r.B, r2, g2, b2, 0}}
	m := [1]gradRect{{0, 1}}
	procGradient.Call(hdc, uintptr(unsafe.Pointer(&v[0])), 2, uintptr(unsafe.Pointer(&m[0])), 1, 0)
	procSelectClip.Call(hdc, 0)
	procDeleteObj.Call(rgn)
	guiText(hdc, label, r, fontBtn, cr(0xFFFFFF), dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
}

func guiMakeFont(px int, weight int32) uintptr {
	h, _, _ := procCreateFont.Call(
		uintptr(-int32(float64(px)*guiDpi+0.5)), 0, 0, 0, uintptr(weight),
		0, 0, 0, 1, 0, 0, 5, 0,
		uintptr(unsafe.Pointer(utf16("Microsoft YaHei UI"))))
	return h
}

/* ---------- layout ---------- */

// guiDrawChart renders the download speed history as a filled area chart.
func guiDrawChart(hdc uintptr, r rect, hist []int64, peak int64) {
	guiRoundFill(hdc, r, s(8), colRow, colBorder)
	pad := s(6)
	ir := rect{r.L + pad, r.T + pad, r.R - pad, r.B - pad}
	w, h := ir.R-ir.L, ir.B-ir.T
	if w <= 0 || h <= 0 {
		return
	}
	for i := 0; i <= 2; i++ {
		y := ir.T + h*int32(i)/2
		guiFill(hdc, rect{ir.L, y, ir.R, y + 1}, colBorder)
	}

	rgn, _, _ := procRoundRgn.Call(uintptr(r.L), uintptr(r.T), uintptr(r.R), uintptr(r.B), uintptr(s(16)), uintptr(s(16)))
	procSelectClip.Call(hdc, rgn)
	n := len(hist)
	if n >= 2 {
		scale := peak
		if scale < 1 {
			scale = 1
		}
		scale += scale / 8 // headroom above the peak

		pts := make([]point, n+2)
		pts[0] = point{ir.L, ir.B}
		for i, v := range hist {
			x := ir.L + int32(int64(i)*int64(w)/int64(n-1))
			y := ir.B - int32(int64(v)*int64(h)/int64(scale))
			if y < ir.T {
				y = ir.T
			}
			pts[i+1] = point{x, y}
		}
		pts[n+1] = point{ir.R, ir.B}

		br, _, _ := procSolidBrush.Call(uintptr(colArea))
		oldBr, _, _ := procSelectObj.Call(hdc, br)
		nullp, _, _ := procStockObj.Call(nullPen)
		oldPen, _, _ := procSelectObj.Call(hdc, nullp)
		procPolygon.Call(hdc, uintptr(unsafe.Pointer(&pts[0])), uintptr(n+2))
		pen, _, _ := procCreatePen.Call(0, uintptr(s(2)), uintptr(colAccent))
		oldLine, _, _ := procSelectObj.Call(hdc, pen)
		procPolyline.Call(hdc, uintptr(unsafe.Pointer(&pts[1])), uintptr(n))
		procSelectObj.Call(hdc, oldLine)
		procDeleteObj.Call(pen)
		procSelectObj.Call(hdc, oldPen)
		procSelectObj.Call(hdc, oldBr)
		procDeleteObj.Call(br)
	}
	procSelectClip.Call(hdc, 0)
	procDeleteObj.Call(rgn)

	label := "60 秒 · 峰值 " + fmtSize(peak) + "/s"
	lw := guiTextW(hdc, label, fontTiny)
	lr := rect{ir.L + s(4), ir.T + s(2), ir.L + s(4) + lw + s(12), ir.T + s(20)}
	guiRoundFill(hdc, lr, s(5), colCard, 0)
	guiText(hdc, label, lr, fontTiny, colMuted, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
}

func guiBuildLayout() {
	n := len(guiURLs)
	if n == 0 {
		n = 1
	}
	const cardW = 584 // window is 640 wide with 28px side margins
	var L guiLayout
	L.w = s(640)
	L.icon = sr(28, 24, 52, 52)
	L.title = sr(94, 20, 470, 30)
	L.dotHalo = sr(93, 56, 14, 14)
	L.dotCore = sr(96, 59, 8, 8)
	L.subGreen = sr(114, 52, 240, 22)
	L.subMuted = sr(114, 52, 500, 22)

	card1Top := 88
	rowH, rowGap := 34, 6
	rowsTop := card1Top + 14 + 20 + 6
	card1H := 14 + 20 + 6 + n*rowH + (n-1)*rowGap + 12
	L.card1 = sr(28, card1Top, cardW, card1H)
	L.sec1 = sr(44, card1Top+14, 400, 20)
	for i := 0; i < n; i++ {
		y := rowsTop + i*(rowH+rowGap)
		L.rows = append(L.rows, sr(44, y, cardW-32, rowH))
		L.pills = append(L.pills, sr(44+cardW-32-8-58, y+6, 58, 22))
	}

	card2Top := card1Top + card1H + 10
	card2H := 14 + 20 + 6 + 3*20 + 10
	L.card2 = sr(28, card2Top, cardW, card2H)
	L.sec2 = sr(44, card2Top+14, 400, 20)
	for i := 0; i < 3; i++ {
		y := card2Top + 14 + 20 + 6 + i*20
		L.labels[i] = sr(44, y, 60, 20)
		L.values[i] = sr(108, y, 480, 20)
	}

	card3Top := card2Top + card2H + 10
	chartH := 64
	connTop := card3Top + 14 + 20 + 6 + chartH + 8
	card3H := 14 + 20 + 6 + chartH + 8 + 3*22 + 2*2 + 10
	L.card3 = sr(28, card3Top, cardW, card3H)
	L.sec3 = sr(44, card3Top+14, 200, 20)
	L.total3 = sr(240, card3Top+14, cardW-32-196, 20)
	L.chart = sr(44, card3Top+14+20+6, cardW-32, chartH)
	for i := 0; i < 3; i++ {
		L.connRows[i] = sr(44, connTop+i*24, cardW-32, 22)
	}

	btnY := card3Top + card3H + 18
	L.btnOpen = sr(28, btnY, 160, 42)
	L.btnFolder = sr(200, btnY, 136, 42)
	L.btnReload = sr(348, btnY, 136, 42)
	L.btnExit = sr(28+cardW-112, btnY, 112, 42)
	L.h = s(btnY + 42 + 18)

	guiL = L
	guiHits = nil
	add := func(id int, r rect) { guiHits = append(guiHits, hitItem{id, r}) }
	add(idOpen, L.btnOpen)
	add(idFolder, L.btnFolder)
	add(idReload, L.btnReload)
	add(idExit, L.btnExit)
	for i := 0; i < len(guiURLs); i++ {
		add(idCopy+i, L.pills[i])
	}
}

func guiHitAt(x, y int32) int {
	for _, h := range guiHits {
		if x >= h.rc.L && x < h.rc.R && y >= h.rc.T && y < h.rc.B {
			return h.id
		}
	}
	return 0
}

func guiInvalidate() {
	procInvalidate.Call(guiHWnd, 0, 0)
}

/* ---------- painting ---------- */

func guiPaint(hwnd uintptr) {
	var ps paintStruct
	hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
	if hdc == 0 {
		return
	}
	L := guiL
	mem, _, _ := procCreateDC.Call(hdc)
	bmp, _, _ := procCreateBmp.Call(hdc, uintptr(L.w), uintptr(L.h))
	old, _, _ := procSelectObj.Call(mem, bmp)

	guiFill(mem, rect{0, 0, L.w, L.h}, colBg)

	// header
	procDrawIconEx.Call(mem, uintptr(L.icon.L), uintptr(L.icon.T), guiIcon, uintptr(L.icon.R-L.icon.L), uintptr(L.icon.B-L.icon.T), 0, 0, 3)
	guiText(mem, "webd-go 文件共享", L.title, fontTitle, colText, dtSingleLine|dtVCenter|dtNoPrefix)
	guiCircle(mem, L.dotHalo, colGreenBg)
	guiCircle(mem, L.dotCore, colGreen)
	guiText(mem, "服务运行中", L.subGreen, fontSubB, colGreen, dtSingleLine|dtVCenter|dtNoPrefix)
	gx := L.subGreen.L + guiTextW(mem, "服务运行中", fontSubB)
	sm := L.subMuted
	sm.L = gx
	if guiMsg != "" {
		mc := colGreen
		if guiMsgErr {
			mc = colRed
		}
		guiText(mem, "  ·  "+guiMsg, sm, fontSub, mc, dtSingleLine|dtVCenter|dtEndEllipsis|dtNoPrefix)
	} else {
		guiText(mem, "  ·  关闭窗口后隐藏到托盘，右键托盘图标可退出", sm, fontSub, colMuted, dtSingleLine|dtVCenter|dtNoPrefix)
	}

	// URLs card
	guiRoundFill(mem, L.card1, s(14), colCard, colBorder)
	guiText(mem, "访问地址", L.sec1, fontSec, colLabel, dtSingleLine|dtVCenter|dtNoPrefix)
	for i, row := range L.rows {
		guiRoundFill(mem, row, s(10), colRow, 0)
		url := ""
		if i < len(guiURLs) {
			url = guiURLs[i]
		}
		guiText(mem, url, rect{row.L + s(16), row.T, row.R - s(82), row.B}, fontUrl, colAccentD, dtSingleLine|dtVCenter|dtEndEllipsis|dtNoPrefix)
		p := L.pills[i]
		bg, fg, lbl := colPill, colAccent, "复制"
		if guiCopied == i {
			bg, fg, lbl = colGreenBg, colGreen, "已复制"
		} else if guiHover == idCopy+i {
			bg = colPillHov
		}
		guiRoundFill(mem, p, s(7), bg, 0)
		guiText(mem, lbl, p, fontPill, fg, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
	}

	// info card
	guiRoundFill(mem, L.card2, s(14), colCard, colBorder)
	guiText(mem, "共享与限速", L.sec2, fontSec, colLabel, dtSingleLine|dtVCenter|dtNoPrefix)
	for i := 0; i < 3; i++ {
		guiText(mem, guiLabels[i], L.labels[i], fontBody, colLabel, dtSingleLine|dtVCenter|dtNoPrefix)
		guiText(mem, guiVals[i], L.values[i], fontBody, colText, dtSingleLine|dtVCenter|dtEndEllipsis|dtNoPrefix)
	}

	// connection status card
	var snap statSnapshot
	if guiStats != nil {
		snap = guiStats.snapshot()
	}
	guiRoundFill(mem, L.card3, s(14), colCard, colBorder)
	guiText(mem, "连接状态", L.sec3, fontSec, colLabel, dtSingleLine|dtVCenter|dtNoPrefix)
	sumColor := colMuted
	if snap.Total > 0 {
		sumColor = colAccentD
	}
	guiText(mem, fmt.Sprintf("%d 个下载 · 总速度 %s/s", len(snap.Downloads), fmtSize(snap.Total)), L.total3, fontRowB, sumColor, dtRight|dtSingleLine|dtVCenter|dtNoPrefix)
	guiDrawChart(mem, L.chart, snap.Hist, snap.Peak)
	for i := 0; i < len(L.connRows); i++ {
		row := L.connRows[i]
		if i >= len(snap.Downloads) {
			break
		}
		d := snap.Downloads[i]
		guiRoundFill(mem, row, s(7), colRow, 0)
		user, uc := d.User, colAccentD
		if user == "" {
			user, uc = "匿名", colMuted
		}
		guiText(mem, d.IP, rect{row.L + s(10), row.T, row.L + s(118), row.B}, fontRow, colText, dtSingleLine|dtVCenter|dtEndEllipsis|dtNoPrefix)
		guiText(mem, user, rect{row.L + s(126), row.T, row.L + s(204), row.B}, fontRow, uc, dtSingleLine|dtVCenter|dtEndEllipsis|dtNoPrefix)
		guiText(mem, d.File, rect{row.L + s(212), row.T, row.R - s(96), row.B}, fontRow, colText, dtSingleLine|dtVCenter|dtEndEllipsis|dtNoPrefix)
		guiText(mem, fmtSize(d.Speed)+"/s", rect{row.R - s(92), row.T, row.R - s(10), row.B}, fontRowB, colAccent, dtRight|dtSingleLine|dtVCenter|dtNoPrefix)
	}
	if len(snap.Downloads) == 0 {
		empty := rect{L.connRows[0].L, L.connRows[0].T, L.connRows[2].R, L.connRows[2].B}
		guiText(mem, "暂无下载连接", empty, fontRow, colMuted, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)
	}

	// buttons
	switch {
	case guiDown == idOpen:
		guiGradBtn(mem, L.btnOpen, s(12), 0x4A4AE0, 0x6650E6, "打开网盘")
	case guiHover == idOpen:
		guiGradBtn(mem, L.btnOpen, s(12), 0x6666F5, 0x8C74F8, "打开网盘")
	default:
		guiGradBtn(mem, L.btnOpen, s(12), 0x5B5BF0, 0x7C63F4, "打开网盘")
	}

	bg, border, fg := colCard, colBtn2, colAccent
	if guiDown == idFolder {
		bg = cr(0xE3E4FB)
	} else if guiHover == idFolder {
		bg = colBtn2Hov
	}
	guiRoundFill(mem, L.btnFolder, s(12), bg, border)
	guiText(mem, "打开目录", L.btnFolder, fontBtn, fg, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)

	bg, border, fg = colCard, colBtn2, colAccent
	if guiDown == idReload {
		bg = cr(0xE3E4FB)
	} else if guiHover == idReload {
		bg = colBtn2Hov
	}
	guiRoundFill(mem, L.btnReload, s(12), bg, border)
	guiText(mem, "重载配置", L.btnReload, fontBtn, fg, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)

	bg, border, fg = colCard, colBtn2, colMuted
	if guiDown == idExit {
		bg, border, fg = colRedBg, colRed, colRed
	} else if guiHover == idExit {
		bg, border, fg = colRedBg, colRedBg, colRed
	}
	guiRoundFill(mem, L.btnExit, s(12), bg, border)
	guiText(mem, "退出", L.btnExit, fontBtn, fg, dtCenter|dtSingleLine|dtVCenter|dtNoPrefix)

	procBitBlt.Call(hdc, 0, 0, uintptr(L.w), uintptr(L.h), mem, 0, 0, 0x00CC0020)
	procSelectObj.Call(mem, old)
	procDeleteObj.Call(bmp)
	procDeleteDC.Call(mem)
	procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
}

/* ---------- interaction ---------- */

func guiLParamPt(l uintptr) (int32, int32) {
	v := uint32(l)
	return int32(int16(v & 0xffff)), int32(int16((v >> 16) & 0xffff))
}

func setClipboard(text string) {
	procOpenClip.Call(guiHWnd)
	procEmptyClip.Call()
	u := syscall.StringToUTF16(text)
	h, _, _ := procGlobalAlloc.Call(0x0002, uintptr(len(u)*2))
	if h != 0 {
		p, _, _ := procGlobalLock.Call(h)
		if p != 0 {
			procMoveMemory.Call(p, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)*2))
			procGlobalUnlk.Call(h)
			procSetClipData.Call(13, h)
		}
	}
	procCloseClip.Call()
}

func guiClick(id int) {
	switch {
	case id == idOpen:
		openURL(guiURL)
	case id == idFolder:
		openFolder()
	case id == idReload:
		guiReloadConfig()
	case id == idExit:
		quitGUI()
	case id >= idCopy && id-idCopy < len(guiURLs):
		i := id - idCopy
		setClipboard(guiURLs[i])
		guiCopied = i
		procSetTimer.Call(guiHWnd, 1, 1400, 0)
		guiInvalidate()
	}
}

func guiWndProc(hwnd, message, wParam, lParam uintptr) uintptr {
	switch message {
	case wmEraseBkgnd:
		return 1
	case wmPaint:
		guiPaint(hwnd)
		return 0
	case wmTimer:
		if wParam != 3 {
			procKillTimer.Call(hwnd, wParam)
			switch wParam {
			case 1:
				guiCopied = -1
			case 4:
				guiMsg = ""
				guiMsgErr = false
			}
		}
		guiInvalidate()
		return 0
	case wmMouseMove:
		var tme = trackMouseEvent{CbSize: uint32(unsafe.Sizeof(trackMouseEvent{})), DwFlags: 2, HWnd: hwnd}
		procTrackMouse.Call(uintptr(unsafe.Pointer(&tme)))
		x, y := guiLParamPt(lParam)
		if id := guiHitAt(x, y); id != guiHover {
			guiHover = id
			guiInvalidate()
		}
		return 0
	case wmMouseLeave:
		if guiHover != 0 {
			guiHover = 0
			guiInvalidate()
		}
		return 0
	case wmLButtonDown:
		x, y := guiLParamPt(lParam)
		guiDown = guiHitAt(x, y)
		guiInvalidate()
		return 0
	case wmLButtonUp:
		x, y := guiLParamPt(lParam)
		id := guiHitAt(x, y)
		down := guiDown
		guiDown = 0
		guiInvalidate()
		if id != 0 && id == down {
			guiClick(id)
		}
		return 0
	case wmSetCursor:
		if uint32(lParam&0xffff) == 1 && guiHover != 0 {
			procSetCursor.Call(guiHand)
			return 1
		}
	case wmCommand:
		switch int(wParam & 0xffff) {
		case idOpen:
			openURL(guiURL)
		case idFolder:
			openFolder()
		case idReload:
			guiReloadConfig()
		case idExit:
			quitGUI()
		}
		return 0
	case wmSize:
		// Minimizing hides the window and taskbar button, leaving only the tray icon.
		if wParam == sizeMinimized {
			procShowWin.Call(hwnd, swHide)
			return 0
		}
	case wmClose:
		// Closing the window keeps the program running in the tray.
		procShowWin.Call(hwnd, swHide)
		return 0
	case wmTray:
		switch lParam & 0xffff {
		case wmLButtonUp:
			procShowWin.Call(hwnd, swShowNormal)
			procSetFgWin.Call(hwnd)
		case wmLButtonDbl:
			openURL(guiURL)
		case wmRButtonUp:
			showTrayMenu()
		}
		return 0
	case wmDestroy:
		procNotifyIcon.Call(nimDelete, uintptr(unsafe.Pointer(&guiNid)))
		procPostQuit.Call(0)
		return 0
	}
	r, _, _ := procDefProc.Call(hwnd, message, wParam, lParam)
	return r
}

var guiWndProcCb = syscall.NewCallback(guiWndProc)

// loadAppIcon builds an HICON from the embedded ICO (falls back to the system icon).
func loadAppIcon(hinst uintptr) uintptr {
	if f, err := os.CreateTemp("", "webd-go-icon-*.ico"); err == nil {
		_, werr := f.Write(appIcon)
		f.Close()
		if werr == nil {
			path := f.Name()
			h, _, _ := procLoadImage.Call(hinst, uintptr(unsafe.Pointer(utf16(path))), 1, 0, 0, 0x10) // IMAGE_ICON, LR_LOADFROMFILE
			os.Remove(path)
			if h != 0 {
				return h
			}
		} else {
			os.Remove(f.Name())
		}
	}
	h, _, _ := procLoadIcon.Call(0, 32512)
	return h
}

func guiSpeedText(n int64) string {
	if n <= 0 {
		return "不限"
	}
	return fmtSize(n) + "/s"
}

// guiReloadConfig re-reads the config file and applies hot-reloadable settings.
// Restart-only settings (share root, listen addresses, hide window) are left
// unchanged; the header briefly reports what happened.
func guiReloadConfig() {
	if guiSrv == nil {
		return
	}
	rep, err := guiSrv.ReloadConfig()
	if err != nil {
		guiMsg = "重载失败"
		guiMsgErr = true
		guiInvalidate()
		procMessageBox.Call(guiHWnd,
			uintptr(unsafe.Pointer(utf16("重载配置失败：\n"+err.Error()))),
			uintptr(unsafe.Pointer(utf16("webd-go"))), 0x10) // MB_ICONERROR
		procSetTimer.Call(guiHWnd, 4, 5000, 0)
		guiInvalidate()
		return
	}
	lc := guiSrv.liveCfg()
	guiBrowser = lc.browser
	guiVals[1] = "总速度 " + guiSpeedText(lc.maxSpeed) + "  ·  单连接 " + guiSpeedText(lc.maxConnSpeed)
	guest := rep.Guest.String()
	if rep.Guest == 0 {
		guest = "禁用"
	}
	guiMsg = fmt.Sprintf("配置已重载 · 用户 %d · 访客 %s", rep.Users, guest)
	if len(rep.RestartOnly) > 0 {
		guiMsg += "（部分修改需重启生效）"
	}
	guiMsgErr = false
	procSetTimer.Call(guiHWnd, 4, 6000, 0)
	guiInvalidate()
	dlog("GUI reloaded config: users=%d guest=%s maxSpeed=%d maxConnSpeed=%d restartIgnored=%v",
		rep.Users, rep.Guest, rep.MaxSpeed, rep.MaxConnSpeed, rep.RestartOnly)
}

func runWindowsGUI(cfg *Config, s *Server, urls []string, stop func()) {
	runtime.LockOSThread()
	procSetDpiAware.Call()
	if dpi, _, _ := procDpiForSys.Call(); dpi != 0 {
		guiDpi = float64(dpi) / 96.0
	}
	guiURL, guiURLs, guiRoot, guiBrowser, guiStop, guiStats = urls[0], urls, cfg.Root, cfg.Browser, stop, s.stats
	guiSrv = s
	guiVals = [3]string{
		guiRoot,
		"总速度 " + guiSpeedText(cfg.MaxSpeed) + "  ·  单连接 " + guiSpeedText(cfg.MaxConnSpeed),
		"不限速",
	}

	fontTitle = guiMakeFont(21, 600)
	fontSub = guiMakeFont(13, 400)
	fontSubB = guiMakeFont(13, 700)
	fontSec = guiMakeFont(12, 700)
	fontUrl = guiMakeFont(14, 600)
	fontBody = guiMakeFont(13, 400)
	fontPill = guiMakeFont(12, 600)
	fontBtn = guiMakeFont(14, 600)
	fontRow = guiMakeFont(12, 400)
	fontRowB = guiMakeFont(12, 700)
	fontTiny = guiMakeFont(11, 400)
	guiBuildLayout()

	hinst, _, _ := procModule.Call(0)
	className := utf16(guiClass)
	guiIcon = loadAppIcon(hinst)
	cursor, _, _ := procLoadCursor.Call(0, 32512)
	guiHand, _, _ = procLoadCursor.Call(0, 32649)
	bgBrush, _, _ := procSolidBrush.Call(uintptr(colBg))

	wc := wndClassEx{
		CbSize:        uint32(unsafe.Sizeof(wndClassEx{})),
		LpfnWndProc:   guiWndProcCb,
		HInstance:     hinst,
		HIcon:         guiIcon,
		HIconSm:       guiIcon,
		HCursor:       cursor,
		HbrBackground: bgBrush,
		LpszClassName: className,
	}
	procRegister.Call(uintptr(unsafe.Pointer(&wc)))

	style := uintptr(wsOverlapped | wsCaption | wsSysMenu | wsMinimizeBox | wsVisible)
	wr := rect{0, 0, guiL.w, guiL.h}
	procAdjustRect.Call(uintptr(unsafe.Pointer(&wr)), style, 0, 0)
	owl, oht := wr.R-wr.L, wr.B-wr.T
	var wa rect
	procSysParams.Call(0x0030, 0, uintptr(unsafe.Pointer(&wa)), 0) // SPI_GETWORKAREA
	x, y := wa.L+(wa.R-wa.L-owl)/2, wa.T+(wa.B-wa.T-oht)/2
	hwnd, _, _ := procCreateWin.Call(0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(utf16("webd-go"))),
		style, uintptr(x), uintptr(y), uintptr(owl), uintptr(oht), 0, 0, hinst, 0)
	if hwnd == 0 {
		fmt.Fprintln(os.Stderr, "webd-go: failed to create window")
		guiStop()
		return
	}
	guiHWnd = hwnd

	// Tray icon
	guiNid = notifyIconData{
		CbSize:           uint32(unsafe.Sizeof(notifyIconData{})),
		HWnd:             hwnd,
		UID:              1,
		UFlags:           nifMsg | nifIcon | nifTip,
		UCallbackMessage: wmTray,
		HIcon:            guiIcon,
	}
	tip := syscall.StringToUTF16("webd-go - " + guiURL)
	copy(guiNid.SzTip[:], tip)
	procNotifyIcon.Call(nimAdd, uintptr(unsafe.Pointer(&guiNid)))

	procShowWin.Call(hwnd, swShowNormal)
	procUpdateWin.Call(hwnd)
	procSetTimer.Call(hwnd, 3, 500, 0) // refresh transfer stats

	var m msg
	for {
		r, _, _ := procGetMsg.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		procTranslate.Call(uintptr(unsafe.Pointer(&m)))
		procDispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func fmtSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGTPE"[exp])
}

func runPlatform(cfg *Config, s *Server, urls []string, stop func()) {
	if cfg.Hide {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		<-sig
		stop()
		return
	}
	runWindowsGUI(cfg, s, urls, stop)
}
