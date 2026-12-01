package main

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sync"
	"syscall"
	"time"
	"unsafe"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

var (
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")

	procRegisterClassExW    = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW     = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW      = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow       = modUser32.NewProc("DestroyWindow")
	procPostMessageW        = modUser32.NewProc("PostMessageW")
	procGetMessageW         = modUser32.NewProc("GetMessageW")
	procTranslateMessage    = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW    = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage     = modUser32.NewProc("PostQuitMessage")
	procLoadIconW           = modUser32.NewProc("LoadIconW")
	procDestroyIcon         = modUser32.NewProc("DestroyIcon")
	procCreatePopupMenu     = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW        = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu     = modUser32.NewProc("TrackPopupMenu")
	procSetForegroundWindow = modUser32.NewProc("SetForegroundWindow")
	procDestroyMenu        = modUser32.NewProc("DestroyMenu")
	procGetCursorPos       = modUser32.NewProc("GetCursorPos")
	procFindWindowW        = modUser32.NewProc("FindWindowW")
	procSendMessageW       = modUser32.NewProc("SendMessageW")

	procShellNotifyIconW   = modShell32.NewProc("Shell_NotifyIconW")
	procExtractIconExW     = modShell32.NewProc("ExtractIconExW")
	procGetModuleHandleW   = modKernel32.NewProc("GetModuleHandleW")
)

const (
	NIM_ADD        = 0x00000000
	NIM_MODIFY     = 0x00000001
	NIM_DELETE     = 0x00000002
	NIF_MESSAGE    = 0x00000001
	NIF_ICON       = 0x00000002
	NIF_TIP        = 0x00000004
	NIF_INFO       = 0x00000010

	WM_DESTROY     = 0x0002
	WM_CLOSE       = 0x0010
	WM_SETICON     = 0x0080
	ICON_SMALL     = 0
	ICON_BIG       = 1
	ICON_SMALL2    = 2
	WM_USER        = 0x0400
	WM_TRAYICON    = WM_USER + 101
	WM_COMMAND     = 0x0111
	WM_LBUTTONUP   = 0x0202
	WM_LBUTTONDBLCLK = 0x0203
	WM_RBUTTONUP   = 0x0205

	MF_STRING      = 0x00000000
	MF_SEPARATOR   = 0x00000800
	TPM_RIGHTBUTTON = 0x0002
	TPM_BOTTOMALIGN = 0x0020

	ID_TRAY_RESTORE = 1001
	ID_TRAY_QUIT    = 1002
)

type notifyIconData struct {
	cbSize           uint32
	hWnd             windows.HWND
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            windows.Handle
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
	guidItem         windows.GUID
	hBalloonIcon     windows.Handle
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type point struct {
	x, y int32
}

type msg struct {
	hWnd    windows.HWND
	message uint32
	wParam  uintptr
	lParam  uintptr
	time    uint32
	pt      point
}

// TrayManager handles the Windows Taskbar Notification Area (System Tray) icon and lifecycle.
type TrayManager struct {
	ctx           context.Context
	onRestore     func()
	onQuit        func()
	hWnd          windows.HWND
	hIcon         windows.Handle
	hLargeIcon    windows.Handle
	ownsSmallIcon bool
	nid           notifyIconData
	mu            sync.Mutex
	isTrayActive  bool
	isHidden      bool
	hasShownHint  bool
	loopDone      chan struct{}
}

// NewTrayManager initializes the system tray lifecycle.
func NewTrayManager(ctx context.Context, onRestore func(), onQuit func()) *TrayManager {
	tm := &TrayManager{
		ctx:       ctx,
		onRestore: onRestore,
		onQuit:    onQuit,
		loopDone:  make(chan struct{}),
	}
	go tm.messageLoopWorker()
	return tm
}

func (tm *TrayManager) messageLoopWorker() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(tm.loopDone)

	// Extract icon from the NexusLAN executable, fallback to standard application icon
	exePath, err := os.Executable()
	var hLarge, hSmall uintptr
	if err == nil {
		exePtr, _ := syscall.UTF16PtrFromString(exePath)
		procExtractIconExW.Call(
			uintptr(unsafe.Pointer(exePtr)),
			0,
			uintptr(unsafe.Pointer(&hLarge)),
			uintptr(unsafe.Pointer(&hSmall)),
			1,
		)
	}

	ownsSmall := hSmall != 0
	if hSmall == 0 {
		hSmall, _, _ = procLoadIconW.Call(0, 32512) // IDI_APPLICATION (shared system icon)
	}

	defer func() {
		if hLarge != 0 {
			procDestroyIcon.Call(hLarge)
		}
		if ownsSmall && hSmall != 0 {
			procDestroyIcon.Call(hSmall)
		}
	}()

	tm.mu.Lock()
	tm.hLargeIcon = windows.Handle(hLarge)
	tm.hIcon = windows.Handle(hSmall)
	tm.ownsSmallIcon = ownsSmall
	tm.mu.Unlock()

	if hLarge != 0 || hSmall != 0 {
		go applyMainWindowIcon("NexusLAN - ExitNode & Gaming VPN", hLarge, hSmall)
	}

	hInstance, _, _ := procGetModuleHandleW.Call(0)
	classNameStr := fmt.Sprintf("NexusLANTrayClass_%d", time.Now().UnixNano())
	className, _ := syscall.UTF16PtrFromString(classNameStr)

	wndProcCallback := syscall.NewCallback(func(hWnd uintptr, uMsg uint32, wParam uintptr, lParam uintptr) uintptr {
		switch uMsg {
		case WM_CLOSE:
			procDestroyWindow.Call(hWnd)
			return 0
		case WM_DESTROY:
			procPostQuitMessage.Call(0)
			return 0
		case WM_TRAYICON:
			switch lParam {
			case WM_LBUTTONUP, WM_LBUTTONDBLCLK:
				if tm.onRestore != nil {
					tm.onRestore()
				}
				return 0
			case WM_RBUTTONUP:
				tm.showContextMenu(windows.HWND(hWnd))
				return 0
			}
		case WM_COMMAND:
			switch wParam & 0xFFFF {
			case ID_TRAY_RESTORE:
				if tm.onRestore != nil {
					tm.onRestore()
				}
				return 0
			case ID_TRAY_QUIT:
				if tm.onQuit != nil {
					tm.onQuit()
				}
				return 0
			}
		}
		ret, _, _ := procDefWindowProcW.Call(hWnd, uintptr(uMsg), wParam, lParam)
		return ret
	})

	var wc wndClassExW
	wc.cbSize = uint32(unsafe.Sizeof(wc))
	wc.lpfnWndProc = wndProcCallback
	wc.hInstance = hInstance
	wc.lpszClassName = className
	procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	winTitle, _ := syscall.UTF16PtrFromString("NexusLAN_TrayMessageReceiver")
	hWnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		0x80000000, // WS_POPUP
		0, 0, 0, 0,
		0, 0, hInstance, 0,
	)

	tm.mu.Lock()
	tm.hWnd = windows.HWND(hWnd)

	// Prepare NOTIFYICONDATA structure
	tm.nid.cbSize = uint32(unsafe.Sizeof(tm.nid))
	tm.nid.hWnd = tm.hWnd
	tm.nid.uID = 1001
	tm.nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
	tm.nid.uCallbackMessage = WM_TRAYICON
	tm.nid.hIcon = tm.hIcon
	copy(tm.nid.szTip[:], syscall.StringToUTF16("NexusLAN - Red Virtual Activa (Haz clic para abrir)"))

	// Add icon to system tray
	r, _, _ := procShellNotifyIconW.Call(NIM_ADD, uintptr(unsafe.Pointer(&tm.nid)))
	if r != 0 {
		tm.isTrayActive = true
	}
	tm.mu.Unlock()

	// Message pump
	var m msg
	for {
		res, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if res == 0 || int32(res) == -1 {
			break
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func (tm *TrayManager) showContextMenu(hWnd windows.HWND) {
	var pt point
	procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))

	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	restoreText, _ := syscall.UTF16PtrFromString("🌐 Abrir NexusLAN")
	quitText, _ := syscall.UTF16PtrFromString("🚪 Salir de NexusLAN")

	procAppendMenuW.Call(hMenu, MF_STRING, ID_TRAY_RESTORE, uintptr(unsafe.Pointer(restoreText)))
	procAppendMenuW.Call(hMenu, MF_SEPARATOR, 0, 0)
	procAppendMenuW.Call(hMenu, MF_STRING, ID_TRAY_QUIT, uintptr(unsafe.Pointer(quitText)))

	procSetForegroundWindow.Call(uintptr(hWnd))
	procTrackPopupMenu.Call(
		hMenu,
		TPM_RIGHTBUTTON|TPM_BOTTOMALIGN,
		uintptr(pt.x),
		uintptr(pt.y),
		0,
		uintptr(hWnd),
		0,
	)
}

// HideToTray minimizes the application window completely and keeps it running in background.
func (tm *TrayManager) HideToTray() {
	if tm.ctx != nil {
		wailsruntime.WindowHide(tm.ctx)
	}

	tm.mu.Lock()
	defer tm.mu.Unlock()
	tm.isHidden = true

	// Ensure tray icon exists
	if !tm.isTrayActive && tm.hWnd != 0 {
		r, _, _ := procShellNotifyIconW.Call(NIM_ADD, uintptr(unsafe.Pointer(&tm.nid)))
		if r != 0 {
			tm.isTrayActive = true
		}
	}

	// Show balloon notification on first minimize to educate user where the app went
	if !tm.hasShownHint && tm.isTrayActive {
		tm.hasShownHint = true
		tm.showBalloonLocked("NexusLAN en Segundo Plano", "La red y tu partida siguen activas. Haz clic en este icono para volver a abrir la ventana.", 0x00000001)
	}
}

func (tm *TrayManager) showBalloonLocked(title, message string, flags uint32) {
	if !tm.isTrayActive || tm.hWnd == 0 {
		return
	}
	for i := range tm.nid.szInfoTitle {
		tm.nid.szInfoTitle[i] = 0
	}
	for i := range tm.nid.szInfo {
		tm.nid.szInfo[i] = 0
	}
	tm.nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_INFO
	copy(tm.nid.szInfoTitle[:], syscall.StringToUTF16(title))
	copy(tm.nid.szInfo[:], syscall.StringToUTF16(message))
	tm.nid.dwInfoFlags = flags
	procShellNotifyIconW.Call(NIM_MODIFY, uintptr(unsafe.Pointer(&tm.nid)))
}

// ShowNotification displays a Windows tray balloon alert if the window is minimized to tray.
func (tm *TrayManager) ShowNotification(title, message, level string) {
	tm.mu.Lock()
	defer tm.mu.Unlock()
	if !tm.isHidden {
		return
	}
	var flags uint32 = 0x00000001 // NIIF_INFO
	switch level {
	case "WARN":
		flags = 0x00000002 // NIIF_WARNING
	case "ERROR":
		flags = 0x00000003 // NIIF_ERROR
	}
	tm.showBalloonLocked(title, message, flags)
}

// ShowFromTray restores the application window from the system tray.
func (tm *TrayManager) ShowFromTray() {
	tm.mu.Lock()
	tm.isHidden = false
	tm.mu.Unlock()
	if tm.ctx != nil {
		wailsruntime.WindowShow(tm.ctx)
		wailsruntime.WindowUnminimise(tm.ctx)
	}
}

// Destroy cleans up the notification icon and posts WM_CLOSE safely across threads to stop the message loop.
func (tm *TrayManager) Destroy() {
	tm.mu.Lock()
	if tm.isTrayActive {
		procShellNotifyIconW.Call(NIM_DELETE, uintptr(unsafe.Pointer(&tm.nid)))
		tm.isTrayActive = false
	}
	hWnd := tm.hWnd
	tm.hWnd = 0
	done := tm.loopDone
	tm.mu.Unlock()

	if hWnd != 0 {
		procPostMessageW.Call(uintptr(hWnd), WM_CLOSE, 0, 0)
		if done != nil {
			select {
			case <-done:
			case <-time.After(1 * time.Second):
			}
		}
	}
}

// applyMainWindowIcon explicitly sets ICON_BIG, ICON_SMALL, and ICON_SMALL2 on the Wails main window
// so Alt+Tab and Windows Taskbar thumbnail headers always display the NexusLAN icon.
func applyMainWindowIcon(windowTitle string, hLarge, hSmall uintptr) {
	titlePtr, err := syscall.UTF16PtrFromString(windowTitle)
	if err != nil {
		return
	}
	for attempt := 0; attempt < 20; attempt++ {
		hWnd, _, _ := procFindWindowW.Call(0, uintptr(unsafe.Pointer(titlePtr)))
		if hWnd != 0 {
			if hLarge != 0 {
				procSendMessageW.Call(hWnd, WM_SETICON, ICON_BIG, hLarge)
			}
			smallHandle := hSmall
			if smallHandle == 0 {
				smallHandle = hLarge
			}
			if smallHandle != 0 {
				procSendMessageW.Call(hWnd, WM_SETICON, ICON_SMALL, smallHandle)
				procSendMessageW.Call(hWnd, WM_SETICON, ICON_SMALL2, smallHandle)
			}
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
}
