package main

import (
	"embed"
	"os"
	"syscall"

	"nexuslan/backend/vpn"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

//go:embed all:frontend
var assets embed.FS

func main() {
	// Check CLI flags: --test, --test-system, --standalone, --minimized
	isTest := false
	isSystemTest := false
	isStandalone := false
	isAutostart := false
	for _, arg := range os.Args[1:] {
		switch arg {
		case "--test-system", "-test-system":
			isTest = true
			isSystemTest = true
		case "--test", "-test", "test":
			isTest = true
		case "--standalone", "-standalone":
			isStandalone = true
		case "--autostart", "-autostart", "--minimized", "--tray":
			isAutostart = true
		}
	}

	if isTest || isStandalone || isProcessElevated() {
		// Ensure embedded wintun.dll is verified/extracted for standalone or test execution
		_ = vpn.EnsureWintunDLL()
	}

	if isTest {
		kernel32 := syscall.NewLazyDLL("kernel32.dll")
		kernel32.NewProc("AttachConsole").Call(^uintptr(0))
		summary := vpn.RunTestSuiteWithOptions(nil, isSystemTest)
		if summary.Failed > 0 {
			os.Exit(1)
		}
		os.Exit(0)
	}

	// Create an instance of the app structure
	app := NewAppWithMode(isStandalone)

	// Create application with options
	err := wails.Run(&options.App{
		Title:             "NexusLAN - ExitNode & Gaming VPN",
		Width:             960,
		Height:            640,
		MinWidth:          960,
		MinHeight:         640,
		MaxWidth:          960,
		MaxHeight:         640,
		DisableResize:     true,
		Frameless:         true,
		StartHidden:       isAutostart,
		HideWindowOnClose: false,
		BackgroundColour:  &options.RGBA{R: 11, G: 12, B: 16, A: 255},
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		OnStartup:  app.startup,
		OnShutdown: app.shutdown,
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "nexuslan-vpn-single-instance-lock-51820",
			OnSecondInstanceLaunch: func(secondInstanceData options.SecondInstanceData) {
				app.ShowFromTray()
			},
		},
		Bind: []interface{}{
			app,
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisableWindowIcon:    false,
			Theme:                windows.Dark,
			IsZoomControlEnabled: false,
			ZoomFactor:           1.0,
			DisablePinchZoom:     true,
		},
	})

	if err != nil {
		println("Error:", err.Error())
	}
}
