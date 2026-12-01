package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"nexuslan/backend/ipc"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"
	sysWindows "golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// Embed binaries directly into the single-file setup executable
//
//go:embed embedded/NexusLAN.exe
var binNexusLAN []byte

//go:embed embedded/NexusLANService.exe
var binNexusService []byte

//go:embed embedded/wintun.dll
var binWintun []byte

//go:embed embedded/icon.ico
var binIcon []byte

//go:embed all:ui
var uiAssets embed.FS

const (
	AppName        = "NexusLAN"
	AppTitle       = "NexusLAN - Red Gamer P2P"
	AppPublisher   = "NexusLAN Gaming"
	DefaultDirName = "NexusLAN"
	ServiceName    = "NexusLANService"
	ServiceDisp    = "NexusLAN Network Service"
	ServiceDesc    = "Servicio de túnel virtual y descubrimiento LAN de NexusLAN"
)

func isRunningAsAdmin() bool {
	var sid *sysWindows.SID
	err := sysWindows.AllocateAndInitializeSid(
		&sysWindows.SECURITY_NT_AUTHORITY,
		2,
		sysWindows.SECURITY_BUILTIN_DOMAIN_RID,
		sysWindows.DOMAIN_ALIAS_RID_ADMINS,
		0, 0, 0, 0, 0, 0,
		&sid,
	)
	if err != nil {
		return false
	}
	defer sysWindows.FreeSid(sid)

	token := sysWindows.Token(0)
	member, err := token.IsMember(sid)
	if err != nil {
		return false
	}
	return member
}

func elevateSelf() {
	verb, _ := sysWindows.UTF16PtrFromString("runas")
	exe, _ := os.Executable()
	exePtr, _ := sysWindows.UTF16PtrFromString(exe)
	var argsStr string
	if len(os.Args) > 1 {
		argsStr = strings.Join(os.Args[1:], " ")
	}
	argsPtr, _ := sysWindows.UTF16PtrFromString(argsStr)

	shell32 := sysWindows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW := shell32.NewProc("ShellExecuteW")
	procShellExecuteW.Call(0, uintptr(unsafe.Pointer(verb)), uintptr(unsafe.Pointer(exePtr)), uintptr(unsafe.Pointer(argsPtr)), 0, sysWindows.SW_NORMAL)
	os.Exit(0)
}

func getInstallDir() string {
	progFiles := os.Getenv("ProgramFiles")
	if progFiles == "" {
		progFiles = `C:\Program Files`
	}
	return filepath.Join(progFiles, DefaultDirName)
}

// InstallerApp handles the GUI installer lifecycle and Wails events
type InstallerApp struct {
	ctx         context.Context
	isUninstall bool
	installDir  string
	exeDest     string
	serviceDest string
	iconDest    string
}

func NewInstallerApp(isUninstall bool) *InstallerApp {
	installDir := getInstallDir()
	return &InstallerApp{
		isUninstall: isUninstall,
		installDir:  installDir,
		exeDest:     filepath.Join(installDir, "NexusLAN.exe"),
		serviceDest: filepath.Join(installDir, "NexusLANService.exe"),
		iconDest:    filepath.Join(installDir, "icon.ico"),
	}
}

func (a *InstallerApp) startup(ctx context.Context) {
	a.ctx = ctx

	// Handle initial info request from frontend
	wailsRuntime.EventsOn(ctx, "request_init", func(data ...interface{}) {
		wailsRuntime.EventsEmit(ctx, "install_info", map[string]interface{}{
			"installPath": a.installDir,
			"isUninstall": a.isUninstall,
		})
	})

	// Handle start installation
	wailsRuntime.EventsOn(ctx, "start_install", func(data ...interface{}) {
		go a.doInstall()
	})

	// Handle start uninstallation
	wailsRuntime.EventsOn(ctx, "start_uninstall", func(data ...interface{}) {
		go a.doUninstall()
	})

	// Handle de-elevated launch of NexusLAN GUI & close installer
	wailsRuntime.EventsOn(ctx, "launch_and_exit", func(data ...interface{}) {
		launchAppDeElevated(a.exeDest)
		wailsRuntime.Quit(ctx)
	})
}

func (a *InstallerApp) doInstall() {
	emitProgress := func(pct int, stage, status string) {
		wailsRuntime.EventsEmit(a.ctx, "install_progress", map[string]interface{}{
			"pct":    pct,
			"stage":  stage,
			"status": status,
		})
	}

	// 1. Close existing NexusLAN GUI processes and stop prior Windows Service
	emitProgress(12, "Deteniendo procesos y servicio previos...", "Cerrando instancias activas y esperando liberación de archivos...")
	killExisting()
	stopExistingService()
	waitForFilesUnlocked([]string{a.exeDest, a.serviceDest}, 6*time.Second)

	// 2. Clean legacy scheduled task and old duplicated firewall rules
	emitProgress(24, "Limpiando configuración heredada...", "Eliminando tareas programadas y reglas de Firewall duplicadas...")
	unregisterAutostart()
	removeFirewallRules()

	// 3. Create Destination Folder
	emitProgress(35, "Creando carpeta de instalación...", fmt.Sprintf("Destino: %s", a.installDir))
	if err := os.MkdirAll(a.installDir, 0755); err != nil {
		emitProgress(0, "Error de creación", fmt.Sprintf("Fallo al crear carpeta: %v", err))
		wailsRuntime.EventsEmit(a.ctx, "install_finished", false)
		return
	}

	// 4. Write Executables & Support Files (with SHA-256 verification on wintun.dll)
	emitProgress(50, "Instalando binarios y driver Wintun...", "Escribiendo NexusLAN.exe, NexusLANService.exe y wintun.dll...")
	if err := os.WriteFile(a.exeDest, binNexusLAN, 0755); err != nil {
		emitProgress(0, "Error de escritura", fmt.Sprintf("Fallo al escribir NexusLAN.exe: %v", err))
		wailsRuntime.EventsEmit(a.ctx, "install_finished", false)
		return
	}
	if err := os.WriteFile(a.serviceDest, binNexusService, 0755); err != nil {
		emitProgress(0, "Error de escritura", fmt.Sprintf("Fallo al escribir NexusLANService.exe: %v", err))
		wailsRuntime.EventsEmit(a.ctx, "install_finished", false)
		return
	}

	wintunDest := filepath.Join(a.installDir, "wintun.dll")
	if err := writeVerifiedFile(wintunDest, binWintun, 0644); err != nil {
		emitProgress(0, "Error de integridad", fmt.Sprintf("Fallo verificando wintun.dll: %v", err))
		wailsRuntime.EventsEmit(a.ctx, "install_finished", false)
		return
	}
	_ = os.WriteFile(a.iconDest, binIcon, 0644)

	// Copy installer as uninstaller
	if selfPath, err := os.Executable(); err == nil {
		uninstDest := filepath.Join(a.installDir, "Desinstalar.exe")
		if selfBytes, readErr := os.ReadFile(selfPath); readErr == nil {
			_ = os.WriteFile(uninstDest, selfBytes, 0755)
		}
	}

	// 5. Configure Clean Base Windows Firewall Rules (single copy)
	emitProgress(65, "Configurando Firewall de Windows...", "Creando reglas limpias para túnel UDP, Minecraft LAN y binarios...")
	configureFirewall(a.serviceDest, a.exeDest)

	// 6. Install, Configure Recovery, and Start NexusLANService
	emitProgress(78, "Instalando servicio de red Windows...", "Registrando NexusLANService (inicio automático y recuperación)...")
	if err := installAndStartService(a.serviceDest); err != nil {
		emitProgress(0, "Error iniciando servicio", fmt.Sprintf("No se pudo iniciar NexusLANService: %v", err))
		wailsRuntime.EventsEmit(a.ctx, "install_finished", false)
		return
	}

	// 7. Wait up to 10 seconds verifying IPC Named Pipe health endpoint
	emitProgress(88, "Verificando canal IPC seguro...", "Esperando respuesta de NexusLANService en Named Pipe...")
	if err := waitForServiceHealth(10 * time.Second); err != nil {
		emitProgress(0, "Servicio no responde", fmt.Sprintf("NexusLANService inició pero no respondió por IPC: %v", err))
		wailsRuntime.EventsEmit(a.ctx, "install_finished", false)
		return
	}

	// 8. Create Shortcuts, Uninstall Entry, and Native asInvoker Autostart
	emitProgress(96, "Creando accesos directos y registro...", "Finalizando configuración sin UAC...")
	createShortcuts(a.installDir, a.exeDest, a.iconDest)
	registerUninstall(a.installDir, a.exeDest, a.iconDest)
	registerAutostart(a.exeDest)

	// 9. Finish
	emitProgress(100, "¡Instalación completada!", "NexusLAN y su servicio están activos y listos para jugar sin UAC")
	time.Sleep(250 * time.Millisecond)
	wailsRuntime.EventsEmit(a.ctx, "install_finished", true)
}

func (a *InstallerApp) doUninstall() {
	emitProgress := func(pct int, stage, status string) {
		wailsRuntime.EventsEmit(a.ctx, "install_progress", map[string]interface{}{
			"pct":    pct,
			"stage":  stage,
			"status": status,
		})
	}

	emitProgress(15, "Deteniendo aplicación y servicio...", "Cerrando NexusLAN.exe y deteniendo NexusLANService...")
	killExisting()
	uninstallService()
	time.Sleep(200 * time.Millisecond)

	emitProgress(40, "Eliminando reglas de Firewall...", "Limpiando todas las reglas NexusLAN*...")
	removeFirewallRules()
	time.Sleep(200 * time.Millisecond)

	emitProgress(60, "Eliminando accesos directos...", "Limpiando Escritorio y Menú Inicio...")
	removeShortcuts()
	time.Sleep(200 * time.Millisecond)

	emitProgress(80, "Eliminando entradas de registro y datos...", "Eliminando autoinicio, desinstalador y carpetas locales...")
	unregisterAutostart()
	unregisterUninstall()
	cleanupAppDirectories()
	time.Sleep(200 * time.Millisecond)

	emitProgress(100, "Desinstalación completa", "Limpiando carpeta de instalación...")

	escapedDir := strings.ReplaceAll(a.installDir, `'`, `''`)
	psClean := fmt.Sprintf(`for ($i=0; $i -lt 10; $i++) { Start-Sleep -Milliseconds 500; if (Test-Path '%s') { Remove-Item -Path '%s' -Recurse -Force -ErrorAction SilentlyContinue } else { break } }`, escapedDir, escapedDir)
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psClean)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Start()

	time.Sleep(400 * time.Millisecond)
	wailsRuntime.EventsEmit(a.ctx, "uninstall_finished")
}

func writeVerifiedFile(path string, data []byte, perm os.FileMode) error {
	expected := sha256.Sum256(data)
	if err := os.WriteFile(path, data, perm); err != nil {
		return err
	}
	actualBytes, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	actual := sha256.Sum256(actualBytes)
	if !bytes.Equal(expected[:], actual[:]) {
		return fmt.Errorf("SHA-256 mismatch writing %s", path)
	}
	return nil
}

func waitForFilesUnlocked(paths []string, timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		allFree := true
		for _, p := range paths {
			if _, err := os.Stat(p); os.IsNotExist(err) {
				continue
			}
			f, err := os.OpenFile(p, os.O_RDWR, 0644)
			if err != nil {
				allFree = false
				break
			}
			_ = f.Close()
		}
		if allFree {
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func stopExistingService() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return
	}
	defer s.Close()

	status, err := s.Query()
	if err == nil && status.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(8 * time.Second)
		for time.Now().Before(deadline) {
			st, qErr := s.Query()
			if qErr != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	cmdKillSvc := exec.Command("taskkill", "/F", "/IM", "NexusLANService.exe", "/T")
	cmdKillSvc.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdKillSvc.Run()
}

func installAndStartService(serviceExePath string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("conectar SCM: %w", err)
	}
	defer m.Disconnect()

	cfg := mgr.Config{
		ServiceType:      sysWindows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		BinaryPathName:   serviceExePath,
		DisplayName:      ServiceDisp,
		Description:      ServiceDesc,
		ServiceStartName: "LocalSystem",
		DelayedAutoStart: false,
	}

	var s *mgr.Service
	existing, openErr := m.OpenService(ServiceName)
	if openErr == nil {
		s = existing
		if err := s.UpdateConfig(cfg); err != nil {
			s.Close()
			return fmt.Errorf("actualizar configuración del servicio: %w", err)
		}
	} else {
		created, createErr := m.CreateService(ServiceName, serviceExePath, cfg)
		if createErr != nil {
			return fmt.Errorf("crear servicio %s: %w", ServiceName, createErr)
		}
		s = created
	}
	defer s.Close()

	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 3 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 10 * time.Second},
	}, 86400)

	if err := s.Start(); err != nil {
		st, qErr := s.Query()
		if qErr != nil || (st.State != svc.Running && st.State != svc.StartPending) {
			return fmt.Errorf("iniciar servicio: %w", err)
		}
	}

	// Wait briefly until SCM reports svc.Running
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		st, qErr := s.Query()
		if qErr == nil && st.State == svc.Running {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	return nil
}

func waitForServiceHealth(timeout time.Duration) error {
	client := ipc.NewClient()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		resp, err := client.Health(ctx)
		cancel()
		if err == nil && resp.Status == "ok" {
			return nil
		}
		lastErr = err
		time.Sleep(300 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("timeout esperando /v1/health")
	}
	return lastErr
}

func uninstallService() {
	m, err := mgr.Connect()
	if err != nil {
		return
	}
	defer m.Disconnect()

	s, err := m.OpenService(ServiceName)
	if err != nil {
		return
	}

	status, err := s.Query()
	if err == nil && status.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		deadline := time.Now().Add(6 * time.Second)
		for time.Now().Before(deadline) {
			st, qErr := s.Query()
			if qErr != nil || st.State == svc.Stopped {
				break
			}
			time.Sleep(250 * time.Millisecond)
		}
	}

	_ = s.Delete()
	s.Close()

	// Wait until SCM confirms deletion
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		check, openErr := m.OpenService(ServiceName)
		if openErr != nil {
			break
		}
		check.Close()
		time.Sleep(250 * time.Millisecond)
	}

	cmdKillSvc := exec.Command("taskkill", "/F", "/IM", "NexusLANService.exe", "/T")
	cmdKillSvc.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdKillSvc.Run()
}

func cleanupAppDirectories() {
	var dirs []string
	if appData := os.Getenv("APPDATA"); appData != "" {
		dirs = append(dirs, filepath.Join(appData, "NexusLAN"))
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		dirs = append(dirs, filepath.Join(localAppData, "NexusLAN"))
	}
	if progData := os.Getenv("ProgramData"); progData != "" {
		dirs = append(dirs, filepath.Join(progData, "NexusLAN"))
	}
	if tempDir := os.Getenv("TEMP"); tempDir != "" {
		dirs = append(dirs, filepath.Join(tempDir, "NexusLAN"))
		dirs = append(dirs, filepath.Join(tempDir, "NexusLAN_Installer_WebView"))
	}
	for _, d := range dirs {
		_ = os.RemoveAll(d)
	}
}

func main() {
	if !isRunningAsAdmin() {
		elevateSelf()
		return
	}

	isUninstall := false
	for _, arg := range os.Args[1:] {
		if arg == "--uninstall" || arg == "-uninstall" || arg == "/uninstall" {
			isUninstall = true
			break
		}
	}

	app := NewInstallerApp(isUninstall)

	// Set custom WebView2 user data folder in Temp to prevent issues when running elevated
	userDataPath := filepath.Join(os.Getenv("TEMP"), "NexusLAN_Installer_WebView")

	err := wails.Run(&options.App{
		Title:             "Instalador de NexusLAN",
		Width:             560,
		Height:            440,
		MinWidth:          560,
		MinHeight:         440,
		MaxWidth:          560,
		MaxHeight:         440,
		DisableResize:     true,
		Frameless:         true,
		BackgroundColour:  &options.RGBA{R: 8, G: 11, B: 16, A: 255},
		AssetServer: &assetserver.Options{
			Assets: uiAssets,
		},
		OnStartup: app.startup,
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisableWindowIcon:    false,
			Theme:                windows.Dark,
			IsZoomControlEnabled: false,
			ZoomFactor:           1.0,
			DisablePinchZoom:     true,
			WebviewUserDataPath:  userDataPath,
		},
	})

	if err != nil {
		println("Error al ejecutar instalador:", err.Error())
	}
}

func killExisting() {
	cmd := exec.Command("taskkill", "/F", "/IM", "NexusLAN.exe", "/T")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Run()
}

func configureFirewall(serviceExePath, guiExePath string) {
	// Ensure idempotency: remove all previous NexusLAN* rules before adding fresh base rules
	removeFirewallRules()

	escapedSvc := strings.ReplaceAll(serviceExePath, `'`, `''`)
	escapedGui := strings.ReplaceAll(guiExePath, `'`, `''`)
	psCmd := fmt.Sprintf(
		"New-NetFirewallRule -Name 'NexusLAN_Tunnel_UDP' -DisplayName 'NexusLAN_Tunnel_UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51820 -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; "+
			"New-NetFirewallRule -Name 'NexusLAN_Minecraft_LAN' -DisplayName 'NexusLAN_Minecraft_LAN' -Direction Inbound -Action Allow -Protocol UDP -LocalPort @('4445','19132') -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; "+
			"New-NetFirewallRule -Name 'NexusLAN_Minecraft_Server' -DisplayName 'NexusLAN_Minecraft_Server' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 25565 -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; "+
			"New-NetFirewallRule -Name 'NexusLAN_Service_Exe' -DisplayName 'NexusLAN_Service_Exe' -Direction Inbound -Action Allow -Program '%s' -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; "+
			"New-NetFirewallRule -Name 'NexusLAN_App_Exe' -DisplayName 'NexusLAN_App_Exe' -Direction Inbound -Action Allow -Program '%s' -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null",
		escapedSvc, escapedGui,
	)
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psCmd)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Run()
}

func removeFirewallRules() {
	psClean := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
		"Get-NetFirewallRule -DisplayName 'NexusLAN*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue")
	psClean.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = psClean.Run()

	ruleNames := []string{
		"NexusLAN_Tunnel_UDP",
		"NexusLAN_Minecraft_LAN",
		"NexusLAN_Minecraft_Server",
		"NexusLAN_Service_Exe",
		"NexusLAN_App_Exe",
		"NexusLAN_Inbound_UDP",
		"NexusLAN_Allow_Inbound",
		"NexusLAN_Allow_Outbound",
		"NexusLAN_Isolate_Host_LAN",
		"NexusLAN_Block_IPv6_Leak",
	}

	for _, name := range ruleNames {
		cmd := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", fmt.Sprintf("name=%s", name))
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = cmd.Run()
	}
}

func createShortcuts(installDir, exeDest, iconDest string) {
	escapedInstall := strings.ReplaceAll(installDir, `'`, `''`)
	escapedExe := strings.ReplaceAll(exeDest, `'`, `''`)
	escapedIcon := strings.ReplaceAll(iconDest, `'`, `''`)

	psScript := fmt.Sprintf(`
$WshShell = New-Object -ComObject WScript.Shell

# 1. Desktop Shortcut
$DesktopPath = [Environment]::GetFolderPath('Desktop')
$Shortcut = $WshShell.CreateShortcut("$DesktopPath\NexusLAN.lnk")
$Shortcut.TargetPath = '%s'
$Shortcut.WorkingDirectory = '%s'
$Shortcut.IconLocation = '%s'
$Shortcut.Description = 'NexusLAN - Red Gamer P2P'
$Shortcut.Save()

# 2. Start Menu Shortcut
$StartMenuPath = [Environment]::GetFolderPath('Programs')
$NexusDir = Join-Path $StartMenuPath 'NexusLAN'
if (!(Test-Path $NexusDir)) { New-Item -ItemType Directory -Path $NexusDir -Force | Out-Null }
$Shortcut2 = $WshShell.CreateShortcut("$NexusDir\NexusLAN.lnk")
$Shortcut2.TargetPath = '%s'
$Shortcut2.WorkingDirectory = '%s'
$Shortcut2.IconLocation = '%s'
$Shortcut2.Description = 'NexusLAN - Red Gamer P2P'
$Shortcut2.Save()
`, escapedExe, escapedInstall, escapedIcon, escapedExe, escapedInstall, escapedIcon)

	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Run()
}

func removeShortcuts() {
	psScript := `
$DesktopPath = [Environment]::GetFolderPath('Desktop')
$deskLink = "$DesktopPath\NexusLAN.lnk"
if (Test-Path $deskLink) { Remove-Item $deskLink -Force -ErrorAction SilentlyContinue }

$StartMenuPath = [Environment]::GetFolderPath('Programs')
$NexusDir = Join-Path $StartMenuPath 'NexusLAN'
if (Test-Path $NexusDir) { Remove-Item $NexusDir -Recurse -Force -ErrorAction SilentlyContinue }
`
	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psScript)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Run()
}

func registerUninstall(installDir, exeDest, iconDest string) {
	keyPath := `Software\Microsoft\Windows\CurrentVersion\Uninstall\` + DefaultDirName
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, keyPath, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()

	uninstPath := filepath.Join(installDir, "Desinstalar.exe")
	uninstCmd := fmt.Sprintf(`"%s" --uninstall`, uninstPath)

	_ = k.SetStringValue("DisplayName", AppTitle)
	_ = k.SetStringValue("DisplayVersion", "2.0.0")
	_ = k.SetStringValue("Publisher", AppPublisher)
	_ = k.SetStringValue("DisplayIcon", iconDest)
	_ = k.SetStringValue("InstallLocation", installDir)
	_ = k.SetStringValue("UninstallString", uninstCmd)
	_ = k.SetDWordValue("NoModify", 1)
	_ = k.SetDWordValue("NoRepair", 1)
}

func registerAutostart(exeDest string) {
	unregisterAutostart()
	const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.SetStringValue("NexusLAN", fmt.Sprintf(`"%s" --minimized`, exeDest))
}

func unregisterAutostart() {
	cmd := exec.Command("schtasks", "/Delete", "/TN", "NexusLAN_AutoStart", "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Run()

	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.ALL_ACCESS)
	if err == nil {
		defer k.Close()
		_ = k.DeleteValue("NexusLAN")
	}
}

func unregisterUninstall() {
	keyPath := `Software\Microsoft\Windows\CurrentVersion\Uninstall`
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, keyPath, registry.ALL_ACCESS)
	if err != nil {
		return
	}
	defer k.Close()
	_ = registry.DeleteKey(k, DefaultDirName)
}

// launchAppDeElevated starts NexusLAN.exe inside the desktop user's unprivileged Explorer shell
// so the GUI does not inherit the installer's UAC elevation token or wrong APPDATA context.
func launchAppDeElevated(exePath string) {
	cmd := exec.Command("explorer.exe", exePath)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Start()
}
