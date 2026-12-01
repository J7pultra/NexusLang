package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"nexuslan/backend/ipc"
	"nexuslan/backend/updater"
	"nexuslan/backend/vpn"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
)

// LogEntry represents an individual log line displayed in the frontend drawer.
type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

// ServiceStatus describes connectivity between the unprivileged GUI and NexusLANService.
type ServiceStatus struct {
	Online     bool   `json:"online"`
	Standalone bool   `json:"standalone"`
	Message    string `json:"message"`
}

// App struct manages the desktop GUI lifecycle and communicates with NexusLANService over Named Pipe IPC.
type App struct {
	ctx             context.Context
	ipcClient       *ipc.Client
	standalone      bool
	engine          *vpn.VPNEngine
	engineMu        sync.Mutex
	logs            []LogEntry
	logsMu          sync.RWMutex
	httpClient      *http.Client
	trayManager     *TrayManager
	currentRoomName string
	currentRoomMu   sync.RWMutex
	restoreOnce     sync.Once
	restoredSession *SavedSession
	restoreMu       sync.Mutex

	serviceOnline atomic.Bool
	svcStatusMu   sync.RWMutex
	svcStatusMsg  string
	lastNotified  string
	notifyMu      sync.Mutex
	ipcCancel     context.CancelFunc

	updateMu      sync.Mutex
	latestUpdate  *updater.UpdateInfo
	notifiedVer   string
	updateRunning atomic.Bool
}

// UpdateProgressEvent represents live auto-update progress streamed to the UI.
type UpdateProgressEvent struct {
	Stage           string  `json:"stage"`
	DownloadedBytes int64   `json:"downloadedBytes"`
	TotalBytes      int64   `json:"totalBytes"`
	Percent         float64 `json:"percent"`
	Message         string  `json:"message,omitempty"`
}

// NewApp creates a new App application struct in standard IPC client mode.
func NewApp() *App {
	return NewAppWithMode(false)
}

// NewAppWithMode creates an App struct, optionally forcing local standalone VPNEngine mode (--standalone).
func NewAppWithMode(standalone bool) *App {
	a := &App{
		ipcClient:  ipc.NewClient(),
		standalone: standalone,
		logs:       make([]LogEntry, 0, 100),
		httpClient: &http.Client{
			Timeout: 4 * time.Second,
		},
	}

	if standalone {
		a.ensureFallbackEngine()
		a.serviceOnline.Store(true)
	}

	go a.listenForOSShutdown()
	return a
}

func isProcessElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func (a *App) ensureFallbackEngine() *vpn.VPNEngine {
	a.engineMu.Lock()
	defer a.engineMu.Unlock()
	if a.engine != nil {
		return a.engine
	}

	a.engine = vpn.NewVPNEngine(
		func(level string, message string) {
			a.addLog(level, message)
		},
		func(eventName string, data any) {
			a.dispatchEngineEvent(eventName, data)
		},
	)
	return a.engine
}

func (a *App) dispatchEngineEvent(eventName string, data any) {
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, eventName, data)
	}
	if a.trayManager == nil {
		return
	}

	switch eventName {
	case "network_status":
		if st, ok := data.(vpn.NetworkStatusEvent); ok {
			a.notifyMu.Lock()
			changed := a.lastNotified != st.Status
			a.lastNotified = st.Status
			a.notifyMu.Unlock()
			if changed {
				switch st.Status {
				case "NO_INTERNET":
					a.trayManager.ShowNotification("NexusLAN - Sin Internet", st.Message, "ERROR")
				case "HOST_UNREACHABLE":
					a.trayManager.ShowNotification("NexusLAN - Señal perdida", st.Message, "WARN")
				case "OK":
					if st.Reason == "RECOVERED" {
						a.trayManager.ShowNotification("NexusLAN - Reconectado", st.Message, "INFO")
					}
				}
			}
		}
	case "host_disconnected":
		if ev, ok := data.(vpn.DisconnectEvent); ok {
			a.trayManager.ShowNotification("NexusLAN - "+ev.Title, ev.Message, "WARN")
		}
	case "engine_error":
		if ev, ok := data.(vpn.DisconnectEvent); ok {
			a.trayManager.ShowNotification("NexusLAN - "+ev.Title, ev.Message, "ERROR")
		}
	}
}

func (a *App) useFallbackEngine() bool {
	if a.standalone {
		return true
	}
	a.engineMu.Lock()
	hasEngine := a.engine != nil
	a.engineMu.Unlock()
	return hasEngine
}

func (a *App) setServiceStatus(online bool, msg string) {
	prev := a.serviceOnline.Swap(online)
	a.svcStatusMu.Lock()
	prevMsg := a.svcStatusMsg
	a.svcStatusMsg = msg
	a.svcStatusMu.Unlock()

	if (prev != online || prevMsg != msg) && a.ctx != nil {
		runtime.EventsEmit(a.ctx, "service_status", ServiceStatus{
			Online:     online,
			Standalone: a.useFallbackEngine(),
			Message:    msg,
		})
	}
}

// GetServiceStatus returns the current IPC connectivity status with NexusLANService.
func (a *App) GetServiceStatus() ServiceStatus {
	a.svcStatusMu.RLock()
	msg := a.svcStatusMsg
	a.svcStatusMu.RUnlock()
	return ServiceStatus{
		Online:     a.serviceOnline.Load() || a.useFallbackEngine(),
		Standalone: a.useFallbackEngine(),
		Message:    msg,
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	a.trayManager = NewTrayManager(ctx, func() {
		a.ShowFromTray()
	}, func() {
		a.CloseWindow()
	})

	// Native asInvoker autostart in HKCU\...\Run + silent cleanup of legacy scheduled task
	_ = SetWindowsAutostart(true)

	ipcCtx, cancel := context.WithCancel(ctx)
	a.ipcCancel = cancel

	if !a.standalone {
		go a.ipcEventLoop(ipcCtx)
	}

	// Sync with active service room or restore saved DPAPI session
	go a.restoreSessionIfActive()

	// Background GitHub Releases update checker (4s initial delay, then every 6h)
	go a.autoUpdateLoop(ipcCtx)

	a.addLog("INFO", "NexusLAN iniciado (cliente GUI sin elevación). Listo para crear o unirte a una red.")
}

func (a *App) ipcEventLoop(ctx context.Context) {
	firstCheck := true
	for {
		if ctx.Err() != nil {
			return
		}

		hCtx, hCancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := a.ipcClient.Health(hCtx)
		hCancel()

		if err != nil {
			if firstCheck && isProcessElevated() {
				// Dev-mode fallback when launched directly as Admin without NexusLANService installed
				a.ensureFallbackEngine()
				a.setServiceStatus(true, "")
				return
			}
			firstCheck = false
			a.setServiceStatus(false, "El servicio de red de NexusLAN no está activo. Ejecuta NexusLAN_Instalador.exe para repararlo.")

			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
				continue
			}
		}

		wasOffline := !a.serviceOnline.Load()
		firstCheck = false
		a.setServiceStatus(true, "")

		// Pull historical logs & sync UI state upon connecting/reconnecting to service
		a.syncLogsFromService(ctx)
		if wasOffline && a.ctx != nil {
			if st, sErr := a.getStatusFromService(ctx); sErr == nil && st.Active {
				a.currentRoomMu.Lock()
				a.currentRoomName = st.Telemetry.RoomName
				a.currentRoomMu.Unlock()
				runtime.EventsEmit(a.ctx, "state_change", st.Telemetry.State)
				runtime.EventsEmit(a.ctx, "telemetry_update", st.Telemetry)
				if peers, pErr := a.ipcClient.GetConnectedPeers(ctx); pErr == nil {
					runtime.EventsEmit(a.ctx, "peers_update", peers)
				}
			}
		}

		// Subscribe to real-time SSE stream until disconnection or context cancel
		_ = a.ipcClient.StreamEvents(ctx, a.handleServiceSSEEvent)

		if ctx.Err() != nil {
			return
		}
		a.setServiceStatus(false, "Reconectando con el servicio de red de NexusLAN...")
		select {
		case <-ctx.Done():
			return
		case <-time.After(1500 * time.Millisecond):
		}
	}
}

func (a *App) syncLogsFromService(ctx context.Context) {
	lCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	srvLogs, err := a.ipcClient.GetLogs(lCtx)
	if err != nil || len(srvLogs) == 0 {
		return
	}
	a.logsMu.Lock()
	a.logs = make([]LogEntry, len(srvLogs))
	for i, l := range srvLogs {
		a.logs[i] = LogEntry{
			Timestamp: l.Timestamp,
			Level:     l.Level,
			Message:   l.Message,
		}
	}
	a.logsMu.Unlock()
}

func (a *App) getStatusFromService(ctx context.Context) (ipc.StatusResponse, error) {
	sCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return a.ipcClient.GetStatus(sCtx)
}

func (a *App) handleServiceSSEEvent(eventName string, rawData json.RawMessage) {
	switch eventName {
	case "state_change":
		var state string
		if json.Unmarshal(rawData, &state) == nil {
			a.dispatchEngineEvent(eventName, state)
		}
	case "telemetry_update":
		var stats vpn.TelemetryData
		if json.Unmarshal(rawData, &stats) == nil {
			if stats.RoomName != "" {
				a.currentRoomMu.Lock()
				a.currentRoomName = stats.RoomName
				a.currentRoomMu.Unlock()
			}
			a.dispatchEngineEvent(eventName, stats)
		}
	case "peers_update":
		var peers []vpn.ConnectedPeer
		if json.Unmarshal(rawData, &peers) == nil {
			a.dispatchEngineEvent(eventName, peers)
		}
	case "lan_game_found":
		var ev vpn.LANGameEvent
		if json.Unmarshal(rawData, &ev) == nil {
			a.dispatchEngineEvent(eventName, ev)
		}
	case "lan_game_expired":
		var ev map[string]any
		if json.Unmarshal(rawData, &ev) == nil {
			a.dispatchEngineEvent(eventName, ev)
		}
	case "network_status":
		var ev vpn.NetworkStatusEvent
		if json.Unmarshal(rawData, &ev) == nil {
			a.dispatchEngineEvent(eventName, ev)
		}
	case "host_disconnected", "engine_error":
		var ev vpn.DisconnectEvent
		if json.Unmarshal(rawData, &ev) == nil {
			a.dispatchEngineEvent(eventName, ev)
		}
	case "log_entry":
		var entry LogEntry
		if json.Unmarshal(rawData, &entry) == nil {
			a.logsMu.Lock()
			a.logs = append(a.logs, entry)
			if len(a.logs) > 250 {
				a.logs = a.logs[len(a.logs)-250:]
			}
			a.logsMu.Unlock()
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "log_entry", entry)
			}
		}
	}
}

func (a *App) restoreSessionIfActive() {
	a.restoreOnce.Do(func() {
		// 1. Check if NexusLANService already has an active tunnel (user reopened GUI window)
		if !a.useFallbackEngine() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			st, err := a.ipcClient.GetStatus(ctx)
			cancel()

			if err == nil {
				a.setServiceStatus(true, "")
				if st.Active {
					a.currentRoomMu.Lock()
					a.currentRoomName = st.Telemetry.RoomName
					a.currentRoomMu.Unlock()

					saved, _ := LoadSession()
					restored := &SavedSession{
						Role:         st.Telemetry.Role,
						RoomName:     st.Telemetry.RoomName,
						Nickname:     "",
						FullExitNode: st.Telemetry.FullExitNode,
						Port:         51820,
						Active:       true,
					}
					if saved != nil {
						if saved.Nickname != "" {
							restored.Nickname = saved.Nickname
						}
						if saved.Password != "" {
							restored.Password = saved.Password
						}
						if saved.InviteCode != "" {
							restored.InviteCode = saved.InviteCode
						}
						if saved.Port > 0 {
							restored.Port = saved.Port
						}
					}
					a.restoreMu.Lock()
					a.restoredSession = restored
					a.restoreMu.Unlock()
					a.syncLogsFromService(context.Background())
					a.addLog("INFO", fmt.Sprintf("Túnel activo detectado en NexusLANService (%s: %s). UI sincronizada.", restored.Role, restored.RoomName))
					return
				}
			} else if !isProcessElevated() {
				// Service not running and user is unprivileged: do not try local elevated Wintun
				return
			}
		}

		// 2. Service is online & disconnected (or standalone elevated): restore DPAPI session.json
		sess, err := LoadSession()
		if err != nil || sess == nil || !sess.Active {
			return
		}

		a.restoreMu.Lock()
		a.restoredSession = sess
		a.restoreMu.Unlock()

		a.addLog("INFO", fmt.Sprintf("Sesión previa activa detectada (%s). Reconectando automáticamente a la sala...", sess.Role))

		switch sess.Role {
		case "HOST":
			a.CreateRoom(sess.RoomName, sess.Password, sess.Nickname, sess.Port)
		case "CLIENT":
			a.JoinRoom(sess.InviteCode, sess.Password, sess.Nickname, sess.FullExitNode)
		}
	})
}

// NotifyFrontendReady is invoked by the frontend once DOMContentLoaded and Wails event listeners are registered.
func (a *App) NotifyFrontendReady() *SavedSession {
	a.restoreSessionIfActive()

	if a.ctx != nil {
		st := a.GetServiceStatus()
		runtime.EventsEmit(a.ctx, "service_status", st)
	}

	a.restoreMu.Lock()
	sess := a.restoredSession
	a.restoreMu.Unlock()
	if sess == nil {
		return nil
	}
	status := a.GetStatus()
	if status.State == string(vpn.StateDisconnected) {
		return nil
	}
	copied := *sess
	return &copied
}

func (a *App) shutdown(ctx context.Context) {
	if a.ipcCancel != nil {
		a.ipcCancel()
	}
	if a.trayManager != nil {
		a.trayManager.Destroy()
	}
	// Only stop VPNEngine if running local standalone fallback; NexusLANService persists across GUI restarts.
	if a.useFallbackEngine() && a.engine != nil {
		a.engine.Stop()
	}
}

func (a *App) listenForOSShutdown() {
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)
	<-c
	if a.useFallbackEngine() && a.engine != nil {
		a.engine.Stop()
	}
	os.Exit(0)
}

func (a *App) addLog(level string, message string) {
	entry := LogEntry{
		Timestamp: time.Now().Format("15:04:05"),
		Level:     level,
		Message:   message,
	}

	a.logsMu.Lock()
	a.logs = append(a.logs, entry)
	if len(a.logs) > 250 {
		a.logs = a.logs[len(a.logs)-250:]
	}
	a.logsMu.Unlock()

	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "log_entry", entry)
	}
}

// CreateRoom starts the multi-peer host network room (Hamachi-style).
func (a *App) CreateRoom(roomName string, password string, nickname string, port int) string {
	if port <= 0 {
		port = 51820
	}
	if roomName == "" {
		roomName = "Sala-Nexus"
	}
	if nickname == "" {
		nickname = "Host"
	}
	if len(password) < vpn.MinPasswordLength {
		msg := fmt.Sprintf("La contraseña de la sala debe tener al menos %d caracteres.", vpn.MinPasswordLength)
		a.addLog("ERROR", msg)
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "engine_error", vpn.DisconnectEvent{
				Reason:  "ENGINE_ERROR",
				Title:   "Contraseña insegura",
				Message: msg,
			})
		}
		return "Error: " + msg
	}

	a.currentRoomMu.Lock()
	a.currentRoomName = roomName
	a.currentRoomMu.Unlock()

	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		resp, err := a.ipcClient.CreateRoom(ctx, ipc.CreateRoomRequest{
			RoomName: roomName,
			Password: password,
			Nickname: nickname,
			Port:     port,
		})
		cancel()

		if err != nil {
			msg := "No se pudo comunicar con NexusLANService. Ejecuta NexusLAN_Instalador.exe para iniciar el servicio."
			if errStr := strings.TrimSpace(err.Error()); errStr != "" && !strings.Contains(errStr, "pipe") && !strings.Contains(errStr, "file not found") {
				msg = errStr
			} else {
				a.setServiceStatus(false, msg)
			}
			a.addLog("ERROR", msg)
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "engine_error", vpn.DisconnectEvent{
					Reason:  "ENGINE_ERROR",
					Title:   "Servicio no disponible",
					Message: msg,
				})
			}
			return "Error: " + msg
		}

		_ = SaveSession(SavedSession{
			Role:         "HOST",
			RoomName:     roomName,
			Password:     password,
			Nickname:     nickname,
			Port:         port,
			FullExitNode: true,
			Active:       true,
		})
		return resp.Message
	}

	cfg := vpn.Config{
		Role:         vpn.RoleHost,
		RoomName:     roomName,
		Nickname:     nickname,
		ListenPort:   port,
		Password:     password,
		FullExitNode: true,
	}

	_ = SaveSession(SavedSession{
		Role:         "HOST",
		RoomName:     roomName,
		Password:     password,
		Nickname:     nickname,
		Port:         port,
		FullExitNode: true,
		Active:       true,
	})

	eng := a.ensureFallbackEngine()
	go func() {
		if err := eng.Start(cfg); err != nil {
			a.addLog("ERROR", fmt.Sprintf("Error creando sala: %v", err))
		}
	}()

	return "Creando sala..."
}

// JoinRoom connects a client to an existing room using a Room Name, Short Code, Invite Code, or IP.
func (a *App) JoinRoom(inviteCode string, password string, nickname string, fullExitNode bool) string {
	inviteCode = strings.TrimSpace(inviteCode)
	if inviteCode == "" {
		return "Error: Ingrese el nombre de la sala o código de invitación"
	}
	if nickname == "" {
		nickname = "Jugador"
	}

	info := vpn.ParseInviteCode(inviteCode)
	roomName := info.RoomName
	if roomName == "" {
		roomName = inviteCode
	}
	if password == "" && info.Password != "" {
		password = info.Password
	}
	if len(password) < vpn.MinPasswordLength {
		msg := fmt.Sprintf("La contraseña de la sala debe tener al menos %d caracteres.", vpn.MinPasswordLength)
		a.addLog("ERROR", msg)
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "engine_error", vpn.DisconnectEvent{
				Reason:  "ENGINE_ERROR",
				Title:   "Contraseña inválida",
				Message: msg,
			})
		}
		return "Error: " + msg
	}

	a.currentRoomMu.Lock()
	a.currentRoomName = roomName
	a.currentRoomMu.Unlock()

	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		resp, err := a.ipcClient.JoinRoom(ctx, ipc.JoinRoomRequest{
			InviteCode:   inviteCode,
			RoomName:     roomName,
			RemoteAddr:   info.Primary,
			Candidates:   info.Candidates,
			Password:     password,
			Nickname:     nickname,
			FullExitNode: fullExitNode,
		})
		cancel()

		if err != nil {
			msg := "No se pudo comunicar con NexusLANService. Ejecuta NexusLAN_Instalador.exe para iniciar el servicio."
			if errStr := strings.TrimSpace(err.Error()); errStr != "" && !strings.Contains(errStr, "pipe") && !strings.Contains(errStr, "file not found") {
				msg = errStr
			} else {
				a.setServiceStatus(false, msg)
			}
			a.addLog("ERROR", msg)
			if a.ctx != nil {
				runtime.EventsEmit(a.ctx, "engine_error", vpn.DisconnectEvent{
					Reason:  "ENGINE_ERROR",
					Title:   "Servicio no disponible",
					Message: msg,
				})
			}
			return "Error: " + msg
		}

		_ = SaveSession(SavedSession{
			Role:         "CLIENT",
			RoomName:     roomName,
			InviteCode:   inviteCode,
			Password:     password,
			Nickname:     nickname,
			FullExitNode: fullExitNode,
			Active:       true,
		})
		return resp.Message
	}

	cfg := vpn.Config{
		Role:         vpn.RoleClient,
		RoomName:     roomName,
		Nickname:     nickname,
		RemoteAddr:   info.Primary,
		Candidates:   info.Candidates,
		Password:     password,
		FullExitNode: fullExitNode,
	}

	_ = SaveSession(SavedSession{
		Role:         "CLIENT",
		RoomName:     roomName,
		InviteCode:   inviteCode,
		Password:     password,
		Nickname:     nickname,
		FullExitNode: fullExitNode,
		Active:       true,
	})

	eng := a.ensureFallbackEngine()
	go func() {
		if err := eng.Start(cfg); err != nil {
			a.addLog("ERROR", fmt.Sprintf("Error conectando a la sala: %v", err))
		}
	}()

	return "Conectando a sala..."
}

// GetRoomShortCode returns the friendly short room code (e.g. NX-PRUEBA).
func (a *App) GetRoomShortCode() string {
	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		inv, err := a.ipcClient.GetInviteCodes(ctx, 51820, false)
		cancel()
		if err == nil && inv.ShortCode != "" {
			return inv.ShortCode
		}
	}

	a.currentRoomMu.RLock()
	room := a.currentRoomName
	a.currentRoomMu.RUnlock()
	if room == "" && a.engine != nil {
		return a.engine.GetShortInviteCode()
	}
	if room == "" {
		room = "SALA"
	}
	clean := strings.ToUpper(strings.ReplaceAll(room, " ", "-"))
	return fmt.Sprintf("NX-%s", clean)
}

// StartHost legacy binding.
func (a *App) StartHost(port int, password string) string {
	return a.CreateRoom("Sala-Nexus", password, "Host", port)
}

// StartClient legacy binding.
func (a *App) StartClient(remoteAddr string, password string, fullExitNode bool) string {
	return a.JoinRoom(remoteAddr, password, "Jugador", fullExitNode)
}

// Disconnect shuts down the active VPN tunnel and clears persistent session.
func (a *App) Disconnect() {
	ClearSession()
	a.restoreMu.Lock()
	a.restoredSession = nil
	a.restoreMu.Unlock()

	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = a.ipcClient.Disconnect(ctx)
		cancel()
		return
	}

	if a.engine != nil {
		a.engine.Stop()
	}
}

// GetStatus returns the current engine telemetry.
func (a *App) GetStatus() vpn.TelemetryData {
	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		st, err := a.ipcClient.GetStatus(ctx)
		cancel()
		if err == nil {
			return st.Telemetry
		}
		return vpn.TelemetryData{State: string(vpn.StateDisconnected)}
	}

	if a.engine == nil {
		return vpn.TelemetryData{State: string(vpn.StateDisconnected)}
	}
	return a.engine.GetStats()
}

// GetConnectedPeers returns the list of active players in the room.
func (a *App) GetConnectedPeers() []vpn.ConnectedPeer {
	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		peers, err := a.ipcClient.GetConnectedPeers(ctx)
		cancel()
		if err == nil && peers != nil {
			return peers
		}
		return []vpn.ConnectedPeer{}
	}

	if a.engine == nil {
		return []vpn.ConnectedPeer{}
	}
	return a.engine.GetConnectedPeers()
}

// GetLogs returns all recent log entries.
func (a *App) GetLogs() []LogEntry {
	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		srvLogs, err := a.ipcClient.GetLogs(ctx)
		cancel()
		if err == nil && len(srvLogs) > 0 {
			a.logsMu.Lock()
			a.logs = make([]LogEntry, len(srvLogs))
			for i, l := range srvLogs {
				a.logs[i] = LogEntry{
					Timestamp: l.Timestamp,
					Level:     l.Level,
					Message:   l.Message,
				}
			}
			a.logsMu.Unlock()
		}
	}

	a.logsMu.RLock()
	defer a.logsMu.RUnlock()
	copied := make([]LogEntry, len(a.logs))
	copy(copied, a.logs)
	return copied
}

// RunTestSuite executes the automated safe QA tests and logs results live.
func (a *App) RunTestSuite() vpn.TestSuiteSummary {
	return vpn.RunTestSuite(func(level, msg string) {
		a.addLog(level, msg)
	})
}

// GetPublicIP fetches the public residential IP to verify the Exit Node status.
func (a *App) GetPublicIP() string {
	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		ip, err := a.ipcClient.GetPublicIP(ctx)
		cancel()
		if err == nil && ip != "" {
			return ip
		}
	}

	resp, err := a.httpClient.Get("https://api.ipify.org?format=json")
	if err != nil {
		fbResp, fbErr := a.httpClient.Get("https://icanhazip.com")
		if fbErr != nil {
			return "Desconocida"
		}
		defer fbResp.Body.Close()
		body, _ := io.ReadAll(fbResp.Body)
		return strings.TrimSpace(string(body))
	}
	defer resp.Body.Close()

	var result struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return "Desconocida"
	}
	return result.IP
}

// GetRoomInviteCode generates an intelligent multi-candidate invitation code for friends (without password).
func (a *App) GetRoomInviteCode(port int) string {
	return a.GetRoomInviteCodeWithOptions(port, false)
}

// GetRoomInviteCodeWithOptions generates a multi-candidate invitation code, optionally embedding the password if requested.
func (a *App) GetRoomInviteCodeWithOptions(port int, includePassword bool) string {
	if port <= 0 {
		port = 51820
	}
	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		inv, err := a.ipcClient.GetInviteCodes(ctx, port, includePassword)
		cancel()
		if err == nil && inv.InviteCode != "" {
			return inv.InviteCode
		}
	}

	if a.engine != nil {
		code := a.engine.GetInviteCode(includePassword)
		if code != "" {
			return code
		}
	}

	ip := a.GetPublicIP()
	if ip == "Desconocida" || ip == "" {
		ip = "127.0.0.1"
	}
	raw := fmt.Sprintf("%s:%d", ip, port)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(raw))
	return "NX-" + encoded
}

// MinimizeWindow minimizes the frameless window to the taskbar.
func (a *App) MinimizeWindow() {
	if a.ctx != nil {
		runtime.WindowMinimise(a.ctx)
	}
}

// MinimizeToTray hides the window to the Windows System Tray (notification area / iconos ocultos) for background execution.
func (a *App) MinimizeToTray() {
	if a.trayManager != nil {
		a.trayManager.HideToTray()
	} else if a.ctx != nil {
		runtime.WindowHide(a.ctx)
	}
	a.addLog("INFO", "NexusLAN ejecutándose en segundo plano (bandeja de iconos ocultos).")
}

// ShowFromTray restores the window from the tray to the foreground.
func (a *App) ShowFromTray() {
	if a.trayManager != nil {
		a.trayManager.ShowFromTray()
	} else if a.ctx != nil {
		runtime.WindowShow(a.ctx)
		runtime.WindowUnminimise(a.ctx)
	}
	a.addLog("INFO", "Ventana de NexusLAN restaurada.")
}

// ToggleMaximizeWindow toggles between maximized and normal window state.
func (a *App) ToggleMaximizeWindow() {
	if a.ctx != nil {
		runtime.WindowToggleMaximise(a.ctx)
	}
}

// CloseWindow closes the frameless desktop GUI without tearing down the background Windows Service tunnel.
func (a *App) CloseWindow() {
	if a.useFallbackEngine() && a.engine != nil {
		a.engine.Stop()
	}
	if a.ctx != nil {
		runtime.Quit(a.ctx)
	}
}

// LaunchGameURL opens deep links like minecraft:// or steam://connect/ using native Windows ShellExecute inside the user desktop session.
func (a *App) LaunchGameURL(uri string) bool {
	cleanURI := strings.TrimSpace(uri)
	if strings.HasPrefix(cleanURI, "minecraft://") || strings.HasPrefix(cleanURI, "steam://") {
		verbPtr, err := windows.UTF16PtrFromString("open")
		if err != nil {
			return false
		}
		filePtr, err := windows.UTF16PtrFromString(cleanURI)
		if err != nil {
			return false
		}
		err = windows.ShellExecute(0, verbPtr, filePtr, nil, nil, windows.SW_SHOWNORMAL)
		if err == nil {
			a.addLog("INFO", fmt.Sprintf("Conexión directa iniciada: %s", cleanURI))
			return true
		}
		a.addLog("WARN", fmt.Sprintf("Error al abrir protocolo de juego: %v", err))
	}
	return false
}

// GetLocalHardwareInfo returns the host/client local PC hardware specifications cleanly.
func (a *App) GetLocalHardwareInfo() vpn.HardwareInfo {
	if !a.useFallbackEngine() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		hw, err := a.ipcClient.GetLocalHardwareInfo(ctx)
		cancel()
		if err == nil && hw.CPU != "" {
			return hw
		}
	}
	return vpn.GetLocalHardwareInfo()
}

// GetAppVersion returns the compiled NexusLAN application version.
func (a *App) GetAppVersion() string {
	return updater.CurrentVersion
}

func (a *App) autoUpdateLoop(ctx context.Context) {
	timer := time.NewTimer(4 * time.Second)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		a.checkAndNotifyUpdate(ctx)
	}

	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.checkAndNotifyUpdate(ctx)
		}
	}
}

func (a *App) checkAndNotifyUpdate(parentCtx context.Context) {
	ctx, cancel := context.WithTimeout(parentCtx, 25*time.Second)
	defer cancel()

	info, err := updater.CheckForUpdates(ctx)
	if err != nil || info == nil || !info.Available {
		return
	}

	a.updateMu.Lock()
	a.latestUpdate = info
	alreadyNotified := a.notifiedVer == info.LatestVersion
	if !alreadyNotified {
		a.notifiedVer = info.LatestVersion
	}
	a.updateMu.Unlock()

	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "update_available", info)
	}
	if !alreadyNotified {
		a.addLog("INFO", fmt.Sprintf("Nueva versión disponible: v%s (actual v%s)", info.LatestVersion, info.CurrentVersion))
		if a.trayManager != nil {
			a.trayManager.ShowNotification(
				"NexusLAN — Actualización disponible",
				fmt.Sprintf("Versión v%s lista para instalar.", info.LatestVersion),
				"INFO",
			)
		}
	}
}

// CheckForUpdates manually checks GitHub Releases for a newer version of NexusLAN.
func (a *App) CheckForUpdates() (*updater.UpdateInfo, error) {
	parentCtx := a.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, 25*time.Second)
	defer cancel()

	info, err := updater.CheckForUpdates(ctx)
	if err != nil {
		return nil, err
	}
	if info != nil && info.Available {
		a.updateMu.Lock()
		a.latestUpdate = info
		a.updateMu.Unlock()
		if a.ctx != nil {
			runtime.EventsEmit(a.ctx, "update_available", info)
		}
	}
	return info, nil
}

// StartAutoUpdate downloads, SHA-256 verifies, disconnects any active VPN session,
// executes the Inno Setup silent installer via UAC, and exits the GUI so files unlock cleanly.
func (a *App) StartAutoUpdate() error {
	if !a.updateRunning.CompareAndSwap(false, true) {
		return errors.New("ya hay una actualización en progreso")
	}

	resetRunning := true
	defer func() {
		if resetRunning {
			a.updateRunning.Store(false)
		}
	}()

	a.updateMu.Lock()
	info := a.latestUpdate
	a.updateMu.Unlock()

	parentCtx := a.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}

	if info == nil || !info.Available {
		checkCtx, cancel := context.WithTimeout(parentCtx, 25*time.Second)
		fresh, err := updater.CheckForUpdates(checkCtx)
		cancel()
		if err != nil {
			a.emitUpdateProgress("error", 0, 0, 0, err.Error())
			return err
		}
		if fresh == nil || !fresh.Available {
			err := errors.New("no hay actualizaciones disponibles en este momento")
			a.emitUpdateProgress("error", 0, 0, 0, err.Error())
			return err
		}
		info = fresh
		a.updateMu.Lock()
		a.latestUpdate = info
		a.updateMu.Unlock()
	}

	dlCtx, cancel := context.WithTimeout(parentCtx, 15*time.Minute)
	defer cancel()

	installerPath, err := updater.DownloadAndVerify(dlCtx, info, func(stage string, dl, total int64, pct float64) {
		msg := ""
		if stage == "verifying" {
			msg = "Verificando integridad SHA-256..."
		}
		a.emitUpdateProgress(stage, dl, total, pct, msg)
	})
	if err != nil {
		a.emitUpdateProgress("error", 0, info.AssetSize, 0, err.Error())
		a.addLog("ERROR", fmt.Sprintf("Auto-actualización abortada: %v", err))
		return err
	}

	a.emitUpdateProgress("installing", info.AssetSize, info.AssetSize, 100, "Desconectando túnel y lanzando instalador...")
	a.addLog("INFO", fmt.Sprintf("Instalando actualización NexusLAN v%s...", info.LatestVersion))

	// Tear down active VPN/relay gracefully before replacing binaries
	a.Disconnect()

	if err := updater.LaunchSilentInstaller(installerPath); err != nil {
		a.emitUpdateProgress("error", info.AssetSize, info.AssetSize, 100, err.Error())
		a.addLog("ERROR", fmt.Sprintf("No se pudo iniciar el instalador: %v", err))
		return err
	}

	resetRunning = false
	go func() {
		time.Sleep(350 * time.Millisecond)
		if a.ctx != nil {
			runtime.Quit(a.ctx)
		}
	}()
	return nil
}

func (a *App) emitUpdateProgress(stage string, downloaded int64, total int64, percent float64, message string) {
	if a.ctx == nil {
		return
	}
	runtime.EventsEmit(a.ctx, "update_progress", UpdateProgressEvent{
		Stage:           stage,
		DownloadedBytes: downloaded,
		TotalBytes:      total,
		Percent:         percent,
		Message:         message,
	})
}

// OpenReleaseURL opens a validated GitHub release page URL in the user's default browser.
func (a *App) OpenReleaseURL(rawURL string) bool {
	cleanURL := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(cleanURL, "https://github.com/") {
		return false
	}
	verbPtr, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return false
	}
	filePtr, err := windows.UTF16PtrFromString(cleanURL)
	if err != nil {
		return false
	}
	return windows.ShellExecute(0, verbPtr, filePtr, nil, nil, windows.SW_SHOWNORMAL) == nil
}
