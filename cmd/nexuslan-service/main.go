package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"nexuslan/backend/ipc"
	"nexuslan/backend/vpn"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const (
	serviceName = "NexusLANService"
	maxLogBytes = 5 * 1024 * 1024
)

type rotatingLogger struct {
	mu      sync.Mutex
	path    string
	file    *os.File
	written int64
}

func newRotatingLogger() *rotatingLogger {
	progData := os.Getenv("ProgramData")
	if progData == "" {
		progData = `C:\ProgramData`
	}
	dir := filepath.Join(progData, "NexusLAN")
	_ = os.MkdirAll(dir, 0755)
	logPath := filepath.Join(dir, "service.log")

	rl := &rotatingLogger{path: logPath}
	rl.openFile()
	return rl
}

func (l *rotatingLogger) openFile() {
	if info, err := os.Stat(l.path); err == nil && info.Size() >= maxLogBytes {
		backup := l.path + ".1"
		_ = os.Remove(backup)
		_ = os.Rename(l.path, backup)
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err == nil {
		l.file = f
		if info, sErr := f.Stat(); sErr == nil {
			l.written = info.Size()
		}
	}
}

func (l *rotatingLogger) WriteLine(level, msg string) {
	line := fmt.Sprintf("%s [%s] %s\n", time.Now().Format("2006-01-02 15:04:05"), level, msg)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return
	}
	if l.written+int64(len(line)) >= maxLogBytes {
		_ = l.file.Close()
		l.file = nil
		backup := l.path + ".1"
		_ = os.Remove(backup)
		_ = os.Rename(l.path, backup)
		f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
		if err == nil {
			l.file = f
			l.written = 0
		}
	}
	if l.file != nil {
		n, _ := l.file.WriteString(line)
		l.written += int64(n)
	}
}

func (l *rotatingLogger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Close()
		l.file = nil
	}
}

type nexusService struct {
	logger     *rotatingLogger
	httpClient *http.Client

	mu              sync.RWMutex
	engine          *vpn.VPNEngine
	ipcServer       *ipc.Server
	currentRoomName string
	logs            []ipc.LogEntry
	logsMu          sync.RWMutex
	fwReady         chan struct{}
}

func newNexusService(logger *rotatingLogger) *nexusService {
	s := &nexusService{
		logger: logger,
		httpClient: &http.Client{
			Timeout: 4 * time.Second,
		},
		logs:    make([]ipc.LogEntry, 0, 250),
		fwReady: make(chan struct{}),
	}

	s.engine = vpn.NewVPNEngine(
		func(level, message string) {
			s.addLog(level, message)
		},
		func(eventName string, data any) {
			s.mu.RLock()
			srv := s.ipcServer
			s.mu.RUnlock()
			if srv != nil {
				srv.EmitEvent(eventName, data)
			}
		},
	)

	return s
}

func (s *nexusService) addLog(level, message string) {
	entry := ipc.LogEntry{
		Timestamp: time.Now().Format("15:04:05"),
		Level:     level,
		Message:   message,
	}

	s.logsMu.Lock()
	s.logs = append(s.logs, entry)
	if len(s.logs) > 250 {
		s.logs = s.logs[len(s.logs)-250:]
	}
	s.logsMu.Unlock()

	if s.logger != nil {
		s.logger.WriteLine(level, message)
	}

	s.mu.RLock()
	srv := s.ipcServer
	s.mu.RUnlock()
	if srv != nil {
		srv.EmitEvent("log_entry", entry)
	}
}

func (s *nexusService) waitFirewallReady() {
	select {
	case <-s.fwReady:
	case <-time.After(10 * time.Second):
	}
}

func (s *nexusService) GetStatus() ipc.StatusResponse {
	stats := s.engine.GetStats()
	room := stats.RoomName
	s.mu.RLock()
	if room == "" {
		room = s.currentRoomName
	}
	s.mu.RUnlock()

	shortCode := ""
	if room != "" {
		clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(room), " ", "-"))
		shortCode = "NX-" + clean
	}

	hostIP := ""
	active := stats.State != string(vpn.StateDisconnected)
	if active {
		hostIP = "10.8.0.1"
	}

	return ipc.StatusResponse{
		Active:    active,
		ShortCode: shortCode,
		HostIP:    hostIP,
		Telemetry: stats,
	}
}

func (s *nexusService) CreateRoom(req ipc.CreateRoomRequest) ipc.RoomActionResponse {
	s.waitFirewallReady()

	s.mu.Lock()
	s.currentRoomName = req.RoomName
	s.mu.Unlock()

	cfg := vpn.Config{
		Role:         vpn.RoleHost,
		RoomName:     req.RoomName,
		Nickname:     req.Nickname,
		ListenPort:   req.Port,
		Password:     req.Password,
		FullExitNode: true,
	}

	go func() {
		if err := s.engine.Start(cfg); err != nil {
			s.addLog("ERROR", fmt.Sprintf("Error creando sala: %v", err))
		}
	}()

	return ipc.RoomActionResponse{OK: true, Message: "Creando sala..."}
}

func (s *nexusService) JoinRoom(req ipc.JoinRoomRequest) ipc.RoomActionResponse {
	s.waitFirewallReady()

	roomName := req.RoomName
	if roomName == "" {
		roomName = req.InviteCode
	}

	s.mu.Lock()
	s.currentRoomName = roomName
	s.mu.Unlock()

	cfg := vpn.Config{
		Role:         vpn.RoleClient,
		RoomName:     roomName,
		Nickname:     req.Nickname,
		RemoteAddr:   req.RemoteAddr,
		Candidates:   req.Candidates,
		Password:     req.Password,
		FullExitNode: req.FullExitNode,
	}

	go func() {
		if err := s.engine.Start(cfg); err != nil {
			s.addLog("ERROR", fmt.Sprintf("Error conectando a la sala: %v", err))
		}
	}()

	return ipc.RoomActionResponse{OK: true, Message: "Conectando a sala..."}
}

func (s *nexusService) Disconnect() ipc.RoomActionResponse {
	if s.engine != nil {
		s.engine.Stop()
	}
	s.mu.Lock()
	s.currentRoomName = ""
	s.mu.Unlock()
	return ipc.RoomActionResponse{OK: true, Message: "Desconectado"}
}

func (s *nexusService) GetConnectedPeers() []vpn.ConnectedPeer {
	if s.engine == nil {
		return []vpn.ConnectedPeer{}
	}
	return s.engine.GetConnectedPeers()
}

func (s *nexusService) GetLogs() []ipc.LogEntry {
	s.logsMu.RLock()
	defer s.logsMu.RUnlock()
	out := make([]ipc.LogEntry, len(s.logs))
	copy(out, s.logs)
	return out
}

func (s *nexusService) GetLocalHardwareInfo() vpn.HardwareInfo {
	return vpn.GetLocalHardwareInfo()
}

func (s *nexusService) GetPublicIP() string {
	resp, err := s.httpClient.Get("https://api.ipify.org")
	if err == nil {
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		ip := strings.TrimSpace(string(body))
		if ip != "" {
			return ip
		}
	}
	fb, err2 := s.httpClient.Get("https://icanhazip.com")
	if err2 == nil {
		defer fb.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(fb.Body, 128))
		ip := strings.TrimSpace(string(body))
		if ip != "" {
			return ip
		}
	}
	return "Desconocida"
}

func (s *nexusService) GetInviteCodes(port int, includePassword bool) ipc.InviteResponse {
	if port <= 0 {
		port = 51820
	}

	s.mu.RLock()
	room := s.currentRoomName
	s.mu.RUnlock()

	shortCode := ""
	if s.engine != nil {
		shortCode = s.engine.GetShortInviteCode()
	}
	if (shortCode == "" || shortCode == "NX-SALA") && room != "" {
		clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(room), " ", "-"))
		shortCode = "NX-" + clean
	}

	inviteCode := ""
	if s.engine != nil {
		inviteCode = s.engine.GetInviteCode(includePassword)
	}
	if inviteCode == "" {
		ip := s.GetPublicIP()
		if ip == "Desconocida" || ip == "" {
			ip = "127.0.0.1"
		}
		raw := fmt.Sprintf("%s:%d", ip, port)
		inviteCode = "NX-" + base64.RawURLEncoding.EncodeToString([]byte(raw))
	}

	return ipc.InviteResponse{
		ShortCode:  shortCode,
		InviteCode: inviteCode,
	}
}

func (s *nexusService) initRuntime() error {
	if err := vpn.EnsureWintunDLL(); err != nil {
		s.addLog("WARN", fmt.Sprintf("Aviso preparando wintun.dll: %v", err))
	}

	exePath, _ := os.Executable()
	var guiPath string
	if exePath != "" {
		guiPath = filepath.Join(filepath.Dir(exePath), "NexusLAN.exe")
	}

	// Clean duplicated/legacy firewall rules asynchronously so SCM startup stays instant (<30s limit),
	// while blocking CreateRoom/JoinRoom via fwReady until cleanup completes.
	go func() {
		defer close(s.fwReady)
		if err := vpn.EnsureCleanFirewallState(exePath, guiPath); err != nil {
			s.addLog("WARN", fmt.Sprintf("Auto-limpieza de Firewall: %v", err))
		} else {
			s.addLog("OK", "Reglas base de Firewall NexusLAN verificadas y limpias.")
		}
	}()

	srv := ipc.NewServer(s, isProcessElevated())
	if err := srv.Start(); err != nil {
		return err
	}
	s.mu.Lock()
	s.ipcServer = srv
	s.mu.Unlock()

	s.addLog("INFO", fmt.Sprintf("NexusLANService iniciado (%s) esperando comandos de GUI.", ipc.PipePath))
	return nil
}

func (s *nexusService) shutdownRuntime() {
	s.addLog("INFO", "Deteniendo NexusLANService...")

	done := make(chan struct{})
	go func() {
		if s.engine != nil {
			s.engine.Stop()
		}
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		s.addLog("WARN", "Timeout esperando detención de VPNEngine (5s); cerrando IPC.")
	}

	s.mu.RLock()
	srv := s.ipcServer
	s.mu.RUnlock()
	if srv != nil {
		_ = srv.Close()
	}
	if s.logger != nil {
		s.logger.Close()
	}
}

// Execute implements golang.org/x/sys/windows/svc.Handler for the Windows Service Control Manager.
func (s *nexusService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (ssec bool, errno uint32) {
	const cmdsAccepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending, WaitHint: 10000}

	if err := s.initRuntime(); err != nil {
		s.addLog("ERROR", fmt.Sprintf("Fallo iniciando IPC del servicio: %v", err))
		return false, 1
	}

	changes <- svc.Status{State: svc.Running, Accepts: cmdsAccepted}

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending, WaitHint: 6000}
			s.shutdownRuntime()
			return false, 0
		}
	}
	return false, 0
}

func isProcessElevated() bool {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return false
	}
	defer token.Close()
	return token.IsElevated()
}

func main() {
	logger := newRotatingLogger()
	service := newNexusService(logger)

	forceConsole := false
	for _, arg := range os.Args[1:] {
		if arg == "--console" || arg == "-console" {
			forceConsole = true
			break
		}
	}

	isWinService, err := svc.IsWindowsService()
	if err != nil {
		isWinService = false
	}

	if forceConsole || !isWinService {
		fmt.Printf("[NexusLANService] Ejecutando en modo consola (%s)...\n", ipc.PipePath)
		if err := service.initRuntime(); err != nil {
			fmt.Fprintf(os.Stderr, "[NexusLANService] Error fatal: %v\n", err)
			os.Exit(1)
		}
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		<-sigCh
		service.shutdownRuntime()
		return
	}

	if err := svc.Run(serviceName, service); err != nil {
		logger.WriteLine("ERROR", fmt.Sprintf("svc.Run terminó con error: %v", err))
		logger.Close()
		os.Exit(1)
	}
}
