package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nexuslan/backend/vpn"

	"github.com/Microsoft/go-winio"
)

// Backend defines the strict surface of VPN/LAN operations exposed by the privileged service.
// It intentionally excludes arbitrary command execution, URL/process launching, or file I/O.
type Backend interface {
	GetStatus() StatusResponse
	CreateRoom(req CreateRoomRequest) RoomActionResponse
	JoinRoom(req JoinRoomRequest) RoomActionResponse
	Disconnect() RoomActionResponse
	GetConnectedPeers() []vpn.ConnectedPeer
	GetLogs() []LogEntry
	GetLocalHardwareInfo() vpn.HardwareInfo
	GetPublicIP() string
	GetInviteCodes(port int, includePassword bool) InviteResponse
}

type sseFrame struct {
	event string
	data  []byte
}

// Server exposes the NexusLAN Service HTTP + SSE API over a Windows Named Pipe.
type Server struct {
	pipePath  string
	sddl      string
	backend   Backend
	startedAt time.Time
	elevated  bool

	mu       sync.Mutex
	listener net.Listener
	httpSrv  *http.Server
	stopCh   chan struct{}
	stopped  bool

	sseMu      sync.Mutex
	sseClients map[uint64]chan sseFrame
	nextSSEID  atomic.Uint64
}

// NewServer creates a new Named Pipe IPC server using the locked-down PipePath and PipeSDDL by default.
func NewServer(backend Backend, elevated bool) *Server {
	return NewServerWithPipe(PipePath, PipeSDDL, backend, elevated)
}

// NewServerWithPipe creates an IPC server on a custom pipe path and SDDL (useful for isolated tests).
func NewServerWithPipe(pipePath, sddl string, backend Backend, elevated bool) *Server {
	if pipePath == "" {
		pipePath = PipePath
	}
	if sddl == "" {
		sddl = PipeSDDL
	}
	return &Server{
		pipePath:   pipePath,
		sddl:       sddl,
		backend:    backend,
		startedAt:  time.Now(),
		elevated:   elevated,
		stopCh:     make(chan struct{}),
		sseClients: make(map[uint64]chan sseFrame),
	}
}

// Start binds the Windows Named Pipe and begins serving HTTP and SSE requests asynchronously.
func (s *Server) Start() error {
	cfg := &winio.PipeConfig{
		SecurityDescriptor: s.sddl,
		InputBufferSize:    64 * 1024,
		OutputBufferSize:   64 * 1024,
	}
	ln, err := winio.ListenPipe(s.pipePath, cfg)
	if err != nil {
		return fmt.Errorf("listen named pipe %s: %w", s.pipePath, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", s.handleHealth)
	mux.HandleFunc("/v1/status", s.handleStatus)
	mux.HandleFunc("/v1/room/create", s.handleCreateRoom)
	mux.HandleFunc("/v1/room/join", s.handleJoinRoom)
	mux.HandleFunc("/v1/disconnect", s.handleDisconnect)
	mux.HandleFunc("/v1/peers", s.handlePeers)
	mux.HandleFunc("/v1/logs", s.handleLogs)
	mux.HandleFunc("/v1/hardware", s.handleHardware)
	mux.HandleFunc("/v1/public-ip", s.handlePublicIP)
	mux.HandleFunc("/v1/invite", s.handleInvite)
	mux.HandleFunc("/v1/events", s.handleEvents)

	httpSrv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	s.mu.Lock()
	s.listener = ln
	s.httpSrv = httpSrv
	s.mu.Unlock()

	go func() {
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, winio.ErrPipeListenerClosed) {
			_ = err
		}
	}()
	return nil
}

// Close gracefully stops the Named Pipe listener, HTTP server, and all active SSE streams.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return nil
	}
	s.stopped = true
	close(s.stopCh)
	srv := s.httpSrv
	ln := s.listener
	s.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if srv != nil {
		_ = srv.Shutdown(ctx)
	}
	if ln != nil {
		_ = ln.Close()
	}
	return nil
}

// EmitEvent pushes a JSON event to all connected SSE clients without ever blocking the caller.
func (s *Server) EmitEvent(eventName string, payload any) {
	if eventName == "" {
		return
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	frame := sseFrame{
		event: eventName,
		data:  raw,
	}

	s.sseMu.Lock()
	defer s.sseMu.Unlock()
	for _, ch := range s.sseClients {
		select {
		case ch <- frame:
		default:
			// Slow or stalled client drops frame rather than blocking the VPN engine.
		}
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, HealthResponse{
		Status:    "ok",
		Version:   ServiceVersion,
		PID:       os.Getpid(),
		UptimeSec: int64(time.Since(s.startedAt).Seconds()),
		Elevated:  s.elevated,
	})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.backend.GetStatus())
}

func (s *Server) handleCreateRoom(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	defer r.Body.Close()

	var req CreateRoomRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, RoomActionResponse{OK: false, Error: "JSON inválido"})
		return
	}

	req.RoomName = strings.TrimSpace(req.RoomName)
	req.Nickname = strings.TrimSpace(req.Nickname)
	req.Password = strings.TrimSpace(req.Password)
	if req.Port <= 0 || req.Port > 65535 {
		req.Port = 51820
	}
	if req.RoomName == "" {
		req.RoomName = "Sala-Nexus"
	}
	if req.Nickname == "" {
		req.Nickname = "Host"
	}
	if len(req.Password) < vpn.MinPasswordLength {
		msg := fmt.Sprintf("La contraseña de la sala debe tener al menos %d caracteres.", vpn.MinPasswordLength)
		s.EmitEvent("engine_error", vpn.DisconnectEvent{
			Reason:  "ENGINE_ERROR",
			Title:   "Contraseña insegura",
			Message: msg,
		})
		writeJSON(w, http.StatusBadRequest, RoomActionResponse{OK: false, Message: "Error: " + msg, Error: msg})
		return
	}

	resp := s.backend.CreateRoom(req)
	status := http.StatusOK
	if !resp.OK {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, resp)
}

func (s *Server) handleJoinRoom(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	defer r.Body.Close()

	var req JoinRoomRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, RoomActionResponse{OK: false, Error: "JSON inválido"})
		return
	}

	req.InviteCode = strings.TrimSpace(req.InviteCode)
	req.RoomName = strings.TrimSpace(req.RoomName)
	req.Nickname = strings.TrimSpace(req.Nickname)
	req.Password = strings.TrimSpace(req.Password)
	if req.InviteCode == "" && req.RoomName == "" && req.RemoteAddr == "" {
		msg := "Ingrese el nombre de la sala o código de invitación"
		writeJSON(w, http.StatusBadRequest, RoomActionResponse{OK: false, Message: "Error: " + msg, Error: msg})
		return
	}
	if req.Nickname == "" {
		req.Nickname = "Jugador"
	}

	// Re-parse invite code server-side to avoid trusting unvalidated fields
	if req.InviteCode != "" {
		info := vpn.ParseInviteCode(req.InviteCode)
		if req.RoomName == "" {
			if info.RoomName != "" {
				req.RoomName = info.RoomName
			} else {
				req.RoomName = req.InviteCode
			}
		}
		if req.Password == "" && info.Password != "" {
			req.Password = info.Password
		}
		if req.RemoteAddr == "" && info.Primary != "" {
			req.RemoteAddr = info.Primary
		}
		if len(req.Candidates) == 0 && len(info.Candidates) > 0 {
			req.Candidates = info.Candidates
		}
	}

	if len(req.Password) < vpn.MinPasswordLength {
		msg := fmt.Sprintf("La contraseña de la sala debe tener al menos %d caracteres.", vpn.MinPasswordLength)
		s.EmitEvent("engine_error", vpn.DisconnectEvent{
			Reason:  "ENGINE_ERROR",
			Title:   "Contraseña inválida",
			Message: msg,
		})
		writeJSON(w, http.StatusBadRequest, RoomActionResponse{OK: false, Message: "Error: " + msg, Error: msg})
		return
	}

	resp := s.backend.JoinRoom(req)
	status := http.StatusOK
	if !resp.OK {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, resp)
}

func (s *Server) handleDisconnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.backend.Disconnect())
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peers := s.backend.GetConnectedPeers()
	if peers == nil {
		peers = []vpn.ConnectedPeer{}
	}
	writeJSON(w, http.StatusOK, peers)
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	logs := s.backend.GetLogs()
	if logs == nil {
		logs = []LogEntry{}
	}
	writeJSON(w, http.StatusOK, logs)
}

func (s *Server) handleHardware(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, s.backend.GetLocalHardwareInfo())
}

func (s *Server) handlePublicIP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, PublicIPResponse{IP: s.backend.GetPublicIP()})
}

func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	port := 51820
	if pStr := q.Get("port"); pStr != "" {
		if parsed, err := strconv.Atoi(pStr); err == nil && parsed > 0 && parsed <= 65535 {
			port = parsed
		}
	}
	includePass := q.Get("includePassword") == "true" || q.Get("includePassword") == "1"
	writeJSON(w, http.StatusOK, s.backend.GetInviteCodes(port, includePass))
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	clientID := s.nextSSEID.Add(1)
	ch := make(chan sseFrame, 64)

	s.sseMu.Lock()
	s.sseClients[clientID] = ch
	s.sseMu.Unlock()

	defer func() {
		s.sseMu.Lock()
		delete(s.sseClients, clientID)
		s.sseMu.Unlock()
	}()

	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.stopCh:
			return
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case frame := <-ch:
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", frame.event, frame.data); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func writeJSON(w http.ResponseWriter, statusCode int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(v)
}
