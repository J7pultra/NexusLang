package ipc

import (
	"encoding/json"
	"nexuslan/backend/vpn"
)

const (
	// PipePath is the Windows Named Pipe path used by NexusLAN GUI and NexusLANService.
	PipePath = `\\.\pipe\NexusLAN_IPC_v1`

	// PipeSDDL restricts Named Pipe access strictly to LocalSystem (SY), Built-in Administrators (BA),
	// and local Interactive Users (IU), blocking remote network access by design.
	PipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)"

	// ServiceVersion identifies the running NexusLANService IPC protocol version.
	ServiceVersion = "2.0.0"
)

// LogEntry mirrors an engine log entry transmitted over IPC and SSE.
type LogEntry struct {
	Timestamp string `json:"timestamp"`
	Level     string `json:"level"`
	Message   string `json:"message"`
}

// HealthResponse is returned by GET /v1/health.
type HealthResponse struct {
	Status    string `json:"status"`
	Version   string `json:"version"`
	PID       int    `json:"pid"`
	UptimeSec int64  `json:"uptimeSec"`
	Elevated  bool   `json:"elevated"`
}

// StatusResponse is returned by GET /v1/status so the GUI can re-sync immediately on open/reopen.
type StatusResponse struct {
	Active    bool              `json:"active"`
	ShortCode string            `json:"shortCode"`
	HostIP    string            `json:"hostIp"`
	Telemetry vpn.TelemetryData `json:"telemetry"`
}

// CreateRoomRequest is sent to POST /v1/room/create.
type CreateRoomRequest struct {
	RoomName string `json:"roomName"`
	Password string `json:"password"`
	Nickname string `json:"nickname"`
	Port     int    `json:"port"`
}

// JoinRoomRequest is sent to POST /v1/room/join.
type JoinRoomRequest struct {
	InviteCode   string   `json:"inviteCode"`
	RoomName     string   `json:"roomName,omitempty"`
	RemoteAddr   string   `json:"remoteAddr,omitempty"`
	Candidates   []string `json:"candidates,omitempty"`
	Password     string   `json:"password"`
	Nickname     string   `json:"nickname"`
	FullExitNode bool     `json:"fullExitNode"`
}

// RoomActionResponse is returned by POST /v1/room/create, POST /v1/room/join, and POST /v1/disconnect.
type RoomActionResponse struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
	Error   string `json:"error,omitempty"`
}

// InviteResponse is returned by GET /v1/invite.
type InviteResponse struct {
	ShortCode  string `json:"shortCode"`
	InviteCode string `json:"inviteCode"`
}

// PublicIPResponse is returned by GET /v1/public-ip.
type PublicIPResponse struct {
	IP string `json:"ip"`
}

// SSEEvent represents an event pushed over GET /v1/events.
type SSEEvent struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}
