package ipc

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"nexuslan/backend/vpn"
)

type stubBackend struct {
	mu         sync.Mutex
	active     bool
	roomName   string
	peers      []vpn.ConnectedPeer
	logs       []LogEntry
	createReqs []CreateRoomRequest
}

func (b *stubBackend) GetStatus() StatusResponse {
	b.mu.Lock()
	defer b.mu.Unlock()
	state := string(vpn.StateDisconnected)
	hostIP := ""
	if b.active {
		state = string(vpn.StateConnected)
		hostIP = "10.8.0.1"
	}
	return StatusResponse{
		Active:    b.active,
		ShortCode: "NX-" + strings.ToUpper(b.roomName),
		HostIP:    hostIP,
		Telemetry: vpn.TelemetryData{
			State:     state,
			Role:      string(vpn.RoleHost),
			RoomName:  b.roomName,
			LocalIP:   hostIP,
			PeerCount: len(b.peers),
		},
	}
}

func (b *stubBackend) CreateRoom(req CreateRoomRequest) RoomActionResponse {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.createReqs = append(b.createReqs, req)
	b.active = true
	b.roomName = req.RoomName
	return RoomActionResponse{OK: true, Message: "Creando sala..."}
}

func (b *stubBackend) JoinRoom(req JoinRoomRequest) RoomActionResponse {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.active = true
	b.roomName = req.RoomName
	return RoomActionResponse{OK: true, Message: "Conectando a sala..."}
}

func (b *stubBackend) Disconnect() RoomActionResponse {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.active = false
	b.roomName = ""
	return RoomActionResponse{OK: true, Message: "Desconectado"}
}

func (b *stubBackend) GetConnectedPeers() []vpn.ConnectedPeer {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]vpn.ConnectedPeer, len(b.peers))
	copy(out, b.peers)
	return out
}

func (b *stubBackend) GetLogs() []LogEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]LogEntry, len(b.logs))
	copy(out, b.logs)
	return out
}

func (b *stubBackend) GetLocalHardwareInfo() vpn.HardwareInfo {
	return vpn.HardwareInfo{CPU: "Test CPU", CPUCores: "8 Cores", RAM: "16.0 GB"}
}

func (b *stubBackend) GetPublicIP() string {
	return "203.0.113.10"
}

func (b *stubBackend) GetInviteCodes(port int, includePassword bool) InviteResponse {
	b.mu.Lock()
	defer b.mu.Unlock()
	return InviteResponse{
		ShortCode:  "NX-" + strings.ToUpper(b.roomName),
		InviteCode: "NX-TESTCODE",
	}
}

func randomTestPipePath() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return `\\.\pipe\NexusLAN_Test_` + hex.EncodeToString(b[:])
}

func TestNamedPipeRoundTripAndSSE(t *testing.T) {
	pipePath := randomTestPipePath()
	backend := &stubBackend{
		peers: []vpn.ConnectedPeer{
			{
				Nickname: "Host",
				VPNIP:    "10.8.0.1",
				IsHost:   true,
				Status:   "online",
				Hardware: vpn.HardwareInfo{CPU: "Ryzen 7", Country: "Peru"},
			},
			{
				Nickname: "Amigo",
				VPNIP:    "10.8.0.2",
				IsHost:   false,
				PingMs:   24,
				Status:   "online",
				Hardware: vpn.HardwareInfo{CPU: "Core i7", Country: "Chile"},
			},
		},
		logs: []LogEntry{{Timestamp: "12:00:00", Level: "INFO", Message: "Ready"}},
	}

	srv := NewServerWithPipe(pipePath, PipeSDDL, backend, true)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start failed: %v", err)
	}
	defer srv.Close()

	client := NewClientWithPipe(pipePath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. /v1/health
	health, err := client.Health(ctx)
	if err != nil || health.Status != "ok" || !health.Elevated || health.PID <= 0 {
		t.Fatalf("unexpected health response: %+v err=%v", health, err)
	}

	// 2. /v1/room/create rejects weak password (< 8 chars)
	_, err = client.CreateRoom(ctx, CreateRoomRequest{
		RoomName: "SalaTest",
		Password: "short",
		Nickname: "Tester",
		Port:     51820,
	})
	if err == nil {
		t.Fatal("expected CreateRoom with < 8 char password to fail")
	}

	// 3. /v1/room/create succeeds with valid password
	resp, err := client.CreateRoom(ctx, CreateRoomRequest{
		RoomName: "SalaTest",
		Password: "ValidPassword123",
		Nickname: "Tester",
		Port:     51820,
	})
	if err != nil || !resp.OK {
		t.Fatalf("expected CreateRoom to succeed: resp=%+v err=%v", resp, err)
	}

	// 4. /v1/status reflects active room
	status, err := client.GetStatus(ctx)
	if err != nil || !status.Active || status.Telemetry.RoomName != "SalaTest" || status.ShortCode != "NX-SALATEST" {
		t.Fatalf("unexpected status response: %+v err=%v", status, err)
	}

	// 5. /v1/peers returns peers + hardware
	peers, err := client.GetConnectedPeers(ctx)
	if err != nil || len(peers) != 2 || peers[1].Hardware.Country != "Chile" {
		t.Fatalf("unexpected peers response: %+v err=%v", peers, err)
	}

	// 6. Live SSE subscription + disconnect/reconnect resilience
	sseCtx1, sseCancel1 := context.WithCancel(ctx)
	received1 := make(chan SSEEvent, 8)
	done1 := make(chan error, 1)
	go func() {
		done1 <- client.StreamEvents(sseCtx1, func(eventName string, rawData json.RawMessage) {
			received1 <- SSEEvent{Event: eventName, Data: rawData}
		})
	}()

	// Wait briefly for SSE client registration before emitting
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.sseMu.Lock()
		n := len(srv.sseClients)
		srv.sseMu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	srv.EmitEvent("state_change", "CONNECTED")
	srv.EmitEvent("peers_update", peers)

	gotState := false
	gotPeers := false
	for i := 0; i < 2; i++ {
		select {
		case ev := <-received1:
			if ev.Event == "state_change" {
				gotState = true
			} else if ev.Event == "peers_update" {
				gotPeers = true
			}
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for SSE events on first stream")
		}
	}
	if !gotState || !gotPeers {
		t.Fatalf("expected both state_change and peers_update events, got state=%v peers=%v", gotState, gotPeers)
	}

	// Cancel first SSE client cleanly and verify server removes its subscription before reconnecting
	sseCancel1()
	<-done1

	cleanupDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(cleanupDeadline) {
		srv.sseMu.Lock()
		n := len(srv.sseClients)
		srv.sseMu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	srv.sseMu.Lock()
	remaining := len(srv.sseClients)
	srv.sseMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected 0 active SSE clients after disconnect, got %d", remaining)
	}

	sseCtx2, sseCancel2 := context.WithCancel(ctx)
	defer sseCancel2()
	received2 := make(chan SSEEvent, 4)
	go func() {
		_ = client.StreamEvents(sseCtx2, func(eventName string, rawData json.RawMessage) {
			received2 <- SSEEvent{Event: eventName, Data: rawData}
		})
	}()

	deadline2 := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline2) {
		srv.sseMu.Lock()
		n := len(srv.sseClients)
		srv.sseMu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	srv.EmitEvent("log_entry", LogEntry{Timestamp: "12:01:00", Level: "OK", Message: "Reconnected SSE"})
	select {
	case ev := <-received2:
		if ev.Event != "log_entry" {
			t.Fatalf("expected log_entry after reconnect, got %s", ev.Event)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE event after reconnect")
	}
}
