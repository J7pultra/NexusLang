package ipc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"nexuslan/backend/vpn"

	"github.com/Microsoft/go-winio"
)

const pipeBaseURL = "http://nexuslan.local"

// Client connects to NexusLANService over a Windows Named Pipe.
type Client struct {
	pipePath   string
	httpClient *http.Client
	sseClient  *http.Client
}

// NewClient returns an IPC client configured for the default NexusLAN service pipe.
func NewClient() *Client {
	return NewClientWithPipe(PipePath)
}

// NewClientWithPipe returns an IPC client configured for a specific Named Pipe path.
func NewClientWithPipe(pipePath string) *Client {
	if pipePath == "" {
		pipePath = PipePath
	}

	dialPipe := func(ctx context.Context, _, _ string) (net.Conn, error) {
		dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return winio.DialPipeContext(dialCtx, pipePath)
	}

	rpcTransport := &http.Transport{
		DialContext:         dialPipe,
		DisableKeepAlives:   false,
		MaxIdleConns:        8,
		IdleConnTimeout:     30 * time.Second,
		TLSHandshakeTimeout: 2 * time.Second,
	}

	sseTransport := &http.Transport{
		DialContext:       dialPipe,
		DisableKeepAlives: false,
	}

	return &Client{
		pipePath: pipePath,
		httpClient: &http.Client{
			Transport: rpcTransport,
			Timeout:   5 * time.Second,
		},
		sseClient: &http.Client{
			Transport: sseTransport,
			// No whole-request Timeout so SSE stream stays open cleanly.
		},
	}
}

// Health checks service availability via GET /v1/health.
func (c *Client) Health(ctx context.Context) (HealthResponse, error) {
	var resp HealthResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/health", nil, &resp)
	return resp, err
}

// GetStatus queries GET /v1/status.
func (c *Client) GetStatus(ctx context.Context) (StatusResponse, error) {
	var resp StatusResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/status", nil, &resp)
	return resp, err
}

// CreateRoom invokes POST /v1/room/create.
func (c *Client) CreateRoom(ctx context.Context, req CreateRoomRequest) (RoomActionResponse, error) {
	var resp RoomActionResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/room/create", req, &resp)
	return resp, err
}

// JoinRoom invokes POST /v1/room/join.
func (c *Client) JoinRoom(ctx context.Context, req JoinRoomRequest) (RoomActionResponse, error) {
	var resp RoomActionResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/room/join", req, &resp)
	return resp, err
}

// Disconnect invokes POST /v1/disconnect.
func (c *Client) Disconnect(ctx context.Context) (RoomActionResponse, error) {
	var resp RoomActionResponse
	err := c.doJSON(ctx, http.MethodPost, "/v1/disconnect", nil, &resp)
	return resp, err
}

// GetConnectedPeers queries GET /v1/peers.
func (c *Client) GetConnectedPeers(ctx context.Context) ([]vpn.ConnectedPeer, error) {
	var peers []vpn.ConnectedPeer
	err := c.doJSON(ctx, http.MethodGet, "/v1/peers", nil, &peers)
	return peers, err
}

// GetLogs queries GET /v1/logs.
func (c *Client) GetLogs(ctx context.Context) ([]LogEntry, error) {
	var logs []LogEntry
	err := c.doJSON(ctx, http.MethodGet, "/v1/logs", nil, &logs)
	return logs, err
}

// GetLocalHardwareInfo queries GET /v1/hardware.
func (c *Client) GetLocalHardwareInfo(ctx context.Context) (vpn.HardwareInfo, error) {
	var hw vpn.HardwareInfo
	err := c.doJSON(ctx, http.MethodGet, "/v1/hardware", nil, &hw)
	return hw, err
}

// GetPublicIP queries GET /v1/public-ip.
func (c *Client) GetPublicIP(ctx context.Context) (string, error) {
	var resp PublicIPResponse
	err := c.doJSON(ctx, http.MethodGet, "/v1/public-ip", nil, &resp)
	return resp.IP, err
}

// GetInviteCodes queries GET /v1/invite.
func (c *Client) GetInviteCodes(ctx context.Context, port int, includePassword bool) (InviteResponse, error) {
	if port <= 0 {
		port = 51820
	}
	path := fmt.Sprintf("/v1/invite?port=%d&includePassword=%t", port, includePassword)
	var resp InviteResponse
	err := c.doJSON(ctx, http.MethodGet, path, nil, &resp)
	return resp, err
}

// StreamEvents subscribes to GET /v1/events and invokes onEvent for each pushed SSE message
// until the context is canceled or the stream ends.
func (c *Client) StreamEvents(ctx context.Context, onEvent func(eventName string, rawData json.RawMessage)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pipeBaseURL+"/v1/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")

	resp, err := c.sseClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("sse unexpected status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)

	var currentEvent string
	var dataLines []string

	dispatch := func() {
		if currentEvent == "" && len(dataLines) == 0 {
			return
		}
		ev := currentEvent
		if ev == "" {
			ev = "message"
		}
		payload := strings.Join(dataLines, "\n")
		currentEvent = ""
		dataLines = nil
		if onEvent != nil && payload != "" {
			onEvent(ev, json.RawMessage(payload))
		}
	}

	for scanner.Scan() {
		line := strings.TrimRight(scanner.Text(), "\r")
		if line == "" {
			dispatch()
			continue
		}
		if strings.HasPrefix(line, ":") {
			// SSE comment / keepalive
			continue
		}
		if strings.HasPrefix(line, "event:") {
			currentEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	if err := scanner.Err(); err != nil {
		return err
	}
	dispatch()
	return io.EOF
}

func (c *Client) doJSON(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, pipeBaseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}

	if out != nil && len(rawResp) > 0 {
		if jsonErr := json.Unmarshal(rawResp, out); jsonErr != nil && resp.StatusCode < 400 {
			return fmt.Errorf("decode %s response: %w", path, jsonErr)
		}
	}

	if resp.StatusCode >= 400 {
		var errResp RoomActionResponse
		if json.Unmarshal(rawResp, &errResp) == nil && errResp.Error != "" {
			return fmt.Errorf("%s", errResp.Error)
		}
		return fmt.Errorf("ipc HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(rawResp)))
	}
	return nil
}
