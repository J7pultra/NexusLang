package vpn

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"gitlab.com/NebulousLabs/go-upnp"
)

const (
	StunServer1 = "stun.l.google.com:19302"
	StunServer2 = "stun1.l.google.com:19302"

	MqttBroker1 = "broker.emqx.io:8883"
	MqttBroker2 = "broker.hivemq.com:8883"
	MqttBroker3 = "test.mosquitto.org:8883"

	maxMqttPacketSize      = 64 * 1024
	signalingMaxSkewSec    = 120
	hostRetainedMaxSkewSec = 600
)

// EndpointCandidate represents an address candidate for peer connection.
type EndpointCandidate struct {
	Type string `json:"type"` // "public", "stun", "upnp", "lan"
	Addr string `json:"addr"` // "ip:port"
}

// SignalingMessage exchanged between peers over encrypted MQTT signaling.
type SignalingMessage struct {
	Type      string              `json:"type"`      // "announce", "punch", "disconnect"
	SenderID  string              `json:"senderId"`  // Unique per-session random ID
	Sender    string              `json:"sender"`    // Nickname
	Role      string              `json:"role"`      // "HOST" or "CLIENT"
	Timestamp int64               `json:"ts"`        // Unix timestamp (seconds)
	Endpoints []EndpointCandidate `json:"endpoints"` // Discovered candidate endpoints
}

// NATCoordinator manages UPnP automatic router port forwarding, STUN reflexive discovery,
// and TLS-encrypted + AEAD-authenticated MQTT signaling for seamless NAT traversal.
type NATCoordinator struct {
	mu           sync.Mutex
	writeMu      sync.Mutex
	roomName     string
	password     string
	role         string
	nickname     string
	senderID     string
	localUDPPort int

	topic  string
	crypto *CryptoEngine

	publicAddr *net.UDPAddr
	upnpAddr   *net.UDPAddr
	lanAddrs   []string
	upnpDev    *upnp.IGD

	stunTxIDs         [][12]byte
	knownHostSenderID string
	knownHostLastTS   int64

	udpConn  *net.UDPConn
	mqttConn net.Conn
	stopChan chan struct{}
	running  bool

	onPeerDiscovered  func(sender string, role string, endpoints []EndpointCandidate)
	onRelayPacket     func(payload []byte)
	onHostClosed      func()
	onSignalingStatus func(online bool, errMsg string)
	log               LogCallback

	signalingOnline bool
	wasEverOnline   bool
	mqttErrLogged   bool
}

// NewNATCoordinator creates a new NAT traversal and signaling coordinator.
func NewNATCoordinator(
	roomName, password, role, nickname string,
	localUDPPort int,
	log LogCallback,
	onPeerDiscovered func(sender string, role string, endpoints []EndpointCandidate),
	onRelayPacket func(payload []byte),
) *NATCoordinator {
	// Normalized room topic so Host and Client always match regardless of casing or spaces
	norm := strings.ToLower(strings.TrimSpace(roomName)) + ":" + strings.TrimSpace(password)
	hash := sha256.Sum256([]byte(norm))
	topic := fmt.Sprintf("nexuslan/v2/%s", hex.EncodeToString(hash[:10]))

	var idBytes [16]byte
	_, _ = rand.Read(idBytes[:])

	return &NATCoordinator{
		roomName:         roomName,
		password:         password,
		role:             role,
		nickname:         nickname,
		senderID:         hex.EncodeToString(idBytes[:]),
		localUDPPort:     localUDPPort,
		topic:            topic,
		stopChan:         make(chan struct{}),
		onPeerDiscovered: onPeerDiscovered,
		onRelayPacket:    onRelayPacket,
		log:              log,
	}
}

// SetCrypto binds the room AEAD CryptoEngine used to encrypt and authenticate all MQTT signaling payloads.
func (c *NATCoordinator) SetCrypto(crypto *CryptoEngine) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.crypto = crypto
}

// SetOnHostClosed registers a callback triggered when the authenticated host sends a disconnect signal.
func (c *NATCoordinator) SetOnHostClosed(fn func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onHostClosed = fn
}

// SetOnSignalingStatus registers a callback notified when MQTT signaling goes online or offline.
func (c *NATCoordinator) SetOnSignalingStatus(fn func(online bool, errMsg string)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onSignalingStatus = fn
}

func (c *NATCoordinator) notifySignalingStatus(online bool, errMsg string) {
	c.mu.Lock()
	prev := c.signalingOnline
	c.signalingOnline = online
	if online {
		c.wasEverOnline = true
	}
	cb := c.onSignalingStatus
	running := c.running
	c.mu.Unlock()

	if running && cb != nil && (prev != online || !online) {
		cb(online, errMsg)
	}
}

// ForceRecover refreshes STUN/UPnP and nudges MQTT signaling after a network outage.
func (c *NATCoordinator) ForceRecover() {
	c.mu.Lock()
	running := c.running
	conn := c.mqttConn
	online := c.signalingOnline
	role := c.role
	c.mu.Unlock()

	if !running {
		return
	}

	if !online && conn != nil {
		_ = conn.Close()
	} else if online {
		c.publishPresence()
	}

	if role == "HOST" {
		go c.setupUPnP()
	}
	go c.TriggerSTUNQuery()
}

// Start begins UPnP router mapping, STUN discovery, and encrypted TLS MQTT signaling.
func (c *NATCoordinator) Start(udpConn *net.UDPConn) error {
	c.mu.Lock()
	if c.crypto == nil {
		c.mu.Unlock()
		return errors.New("NATCoordinator requires CryptoEngine before Start")
	}
	c.running = true
	c.udpConn = udpConn
	c.mu.Unlock()

	// 1. Discover local LAN IPs
	c.lanAddrs = c.detectLANAddresses(c.localUDPPort)

	// 2. In Host mode, attempt UPnP Automatic Router Port Forwarding
	if c.role == "HOST" {
		go c.setupUPnP()
	}

	// 3. Connect to Signaling Broker IMMEDIATELY in parallel for lightning-fast hole punching
	go c.connectAndListenSignaling()

	// 4. Trigger STUN UDP query in parallel
	go func() {
		c.TriggerSTUNQuery()

		// Fallback check for public IP via HTTP if STUN has not resolved within 800ms
		time.Sleep(800 * time.Millisecond)
		c.mu.Lock()
		hasPub := c.publicAddr != nil
		c.mu.Unlock()

		if !hasPub {
			if ip := c.fetchHTTPPublicIP(); ip != "" {
				addr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", ip, c.localUDPPort))
				if err == nil {
					c.mu.Lock()
					if c.publicAddr == nil {
						c.publicAddr = addr
					}
					c.mu.Unlock()
					if c.log != nil {
						c.log("OK", fmt.Sprintf("IP pública detectada: %s (Puerto UDP: %d)", ip, c.localUDPPort))
					}
					c.publishPresence()
				}
			}
		}
	}()

	return nil
}

// setupUPnP attempts to open the UDP port on the host's router using UPnP IGD.
func (c *NATCoordinator) setupUPnP() {
	if c.log != nil {
		c.log("INFO", "Buscando router UPnP para apertura automática de puertos...")
	}
	dev, err := upnp.Discover()
	if err != nil || dev == nil {
		if c.log != nil {
			c.log("INFO", "UPnP no disponible o desactivado en router local (usando STUN + P2P Hole Punching).")
		}
		return
	}

	c.mu.Lock()
	stillRunning := c.running
	if stillRunning {
		c.upnpDev = dev
	}
	c.mu.Unlock()

	if !stillRunning {
		return
	}

	err = dev.Forward(uint16(c.localUDPPort), "NexusLAN Virtual LAN")
	if err == nil {
		extIP, ipErr := dev.ExternalIP()
		if ipErr == nil && extIP != "" {
			uAddr, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("%s:%d", extIP, c.localUDPPort))
			c.mu.Lock()
			c.upnpAddr = uAddr
			if c.publicAddr == nil {
				c.publicAddr = uAddr
			}
			c.mu.Unlock()
		}
		if c.log != nil {
			c.log("OK", fmt.Sprintf("¡ÉXITO UPnP! Puerto UDP %d abierto automáticamente en tu router.", c.localUDPPort))
		}
		c.publishPresence()
	}
}

// Stop shuts down UPnP rules and closes signaling connection.
func (c *NATCoordinator) Stop() {
	c.mu.Lock()
	if !c.running {
		c.mu.Unlock()
		return
	}
	c.running = false
	close(c.stopChan)
	conn := c.mqttConn
	crypto := c.crypto
	dev := c.upnpDev
	port := c.localUDPPort
	c.mu.Unlock()

	// Only the Host publishes room-closing disconnect signal and clears retained broker presence.
	// Clients leaving must NOT broadcast disconnect messages onto the shared room signaling topic.
	if conn != nil {
		if c.role == "HOST" && crypto != nil {
			discMsg := SignalingMessage{
				Type:      "disconnect",
				SenderID:  c.senderID,
				Sender:    c.nickname,
				Role:      c.role,
				Timestamp: time.Now().Unix(),
			}
			if raw, err := json.Marshal(discMsg); err == nil {
				if sealed, sErr := crypto.SealOpaque(raw); sErr == nil {
					c.writeMu.Lock()
					_ = sendMqttPublish(conn, c.topic, sealed, false)
					_ = sendMqttPublish(conn, c.topic, []byte{}, true)
					c.writeMu.Unlock()
					time.Sleep(30 * time.Millisecond)
				}
			}
		}
		_ = conn.Close()
	}

	if dev != nil {
		_ = dev.Clear(uint16(port))
	}
}

// GetCandidates returns all known endpoint candidates for this machine.
func (c *NATCoordinator) GetCandidates() []EndpointCandidate {
	c.mu.Lock()
	defer c.mu.Unlock()

	var list []EndpointCandidate
	if c.upnpAddr != nil {
		list = append(list, EndpointCandidate{Type: "upnp", Addr: c.upnpAddr.String()})
	}
	if c.publicAddr != nil {
		if c.upnpAddr == nil || c.publicAddr.String() != c.upnpAddr.String() {
			list = append(list, EndpointCandidate{Type: "public", Addr: c.publicAddr.String()})
		}
	}
	for _, lan := range c.lanAddrs {
		list = append(list, EndpointCandidate{Type: "lan", Addr: lan})
	}
	return list
}

// TriggerSTUNQuery sends STUN binding requests from the active UDP socket and tracks Transaction IDs.
func (c *NATCoordinator) TriggerSTUNQuery() {
	c.mu.Lock()
	conn := c.udpConn
	c.mu.Unlock()

	if conn == nil {
		return
	}

	stunServers := []string{StunServer1, StunServer2}
	for _, srv := range stunServers {
		dst, err := net.ResolveUDPAddr("udp4", srv)
		if err != nil {
			continue
		}

		// STUN Binding Request (RFC 5389)
		req := make([]byte, 20)
		binary.BigEndian.PutUint16(req[0:2], 0x0001)     // Binding Request
		binary.BigEndian.PutUint16(req[2:4], 0x0000)     // Message Length = 0
		binary.BigEndian.PutUint32(req[4:8], 0x2112A442) // Magic Cookie
		var txID [12]byte
		if _, err := rand.Read(txID[:]); err != nil {
			continue
		}
		copy(req[8:20], txID[:])

		c.mu.Lock()
		c.stunTxIDs = append(c.stunTxIDs, txID)
		if len(c.stunTxIDs) > 12 {
			c.stunTxIDs = c.stunTxIDs[len(c.stunTxIDs)-12:]
		}
		c.mu.Unlock()

		_, _ = conn.WriteToUDP(req, dst)
	}
}

// HandleSTUNResponse validates Transaction ID and parses an incoming STUN response received on udpConn.
func (c *NATCoordinator) HandleSTUNResponse(buf []byte) {
	if len(buf) < 20 || binary.BigEndian.Uint16(buf[0:2]) != 0x0101 || binary.BigEndian.Uint32(buf[4:8]) != 0x2112A442 {
		return
	}

	var respTx [12]byte
	copy(respTx[:], buf[8:20])

	c.mu.Lock()
	txValid := false
	for _, tx := range c.stunTxIDs {
		if bytes.Equal(tx[:], respTx[:]) {
			txValid = true
			break
		}
	}
	c.mu.Unlock()

	if !txValid {
		return
	}

	parsed := parseSTUNResponse(buf)
	if parsed == nil {
		return
	}

	c.mu.Lock()
	prevPub := ""
	if c.publicAddr != nil {
		prevPub = c.publicAddr.String()
	}
	c.publicAddr = parsed
	c.mu.Unlock()

	if parsed.String() != prevPub {
		if c.log != nil {
			c.log("OK", fmt.Sprintf("Mapeo público STUN verificado en tu router: %s", parsed.String()))
		}
		c.publishPresence()
	}
}

// parseSTUNResponse parses RFC 5389 STUN Binding Response attributes with proper 4-byte padding alignment.
func parseSTUNResponse(buf []byte) *net.UDPAddr {
	if len(buf) < 20 || binary.BigEndian.Uint16(buf[0:2]) != 0x0101 || binary.BigEndian.Uint32(buf[4:8]) != 0x2112A442 {
		return nil
	}

	msgLen := int(binary.BigEndian.Uint16(buf[2:4]))
	end := 20 + msgLen
	if end > len(buf) {
		end = len(buf)
	}

	var fallbackMapped *net.UDPAddr
	pos := 20
	for pos+4 <= end {
		attrType := binary.BigEndian.Uint16(buf[pos : pos+2])
		attrLen := int(binary.BigEndian.Uint16(buf[pos+2 : pos+4]))
		pos += 4

		if pos+attrLen > end {
			break
		}

		if attrType == 0x0020 && attrLen >= 8 && buf[pos+1] == 0x01 { // XOR-MAPPED-ADDRESS (IPv4)
			port := binary.BigEndian.Uint16(buf[pos+2:pos+4]) ^ 0x2112
			ip := net.IPv4(
				buf[pos+4]^0x21,
				buf[pos+5]^0x12,
				buf[pos+6]^0xA4,
				buf[pos+7]^0x42,
			)
			return &net.UDPAddr{IP: ip, Port: int(port)}
		}

		if attrType == 0x0001 && attrLen >= 8 && buf[pos+1] == 0x01 && fallbackMapped == nil { // MAPPED-ADDRESS (IPv4)
			port := binary.BigEndian.Uint16(buf[pos+2 : pos+4])
			ip := net.IPv4(buf[pos+4], buf[pos+5], buf[pos+6], buf[pos+7])
			fallbackMapped = &net.UDPAddr{IP: ip, Port: int(port)}
		}

		// RFC 5389: attributes are padded to a 4-byte boundary
		paddedLen := (attrLen + 3) &^ 3
		pos += paddedLen
	}
	return fallbackMapped
}

func (c *NATCoordinator) fetchHTTPPublicIP() string {
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err == nil {
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 128))
		ip := strings.TrimSpace(string(body))
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	resp2, err2 := client.Get("https://icanhazip.com")
	if err2 == nil {
		defer resp2.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp2.Body, 128))
		ip := strings.TrimSpace(string(body))
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

// isIgnoredLANInterface filters out virtual, VPN, loopback, and APIPA adapters that other PCs cannot reach.
func isIgnoredLANInterface(ifaceName string, ip net.IP) bool {
	if ip == nil {
		return true
	}
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
		return true
	}
	// Exclude NexusLAN VPN subnet (10.8.0.0/24) and APIPA (169.254.0.0/16)
	if (ip4[0] == 10 && ip4[1] == 8 && ip4[2] == 0) || (ip4[0] == 169 && ip4[1] == 254) {
		return true
	}

	lower := strings.ToLower(strings.TrimSpace(ifaceName))
	ignoredTokens := []string{
		"nexuslan",
		"vethernet",
		"hyper-v",
		"wsl",
		"docker",
		"vmware",
		"virtualbox",
		"vbox",
		"tailscale",
		"zerotier",
		"hamachi",
		"radmin",
		"loopback",
		"wintun",
		"wireguard",
		"tap-windows",
	}
	for _, tok := range ignoredTokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func (c *NATCoordinator) detectLANAddresses(port int) []string {
	var addrs []string

	ifaces, err := net.Interfaces()
	if err != nil {
		return addrs
	}

	for _, iface := range ifaces {
		if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
			continue
		}
		iAddrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range iAddrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || isIgnoredLANInterface(iface.Name, ipNet.IP) {
				continue
			}
			addrs = append(addrs, fmt.Sprintf("%s:%d", ipNet.IP.To4().String(), port))
		}
	}
	return addrs
}

// connectAndListenSignaling connects over TLS (tcp4:8883) to exchange encrypted NAT endpoints.
func (c *NATCoordinator) connectAndListenSignaling() {
	brokers := []string{MqttBroker1, MqttBroker2, MqttBroker3}

	for {
		select {
		case <-c.stopChan:
			return
		default:
		}

		var conn net.Conn
		var err error

		for _, b := range brokers {
			host, _, _ := net.SplitHostPort(b)
			dialer := &net.Dialer{Timeout: 4 * time.Second}
			tlsCfg := &tls.Config{
				ServerName: host,
				MinVersion: tls.VersionTLS12,
			}
			// Explicitly dial tcp4 to prevent dual-stack IPv6 DNS delays or timeouts
			conn, err = tls.DialWithDialer(dialer, "tcp4", b, tlsCfg)
			if err == nil {
				break
			}
		}

		if err != nil {
			c.mu.Lock()
			alreadyLogged := c.mqttErrLogged
			c.mqttErrLogged = true
			c.mu.Unlock()
			if !alreadyLogged && c.log != nil {
				c.log("WARN", "Sin conexión TLS con la red de señalización P2P (esperando acceso a Internet)...")
			}
			c.notifySignalingStatus(false, "Sin acceso al servidor de señalización TLS (verifica tu Internet)")
			select {
			case <-c.stopChan:
				return
			case <-time.After(2500 * time.Millisecond):
			}
			continue
		}

		c.mu.Lock()
		c.mqttConn = conn
		wasRecovered := c.wasEverOnline && c.mqttErrLogged
		c.mqttErrLogged = false
		c.mu.Unlock()

		reader := bufio.NewReaderSize(conn, 8192)

		// Send MQTT CONNECT
		clientID := fmt.Sprintf("nx-%s-%s", c.role, c.senderID[:8])
		c.writeMu.Lock()
		connErr := sendMqttConnect(conn, reader, clientID)
		c.writeMu.Unlock()
		if connErr != nil {
			_ = conn.Close()
			c.notifySignalingStatus(false, "Reconectando señalización P2P segura...")
			select {
			case <-c.stopChan:
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}

		// Subscribe to Room Topic
		c.writeMu.Lock()
		subErr := sendMqttSubscribe(conn, c.topic, 1)
		c.writeMu.Unlock()
		if subErr != nil {
			_ = conn.Close()
			c.notifySignalingStatus(false, "Error suscribiendo señalización P2P. Reintentando...")
			select {
			case <-c.stopChan:
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}

		c.notifySignalingStatus(true, "")
		if c.log != nil {
			if wasRecovered {
				c.log("OK", "Señalización P2P cifrada restablecida tras corte de red. Actualizando rutas...")
			} else {
				c.log("OK", "Red de señalización P2P TLS conectada para enlace automático sin puertos.")
			}
		}

		if wasRecovered {
			if c.role == "HOST" {
				go c.setupUPnP()
			}
			go c.TriggerSTUNQuery()
		}

		// Publish initial presence / announcement
		c.publishPresence()

		// Streaming Read Loop
		c.readMqttLoop(conn, reader)

		_ = conn.Close()
		c.mu.Lock()
		if c.mqttConn == conn {
			c.mqttConn = nil
		}
		stillRunning := c.running
		c.mu.Unlock()

		if stillRunning {
			c.notifySignalingStatus(false, "Se perdió el enlace con el servidor de señalización. Reconectando...")
			select {
			case <-c.stopChan:
				return
			case <-time.After(2 * time.Second):
			}
		}
	}
}

func (c *NATCoordinator) publishPresence() {
	candidates := c.GetCandidates()
	if len(candidates) == 0 {
		return
	}

	c.mu.Lock()
	conn := c.mqttConn
	crypto := c.crypto
	c.mu.Unlock()

	if conn == nil || crypto == nil {
		return
	}

	msg := SignalingMessage{
		Type:      "announce",
		SenderID:  c.senderID,
		Sender:    c.nickname,
		Role:      c.role,
		Timestamp: time.Now().Unix(),
		Endpoints: candidates,
	}

	raw, err := json.Marshal(msg)
	if err != nil {
		return
	}

	sealed, err := crypto.SealOpaque(raw)
	if err != nil {
		return
	}

	// Host publishes with retain=true so clients instantly receive presence upon subscribing
	retain := c.role == "HOST"
	c.writeMu.Lock()
	_ = sendMqttPublish(conn, c.topic, sealed, retain)
	c.writeMu.Unlock()
}

func (c *NATCoordinator) processSignalingPayload(payload []byte) (shouldStopLoop bool) {
	if len(payload) == 0 {
		return false
	}

	c.mu.Lock()
	crypto := c.crypto
	c.mu.Unlock()

	if crypto == nil {
		return false
	}

	// Reject any plaintext or unauthenticated MQTT message
	plain, err := crypto.OpenOpaque(payload)
	if err != nil {
		return false
	}

	var msg SignalingMessage
	if json.Unmarshal(plain, &msg) != nil {
		return false
	}

	// Ignore our own announcements by unique per-session SenderID
	if msg.SenderID == "" || msg.SenderID == c.senderID {
		return false
	}

	nowSec := time.Now().Unix()
	diff := nowSec - msg.Timestamp
	if diff < 0 {
		diff = -diff
	}

	maxSkew := int64(signalingMaxSkewSec)
	if msg.Type == "announce" && msg.Role == "HOST" {
		maxSkew = int64(hostRetainedMaxSkewSec)
	}
	if diff > maxSkew {
		return false
	}

	if msg.Type == "disconnect" {
		if msg.Role == "HOST" && c.role == "CLIENT" {
			c.mu.Lock()
			knownHost := c.knownHostSenderID
			lastTS := c.knownHostLastTS
			onHC := c.onHostClosed
			running := c.running
			c.mu.Unlock()

			// Only honor disconnect from the verified Host session ID (and not older than last announcement)
			if (knownHost != "" && msg.SenderID != knownHost) || (lastTS > 0 && msg.Timestamp+5 < lastTS) {
				return false
			}
			if running && onHC != nil {
				onHC()
			}
			return true
		}
		return false
	}

	if msg.Type != "announce" {
		return false
	}

	// Strict role isolation in star topology:
	// - Clients MUST ONLY discover the HOST (never register another CLIENT as a Host candidate!)
	// - Host MUST ONLY punch UDP holes toward CLIENT peers.
	if c.role == "CLIENT" && msg.Role != "HOST" {
		return false
	}
	if c.role == "HOST" && msg.Role != "CLIENT" {
		return false
	}

	if msg.Role == "HOST" && c.role == "CLIENT" {
		c.mu.Lock()
		if c.knownHostSenderID == "" || msg.Timestamp >= c.knownHostLastTS {
			c.knownHostSenderID = msg.SenderID
			c.knownHostLastTS = msg.Timestamp
		}
		c.mu.Unlock()
	}

	if c.onPeerDiscovered != nil && len(msg.Endpoints) > 0 {
		c.onPeerDiscovered(msg.Sender, msg.Role, msg.Endpoints)
	}

	// If we are Host and client announced, immediately announce back so client gets us without waiting!
	if c.role == "HOST" && msg.Role == "CLIENT" {
		c.publishPresence()
	}

	return false
}

func (c *NATCoordinator) readMqttLoop(conn net.Conn, reader *bufio.Reader) {
	loopDone := make(chan struct{})
	defer close(loopDone)

	go func() {
		delay := 2 * time.Second
		for {
			select {
			case <-c.stopChan:
				return
			case <-loopDone:
				return
			case <-time.After(delay):
				c.writeMu.Lock()
				pingErr := sendMqttPing(conn)
				c.writeMu.Unlock()
				if pingErr != nil {
					_ = conn.Close()
					return
				}
				c.publishPresence()
				c.TriggerSTUNQuery()
				if delay < 6*time.Second {
					delay += 2 * time.Second
				}
			}
		}
	}()

	for {
		select {
		case <-c.stopChan:
			return
		default:
		}

		_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
		header, body, err := readMqttPacket(reader)
		if err != nil {
			return
		}

		packetType := header >> 4
		if packetType == 3 { // PUBLISH
			payload := parseMqttPublishBody(header, body)
			if c.processSignalingPayload(payload) {
				return
			}
		}
	}
}

// Streaming MQTT 3.1.1 Wire protocol helpers

func readMqttPacket(r *bufio.Reader) (byte, []byte, error) {
	header, err := r.ReadByte()
	if err != nil {
		return 0, nil, err
	}

	remLen, err := decodeRemainingLength(r)
	if err != nil {
		return 0, nil, err
	}
	if remLen > maxMqttPacketSize {
		return 0, nil, fmt.Errorf("MQTT packet too large: %d", remLen)
	}

	var body []byte
	if remLen > 0 {
		body = make([]byte, remLen)
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, nil, err
		}
	}
	return header, body, nil
}

func decodeRemainingLength(r *bufio.Reader) (int, error) {
	multiplier := 1
	value := 0
	for i := 0; i < 4; i++ {
		encodedByte, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		value += int(encodedByte&127) * multiplier
		if (encodedByte & 128) == 0 {
			return value, nil
		}
		multiplier *= 128
	}
	return 0, errors.New("malformed MQTT remaining length")
}

func parseMqttPublishBody(header byte, body []byte) []byte {
	if len(body) < 2 {
		return nil
	}
	topicLen := int(binary.BigEndian.Uint16(body[0:2]))
	idx := 2 + topicLen
	if idx > len(body) {
		return nil
	}

	qos := (header >> 1) & 0x03
	if qos > 0 {
		if idx+2 > len(body) {
			return nil
		}
		idx += 2 // Skip 2-byte Packet Identifier
	}

	return body[idx:]
}

func sendMqttConnect(conn net.Conn, reader *bufio.Reader, clientID string) error {
	protoName := "MQTT"
	var varHeader []byte
	varHeader = append(varHeader, 0x00, byte(len(protoName)))
	varHeader = append(varHeader, []byte(protoName)...)
	varHeader = append(varHeader, 0x04)       // Version 3.1.1
	varHeader = append(varHeader, 0x02)       // Clean session
	varHeader = append(varHeader, 0x00, 0x3c) // Keepalive 60s

	var payload []byte
	payload = append(payload, byte(len(clientID)>>8), byte(len(clientID)&0xFF))
	payload = append(payload, []byte(clientID)...)

	remLen := len(varHeader) + len(payload)
	packet := []byte{0x10}
	packet = append(packet, encodeRemainingLength(remLen)...)
	packet = append(packet, varHeader...)
	packet = append(packet, payload...)

	if _, err := conn.Write(packet); err != nil {
		return err
	}

	_ = conn.SetReadDeadline(time.Now().Add(4 * time.Second))
	header, body, err := readMqttPacket(reader)
	if err != nil || (header>>4) != 2 || len(body) < 2 || body[1] != 0x00 {
		return fmt.Errorf("MQTT connection rejected or timed out")
	}
	return nil
}

func sendMqttSubscribe(conn net.Conn, topic string, packetID uint16) error {
	var varHeader []byte
	varHeader = append(varHeader, byte(packetID>>8), byte(packetID&0xFF))

	var payload []byte
	payload = append(payload, byte(len(topic)>>8), byte(len(topic)&0xFF))
	payload = append(payload, []byte(topic)...)
	payload = append(payload, 0x00) // QoS 0

	remLen := len(varHeader) + len(payload)
	packet := []byte{0x82}
	packet = append(packet, encodeRemainingLength(remLen)...)
	packet = append(packet, varHeader...)
	packet = append(packet, payload...)

	_, err := conn.Write(packet)
	return err
}

func sendMqttPublish(conn net.Conn, topic string, payload []byte, retain bool) error {
	var varHeader []byte
	varHeader = append(varHeader, byte(len(topic)>>8), byte(len(topic)&0xFF))
	varHeader = append(varHeader, []byte(topic)...)

	remLen := len(varHeader) + len(payload)
	headerByte := byte(0x30)
	if retain {
		headerByte |= 0x01
	}
	header := []byte{headerByte}
	header = append(header, encodeRemainingLength(remLen)...)
	header = append(header, varHeader...)
	header = append(header, payload...)

	_, err := conn.Write(header)
	return err
}

func sendMqttPing(conn net.Conn) error {
	_, err := conn.Write([]byte{0xc0, 0x00})
	return err
}

func encodeRemainingLength(length int) []byte {
	var encoded []byte
	for {
		digit := byte(length % 128)
		length /= 128
		if length > 0 {
			digit |= 0x80
		}
		encoded = append(encoded, digit)
		if length == 0 {
			break
		}
	}
	return encoded
}

func stringsHasPrefix(s, prefix string) bool {
	return len(s) >= len(prefix) && s[0:len(prefix)] == prefix
}
