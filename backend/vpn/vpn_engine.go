package vpn

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"nexuslan/backend/telemetry"

	"golang.org/x/sys/windows"
)

type EngineRole string

const (
	RoleHost   EngineRole = "HOST"
	RoleClient EngineRole = "CLIENT"

	StateDisconnected EngineRole = "DISCONNECTED"
	StateConnecting   EngineRole = "CONNECTING"
	StateConnected    EngineRole = "CONNECTED"
	StateError        EngineRole = "ERROR"
)

type LogCallback func(level string, message string)
type EventCallback func(eventName string, data any)

// HandshakeMessage is exchanged by a client joining the Host room.
type HandshakeMessage struct {
	ClientID string       `json:"clientId,omitempty"`
	Nickname string       `json:"nickname"`
	Hardware HardwareInfo `json:"hardware"`
}

// ConnectedPeer represents an active player in the virtual LAN room.
type ConnectedPeer struct {
	Nickname string       `json:"nickname"`
	VPNIP    string       `json:"vpnIp"`
	IsHost   bool         `json:"isHost"`
	PingMs   int64        `json:"pingMs"`
	Status   string       `json:"status"` // "online" or "reconnecting"
	Hardware HardwareInfo `json:"hardware"`
}

// NetworkStatusEvent reports real-time internet & P2P tunnel health to the UI.
type NetworkStatusEvent struct {
	Status     string `json:"status"` // "OK", "NO_INTERNET", "HOST_UNREACHABLE", "RECONNECTING"
	Reason     string `json:"reason"`
	Message    string `json:"message"`
	ElapsedSec int    `json:"elapsedSec"`
	MaxWaitSec int    `json:"maxWaitSec"`
}

// DisconnectEvent provides structured context when a room disconnects or fails.
type DisconnectEvent struct {
	Reason  string `json:"reason"` // "HOST_CLOSED", "TIMEOUT", "NO_INTERNET", "CONNECT_TIMEOUT", "ENGINE_ERROR"
	Title   string `json:"title"`
	Message string `json:"message"`
}

// PeerSession represents a client connected to the Host in memory.
type PeerSession struct {
	ClientID       string
	Nickname       string
	VPNIP          string
	UDPAddr        *net.UDPAddr
	LastSeen       time.Time
	LastLANSeen    time.Time
	PingMs         int64
	Status         string
	Hardware       HardwareInfo
	LastSenderSalt uint32
	HasSenderSalt  bool
}

// Config represents parameters to launch the VPN tunnel.
type Config struct {
	Role              EngineRole
	RoomName          string   // e.g. "prueba"
	Nickname          string   // e.g. "Huam"
	RemoteAddr        string   // IP:Port (used in Client mode)
	Candidates        []string // Additional endpoint candidates (public, lan, etc.)
	ListenPort        int      // e.g. 51820 (used in Host mode)
	Password     string   // Pre-shared key for ChaCha20-Poly1305
	FullExitNode bool     // True: Route all internet (Netflix). False: Split tunnel (LAN gaming only)
}

// RoomInvitePayload is serialized into the invite code string (NX-...)
type RoomInvitePayload struct {
	Room      string   `json:"room"`
	Pass      string   `json:"pass,omitempty"`
	Endpoints []string `json:"endpoints"`
}

type endpointCandidate struct {
	Addr         *net.UDPAddr
	Kind         string // "lan", "upnp", "public", "manual"
	RTTUs        int64
	LastPongAt   time.Time
	LastProbeAt  time.Time
	BetterStreak int
}

type controlPacket struct {
	pType      byte
	srcAddr    *net.UDPAddr
	senderSalt uint32
	payload    []byte
}

const pingLossWindowSize = 20

type pingSample struct {
	seq    uint32
	sentAt time.Time
	acked  bool
}

type hostDiscoverySlot struct {
	Port     int
	LastSeen time.Time
}

// VPNEngine is the central coordinator for Wintun, encryption, routing, and UDP transmission.
type VPNEngine struct {
	mu           sync.RWMutex
	state        string
	config       Config
	localIPVal   atomic.Value
	wintunDevice *WintunDevice
	routingMgr   *WindowsRoutingManager
	crypto       *CryptoEngine
	relay        *LANDiscoveryRelay
	bandwidth    *telemetry.BandwidthTracker

	udpConn        *net.UDPConn
	natCoordinator *NATCoordinator

	// Multi-client management for Host
	peersMu         sync.RWMutex
	peersByIP       map[string]*PeerSession // "10.8.0.2" -> Session
	peersByAddr     map[string]string       // "ip:port" -> "10.8.0.2"
	peerAddrByOctet [256]atomic.Pointer[net.UDPAddr]
	nextHostIP      byte

	// Client mode management
	clientID             string
	hostUDPAddr          *net.UDPAddr
	candidateAddrs       []*net.UDPAddr
	candidates           []*endpointCandidate
	clientHandshakeAcked atomic.Bool
	hostSenderSalt       atomic.Uint32
	hasHostSalt          atomic.Bool
	clientPeers          []ConnectedPeer
	peerMu               sync.RWMutex
	lastRouteSwitchAt    time.Time
	routeTypeVal         atomic.Value

	ctrlCh   chan controlPacket
	ctrlOnce sync.Once

	// Diagnostic internal drop counters (logged periodically only on non-zero delta)
	dropsDecrypt         atomic.Uint64
	dropsReplay          atomic.Uint64
	dropsAntiSpoof       atomic.Uint64
	dropsWintunFull      atomic.Uint64
	dropsNoPeer          atomic.Uint64
	udpReadTransientErrs atomic.Uint64

	pingMs            atomic.Int64
	jitterBits        atomic.Uint64
	packetLossBits    atomic.Uint64
	lastRTTUs         atomic.Int64
	pingSeqGen        atomic.Uint32
	lastPongNano      atomic.Int64
	pingTrackerMu     sync.Mutex
	pingWindow        [pingLossWindowSize]pingSample

	hostDiscoveryMu     sync.Mutex
	hostDiscoveryByPeer map[string]map[string]hostDiscoverySlot
	lastHostPacket    atomic.Int64
	lastUDPErrUnix    atomic.Int64
	consecutiveUDPErr atomic.Int32
	signalingOnline   atomic.Bool
	reconnectingSince atomic.Int64
	connectStartedAt  atomic.Int64
	routesPaused      atomic.Bool

	netMu           sync.Mutex
	lastNetStatus   string
	lastNetReason   string
	lastNetLogAt    time.Time
	lastSpoofLogAt  time.Time

	stopChan chan struct{}
	stopDone chan struct{}
	stopOnce sync.Once

	localHardware HardwareInfo
	logFunc       LogCallback
	eventFunc     EventCallback
}

// NewVPNEngine initializes a new VPNEngine instance.
func NewVPNEngine(logFunc LogCallback, eventFunc EventCallback) *VPNEngine {
	return &VPNEngine{
		state:               string(StateDisconnected),
		routingMgr:          NewWindowsRoutingManager(),
		bandwidth:           telemetry.NewBandwidthTracker(),
		peersByIP:           make(map[string]*PeerSession),
		peersByAddr:         make(map[string]string),
		hostDiscoveryByPeer: make(map[string]map[string]hostDiscoverySlot),
		ctrlCh:              make(chan controlPacket, 256),
		nextHostIP:          2,
		localHardware:       GetLocalHardwareInfo(),
		logFunc:             logFunc,
		eventFunc:           eventFunc,
		stopChan:            make(chan struct{}),
	}
}

func (e *VPNEngine) getLocalIP() string {
	if v := e.localIPVal.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func (e *VPNEngine) setLocalIP(ip string) {
	e.localIPVal.Store(ip)
}

func (e *VPNEngine) getUDPConn() *net.UDPConn {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.udpConn
}

func (e *VPNEngine) getWintunDevice() *WintunDevice {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.wintunDevice
}

func (e *VPNEngine) log(level string, format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	if e.logFunc != nil {
		e.logFunc(level, msg)
	}
}

// Start launches the VPN engine in either Host (Multi-client hub) or Client mode.
func (e *VPNEngine) Start(cfg Config) error {
	e.mu.Lock()
	prevStopDone := e.stopDone
	isRunning := e.state == string(StateConnected) || e.state == string(StateConnecting)
	e.mu.Unlock()

	if isRunning {
		return errors.New("VPN engine is already running")
	}

	// Wait briefly if a previous asynchronous Stop() is still releasing Wintun or routes
	if prevStopDone != nil {
		select {
		case <-prevStopDone:
		case <-time.After(3 * time.Second):
		}
	}

	e.mu.Lock()
	if e.state == string(StateConnected) || e.state == string(StateConnecting) {
		e.mu.Unlock()
		return errors.New("VPN engine is already running")
	}
	e.state = string(StateConnecting)
	e.config = cfg
	e.stopChan = make(chan struct{})
	e.stopDone = make(chan struct{})
	e.stopOnce = sync.Once{}
	e.ctrlCh = make(chan controlPacket, 256)
	e.ctrlOnce = sync.Once{}
	e.dropsDecrypt.Store(0)
	e.dropsReplay.Store(0)
	e.dropsAntiSpoof.Store(0)
	e.dropsWintunFull.Store(0)
	e.dropsNoPeer.Store(0)
	e.udpReadTransientErrs.Store(0)
	e.bandwidth.Reset()
	e.pingMs.Store(0)
	e.jitterBits.Store(0)
	e.packetLossBits.Store(0)
	e.lastRTTUs.Store(0)
	e.pingSeqGen.Store(0)
	e.lastPongNano.Store(0)
	e.pingTrackerMu.Lock()
	e.pingWindow = [pingLossWindowSize]pingSample{}
	e.pingTrackerMu.Unlock()
	e.hostDiscoveryMu.Lock()
	e.hostDiscoveryByPeer = make(map[string]map[string]hostDiscoverySlot)
	e.hostDiscoveryMu.Unlock()
	e.routeTypeVal.Store("")
	e.clientHandshakeAcked.Store(false)
	e.hostSenderSalt.Store(0)
	e.hasHostSalt.Store(false)
	e.hostUDPAddr = nil
	e.lastHostPacket.Store(0)
	e.lastUDPErrUnix.Store(0)
	e.consecutiveUDPErr.Store(0)
	e.signalingOnline.Store(false)
	e.reconnectingSince.Store(0)
	e.connectStartedAt.Store(time.Now().Unix())
	e.routesPaused.Store(false)
	e.netMu.Lock()
	e.lastNetStatus = "OK"
	e.lastNetReason = ""
	e.lastNetLogAt = time.Time{}
	e.netMu.Unlock()
	e.peersByIP = make(map[string]*PeerSession)
	e.peersByAddr = make(map[string]string)
	for i := range e.peerAddrByOctet {
		e.peerAddrByOctet[i].Store(nil)
	}
	e.clientPeers = nil
	e.candidateAddrs = nil
	e.candidates = nil
	e.peerMu.Lock()
	e.lastRouteSwitchAt = time.Time{}
	e.peerMu.Unlock()
	e.nextHostIP = 2
	var cid [16]byte
	_, _ = rand.Read(cid[:])
	e.clientID = hex.EncodeToString(cid[:])
	e.mu.Unlock()

	if e.eventFunc != nil {
		e.eventFunc("state_change", string(StateConnecting))
		e.eventFunc("network_status", NetworkStatusEvent{Status: "OK"})
	}

	e.log("INFO", "Iniciando NexusLAN en modo %s (Sala: %s, Usuario: %s)...", cfg.Role, cfg.RoomName, cfg.Nickname)

	// 1. Initialize ChaCha20-Poly1305 Crypto Engine (Argon2id + Anti-Replay)
	if len(cfg.Password) < MinPasswordLength {
		err := fmt.Errorf("la contraseña de la sala debe tener al menos %d caracteres", MinPasswordLength)
		e.fail("%v", err)
		return err
	}
	crypto, err := NewCryptoEngine(cfg.RoomName, cfg.Password)
	if err != nil {
		e.fail("Error inicializando cifrado ChaCha20: %v", err)
		return err
	}
	e.crypto = crypto
	e.log("OK", "Motor criptográfico ChaCha20-Poly1305 + Argon2id cargado.")

	// 2. Initialize Wintun Virtual Network Adapter
	e.log("INFO", "Instanciando adaptador de red virtual 'NexusLAN Tunnel'...")
	wintunDev, err := CreateOrOpenWintunAdapter()
	if err != nil {
		e.fail("No se pudo iniciar el adaptador Wintun: %v", err)
		return err
	}
	e.wintunDevice = wintunDev
	enableHighResTimer()

	port := cfg.ListenPort
	if port <= 0 {
		port = 51820
	}

	// 3. Setup Networking by Role
	if cfg.Role == RoleHost {
		e.setLocalIP("10.8.0.1")
		e.log("INFO", "Asignando IP estática %s/24 como Host/Hub de la red...", "10.8.0.1")
		if err := wintunDev.ConfigureIP("10.8.0.1", "255.255.255.0"); err != nil {
			e.fail("Error configurando IP en Wintun: %v", err)
			return err
		}

		lAddr, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("0.0.0.0:%d", port))
		if err != nil {
			e.fail("Error resolviendo puerto local: %v", err)
			return err
		}
		conn, err := net.ListenUDP("udp4", lAddr)
		if err != nil {
			e.fail("No se pudo escuchar en el puerto UDP %d: %v", port, err)
			return err
		}
		tuneUDPSocket(conn)
		e.mu.Lock()
		e.udpConn = conn
		e.mu.Unlock()
		e.log("OK", "Servidor UDP multijugador escuchando en 0.0.0.0:%d", port)

		// Setup Host NAT and Windows Firewall rules
		e.log("INFO", "Configurando Windows NAT y regla de Firewall...")
		if natWarn, natErr := e.routingMgr.SetupHostNAT(port); natErr != nil {
			e.log("WARN", "Error configurando NAT del Host: %v", natErr)
		} else if natWarn != "" {
			e.log("WARN", "%s", natWarn)
		}

		// Register host in peer list
		e.notifyPeersUpdate()

	} else {
		// Client Mode
		conn, err := net.ListenUDP("udp4", nil)
		if err != nil {
			e.fail("Error creando socket UDP de cliente: %v", err)
			return err
		}
		tuneUDPSocket(conn)
		e.mu.Lock()
		e.udpConn = conn
		e.mu.Unlock()

		// Gather all candidate endpoints
		if cfg.RemoteAddr != "" {
			if rAddr, err := net.ResolveUDPAddr("udp4", cfg.RemoteAddr); err == nil {
				e.registerCandidate(rAddr, "manual")
			}
		}
		for _, cand := range cfg.Candidates {
			if cAddr, err := net.ResolveUDPAddr("udp4", cand); err == nil {
				e.registerCandidate(cAddr, "manual")
			}
		}
		e.peerMu.RLock()
		hostAddr := e.hostUDPAddr
		e.peerMu.RUnlock()

		// Default temporary client IP is 10.8.0.2 (updated dynamically by host handshake)
		e.setLocalIP("10.8.0.2")
		_ = wintunDev.ConfigureIP("10.8.0.2", "255.255.255.0")

		// Setup Client Routing (Split-Tunnel or Full Exit Node for Netflix)
		if hostAddr != nil {
			remoteHost := hostAddr.IP.String()
			e.log("INFO", "Configurando rutas de Windows (ExitNode=%t)...", cfg.FullExitNode)
			if err := e.routingMgr.SetupClientRouting(remoteHost, cfg.FullExitNode); err != nil {
				e.log("WARN", "Aviso en configuración de rutas: %v", err)
			} else if cfg.FullExitNode {
				_ = wintunDev.SetDNSConfig()
				e.log("OK", "Redirección total de Internet activa (Netflix Exit Node).")
			}
		}

		// Send initial Handshakes
		e.sendClientHandshake()
	}

	// 4. Initialize NAT Traversal & Hole Punching Coordinator
	natPort := port
	if cfg.Role == RoleClient && e.udpConn != nil {
		if uAddr, ok := e.udpConn.LocalAddr().(*net.UDPAddr); ok && uAddr.Port > 0 {
			natPort = uAddr.Port
		}
	}

	e.natCoordinator = NewNATCoordinator(
		cfg.RoomName,
		cfg.Password,
		string(cfg.Role),
		cfg.Nickname,
		natPort,
		func(level, msg string) { e.log(level, "%s", msg) },
		func(sender string, role string, endpoints []EndpointCandidate) {
			e.handlePeerEndpointsDiscovered(sender, role, endpoints)
		},
		nil,
	)
	e.natCoordinator.SetCrypto(crypto)
	e.natCoordinator.SetOnHostClosed(func() {
		if e.config.Role == RoleClient {
			e.log("WARN", "El anfitrión ha cerrado la sala. Desconectando...")
			if e.eventFunc != nil {
				e.eventFunc("host_disconnected", DisconnectEvent{
					Reason:  "HOST_CLOSED",
					Title:   "Sala finalizada por el anfitrión",
					Message: "El anfitrión cerró la sala manualmente y finalizó la sesión.",
				})
			}
			go e.Stop()
		}
	})
	e.natCoordinator.SetOnSignalingStatus(func(online bool, errMsg string) {
		e.signalingOnline.Store(online)
		if !online {
			if e.config.Role == RoleHost {
				if !e.hasLocalInternet() {
					e.emitNetworkStatus("NO_INTERNET", "HOST_NO_INTERNET", "Se perdió tu conexión a Internet. La sala espera reconexión automática...", 0, 0)
				} else {
					e.emitNetworkStatus("RECONNECTING", "SIGNALING_LOST", "Reconectando señalización P2P...", 0, 0)
				}
			}
		} else if e.config.Role == RoleHost {
			e.emitNetworkStatus("OK", "RECOVERED", "Señalización P2P y conexión a Internet activas.", 0, 0)
		}
	})
	_ = e.natCoordinator.Start(e.udpConn)

	// 5. Initialize Universal LAN Discovery Relay (Minecraft Java, Bedrock, L4D2)
	e.relay = NewLANDiscoveryRelay(
		e.getLocalIP(),
		"10.8.0.1",
		func(packetType byte, payload []byte) error {
			return e.broadcastTunnelPacket(packetType, payload)
		},
		func(event LANGameEvent) {
			if event.HostNickname == "" {
				event.HostNickname = e.resolveNicknameByVPNIP(event.HostIP)
			}
			if event.IsLocal || event.HostIP == e.getLocalIP() {
				event.IsLocal = true
				if e.config.Nickname != "" {
					event.HostNickname = e.config.Nickname
				}
			}
			if event.ShouldLog {
				hostLabel := event.HostNickname
				if hostLabel == "" {
					hostLabel = event.HostIP
				}
				e.log("LAN", "Partida de %s hosteada por %s: '%s' (%s:%d)", event.Game, hostLabel, event.MOTD, event.HostIP, event.Port)
			}
			if e.eventFunc != nil {
				e.eventFunc("lan_game_found", event)
			}
		},
	)
	e.relay.SetLocalNickname(cfg.Nickname)
	e.relay.SetAllowLocalPublish(func() bool {
		if e.config.Role == RoleHost {
			return true
		}
		return e.clientHandshakeAcked.Load() && isValidClientVPNIP(e.getLocalIP())
	})
	e.relay.SetLogFunc(func(level, msg string) {
		e.log(level, "%s", msg)
	})
	e.relay.SetOnGameExpired(func(game string, hostIP string, port int) {
		if e.eventFunc != nil {
			e.eventFunc("lan_game_expired", map[string]any{"game": game, "hostIp": hostIP, "port": port})
		}
	})
	e.relay.SetWintunInjector(func(packet []byte) {
		e.writePacketToWintun(packet)
	})
	_ = e.relay.Start()

	newState := string(StateConnecting)
	if cfg.Role == RoleHost {
		newState = string(StateConnected)
	}
	e.mu.Lock()
	e.state = newState
	e.mu.Unlock()
	e.lastHostPacket.Store(time.Now().Unix())

	// 6. Start Background Workers
	go e.wintunToUDPWorker()
	go e.udpToWintunWorker()
	go e.telemetryTickWorker()
	if cfg.Role == RoleClient {
		// Aggressive initial handshake burst to connect under 150ms
		go func() {
			delays := []time.Duration{0, 60 * time.Millisecond, 180 * time.Millisecond, 400 * time.Millisecond, 800 * time.Millisecond}
			for _, d := range delays {
				if d > 0 {
					time.Sleep(d)
				}
				select {
				case <-e.stopChan:
					return
				default:
					if !e.clientHandshakeAcked.Load() {
						e.sendClientHandshake()
					}
				}
			}
		}()
		go e.clientPingWorker()
		e.notifyClientPeers(e.getLocalIP())
		e.log("INFO", "Buscando al Host '%s' y perforando NAT P2P...", cfg.RoomName)
	} else {
		go e.hostMaintenanceWorker()
		e.log("OK", "NexusLAN conectado. Sala '%s' en línea.", cfg.RoomName)
	}

	if e.eventFunc != nil {
		e.eventFunc("state_change", newState)
	}

	return nil
}

func isPrivateOrLANAddr(addr *net.UDPAddr) bool {
	if addr == nil || addr.IP == nil {
		return false
	}
	ip := addr.IP.To4()
	if ip == nil {
		return false
	}
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
}

func routeTypeForAddr(addr *net.UDPAddr) string {
	if addr == nil {
		return ""
	}
	if isPrivateOrLANAddr(addr) {
		return "LAN Directa"
	}
	return "P2P Directo"
}

// shouldDropNoisePacket filters non-IPv4 packets (e.g. IPv6 multicast/solicitation) and,
// when FullExitNode is disabled (LAN mode), drops Windows background noise (SSDP, NetBIOS, LLMNR, mDNS, IGMP)
// while preserving 10.8.0.0/24 unicast and game LAN discovery traffic (4445, 19132, 27015).
func shouldDropNoisePacket(packet []byte, fullExitNode bool) bool {
	if len(packet) < 20 {
		return true
	}
	if (packet[0] >> 4) != 4 {
		return true
	}
	if fullExitNode {
		return false
	}

	ihl := int(packet[0]&0x0F) * 4
	if ihl < 20 || len(packet) < ihl {
		return true
	}

	proto := packet[9]
	if proto == 2 { // IGMP
		return true
	}

	d0, d1, d2, d3 := packet[16], packet[17], packet[18], packet[19]
	if proto == 17 && len(packet) >= ihl+4 { // UDP
		srcPort := binary.BigEndian.Uint16(packet[ihl : ihl+2])
		dstPort := binary.BigEndian.Uint16(packet[ihl+2 : ihl+4])

		// NetBIOS Name Service / Datagram (UDP 137-138)
		if dstPort == 137 || dstPort == 138 || srcPort == 137 || srcPort == 138 {
			return true
		}
		// SSDP (239.255.255.250:1900)
		if d0 == 239 && d1 == 255 && d2 == 255 && d3 == 250 && dstPort == 1900 {
			return true
		}
		// LLMNR (224.0.0.252:5355)
		if d0 == 224 && d1 == 0 && d2 == 0 && d3 == 252 && dstPort == 5355 {
			return true
		}
		// mDNS (224.0.0.251:5353)
		if d0 == 224 && d1 == 0 && d2 == 0 && d3 == 251 && dstPort == 5353 {
			return true
		}
	}

	return false
}

func (e *VPNEngine) registerCandidate(addr *net.UDPAddr, kind string) bool {
	if addr == nil || addr.IP == nil || addr.Port <= 0 {
		return false
	}
	normKind := kind
	if isPrivateOrLANAddr(addr) {
		normKind = "lan"
	} else if normKind == "" {
		normKind = "public"
	}

	addrStr := addr.String()
	e.peerMu.Lock()
	defer e.peerMu.Unlock()

	for _, c := range e.candidates {
		if c.Addr.String() == addrStr {
			if normKind == "lan" {
				c.Kind = "lan"
			}
			return false
		}
	}

	cand := &endpointCandidate{
		Addr: addr,
		Kind: normKind,
	}
	if normKind == "lan" {
		e.candidates = append([]*endpointCandidate{cand}, e.candidates...)
		e.candidateAddrs = append([]*net.UDPAddr{addr}, e.candidateAddrs...)
	} else {
		e.candidates = append(e.candidates, cand)
		e.candidateAddrs = append(e.candidateAddrs, addr)
	}

	if e.hostUDPAddr == nil {
		e.hostUDPAddr = addr
		e.routeTypeVal.Store(routeTypeForAddr(addr))
	}
	return true
}

// recordCandidatePong records RTT for a responding candidate and applies anti-hairpinning + strict hysteresis/cooldown.
func (e *VPNEngine) recordCandidatePong(srcAddr *net.UDPAddr, rttUs int64, now time.Time) (switched bool, active *net.UDPAddr, routeType string) {
	if srcAddr == nil || srcAddr.IP == nil {
		return false, nil, ""
	}
	if rttUs < 1 {
		rttUs = 1
	}
	e.registerCandidate(srcAddr, "")

	const (
		switchCooldown      = 10 * time.Second
		requiredBetterCount = 3
		minBetterDeltaUs    = 15000 // 15 ms improvement threshold
	)

	srcStr := srcAddr.String()
	e.peerMu.Lock()
	var currentCand *endpointCandidate
	var respondingCand *endpointCandidate
	var curStr string
	if e.hostUDPAddr != nil {
		curStr = e.hostUDPAddr.String()
	}
	for _, c := range e.candidates {
		if c.Addr.String() == srcStr {
			if c.RTTUs == 0 {
				c.RTTUs = rttUs
			} else {
				c.RTTUs = (c.RTTUs*3 + rttUs) / 4
			}
			c.LastPongAt = now
			respondingCand = c
		}
		if curStr != "" && c.Addr.String() == curStr {
			currentCand = c
		}
	}

	// Track consecutive significantly-better pongs for the responding alternate candidate
	if respondingCand != nil && curStr != "" && respondingCand.Addr.String() != curStr {
		if currentCand != nil && currentCand.RTTUs > 0 {
			betterBy15ms := rttUs+minBetterDeltaUs <= currentCand.RTTUs
			betterBy25Pct := rttUs*4 <= currentCand.RTTUs*3
			if betterBy15ms || betterBy25Pct {
				respondingCand.BetterStreak++
			} else {
				respondingCand.BetterStreak = 0
			}
		} else {
			respondingCand.BetterStreak++
		}
	} else if respondingCand != nil && curStr != "" && respondingCand.Addr.String() == curStr {
		// Active candidate responded cleanly; decay alternate streaks
		for _, c := range e.candidates {
			if c != respondingCand && c.BetterStreak > 0 {
				c.BetterStreak = 0
			}
		}
	}

	// Pick best responsive candidate (preferring fresh <=3s responses and LAN to prevent router/ISP hairpinning)
	var best *endpointCandidate
	var bestScore int64
	var bestFresh bool
	for _, c := range e.candidates {
		if c.LastPongAt.IsZero() || now.Sub(c.LastPongAt) > 15*time.Second {
			continue
		}
		isFresh := now.Sub(c.LastPongAt) <= 3*time.Second
		eff := c.RTTUs
		if eff <= 0 {
			eff = 1
		}
		if c.Kind == "lan" {
			eff -= 3000 // 3 ms LAN preference bonus to prevent hairpinning
			if eff < 1 {
				eff = 1
			}
		}
		if best == nil || (isFresh && !bestFresh) || (isFresh == bestFresh && eff < bestScore) {
			best = c
			bestScore = eff
			bestFresh = isFresh
		}
	}

	if best != nil {
		shouldSwitch := false
		if e.hostUDPAddr == nil {
			shouldSwitch = true
		} else if best.Addr.String() != curStr {
			currentStale := currentCand == nil || currentCand.LastPongAt.IsZero() || now.Sub(currentCand.LastPongAt) > 3*time.Second
			inCooldown := !e.lastRouteSwitchAt.IsZero() && now.Sub(e.lastRouteSwitchAt) < switchCooldown
			// Anti-hairpinning LAN upgrade (WAN -> LAN) is allowed immediately on first discovery or outside cooldown
			lanUpgrade := best.Kind == "lan" && (currentCand == nil || currentCand.Kind != "lan") &&
				(currentCand == nil || currentCand.RTTUs == 0 || best.RTTUs <= currentCand.RTTUs+5000) &&
				(!inCooldown || e.lastRouteSwitchAt.IsZero())
			// Active endpoint roaming requires 3 consecutive significantly better pongs (15ms or 25%) + 10s cooldown
			significantlyFaster := !inCooldown && currentCand != nil && currentCand.RTTUs > 0 && best.RTTUs > 0 &&
				best.BetterStreak >= requiredBetterCount &&
				(best.RTTUs+minBetterDeltaUs <= currentCand.RTTUs || best.RTTUs*4 <= currentCand.RTTUs*3)

			if currentStale || lanUpgrade || significantlyFaster {
				shouldSwitch = true
			}
		}

		if shouldSwitch {
			e.hostUDPAddr = best.Addr
			e.lastRouteSwitchAt = now
			for _, c := range e.candidates {
				c.BetterStreak = 0
			}
			switched = true
		}
	}

	active = e.hostUDPAddr
	routeType = routeTypeForAddr(active)
	e.routeTypeVal.Store(routeType)
	e.peerMu.Unlock()
	return switched, active, routeType
}

// handlePeerEndpointsDiscovered handles signaling discovery to punch UDP holes and probe endpoints in parallel.
func (e *VPNEngine) handlePeerEndpointsDiscovered(_ string, role string, endpoints []EndpointCandidate) {
	// Strict role isolation: Clients only ever connect to HOST; Host only punches toward CLIENTs.
	if e.config.Role == RoleClient && role != string(RoleHost) {
		return
	}
	if e.config.Role == RoleHost && role != string(RoleClient) {
		return
	}
	var prevHostIP string
	if e.config.Role == RoleClient {
		e.peerMu.RLock()
		if e.hostUDPAddr != nil && e.hostUDPAddr.IP != nil {
			prevHostIP = e.hostUDPAddr.IP.String()
		}
		e.peerMu.RUnlock()
	}

	var resolved []*net.UDPAddr
	for _, ep := range endpoints {
		dstAddr, err := net.ResolveUDPAddr("udp4", ep.Addr)
		if err != nil {
			continue
		}
		resolved = append(resolved, dstAddr)

		if e.config.Role == RoleClient {
			e.registerCandidate(dstAddr, ep.Type)
		} else {
			// Host sends punch packet to client without poisoning UDP error counter
			_ = e.sendDirectNoErrCount(PacketTypePing, []byte("PUNCH"), dstAddr)
		}
	}

	if e.config.Role == RoleClient {
		e.peerMu.RLock()
		newHostIP := ""
		if e.hostUDPAddr != nil && e.hostUDPAddr.IP != nil {
			newHostIP = e.hostUDPAddr.IP.String()
		}
		e.peerMu.RUnlock()

		if newHostIP != "" && newHostIP != prevHostIP && e.config.FullExitNode && !e.routesPaused.Load() {
			e.routingMgr.RestoreOriginalRoutes()
			if err := e.routingMgr.SetupClientRouting(newHostIP, true); err != nil {
				e.log("WARN", "Aviso configurando Exit Node tras descubrimiento: %v", err)
			} else if dev := e.getWintunDevice(); dev != nil {
				_ = dev.SetDNSConfig()
				e.log("OK", "DNS y rutas de Exit Node aplicados tras enlace P2P.")
			}
		}
		// Fire parallel RTT probes (and handshake only while still connecting)
		if !e.clientHandshakeAcked.Load() {
			var probePayload [12]byte
			binary.LittleEndian.PutUint64(probePayload[0:8], uint64(time.Now().UnixNano()))
			for _, addr := range resolved {
				_ = e.sendDirectNoErrCount(PacketTypePing, probePayload[:], addr)
			}
			e.sendClientHandshake()
		}
	}
}

// wintunToUDPWorker drains bursts of packets from Wintun's 8 MiB ring buffer and routes them with zero hot-path allocations.
func (e *VPNEngine) wintunToUDPWorker() {
	session := e.wintunDevice.Session
	waitEvent := session.ReadWaitEvent()
	encBuf := make([]byte, 0, HeaderSize+2048+64)
	isHost := e.config.Role == RoleHost
	fullExit := e.config.FullExitNode

	for {
		select {
		case <-e.stopChan:
			return
		default:
		}

		drained := 0
		for {
			packet, err := session.ReceivePacket()
			if err != nil {
				break
			}
			drained++

			if !shouldDropNoisePacket(packet, fullExit) {
				// Offload outbound Minecraft Java multicast inspection (224.0.2.60:4445) off the hot path
				if e.relay != nil && len(packet) >= 28 && packet[9] == 17 &&
					packet[16] == 224 && packet[17] == 0 && packet[18] == 2 && packet[19] == 60 {
					pktCopy := make([]byte, len(packet))
					copy(pktCopy, packet)
					go e.relay.InspectOutboundWintunPacket(pktCopy)
				}

				encrypted, encErr := e.crypto.EncryptPacketTo(encBuf, PacketTypeData, packet)
				if encErr == nil {
					encBuf = encrypted[:0]
					if isHost {
						// Host acts as a Virtual Switch: inspect destination IP bytes directly (no string alloc)
						d0, d1, d2, d3 := packet[16], packet[17], packet[18], packet[19]
						if (d0 == 255 && d1 == 255 && d2 == 255 && d3 == 255) || d3 == 255 || d0 >= 224 {
							e.broadcastRaw(encrypted)
						} else if d0 == 10 && d1 == 8 && d2 == 0 {
							if targetAddr := e.peerAddrByOctet[d3].Load(); targetAddr != nil {
								if conn := e.getUDPConn(); conn != nil {
									n, wErr := conn.WriteToUDP(encrypted, targetAddr)
									e.recordUDPWrite(wErr)
									if wErr == nil {
										e.bandwidth.AddBytesOut(uint64(n))
									}
								}
							} else if d3 >= 2 && d3 <= 254 {
								e.dropsNoPeer.Add(1)
							}
						}
					} else {
						// Client sends all tunnel traffic to selected best Host endpoint
						e.peerMu.RLock()
						hostAddr := e.hostUDPAddr
						e.peerMu.RUnlock()
						if conn := e.getUDPConn(); hostAddr != nil && conn != nil {
							n, wErr := conn.WriteToUDP(encrypted, hostAddr)
							e.recordUDPWrite(wErr)
							if wErr == nil {
								e.bandwidth.AddBytesOut(uint64(n))
							}
						}
					}
				}
			}

			session.ReleaseReceivePacket(packet)
			if drained >= 256 {
				// Yield briefly to check stopChan on sustained saturation bursts
				break
			}
		}

		if drained == 0 {
			windows.WaitForSingleObject(waitEvent, 100)
		}
	}
}

func (e *VPNEngine) ensureControlWorker(isHost bool) {
	e.ctrlOnce.Do(func() {
		if e.ctrlCh == nil {
			e.ctrlCh = make(chan controlPacket, 256)
		}
		go e.controlPacketWorker(isHost)
	})
}

// controlPacketWorker processes slow control-plane packets (Handshake, Discovery, PeerList, Disconnect)
// asynchronously so udpToWintunWorker never stalls draining PacketTypeData or PacketTypePing.
func (e *VPNEngine) controlPacketWorker(isHost bool) {
	ctrlFwdBuf := make([]byte, 0, HeaderSize+65535)
	for {
		select {
		case <-e.stopChan:
			return
		case pkt := <-e.ctrlCh:
			switch pkt.pType {
			case PacketTypeDiscovery:
				ctrlFwdBuf = e.handleInboundDiscoveryPacket(pkt.srcAddr, pkt.payload, ctrlFwdBuf, isHost)

			case PacketTypeHandshake:
				if isHost {
					e.handleHostHandshake(pkt.srcAddr, pkt.payload, pkt.senderSalt)
				}

			case PacketTypeHandshakeAck:
				e.handleClientHandshakeAck(pkt.srcAddr, pkt.payload, pkt.senderSalt)

			case PacketTypePeerList:
				var peerList []ConnectedPeer
				if json.Unmarshal(pkt.payload, &peerList) == nil {
					hostStatus := "online"
					if e.reconnectingSince.Load() > 0 {
						hostStatus = "reconnecting"
					}
					hostPing := int64(-1)
					if e.lastPongNano.Load() > 0 {
						hostPing = e.pingMs.Load()
					}
					if len(peerList) > 0 && peerList[0].IsHost {
						peerList[0].PingMs = hostPing
						peerList[0].Status = hostStatus
					}
					e.peersMu.Lock()
					e.clientPeers = peerList
					e.peersMu.Unlock()
					if e.eventFunc != nil {
						e.eventFunc("peers_update", peerList)
					}
				}

			case PacketTypeDisconnect:
				e.handleInboundDisconnectPacket(pkt.srcAddr, pkt.payload, pkt.senderSalt, isHost)
			}
		}
	}
}

func (e *VPNEngine) handleInboundDisconnectPacket(srcAddr *net.UDPAddr, payload []byte, senderSalt uint32, isHost bool) {
	reason := strings.TrimSpace(string(payload))
	if !isHost {
		// Clients MUST ONLY disconnect on an authentic "HOST_CLOSED" sent by the verified Host.
		// Never allow a stray "CLIENT_LEFT" packet from another Client to kick this Client!
		if reason != "HOST_CLOSED" {
			return
		}
		if e.hasHostSalt.Load() && senderSalt != 0 && senderSalt != e.hostSenderSalt.Load() {
			return
		}
		if !e.hasHostSalt.Load() && srcAddr != nil {
			e.peerMu.RLock()
			knownHost := e.hostUDPAddr
			e.peerMu.RUnlock()
			if knownHost != nil && knownHost.String() != srcAddr.String() {
				return
			}
		}
		e.log("WARN", "El anfitrión ha cerrado la sala (%s). Desconectando...", reason)
		if e.eventFunc != nil {
			e.eventFunc("host_disconnected", DisconnectEvent{
				Reason:  "HOST_CLOSED",
				Title:   "Sala finalizada por el anfitrión",
				Message: "El anfitrión cerró la sala manualmente y finalizó la sesión.",
			})
		}
		go e.Stop()
		return
	}

	if srcAddr == nil {
		return
	}
	clientID := ""
	if strings.HasPrefix(reason, "CLIENT_LEFT:") {
		clientID = strings.TrimSpace(strings.TrimPrefix(reason, "CLIENT_LEFT:"))
	}

	var oldSalt uint32
	var hasSalt bool
	var removedIP string
	peerNick := "Jugador"
	removed := false

	e.peersMu.Lock()
	var targetPeer *PeerSession
	if clientID != "" {
		for ip, peer := range e.peersByIP {
			if peer != nil && peer.ClientID == clientID {
				removedIP = ip
				targetPeer = peer
				break
			}
		}
	} else if ip, exists := e.peersByAddr[srcAddr.String()]; exists {
		if peer, pExists := e.peersByIP[ip]; pExists && peer != nil {
			// Verify senderSalt matches peer session so a stale NAT/stray packet cannot kick another peer
			if !peer.HasSenderSalt || senderSalt == 0 || peer.LastSenderSalt == senderSalt {
				removedIP = ip
				targetPeer = peer
			}
		}
	}

	if targetPeer != nil && removedIP != "" {
		peerNick = targetPeer.Nickname
		oldSalt = targetPeer.LastSenderSalt
		hasSalt = targetPeer.HasSenderSalt
		if parsed := net.ParseIP(removedIP).To4(); parsed != nil && parsed[0] == 10 && parsed[1] == 8 && parsed[2] == 0 {
			e.peerAddrByOctet[parsed[3]].Store(nil)
		}
		if targetPeer.UDPAddr != nil {
			delete(e.peersByAddr, targetPeer.UDPAddr.String())
		}
		delete(e.peersByAddr, srcAddr.String())
		delete(e.peersByIP, removedIP)
		removed = true
	}
	e.peersMu.Unlock()

	if removed {
		if hasSalt && e.crypto != nil {
			e.crypto.ResetReplayWindow(oldSalt)
		}
		e.log("INFO", "Jugador '%s' se ha desconectado de la sala.", peerNick)
		e.notifyPeersUpdate()
		e.broadcastPeerList()
	}
}

// udpToWintunWorker receives encrypted UDP datagrams, decrypts them in-place, and handles fast-path switching/injection.
func (e *VPNEngine) udpToWintunWorker() {
	buf := make([]byte, 65535)
	decBuf := make([]byte, 0, 65535)
	fwdBuf := make([]byte, 0, HeaderSize+65535)
	pongBuf := make([]byte, 0, HeaderSize+256)
	isHost := e.config.Role == RoleHost
	e.ensureControlWorker(isHost)

	for {
		select {
		case <-e.stopChan:
			return
		default:
		}

		conn := e.getUDPConn()
		if conn == nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, srcAddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			if isTransientUDPReadError(err) {
				var netErr net.Error
				if !(errors.As(err, &netErr) && netErr.Timeout()) {
					e.udpReadTransientErrs.Add(1)
				}
			}
			continue
		}
		if n < HeaderSize {
			continue
		}

		e.bandwidth.AddBytesIn(uint64(n))

		// Check if STUN packet: Binding Success Response (0x0101) with Magic Cookie (0x2112A442)
		if n >= 20 && binary.BigEndian.Uint16(buf[0:2]) == 0x0101 && binary.BigEndian.Uint32(buf[4:8]) == 0x2112A442 {
			if e.natCoordinator != nil {
				e.natCoordinator.HandleSTUNResponse(buf[:n])
			}
			continue
		}

		// Decrypt packet in-place and capture authenticated senderSalt
		pType, payload, senderSalt, decErr := e.crypto.DecryptPacketWithSaltTo(decBuf, buf[:n])
		if decErr != nil {
			if errors.Is(decErr, ErrReplayRejected) {
				e.dropsReplay.Add(1)
			} else {
				e.dropsDecrypt.Add(1)
			}
			continue // Drop invalid, replayed, or non-matching password packets
		}
		if cap(payload) > cap(decBuf) {
			decBuf = payload[:0]
		}

		// Update liveness WITHOUT allowing seq==0 probes to hijack peer return routes
		if isHost {
			switch pType {
			case PacketTypePing:
				if len(payload) >= 12 && binary.LittleEndian.Uint32(payload[8:12]) > 0 {
					// Sequenced active heartbeat ping: refresh LastSeen, optional client-reported RTT, and anti-regression migration
					reportedPingMs := int64(-1)
					if len(payload) >= 16 {
						reportedRTTUs := binary.LittleEndian.Uint32(payload[12:16])
						if reportedRTTUs > 0 && reportedRTTUs < 5_000_000 {
							reportedPingMs = int64(reportedRTTUs) / 1000
						}
					}
					e.touchOrMigratePeerByTrafficWithPing(srcAddr, senderSalt, reportedPingMs)
				} else {
					// Candidate probe (seq == 0 / "PUNCH"): NEVER mutate peer.UDPAddr; only refresh if exact match
					e.updatePeerLastSeen(srcAddr)
				}
			case PacketTypeData:
				e.touchOrMigratePeerByTraffic(srcAddr, senderSalt)
			case PacketTypeDiscovery, PacketTypeHandshake:
				e.updatePeerLastSeen(srcAddr)
			}
		} else {
			// On Client, only trust Host-originated packet types for liveness/hostUDPAddr (never stray client pings/disconnects)
			isHostPacketType := pType == PacketTypeHandshakeAck || pType == PacketTypePong ||
				pType == PacketTypePeerList || pType == PacketTypeDiscovery || pType == PacketTypeData
			fromPinnedHost := !e.hasHostSalt.Load() || senderSalt == 0 || senderSalt == e.hostSenderSalt.Load()
			if isHostPacketType && fromPinnedHost {
				e.peerMu.Lock()
				if e.hostUDPAddr == nil && srcAddr != nil {
					e.hostUDPAddr = srcAddr
					e.routeTypeVal.Store(routeTypeForAddr(srcAddr))
				}
				e.peerMu.Unlock()
				e.lastHostPacket.Store(time.Now().Unix())
				e.markHostConnectionHealthy()
			}
		}

		switch pType {
		case PacketTypeData:
			if len(payload) >= 20 && (payload[0]>>4) == 4 {
				if isHost {
					// Fast anti-spoofing: verify source IP matches the virtual IP assigned to srcAddr
					if !e.fastValidatePeerSourceIP(srcAddr, payload) {
						expectedSrcIP, actualSrcIP, srcOK := e.validatePeerSourceIP(srcAddr, payload)
						if !srcOK {
							e.dropsAntiSpoof.Add(1)
							e.netMu.Lock()
							shouldLogSpoof := time.Since(e.lastSpoofLogAt) > 5*time.Second
							if shouldLogSpoof {
								e.lastSpoofLogAt = time.Now()
							}
							e.netMu.Unlock()
							if shouldLogSpoof {
								addrStr := "<nil>"
								if srcAddr != nil {
									addrStr = srcAddr.String()
								}
								e.log("WARN", "Paquete IP descartado por suplantación de origen (%s != %s desde %s)", actualSrcIP, expectedSrcIP, addrStr)
							}
							continue
						}
					}

					d0, d1, d2, d3 := payload[16], payload[17], payload[18], payload[19]
					isHostDst := d0 == 10 && d1 == 8 && d2 == 0 && d3 == 1
					isBcastDst := (d0 == 255 && d1 == 255 && d2 == 255 && d3 == 255) || d3 == 255 || d0 >= 224

					if isHostDst || e.config.FullExitNode {
						e.writePacketToWintun(payload)
					}

					if isBcastDst {
						encrypted, encErr := e.crypto.EncryptPacketTo(fwdBuf, PacketTypeData, payload)
						if encErr == nil {
							fwdBuf = encrypted[:0]
							e.broadcastRawExcept(encrypted, srcAddr)
						}
					} else if !isHostDst && d0 == 10 && d1 == 8 && d2 == 0 {
						if targetAddr := e.peerAddrByOctet[d3].Load(); targetAddr != nil {
							encrypted, encErr := e.crypto.EncryptPacketTo(fwdBuf, PacketTypeData, payload)
							if encErr == nil {
								fwdBuf = encrypted[:0]
								if _, wErr := conn.WriteToUDP(encrypted, targetAddr); wErr == nil {
									e.bandwidth.AddBytesOut(uint64(len(encrypted)))
								}
							}
						} else if d3 >= 2 && d3 <= 254 {
							e.dropsNoPeer.Add(1)
						}
					}
				} else {
					// Client writes packet into its own Wintun interface
					e.writePacketToWintun(payload)
				}
			}

		case PacketTypePing:
			// ONLY the Host echoes PacketTypePong so a Client can never be mistaken for the Host by another peer.
			if isHost && srcAddr != nil && e.crypto != nil {
				if encrypted, encErr := e.crypto.EncryptPacketTo(pongBuf, PacketTypePong, payload); encErr == nil {
					pongBuf = encrypted[:0]
					_, _ = conn.WriteToUDP(encrypted, srcAddr)
				}
			}

		case PacketTypePong:
			e.handleInboundPong(srcAddr, payload)

		case PacketTypeDiscovery, PacketTypeHandshake, PacketTypeHandshakeAck, PacketTypePeerList, PacketTypeDisconnect:
			payloadCopy := make([]byte, len(payload))
			copy(payloadCopy, payload)
			var srcCopy *net.UDPAddr
			if srcAddr != nil {
				ipCopy := make(net.IP, len(srcAddr.IP))
				copy(ipCopy, srcAddr.IP)
				srcCopy = &net.UDPAddr{IP: ipCopy, Port: srcAddr.Port, Zone: srcAddr.Zone}
			}
			select {
			case e.ctrlCh <- controlPacket{pType: pType, srcAddr: srcCopy, senderSalt: senderSalt, payload: payloadCopy}:
			default:
				// Control channel saturated; drop non-critical control frame rather than stalling data plane
			}
		}
	}
}

func (e *VPNEngine) handleInboundPong(srcAddr *net.UDPAddr, payload []byte) {
	if len(payload) < 8 {
		return
	}
	now := time.Now()
	sentNano := int64(binary.LittleEndian.Uint64(payload[:8]))
	rttUs := (now.UnixNano() - sentNano) / 1000
	if rttUs < 0 || rttUs >= 2_000_000 {
		return
	}

	var pingSeq uint32
	if len(payload) >= 12 {
		pingSeq = binary.LittleEndian.Uint32(payload[8:12])
	}

	switched, newActive, routeType := e.recordCandidatePong(srcAddr, rttUs, now)
	if switched && newActive != nil {
		e.log("INFO", "Ruta P2P optimizada -> %s (%s, %.1f ms)", newActive.String(), routeType, float64(rttUs)/1000.0)
		if e.config.FullExitNode && !e.routesPaused.Load() && newActive.IP != nil {
			go func(ip string) {
				e.routingMgr.RestoreOriginalRoutes()
				if err := e.routingMgr.SetupClientRouting(ip, true); err == nil {
					if dev := e.getWintunDevice(); dev != nil {
						_ = dev.SetDNSConfig()
					}
				}
			}(newActive.IP.String())
		}
	}

	// Candidate probes use pingSeq == 0 and must NEVER pollute active tunnel jitter or packet loss.
	if pingSeq > 0 {
		e.recordPongTelemetry(rttUs, pingSeq)
		return
	}

	// Allow an initial active-endpoint probe to populate pingMs only until first sequenced pong arrives.
	if e.pingMs.Load() == 0 {
		e.peerMu.RLock()
		isActiveSrc := e.hostUDPAddr != nil && srcAddr != nil && e.hostUDPAddr.String() == srcAddr.String()
		e.peerMu.RUnlock()
		if isActiveSrc {
			e.pingMs.Store(rttUs / 1000)
		}
	}
}

func (e *VPNEngine) handleInboundDiscoveryPacket(srcAddr *net.UDPAddr, payload []byte, fwdBuf []byte, isHost bool) []byte {
	if !isHost {
		if e.relay != nil {
			e.relay.HandleInboundDiscovery(payload)
		}
		return fwdBuf
	}

	if srcAddr == nil {
		return fwdBuf
	}

	e.peersMu.RLock()
	peerIP, known := e.peersByAddr[srcAddr.String()]
	peerNick := ""
	if known {
		if p, ok := e.peersByIP[peerIP]; ok && p != nil {
			peerNick = p.Nickname
		}
	}
	e.peersMu.RUnlock()
	if !known || !isValidVPNSubnetIP(peerIP) {
		return fwdBuf
	}
	if peerNick == "" {
		peerNick = peerIP
	}

	var msg LANDiscoveryMessage
	if json.Unmarshal(payload, &msg) != nil {
		matches := javaMOTDRegex.FindSubmatch(payload)
		if len(matches) < 3 {
			return fwdBuf
		}
		port, _ := strconv.Atoi(string(matches[2]))
		msg = LANDiscoveryMessage{
			Action:     "announce",
			Game:       "minecraft_java",
			Port:       port,
			MOTD:       string(matches[1]),
			RawPayload: payload,
		}
	}
	if !isValidTCPUDPPort(msg.Port) {
		return fwdBuf
	}

	// Host authority: always overwrite self-reported IP and nickname with authenticated session values.
	msg.HostIP = peerIP
	msg.HostNickname = peerNick

	if !e.acceptHostPeerDiscovery(peerIP, msg) {
		return fwdBuf
	}

	sanitized, err := json.Marshal(msg)
	if err != nil {
		return fwdBuf
	}

	if e.relay != nil {
		e.relay.HandleInboundDiscovery(sanitized)
	}
	if e.crypto != nil {
		encrypted, encErr := e.crypto.EncryptPacketTo(fwdBuf, PacketTypeDiscovery, sanitized)
		if encErr == nil {
			fwdBuf = encrypted[:0]
			e.broadcastRawExcept(encrypted, srcAddr)
		}
	}
	return fwdBuf
}

func (e *VPNEngine) acceptHostPeerDiscovery(peerIP string, msg LANDiscoveryMessage) bool {
	now := time.Now()
	slotKey := msg.Game + ":" + normalizeMOTDKey(msg.MOTD)
	if msg.Action == "closed" {
		e.hostDiscoveryMu.Lock()
		if slots, ok := e.hostDiscoveryByPeer[peerIP]; ok {
			delete(slots, slotKey)
			if len(slots) == 0 {
				delete(e.hostDiscoveryByPeer, peerIP)
			}
		}
		e.hostDiscoveryMu.Unlock()
		return true
	}

	e.hostDiscoveryMu.Lock()
	defer e.hostDiscoveryMu.Unlock()
	if e.hostDiscoveryByPeer == nil {
		e.hostDiscoveryByPeer = make(map[string]map[string]hostDiscoverySlot)
	}
	slots := e.hostDiscoveryByPeer[peerIP]
	if slots == nil {
		slots = make(map[string]hostDiscoverySlot)
		e.hostDiscoveryByPeer[peerIP] = slots
	}
	for k, s := range slots {
		if now.Sub(s.LastSeen) > 7*time.Second {
			delete(slots, k)
		}
	}
	if _, exists := slots[slotKey]; !exists && len(slots) >= maxGamesPerPeer {
		return false
	}
	slots[slotKey] = hostDiscoverySlot{Port: msg.Port, LastSeen: now}
	return true
}

func (e *VPNEngine) handleHostHandshake(srcAddr *net.UDPAddr, payload []byte, senderSalt uint32) {
	var hs HandshakeMessage
	nick := "Jugador"
	clientID := ""
	var hw HardwareInfo
	if err := json.Unmarshal(payload, &hs); err == nil && hs.Nickname != "" {
		nick = hs.Nickname
		clientID = strings.TrimSpace(hs.ClientID)
		hw = hs.Hardware
	} else {
		str := strings.TrimSpace(string(payload))
		if str != "" {
			nick = str
		}
	}
	if clientID == "" && srcAddr != nil {
		clientID = "addr:" + srcAddr.String()
	}
	assignedIP, isNew, assignErr := e.assignOrUpdateClient(srcAddr, clientID, nick, hw)
	if assignErr != nil {
		e.log("WARN", "Handshake rechazado para '%s': %v", nick, assignErr)
		return
	}
	e.trackPeerSenderSalt(assignedIP, senderSalt)
	_ = e.sendDirect(PacketTypeHandshakeAck, []byte(assignedIP), srcAddr)

	// Always send full current peer list directly to the handshaking client so bursts/reconnects never lose peers.
	if listBytes, mErr := json.Marshal(e.GetConnectedPeers()); mErr == nil {
		_ = e.sendDirect(PacketTypePeerList, listBytes, srcAddr)
	}

	// Send immediate snapshot of all currently active LAN worlds so newly joined players see worlds right away.
	if e.relay != nil {
		for _, ann := range e.relay.GetActiveAnnouncements() {
			_ = e.sendDirect(PacketTypeDiscovery, ann, srcAddr)
		}
	}

	if isNew {
		e.log("INFO", "Jugador '%s' conectado con IP virtual %s", nick, assignedIP)
		e.notifyPeersUpdate()
		e.broadcastPeerList()
	}
}

func (e *VPNEngine) handleClientHandshakeAck(srcAddr *net.UDPAddr, payload []byte, senderSalt uint32) {
	assignedIP := strings.TrimSpace(string(payload))
	if !isValidClientVPNIP(assignedIP) {
		e.log("WARN", "HandshakeAck rechazado: IP asignada inválida (%q)", assignedIP)
		return
	}

	if senderSalt != 0 {
		e.hostSenderSalt.Store(senderSalt)
		e.hasHostSalt.Store(true)
	}

	firstAck := e.clientHandshakeAcked.CompareAndSwap(false, true)
	if firstAck {
		e.pingTrackerMu.Lock()
		e.pingWindow = [pingLossWindowSize]pingSample{}
		e.pingTrackerMu.Unlock()
		e.lastPongNano.Store(0)
		e.packetLossBits.Store(0)
	}

	e.registerCandidate(srcAddr, "")
	e.peerMu.Lock()
	if srcAddr != nil && (e.hostUDPAddr == nil || (isPrivateOrLANAddr(srcAddr) && !isPrivateOrLANAddr(e.hostUDPAddr))) {
		e.hostUDPAddr = srcAddr
		e.routeTypeVal.Store(routeTypeForAddr(srcAddr))
	}
	e.peerMu.Unlock()
	e.lastHostPacket.Store(time.Now().Unix())

	if assignedIP != "" && assignedIP != e.getLocalIP() {
		e.setLocalIP(assignedIP)
		if dev := e.getWintunDevice(); dev != nil {
			_ = dev.ConfigureIP(assignedIP, "255.255.255.0")
		}
		e.log("OK", "¡Conexión establecida con éxito con el Host! IP asignada: %s/24", assignedIP)
	}
	if e.relay != nil {
		e.relay.SetLocalIP(assignedIP)
		e.relay.SetPeerIP("10.8.0.1")
	}

	connectedState := string(StateConnected)
	e.mu.Lock()
	e.state = connectedState
	e.mu.Unlock()

	if e.eventFunc != nil {
		e.eventFunc("state_change", connectedState)
		e.eventFunc("telemetry_update", e.GetStats())
	}

	e.peersMu.RLock()
	knownCount := len(e.clientPeers)
	e.peersMu.RUnlock()
	if knownCount <= 2 {
		e.notifyClientPeers(assignedIP)
	}
}

func (e *VPNEngine) recordPongTelemetry(rttUs int64, pingSeq uint32) {
	now := time.Now()
	rttMs := rttUs / 1000
	e.pingMs.Store(rttMs)
	e.lastPongNano.Store(now.UnixNano())

	prevRTTUs := e.lastRTTUs.Swap(rttUs)
	if prevRTTUs > 0 {
		diffMs := math.Abs(float64(rttUs-prevRTTUs)) / 1000.0
		prevJitter := math.Float64frombits(e.jitterBits.Load())
		nextJitter := prevJitter + (diffMs-prevJitter)/4.0
		if prevJitter == 0 {
			nextJitter = diffMs
		}
		e.jitterBits.Store(math.Float64bits(nextJitter))
	}

	if pingSeq > 0 {
		e.pingTrackerMu.Lock()
		slot := &e.pingWindow[pingSeq%pingLossWindowSize]
		if slot.seq == pingSeq {
			slot.acked = true
		}
		lossPct := e.computePacketLossLocked(now)
		e.pingTrackerMu.Unlock()
		e.packetLossBits.Store(math.Float64bits(lossPct))
	}
}

func (e *VPNEngine) computePacketLossLocked(now time.Time) float64 {
	const pingExpiry = 2 * time.Second
	var total, lost, expiredOnly int
	for i := range e.pingWindow {
		s := e.pingWindow[i]
		if s.seq == 0 {
			continue
		}
		if s.acked {
			total++
		} else if now.Sub(s.sentAt) > pingExpiry {
			total++
			lost++
			expiredOnly++
		}
	}
	if total == 0 {
		return 0
	}
	// If few pings have settled yet and a valid pong was received recently (< 3s), avoid false loss spikes.
	if expiredOnly < 2 && total < 4 {
		lastPong := e.lastPongNano.Load()
		if lastPong > 0 && now.Sub(time.Unix(0, lastPong)) < 3*time.Second {
			return 0
		}
	}
	return math.Round((float64(lost)*100.0/float64(total))*10) / 10
}

func (e *VPNEngine) fastValidatePeerSourceIP(srcAddr *net.UDPAddr, payload []byte) bool {
	if srcAddr == nil || len(payload) < 20 || payload[12] != 10 || payload[13] != 8 || payload[14] != 0 {
		return false
	}
	octet := payload[15]
	if octet < 2 || octet > 254 {
		return false
	}
	expectedAddr := e.peerAddrByOctet[octet].Load()
	return expectedAddr != nil && expectedAddr.Port == srcAddr.Port && expectedAddr.IP.Equal(srcAddr.IP)
}

// writePacketToWintun writes an unencrypted IP packet into the local Wintun ring buffer.
func (e *VPNEngine) writePacketToWintun(payload []byte) {
	dev := e.getWintunDevice()
	if dev == nil {
		return
	}
	sendPacket, err := dev.Session.AllocateSendPacket(len(payload))
	if err == nil {
		copy(sendPacket, payload)
		dev.Session.SendPacket(sendPacket)
	} else {
		e.dropsWintunFull.Add(1)
	}
}

func (e *VPNEngine) validatePeerSourceIP(srcAddr *net.UDPAddr, payload []byte) (expectedIP string, actualIP string, ok bool) {
	if srcAddr == nil || len(payload) < 20 || (payload[0]>>4) != 4 {
		return "", "", false
	}
	actualIP = net.IPv4(payload[12], payload[13], payload[14], payload[15]).String()
	e.peersMu.RLock()
	expectedIP, known := e.peersByAddr[srcAddr.String()]
	e.peersMu.RUnlock()
	if !known || actualIP != expectedIP {
		return expectedIP, actualIP, false
	}
	return expectedIP, actualIP, true
}

func isValidClientVPNIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return false
	}
	return ip[0] == 10 && ip[1] == 8 && ip[2] == 0 && ip[3] >= 2 && ip[3] <= 254
}

func (e *VPNEngine) setPeerOctetAddr(vpnIP string, addr *net.UDPAddr) {
	if ip := net.ParseIP(vpnIP).To4(); ip != nil && ip[0] == 10 && ip[1] == 8 && ip[2] == 0 {
		e.peerAddrByOctet[ip[3]].Store(addr)
	}
}

// maybeMigratePeerAddrLocked updates peer.UDPAddr under e.peersMu while enforcing the anti-regression LAN->WAN rule:
// if a peer already has an active private LAN route with traffic in the last 5s, never regress it to a public/WAN IP.
func (e *VPNEngine) maybeMigratePeerAddrLocked(peer *PeerSession, newAddr *net.UDPAddr, now time.Time) bool {
	if peer == nil || newAddr == nil {
		return false
	}
	newStr := newAddr.String()
	newIsLAN := isPrivateOrLANAddr(newAddr)

	if peer.UDPAddr != nil && peer.UDPAddr.String() == newStr {
		peer.LastSeen = now
		if newIsLAN {
			peer.LastLANSeen = now
		}
		return false
	}

	if peer.UDPAddr != nil && isPrivateOrLANAddr(peer.UDPAddr) && !newIsLAN {
		lastLAN := peer.LastLANSeen
		if lastLAN.IsZero() {
			lastLAN = peer.LastSeen
		}
		if now.Sub(lastLAN) < 5*time.Second {
			// Keep the healthy LAN return path; do not regress to WAN hairpinning
			peer.LastSeen = now
			return false
		}
	}

	if peer.UDPAddr != nil {
		delete(e.peersByAddr, peer.UDPAddr.String())
	}
	peer.UDPAddr = newAddr
	peer.LastSeen = now
	if newIsLAN {
		peer.LastLANSeen = now
	}
	e.peersByAddr[newStr] = peer.VPNIP
	e.setPeerOctetAddr(peer.VPNIP, newAddr)
	return true
}

// assignOrUpdateClient allocates or refreshes a virtual IP for a client keyed by ClientID.
// Returns the assigned virtual IP, true if newly connected, or an error if the room pool is full.
func (e *VPNEngine) assignOrUpdateClient(addr *net.UDPAddr, clientID string, nickname string, hw HardwareInfo) (string, bool, error) {
	if addr == nil {
		return "", false, errors.New("nil UDP address")
	}

	e.peersMu.Lock()
	defer e.peersMu.Unlock()

	now := time.Now()
	addrStr := addr.String()

	// 1. Match existing peer strictly by unique per-session ClientID (prevents nickname hijacking)
	if clientID != "" {
		for ip, peer := range e.peersByIP {
			if peer.ClientID == clientID {
				e.maybeMigratePeerAddrLocked(peer, addr, now)
				peer.Status = "online"
				peer.Nickname = nickname
				if hw.CPU != "" {
					peer.Hardware = hw
				}
				return ip, false, nil
			}
		}
	}

	// 2. Check if exact UDP address already had an entry with matching or empty ClientID
	if ip, exists := e.peersByAddr[addrStr]; exists {
		if peer, pExists := e.peersByIP[ip]; pExists {
			if peer.ClientID == "" || clientID == "" || peer.ClientID == clientID {
				if peer.ClientID == "" {
					peer.ClientID = clientID
				}
				peer.LastSeen = now
				if isPrivateOrLANAddr(addr) {
					peer.LastLANSeen = now
				}
				peer.Status = "online"
				peer.Nickname = nickname
				if hw.CPU != "" {
					peer.Hardware = hw
				}
				e.setPeerOctetAddr(ip, addr)
				return ip, false, nil
			}
			// Different ClientID on same NAT port: clean up stale peer and its replay window before assigning fresh session
			if peer.HasSenderSalt && e.crypto != nil {
				e.crypto.ResetReplayWindow(peer.LastSenderSalt)
			}
			e.setPeerOctetAddr(ip, nil)
			delete(e.peersByIP, ip)
			delete(e.peersByAddr, addrStr)
		}
	}

	// 3. Allocate next free IP in 10.8.0.2..10.8.0.254 without overwriting active peers
	assigned := ""
	for i := 0; i < 253; i++ {
		if e.nextHostIP < 2 || e.nextHostIP > 254 {
			e.nextHostIP = 2
		}
		candidate := fmt.Sprintf("10.8.0.%d", e.nextHostIP)
		if e.nextHostIP == 254 {
			e.nextHostIP = 2
		} else {
			e.nextHostIP++
		}
		if _, used := e.peersByIP[candidate]; !used {
			assigned = candidate
			break
		}
	}
	if assigned == "" {
		return "", false, errors.New("sala llena: subred 10.8.0.0/24 sin direcciones IP disponibles")
	}

	if hw.PublicIP == "" || hw.PublicIP == "No detectada" || hw.PublicIP == "Detectando..." {
		remoteIP := addr.IP.String()
		if !strings.HasPrefix(remoteIP, "127.") && !strings.HasPrefix(remoteIP, "10.") {
			hw.PublicIP = remoteIP
		}
	}

	// Perform remote GeoIP enrichment if country was not resolved on client yet
	if hw.CPU != "" && (hw.Country == "" || hw.Country == "Consultando..." || hw.Country == "Desconocido") && hw.PublicIP != "" && hw.PublicIP != "No detectada" {
		go func(targetIP string, targetVPNIP string) {
			country, city := ResolveIPLocation(targetIP)
			e.peersMu.Lock()
			if p, ok := e.peersByIP[targetVPNIP]; ok {
				p.Hardware.Country = country
				if city != "" {
					p.Hardware.City = city
				}
			}
			e.peersMu.Unlock()
			e.broadcastPeerList()
			e.notifyPeersUpdate()
		}(hw.PublicIP, assigned)
	}

	var lastLAN time.Time
	if isPrivateOrLANAddr(addr) {
		lastLAN = now
	}
	session := &PeerSession{
		ClientID:    clientID,
		Nickname:    nickname,
		VPNIP:       assigned,
		UDPAddr:     addr,
		LastSeen:    now,
		LastLANSeen: lastLAN,
		PingMs:      -1,
		Status:      "online",
		Hardware:    hw,
	}

	e.peersByIP[assigned] = session
	e.peersByAddr[addrStr] = assigned
	e.setPeerOctetAddr(assigned, addr)
	return assigned, true, nil
}

// trackPeerSenderSalt binds the latest senderSalt to a peer session and purges its previous replay window on reconnect.
func (e *VPNEngine) trackPeerSenderSalt(vpnIP string, senderSalt uint32) {
	var staleSalt uint32
	var resetStale bool

	e.peersMu.Lock()
	if peer, ok := e.peersByIP[vpnIP]; ok && peer != nil {
		if peer.HasSenderSalt && peer.LastSenderSalt != senderSalt {
			staleSalt = peer.LastSenderSalt
			resetStale = true
		}
		peer.LastSenderSalt = senderSalt
		peer.HasSenderSalt = true
	}
	e.peersMu.Unlock()

	if resetStale && e.crypto != nil {
		e.crypto.ResetReplayWindow(staleSalt)
	}
}


// touchOrMigratePeerByTraffic updates LastSeen for authenticated active traffic (PacketTypeData or sequenced Ping)
// and safely migrates peer.UDPAddr only when allowed by the anti-regression LAN->WAN rule.
func (e *VPNEngine) touchOrMigratePeerByTraffic(addr *net.UDPAddr, senderSalt uint32) {
	e.touchOrMigratePeerByTrafficWithPing(addr, senderSalt, -1)
}

func (e *VPNEngine) touchOrMigratePeerByTrafficWithPing(addr *net.UDPAddr, senderSalt uint32, reportedPingMs int64) {
	if addr == nil {
		return
	}
	now := time.Now()
	recoveredNick := ""
	addrStr := addr.String()

	e.peersMu.Lock()
	var targetPeer *PeerSession
	if ip, exists := e.peersByAddr[addrStr]; exists {
		targetPeer = e.peersByIP[ip]
	} else if senderSalt != 0 {
		for _, peer := range e.peersByIP {
			if peer != nil && peer.HasSenderSalt && peer.LastSenderSalt == senderSalt {
				targetPeer = peer
				break
			}
		}
	}

	if targetPeer != nil {
		e.maybeMigratePeerAddrLocked(targetPeer, addr, now)
		if reportedPingMs >= 0 {
			targetPeer.PingMs = reportedPingMs
		}
		if targetPeer.Status == "reconnecting" {
			targetPeer.Status = "online"
			recoveredNick = targetPeer.Nickname
		}
	}
	e.peersMu.Unlock()

	if recoveredNick != "" {
		e.log("OK", "Jugador '%s' recuperó la señal y volvió a la sala.", recoveredNick)
		e.notifyPeersUpdate()
		e.broadcastPeerList()
	}
}

func (e *VPNEngine) updatePeerLastSeen(addr *net.UDPAddr) {
	if addr == nil {
		return
	}
	now := time.Now()
	recoveredNick := ""
	e.peersMu.Lock()
	if ip, exists := e.peersByAddr[addr.String()]; exists {
		if peer, pExists := e.peersByIP[ip]; pExists {
			peer.LastSeen = now
			if isPrivateOrLANAddr(addr) {
				peer.LastLANSeen = now
			}
			if peer.Status == "reconnecting" {
				peer.Status = "online"
				recoveredNick = peer.Nickname
			}
		}
	}
	e.peersMu.Unlock()

	if recoveredNick != "" {
		e.log("OK", "Jugador '%s' recuperó la señal y volvió a la sala.", recoveredNick)
		e.notifyPeersUpdate()
		e.broadcastPeerList()
	}
}

// broadcastRaw sends an already-encrypted packet to all connected clients.
func (e *VPNEngine) broadcastRaw(encrypted []byte) {
	conn := e.getUDPConn()
	if conn == nil {
		return
	}
	e.peersMu.RLock()
	addrs := make([]*net.UDPAddr, 0, len(e.peersByIP))
	for _, peer := range e.peersByIP {
		if peer != nil && peer.UDPAddr != nil {
			addrs = append(addrs, peer.UDPAddr)
		}
	}
	e.peersMu.RUnlock()

	for _, addr := range addrs {
		n, wErr := conn.WriteToUDP(encrypted, addr)
		e.recordUDPWrite(wErr)
		if wErr == nil {
			e.bandwidth.AddBytesOut(uint64(n))
		}
	}
}

// broadcastRawExcept sends to all peers except the origin.
func (e *VPNEngine) broadcastRawExcept(encrypted []byte, except *net.UDPAddr) {
	conn := e.getUDPConn()
	if conn == nil {
		return
	}
	exceptStr := ""
	if except != nil {
		exceptStr = except.String()
	}

	e.peersMu.RLock()
	addrs := make([]*net.UDPAddr, 0, len(e.peersByIP))
	for _, peer := range e.peersByIP {
		if peer != nil && peer.UDPAddr != nil && peer.UDPAddr.String() != exceptStr {
			addrs = append(addrs, peer.UDPAddr)
		}
	}
	e.peersMu.RUnlock()

	for _, addr := range addrs {
		n, wErr := conn.WriteToUDP(encrypted, addr)
		e.recordUDPWrite(wErr)
		if wErr == nil {
			e.bandwidth.AddBytesOut(uint64(n))
		}
	}
}

// broadcastTunnelPacket encrypts and transmits to all connected peers or host.
func (e *VPNEngine) broadcastTunnelPacket(packetType byte, payload []byte) error {
	if e.crypto == nil {
		return errors.New("crypto engine not initialized")
	}
	encrypted, err := e.crypto.EncryptPacket(packetType, payload)
	if err != nil {
		return err
	}

	if e.config.Role == RoleHost {
		e.broadcastRaw(encrypted)
		return nil
	}

	conn := e.getUDPConn()
	if conn == nil {
		return nil
	}

	e.peerMu.RLock()
	hostAddr := e.hostUDPAddr
	candidates := make([]*net.UDPAddr, len(e.candidateAddrs))
	copy(candidates, e.candidateAddrs)
	e.peerMu.RUnlock()

	if hostAddr != nil {
		_, err := conn.WriteToUDP(encrypted, hostAddr)
		e.recordUDPWrite(err)
		return err
	}

	// Try writing to all candidate probes
	for _, c := range candidates {
		if c != nil {
			_, wErr := conn.WriteToUDP(encrypted, c)
			e.recordUDPWrite(wErr)
		}
	}
	return nil
}

// sendDirect encrypts and sends a packet directly to a specific UDP address.
func (e *VPNEngine) sendDirect(packetType byte, payload []byte, dst *net.UDPAddr) error {
	conn := e.getUDPConn()
	if conn == nil || dst == nil || e.crypto == nil {
		return nil
	}
	encrypted, err := e.crypto.EncryptPacket(packetType, payload)
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDP(encrypted, dst)
	e.recordUDPWrite(err)
	return err
}

// sendDirectNoErrCount sends a candidate probe/punch without counting unreachable candidates as tunnel failure.
func (e *VPNEngine) sendDirectNoErrCount(packetType byte, payload []byte, dst *net.UDPAddr) error {
	conn := e.getUDPConn()
	if conn == nil || dst == nil || e.crypto == nil {
		return nil
	}
	encrypted, err := e.crypto.EncryptPacket(packetType, payload)
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDP(encrypted, dst)
	return err
}

// sendClientHandshake sends player nickname to host across all candidate addresses.
func (e *VPNEngine) sendClientHandshake() {
	nick := e.config.Nickname
	if nick == "" {
		nick = "Jugador"
	}
	hsMsg := HandshakeMessage{
		ClientID: e.clientID,
		Nickname: nick,
		Hardware: e.localHardware,
	}
	hsBytes, _ := json.Marshal(hsMsg)

	e.peerMu.RLock()
	candidates := make([]*net.UDPAddr, len(e.candidateAddrs))
	copy(candidates, e.candidateAddrs)
	hostAddr := e.hostUDPAddr
	e.peerMu.RUnlock()

	// If no host candidates are known yet, probe local subnet & loopback on default port 51820
	if hostAddr == nil && len(candidates) == 0 {
		lanTargets := []string{
			"127.0.0.1:51820",
			"255.255.255.255:51820",
		}
		if ifaces, err := net.Interfaces(); err == nil {
			for _, iface := range ifaces {
				if (iface.Flags&net.FlagUp) != 0 && (iface.Flags&net.FlagLoopback) == 0 {
					if addrs, err := iface.Addrs(); err == nil {
						for _, a := range addrs {
							if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil {
								ip := ipNet.IP.To4()
								mask := ipNet.Mask
								if len(mask) == 4 {
									bcast := net.IPv4(ip[0]|^mask[0], ip[1]|^mask[1], ip[2]|^mask[2], ip[3]|^mask[3])
									lanTargets = append(lanTargets, fmt.Sprintf("%s:51820", bcast.String()))
								}
							}
						}
					}
				}
			}
		}

		for _, lt := range lanTargets {
			if dst, err := net.ResolveUDPAddr("udp4", lt); err == nil {
				_ = e.sendDirect(PacketTypeHandshake, hsBytes, dst)
			}
		}
		return
	}

	if hostAddr != nil {
		_ = e.sendDirect(PacketTypeHandshake, hsBytes, hostAddr)
	}

	for _, c := range candidates {
		if hostAddr == nil || c.String() != hostAddr.String() {
			_ = e.sendDirect(PacketTypeHandshake, hsBytes, c)
		}
	}
}

// notifyClientPeers notifies GUI in client mode without wiping out remote peer lists already synced from Host.
func (e *VPNEngine) notifyClientPeers(assignedIP string) {
	hostStatus := "online"
	if e.reconnectingSince.Load() > 0 {
		hostStatus = "reconnecting"
	}
	hostPing := int64(-1)
	if e.lastPongNano.Load() > 0 {
		hostPing = e.pingMs.Load()
	}

	e.peersMu.Lock()
	var copied []ConnectedPeer
	if len(e.clientPeers) > 2 {
		if e.clientPeers[0].IsHost {
			e.clientPeers[0].PingMs = hostPing
			e.clientPeers[0].Status = hostStatus
		}
		copied = make([]ConnectedPeer, len(e.clientPeers))
		copy(copied, e.clientPeers)
	} else {
		hostNick := "Host (Anfitrión)"
		var hostHW HardwareInfo
		if len(e.clientPeers) > 0 && e.clientPeers[0].IsHost {
			hostNick = e.clientPeers[0].Nickname
			hostHW = e.clientPeers[0].Hardware
		}
		peers := []ConnectedPeer{
			{
				Nickname: hostNick,
				VPNIP:    "10.8.0.1",
				IsHost:   true,
				PingMs:   hostPing,
				Status:   hostStatus,
				Hardware: hostHW,
			},
			{
				Nickname: e.config.Nickname,
				VPNIP:    assignedIP,
				IsHost:   false,
				PingMs:   hostPing,
				Status:   "online",
				Hardware: e.localHardware,
			},
		}
		e.clientPeers = peers
		copied = make([]ConnectedPeer, len(peers))
		copy(copied, peers)
	}
	e.peersMu.Unlock()

	if e.eventFunc != nil {
		e.eventFunc("peers_update", copied)
	}
}

// broadcastPeerList notifies all connected clients of the current active players in the room.
func (e *VPNEngine) broadcastPeerList() {
	list := e.GetConnectedPeers()
	payload, err := json.Marshal(list)
	if err == nil {
		_ = e.broadcastTunnelPacket(PacketTypePeerList, payload)
	}
}

// notifyPeersUpdate emits the peer list to the local GUI.
func (e *VPNEngine) notifyPeersUpdate() {
	if e.eventFunc != nil {
		e.eventFunc("peers_update", e.GetConnectedPeers())
	}
}

func (e *VPNEngine) resolveNicknameByVPNIP(vpnIP string) string {
	if vpnIP == "" {
		return ""
	}
	if vpnIP == e.getLocalIP() && e.config.Nickname != "" {
		return e.config.Nickname
	}
	e.peersMu.RLock()
	defer e.peersMu.RUnlock()
	if e.config.Role == RoleHost {
		if vpnIP == "10.8.0.1" {
			if e.config.Nickname != "" {
				return e.config.Nickname
			}
			return "Host"
		}
		if p, ok := e.peersByIP[vpnIP]; ok && p.Nickname != "" {
			return p.Nickname
		}
	} else {
		for _, p := range e.clientPeers {
			if p.VPNIP == vpnIP && p.Nickname != "" {
				return p.Nickname
			}
		}
	}
	return ""
}

// GetConnectedPeers returns the list of all peers in the virtual room.
func (e *VPNEngine) GetConnectedPeers() []ConnectedPeer {
	e.peersMu.RLock()
	defer e.peersMu.RUnlock()

	if e.config.Role == RoleClient {
		hostStatus := "online"
		if e.reconnectingSince.Load() > 0 {
			hostStatus = "reconnecting"
		}
		hostPing := int64(-1)
		if e.lastPongNano.Load() > 0 {
			hostPing = e.pingMs.Load()
		}
		if len(e.clientPeers) > 0 {
			list := make([]ConnectedPeer, len(e.clientPeers))
			copy(list, e.clientPeers)
			if len(list) > 0 && list[0].IsHost {
				list[0].PingMs = hostPing
				list[0].Status = hostStatus
			}
			return list
		}
		if e.clientHandshakeAcked.Load() {
			return []ConnectedPeer{
				{Nickname: "Host", VPNIP: "10.8.0.1", IsHost: true, PingMs: hostPing, Status: hostStatus},
				{Nickname: e.config.Nickname, VPNIP: e.getLocalIP(), IsHost: false, PingMs: hostPing, Status: "online"},
			}
		}
		return []ConnectedPeer{}
	}

	// Host list
	list := make([]ConnectedPeer, 0, len(e.peersByIP)+1)
	hostNick := e.config.Nickname
	if hostNick == "" {
		hostNick = "Host (Creador)"
	}
	list = append(list, ConnectedPeer{
		Nickname: hostNick,
		VPNIP:    "10.8.0.1",
		IsHost:   true,
		PingMs:   0,
		Status:   "online",
		Hardware: e.localHardware,
	})

	peersSlice := make([]*PeerSession, 0, len(e.peersByIP))
	for _, p := range e.peersByIP {
		if p != nil {
			peersSlice = append(peersSlice, p)
		}
	}
	sort.Slice(peersSlice, func(i, j int) bool {
		ipA := net.ParseIP(peersSlice[i].VPNIP).To4()
		ipB := net.ParseIP(peersSlice[j].VPNIP).To4()
		if ipA != nil && ipB != nil {
			return binary.BigEndian.Uint32(ipA) < binary.BigEndian.Uint32(ipB)
		}
		return peersSlice[i].VPNIP < peersSlice[j].VPNIP
	})
	for _, p := range peersSlice {
		st := p.Status
		if st == "" {
			st = "online"
		}
		list = append(list, ConnectedPeer{
			Nickname: p.Nickname,
			VPNIP:    p.VPNIP,
			IsHost:   false,
			PingMs:   p.PingMs,
			Status:   st,
			Hardware: p.Hardware,
		})
	}
	return list
}

// GetInviteCode generates an intelligent multi-candidate invite code without embedding the password by default.
func (e *VPNEngine) GetInviteCode(includePassword ...bool) string {
	includePass := len(includePassword) > 0 && includePassword[0]
	var endpoints []string
	if e.natCoordinator != nil {
		for _, c := range e.natCoordinator.GetCandidates() {
			endpoints = append(endpoints, c.Addr)
		}
	}

	port := e.config.ListenPort
	if port <= 0 {
		port = 51820
	}

	// Always ensure public IP is included if available
	hasPublic := false
	for _, ep := range endpoints {
		if !strings.HasPrefix(ep, "192.168.") && !strings.HasPrefix(ep, "10.") && !strings.HasPrefix(ep, "127.") && !strings.HasPrefix(ep, "172.") {
			hasPublic = true
			break
		}
	}
	if !hasPublic {
		if pub := e.fetchPublicIPFallback(); pub != "" {
			endpoints = append([]string{fmt.Sprintf("%s:%d", pub, port)}, endpoints...)
		}
	}

	if len(endpoints) == 0 {
		endpoints = append(endpoints, fmt.Sprintf("127.0.0.1:%d", port))
	}

	pass := ""
	if includePass {
		pass = e.config.Password
	}

	data := RoomInvitePayload{
		Room:      e.config.RoomName,
		Pass:      pass,
		Endpoints: endpoints,
	}

	bytes, err := json.Marshal(data)
	if err == nil {
		return "NX-" + base64.RawURLEncoding.EncodeToString(bytes)
	}
	return "NX-" + base64.RawURLEncoding.EncodeToString([]byte(endpoints[0]))
}

func (e *VPNEngine) fetchPublicIPFallback() string {
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err == nil {
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		ip := strings.TrimSpace(string(body))
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	resp2, err2 := client.Get("https://icanhazip.com")
	if err2 == nil {
		defer resp2.Body.Close()
		body, _ := io.ReadAll(resp2.Body)
		ip := strings.TrimSpace(string(body))
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	return ""
}

func isNetworkSocketError(err error) bool {
	if err == nil {
		return false
	}
	var sysErr windows.Errno
	if errors.As(err, &sysErr) {
		switch sysErr {
		case windows.WSAENETDOWN, windows.WSAENETUNREACH, windows.WSAEHOSTUNREACH, windows.WSAEADDRNOTAVAIL, windows.WSAENETRESET:
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "unreachable") || strings.Contains(msg, "network is down") || strings.Contains(msg, "no such host")
}

func (e *VPNEngine) recordUDPWrite(err error) {
	if err == nil {
		e.consecutiveUDPErr.Store(0)
		return
	}
	if isNetworkSocketError(err) {
		e.lastUDPErrUnix.Store(time.Now().Unix())
		cnt := e.consecutiveUDPErr.Add(1)
		if cnt == 2 {
			e.emitNetworkStatus("NO_INTERNET", "NO_INTERNET", "Se perdió la conexión de red local/Internet. Intentando recuperar enlace...", 0, 60)
		}
	}
}

func (e *VPNEngine) hasLocalInternet() bool {
	hasPhysicalIP := false
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if (iface.Flags&net.FlagUp) == 0 || (iface.Flags&net.FlagLoopback) != 0 {
				continue
			}
			if strings.Contains(iface.Name, AdapterName) {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP.To4() != nil {
					ipStr := ipNet.IP.String()
					if !strings.HasPrefix(ipStr, "169.254.") && !strings.HasPrefix(ipStr, "10.8.0.") {
						hasPhysicalIP = true
						break
					}
				}
			}
			if hasPhysicalIP {
				break
			}
		}
	}
	if !hasPhysicalIP {
		return false
	}
	if e.signalingOnline.Load() {
		return true
	}
	if !e.config.FullExitNode || e.routesPaused.Load() {
		for _, probe := range []string{"1.1.1.1:443", "8.8.8.8:53"} {
			c, err := net.DialTimeout("tcp4", probe, 600*time.Millisecond)
			if err == nil {
				_ = c.Close()
				return true
			}
		}
		return false
	}
	_, gwErr := e.routingMgr.DetectPhysicalGateway()
	return gwErr == nil
}

func (e *VPNEngine) emitNetworkStatus(status, reason, message string, elapsedSec, maxWaitSec int) {
	e.netMu.Lock()
	changed := e.lastNetStatus != status || e.lastNetReason != reason
	shouldLog := changed || time.Since(e.lastNetLogAt) > 15*time.Second
	e.lastNetStatus = status
	e.lastNetReason = reason
	if shouldLog && status != "OK" {
		e.lastNetLogAt = time.Now()
	}
	e.netMu.Unlock()

	if shouldLog && message != "" {
		if status == "OK" {
			e.log("OK", "%s", message)
		} else {
			e.log("WARN", "%s", message)
		}
	}

	if e.eventFunc != nil {
		e.eventFunc("network_status", NetworkStatusEvent{
			Status:     status,
			Reason:     reason,
			Message:    message,
			ElapsedSec: elapsedSec,
			MaxWaitSec: maxWaitSec,
		})
	}
}

func (e *VPNEngine) markHostConnectionHealthy() {
	if e.reconnectingSince.Swap(0) > 0 {
		e.consecutiveUDPErr.Store(0)
		if e.routesPaused.Swap(false) {
			e.peerMu.RLock()
			hostAddr := e.hostUDPAddr
			e.peerMu.RUnlock()
			if hostAddr != nil && hostAddr.IP != nil {
				if err := e.routingMgr.SetupClientRouting(hostAddr.IP.String(), e.config.FullExitNode); err == nil && e.config.FullExitNode {
					if dev := e.getWintunDevice(); dev != nil {
						_ = dev.SetDNSConfig()
					}
				}
			}
		}
		e.emitNetworkStatus("OK", "RECOVERED", "¡Conexión restablecida con el anfitrión! El enlace P2P vuelve a estar operativo.", 0, 0)
		e.peersMu.RLock()
		knownCount := len(e.clientPeers)
		e.peersMu.RUnlock()
		if knownCount <= 2 {
			e.notifyClientPeers(e.getLocalIP())
		}
	}
}

// hostMaintenanceWorker monitors connected clients, peer drops, and host internet health every 2 seconds.
func (e *VPNEngine) hostMaintenanceWorker() {
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	ticks := 0
	wasOffline := false

	for {
		select {
		case <-e.stopChan:
			return
		case <-ticker.C:
			ticks++
			now := time.Now()
			changed := false

			// Periodically monitor Host's own internet & signaling health
			if ticks%2 == 0 {
				localOnline := e.hasLocalInternet()
				if !localOnline {
					wasOffline = true
					e.emitNetworkStatus("NO_INTERNET", "HOST_NO_INTERNET", "Se perdió tu conexión a Internet. La sala espera tu reconexión automática...", 0, 0)
				} else if !e.signalingOnline.Load() {
					wasOffline = true
					e.emitNetworkStatus("RECONNECTING", "SIGNALING_LOST", "Reconectando señalización P2P para mantener la sala accesible...", 0, 0)
				} else if wasOffline {
					wasOffline = false
					e.emitNetworkStatus("OK", "RECOVERED", "Internet y señalización restablecidos. Reanunciando sala...", 0, 0)
					if e.natCoordinator != nil {
						e.natCoordinator.ForceRecover()
					}
				}
			}

			var reconnectingNicks []string
			var expiredNicks []string
			var expiredSalts []uint32

			e.peersMu.Lock()
			for ip, peer := range e.peersByIP {
				silence := now.Sub(peer.LastSeen)
				if silence > 45*time.Second {
					expiredNicks = append(expiredNicks, peer.Nickname)
					if peer.HasSenderSalt {
						expiredSalts = append(expiredSalts, peer.LastSenderSalt)
					}
					e.setPeerOctetAddr(ip, nil)
					delete(e.peersByAddr, peer.UDPAddr.String())
					delete(e.peersByIP, ip)
					changed = true
				} else if silence > 15*time.Second {
					if peer.Status != "reconnecting" {
						peer.Status = "reconnecting"
						reconnectingNicks = append(reconnectingNicks, peer.Nickname)
						changed = true
					}
				} else if peer.Status != "online" {
					peer.Status = "online"
					changed = true
				}
			}
			e.peersMu.Unlock()

			if e.crypto != nil {
				for _, salt := range expiredSalts {
					e.crypto.ResetReplayWindow(salt)
				}
			}

			for _, n := range reconnectingNicks {
				e.log("WARN", "El jugador '%s' perdió señal temporalmente (esperando reconexión)...", n)
			}
			for _, n := range expiredNicks {
				e.log("INFO", "El jugador '%s' se desconectó de la sala (tiempo de espera agotado).", n)
			}

			if changed {
				e.notifyPeersUpdate()
				e.broadcastPeerList()
			} else {
				e.peersMu.RLock()
				hasPeers := len(e.peersByIP) > 0
				e.peersMu.RUnlock()
				if hasPeers {
					// Refresh local Host UI every 2s so per-peer real RTT updates smoothly in-place
					e.notifyPeersUpdate()
					if ticks%2 == 0 {
						e.broadcastPeerList()
					}
				}
			}
		}
	}
}

// clientPingWorker periodically pings the host, probes alternate candidates, and handles grace-period recovery.
func (e *VPNEngine) clientPingWorker() {
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()

	var buf [16]byte
	ticks := 0
	const connectMaxWaitSec = 35
	const reconnectMaxWaitSec = 60

	for {
		select {
		case <-e.stopChan:
			return
		case <-ticker.C:
			ticks++

			// 1. Handshake phase (CONNECTING)
			if !e.clientHandshakeAcked.Load() {
				if ticks <= 16 || ticks%3 == 0 {
					e.sendClientHandshake()
				}
				if ticks <= 10 || ticks%4 == 0 {
					e.probeAllCandidates()
				}

				elapsed := int(time.Now().Unix() - e.connectStartedAt.Load())
				if elapsed >= 5 && ticks%5 == 0 {
					localOnline := e.hasLocalInternet()
					if !localOnline {
						e.emitNetworkStatus("NO_INTERNET", "NO_INTERNET", "Sin conexión a Internet. Esperando que vuelva la red para unirte...", elapsed, connectMaxWaitSec)
					} else {
						e.emitNetworkStatus("RECONNECTING", "WAITING_HOST", "Buscando al anfitrión... Asegúrate de que la sala siga abierta.", elapsed, connectMaxWaitSec)
					}
					if ticks%15 == 0 && e.natCoordinator != nil {
						e.natCoordinator.ForceRecover()
					}
				}

				if elapsed >= connectMaxWaitSec {
					localOnline := e.hasLocalInternet()
					reason := "CONNECT_TIMEOUT"
					title := "No se pudo conectar con el anfitrión"
					msg := "No hubo respuesta de la sala tras 35 segundos. Verifica que el anfitrión tenga NexusLAN abierto y los datos coincidan."
					if !localOnline {
						reason = "NO_INTERNET"
						title = "Sin conexión a Internet"
						msg = "Tu PC perdió el acceso a Internet mientras intentaba conectarse a la sala."
					}
					e.log("WARN", "%s", msg)
					if e.eventFunc != nil {
						e.eventFunc("host_disconnected", DisconnectEvent{
							Reason:  reason,
							Title:   title,
							Message: msg,
						})
					}
					go e.Stop()
					return
				}
				continue
			}

			// 2. Connected / Grace-period recovery phase
			if ticks%4 != 0 {
				continue
			}

			lastSec := e.lastHostPacket.Load()
			silence := time.Duration(0)
			if lastSec > 0 {
				silence = time.Since(time.Unix(lastSec, 0))
			}
			udpBroken := e.consecutiveUDPErr.Load() >= 3 && time.Since(time.Unix(e.lastUDPErrUnix.Load(), 0)) < 5*time.Second

			if silence > 12*time.Second || udpBroken {
				nowUnix := time.Now().Unix()
				enteredRecovery := e.reconnectingSince.CompareAndSwap(0, nowUnix)
				reconStart := e.reconnectingSince.Load()
				elapsed := int(nowUnix - reconStart)
				localOnline := e.hasLocalInternet()

				// Temporarily release Exit Node default route override so Windows/MQTT can restore internet
				if e.config.FullExitNode && !e.routesPaused.Load() && elapsed >= 5 {
					e.routingMgr.RestoreOriginalRoutes()
					e.routesPaused.Store(true)
					e.log("WARN", "Modo Exit Node pausado temporalmente para permitir recuperación de red...")
				}

				if !localOnline {
					e.emitNetworkStatus("NO_INTERNET", "NO_INTERNET", "Se perdió tu conexión a Internet. Esperando que vuelva para reconectar...", elapsed, reconnectMaxWaitSec)
				} else {
					e.emitNetworkStatus("HOST_UNREACHABLE", "HOST_UNREACHABLE", "Sin respuesta del anfitrión (posible corte en su internet). Reintentando enlace P2P...", elapsed, reconnectMaxWaitSec)
				}

				if enteredRecovery {
					e.notifyClientPeers(e.getLocalIP())
				}

				// Actively attempt P2P & signaling recovery without touching or restarting Wintun
				if ticks%8 == 0 {
					e.sendClientHandshake()
				}
				if ticks%24 == 0 && e.natCoordinator != nil {
					e.natCoordinator.ForceRecover()
				}

				if elapsed >= reconnectMaxWaitSec {
					reason := "TIMEOUT"
					title := "Se perdió la conexión con el anfitrión"
					msg := "El anfitrión dejó de responder tras 60 segundos (posible caída de su internet o cierre inesperado)."
					if !localOnline {
						reason = "NO_INTERNET"
						title = "Conexión a Internet interrumpida"
						msg = "Tu PC estuvo sin acceso a Internet durante más de 60 segundos y se cerró el túnel por seguridad."
					}
					e.log("WARN", "%s", msg)
					if e.eventFunc != nil {
						e.eventFunc("host_disconnected", DisconnectEvent{
							Reason:  reason,
							Title:   title,
							Message: msg,
						})
					}
					go e.Stop()
					return
				}
			}

			// Send sequenced heartbeat ping on active endpoint (tracks RTT, Jitter, and Packet Loss)
			now := time.Now()
			seq := e.pingSeqGen.Add(1)
			e.pingTrackerMu.Lock()
			e.pingWindow[seq%pingLossWindowSize] = pingSample{
				seq:    seq,
				sentAt: now,
				acked:  false,
			}
			lossPct := e.computePacketLossLocked(now)
			e.pingTrackerMu.Unlock()
			e.packetLossBits.Store(math.Float64bits(lossPct))

			binary.LittleEndian.PutUint64(buf[0:8], uint64(now.UnixNano()))
			binary.LittleEndian.PutUint32(buf[8:12], seq)
			var reportedRTTUs uint32
			if e.lastPongNano.Load() > 0 {
				lastUs := e.lastRTTUs.Load()
				if lastUs <= 0 {
					reportedRTTUs = 1 // Measured sub-millisecond (< 1 ms)
				} else if lastUs < 5_000_000 {
					reportedRTTUs = uint32(lastUs)
				}
			}
			binary.LittleEndian.PutUint32(buf[12:16], reportedRTTUs)
			_ = e.broadcastTunnelPacket(PacketTypePing, buf[:])

			// Stop probing alternate candidates while active link is healthy (prevents flapping and ICMP resets)
			routeType, _ := e.routeTypeVal.Load().(string)
			isLAN := routeType == "LAN Directa"
			curPing := e.pingMs.Load()
			curJitter := math.Float64frombits(e.jitterBits.Load())
			lastPongAt := e.lastPongNano.Load()
			lastPongAge := time.Duration(0)
			if lastPongAt > 0 {
				lastPongAge = now.Sub(time.Unix(0, lastPongAt))
			} else {
				lastPongAge = silence
			}

			degraded := lossPct >= 5.0 || curJitter > 50.0 || lastPongAge > 3*time.Second || silence > 3*time.Second
			healthy := (isLAN || curPing < 40) && lossPct < 2.0 && lastPongAge < 3*time.Second && curJitter <= 50.0

			if degraded && ticks%16 == 0 {
				e.probeAlternateCandidates()
			} else if !healthy && !isLAN && ticks%200 == 0 {
				// Passive check every 60s only when NOT already on LAN Directa
				e.probeAlternateCandidates()
			} else if !isLAN && ticks%200 == 0 {
				// Very infrequent passive LAN upgrade check every 60s when on WAN
				e.probeAlternateCandidates()
			}
		}
	}
}

func (e *VPNEngine) probeAllCandidates() {
	var payload [12]byte
	binary.LittleEndian.PutUint64(payload[0:8], uint64(time.Now().UnixNano()))
	e.peerMu.RLock()
	cands := make([]*net.UDPAddr, len(e.candidateAddrs))
	copy(cands, e.candidateAddrs)
	e.peerMu.RUnlock()
	for _, addr := range cands {
		if addr != nil {
			_ = e.sendDirectNoErrCount(PacketTypePing, payload[:], addr)
		}
	}
}

func (e *VPNEngine) probeAlternateCandidates() {
	var payload [12]byte
	binary.LittleEndian.PutUint64(payload[0:8], uint64(time.Now().UnixNano()))
	e.peerMu.RLock()
	active := e.hostUDPAddr
	cands := make([]*net.UDPAddr, len(e.candidateAddrs))
	copy(cands, e.candidateAddrs)
	e.peerMu.RUnlock()

	activeStr := ""
	if active != nil {
		activeStr = active.String()
	}
	for _, addr := range cands {
		if addr != nil && addr.String() != activeStr {
			_ = e.sendDirectNoErrCount(PacketTypePing, payload[:], addr)
		}
	}
}

// telemetryTickWorker updates throughput statistics, emits data to UI, and logs internal drop deltas every 10s.
func (e *VPNEngine) telemetryTickWorker() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	ticks := 0
	var prevDecrypt, prevReplay, prevSpoof, prevWintun, prevNoPeer, prevUDPRead uint64

	for {
		select {
		case <-e.stopChan:
			return
		case <-ticker.C:
			ticks++
			e.bandwidth.UpdateTick()
			if e.eventFunc != nil {
				stats := e.GetStats()
				e.eventFunc("telemetry_update", stats)
			}

			if ticks%10 == 0 {
				curDecrypt := e.dropsDecrypt.Load()
				curReplay := e.dropsReplay.Load()
				curSpoof := e.dropsAntiSpoof.Load()
				curWintun := e.dropsWintunFull.Load()
				curNoPeer := e.dropsNoPeer.Load()
				curUDPRead := e.udpReadTransientErrs.Load()

				dDec := curDecrypt - prevDecrypt
				dRep := curReplay - prevReplay
				dSpf := curSpoof - prevSpoof
				dWin := curWintun - prevWintun
				dNoP := curNoPeer - prevNoPeer
				dUDP := curUDPRead - prevUDPRead

				if dDec > 0 || dRep > 0 || dSpf > 0 || dWin > 0 || dNoP > 0 || dUDP > 0 {
					e.log("WARN", "Diagnóstico de drops (últimos 10s): decrypt=%d replay=%d antiSpoof=%d wintunFull=%d noPeer=%d udpTransient=%d",
						dDec, dRep, dSpf, dWin, dNoP, dUDP)
					prevDecrypt = curDecrypt
					prevReplay = curReplay
					prevSpoof = curSpoof
					prevWintun = curWintun
					prevNoPeer = curNoPeer
					prevUDPRead = curUDPRead
				}
			}
		}
	}
}

// Stop terminates the tunnel and cleans up all Windows networking state.
func (e *VPNEngine) Stop() {
	e.stopOnce.Do(func() {
		e.mu.Lock()
		e.state = string(StateDisconnected)
		doneCh := e.stopDone
		e.mu.Unlock()

		defer func() {
			if doneCh != nil {
				close(doneCh)
			}
		}()

		e.log("INFO", "Desconectando túnel y restaurando red...")

		// Notify peers gracefully over UDP before closing
		if e.config.Role == RoleHost {
			for i := 0; i < 3; i++ {
				_ = e.broadcastTunnelPacket(PacketTypeDisconnect, []byte("HOST_CLOSED"))
				time.Sleep(10 * time.Millisecond)
			}
		} else {
			e.peerMu.RLock()
			hostAddr := e.hostUDPAddr
			e.peerMu.RUnlock()
			// Only send CLIENT_LEFT if this client actually completed handshake with the Host
			if e.clientHandshakeAcked.Load() && hostAddr != nil && e.udpConn != nil {
				discPayload := []byte("CLIENT_LEFT:" + e.clientID)
				for i := 0; i < 3; i++ {
					_ = e.sendDirectNoErrCount(PacketTypeDisconnect, discPayload, hostAddr)
					time.Sleep(10 * time.Millisecond)
				}
			}
		}

		close(e.stopChan)

		if e.natCoordinator != nil {
			e.natCoordinator.Stop()
		}

		if e.relay != nil {
			e.relay.Stop()
		}

		switch e.config.Role {
		case RoleClient:
			e.routingMgr.RestoreOriginalRoutes()
			e.log("OK", "Tabla de enrutamiento restaurada.")
		case RoleHost:
			e.routingMgr.CleanupHostNAT()
			e.log("OK", "Reglas NAT y Firewall eliminadas.")
		}

		e.mu.Lock()
		conn := e.udpConn
		e.udpConn = nil
		dev := e.wintunDevice
		e.wintunDevice = nil
		e.mu.Unlock()

		if conn != nil {
			_ = conn.Close()
		}

		if dev != nil {
			_ = dev.Close()
			e.log("OK", "Adaptador Wintun cerrado limpiamente.")
		}

		e.bandwidth.Reset()
		e.pingMs.Store(0)
		e.jitterBits.Store(0)
		e.packetLossBits.Store(0)
		e.routeTypeVal.Store("")
		disableHighResTimer()

		e.log("OK", "NexusLAN Desconectado.")
		if e.eventFunc != nil {
			e.eventFunc("state_change", string(StateDisconnected))
			e.eventFunc("peers_update", []ConnectedPeer{})
		}
	})
}

// GetShortInviteCode generates an ultra-simple short code (e.g. NX-PRUEBA).
func (e *VPNEngine) GetShortInviteCode() string {
	room := strings.TrimSpace(e.config.RoomName)
	if room == "" {
		room = "SALA"
	}
	clean := strings.ToUpper(strings.ReplaceAll(room, " ", "-"))
	return fmt.Sprintf("NX-%s", clean)
}

func (e *VPNEngine) fail(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	e.log("ERROR", "%s", msg)
	e.mu.Lock()
	e.state = string(StateError)
	e.mu.Unlock()
	if e.eventFunc != nil {
		e.eventFunc("engine_error", DisconnectEvent{
			Reason:  "ENGINE_ERROR",
			Title:   "Error en el túnel virtual",
			Message: msg,
		})
	}
	e.Stop()
}

type TelemetryData struct {
	State         string                   `json:"state"`
	Role          string                   `json:"role"`
	RoomName      string                   `json:"roomName"`
	LocalIP       string                   `json:"localIp"`
	PingMs        int64                    `json:"pingMs"`
	JitterMs      float64                  `json:"jitterMs"`
	PacketLossPct float64                  `json:"packetLossPct"`
	RouteType     string                   `json:"routeType"`
	Bandwidth     telemetry.BandwidthStats `json:"bandwidth"`
	FullExitNode  bool                     `json:"fullExitNode"`
	PeerCount     int                      `json:"peerCount"`
}

func (e *VPNEngine) GetStats() TelemetryData {
	e.mu.RLock()
	defer e.mu.RUnlock()

	routeType, _ := e.routeTypeVal.Load().(string)

	e.peersMu.RLock()
	count := len(e.peersByIP)
	if e.config.Role == RoleClient && e.clientHandshakeAcked.Load() {
		count = len(e.clientPeers)
	} else if e.config.Role == RoleHost && e.state == string(StateConnected) {
		if len(e.peersByIP) == 0 {
			routeType = "En espera"
		} else {
			allLAN := true
			for _, p := range e.peersByIP {
				if p == nil || !isPrivateOrLANAddr(p.UDPAddr) {
					allLAN = false
					break
				}
			}
			if allLAN {
				routeType = "LAN Directa"
			} else {
				routeType = "P2P Directo"
			}
		}
	}
	e.peersMu.RUnlock()

	jitter := math.Round(math.Float64frombits(e.jitterBits.Load())*10) / 10
	loss := math.Round(math.Float64frombits(e.packetLossBits.Load())*10) / 10

	return TelemetryData{
		State:         e.state,
		Role:          string(e.config.Role),
		RoomName:      e.config.RoomName,
		LocalIP:       e.getLocalIP(),
		PingMs:        e.pingMs.Load(),
		JitterMs:      jitter,
		PacketLossPct: loss,
		RouteType:     routeType,
		Bandwidth:     e.bandwidth.GetStats(),
		FullExitNode:  e.config.FullExitNode,
		PeerCount:     count,
	}
}

func (e *VPNEngine) GetState() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.state
}
