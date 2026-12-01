package vpn

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/windows"
)

const (
	MinecraftMulticastAddr   = "224.0.2.60:4445"
	MinecraftJavaPort        = 4445
	MinecraftBedrockPort     = 19132
	SourceEnginePort         = 27015
	maxGamesPerPeer          = 4
	remoteGameTTL            = 25 * time.Second
	localRebroadcastInterval = 3 * time.Second
)

// LANGameEvent represents a detected LAN game (Minecraft Java, Bedrock, L4D2, etc.)
type LANGameEvent struct {
	Game         string `json:"game"`
	MOTD         string `json:"motd"`
	Port         int    `json:"port"`
	HostIP       string `json:"hostIp"`
	HostNickname string `json:"hostNickname"`
	IsLocal      bool   `json:"isLocal"`
	DetectedAt   string `json:"detectedAt"`
	ShouldLog    bool   `json:"-"`
}

// LANDiscoveryMessage is the serialized payload tunneled across VPN peers.
type LANDiscoveryMessage struct {
	Action       string `json:"action,omitempty"` // "" / "announce" or "closed"
	Game         string `json:"game"`             // "minecraft_java", "minecraft_bedrock", "source_l4d2"
	HostIP       string `json:"hostIp"`           // e.g. "10.8.0.1"
	HostNickname string `json:"hostNickname"`     // e.g. "Huam"
	Port         int    `json:"port"`             // e.g. 54321
	MOTD         string `json:"motd"`             // World or server title
	RawPayload   []byte `json:"rawPayload"`       // Raw protocol bytes
}

// LANDiscoveryRelay manages cross-peer LAN discovery sniffing, tunneling, and local injection.
type LANDiscoveryRelay struct {
	mu            sync.Mutex
	running       bool
	localIP       string // e.g. 10.8.0.2
	peerIP        string // e.g. 10.8.0.1
	localNickname string // e.g. "Huam"
	sendToTunnel      func(packetType byte, payload []byte) error
	onGameFound       func(event LANGameEvent)
	onGameExpired     func(game string, hostIP string, port int)
	injectWintun      func(packet []byte)
	allowLocalPublish func() bool
	tcpPortVerifier   func(port int) bool
	logFunc           LogCallback

	activeBridges  map[int]*tcpBridgeSession
	remoteBridges  map[string]*tcpBridgeSession
	lastBridgeWarn map[int]time.Time
	stopChan       chan struct{}

	recentMu       sync.Mutex
	recentPayloads map[string]time.Time

	// Deduplication trackers for local sniffing & UI logs
	dedupMu           sync.Mutex
	lastLocalPacket   map[string]time.Time
	lastUINotified    map[string]time.Time
	lastConsoleLogged map[string]time.Time
	lastTunnelSent    map[string]time.Time

	// Active local hosted games for fast expiration & close notifications
	localGamesMu sync.Mutex
	localGames   map[string]*localGameSession

	// Active remote game keep-alive re-broadcaster
	remoteGamesMu sync.RWMutex
	remoteGames   map[string]*remoteGameSession
}

type localGameSession struct {
	gameCode        string
	gameTitle       string
	port            int
	motd            string
	hostIP          string
	hostNickname    string
	rawPayload      []byte
	lastSeen        time.Time
	lastRebroadcast time.Time
}

type tcpBridgeSession struct {
	listener   net.Listener
	localPort  int
	remotePort int
	bridgeKey  string
	targetMu   sync.RWMutex
	targetIP   string
	connsMu    sync.Mutex
	conns      map[net.Conn]struct{}
}

func (b *tcpBridgeSession) activeConnCount() int {
	if b == nil {
		return 0
	}
	b.connsMu.Lock()
	n := len(b.conns)
	b.connsMu.Unlock()
	return n
}

type remoteGameSession struct {
	msg       LANDiscoveryMessage
	localPort int
	lastSeen  time.Time
	cancel    context.CancelFunc
}

func isValidVPNSubnetIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr)).To4()
	if ip == nil {
		return false
	}
	return ip[0] == 10 && ip[1] == 8 && ip[2] == 0 && ip[3] >= 1 && ip[3] <= 254
}

func isValidTCPUDPPort(port int) bool {
	return port >= 1 && port <= 65535
}

// NewLANDiscoveryRelay creates a new Universal LAN Discovery Relay.
func NewLANDiscoveryRelay(
	localIP string,
	peerIP string,
	sendToTunnel func(packetType byte, payload []byte) error,
	onGameFound func(event LANGameEvent),
) *LANDiscoveryRelay {
	return &LANDiscoveryRelay{
		localIP:         localIP,
		peerIP:          peerIP,
		sendToTunnel:    sendToTunnel,
		onGameFound:     onGameFound,
		activeBridges:     make(map[int]*tcpBridgeSession),
		remoteBridges:     make(map[string]*tcpBridgeSession),
		lastBridgeWarn:    make(map[int]time.Time),
		stopChan:          make(chan struct{}),
		recentPayloads:    make(map[string]time.Time),
		lastLocalPacket:   make(map[string]time.Time),
		lastUINotified:    make(map[string]time.Time),
		lastConsoleLogged: make(map[string]time.Time),
		lastTunnelSent:    make(map[string]time.Time),
		localGames:        make(map[string]*localGameSession),
		remoteGames:       make(map[string]*remoteGameSession),
		tcpPortVerifier:   defaultVerifyLocalTCPListener,
	}
}

func normalizeMOTDKey(motd string) string {
	return strings.ToLower(strings.TrimSpace(motd))
}

// SetLocalIP updates the local virtual IP once assigned and purges stale pre-handshake local games.
func (r *LANDiscoveryRelay) SetLocalIP(ip string) {
	clean := strings.TrimSpace(ip)
	r.mu.Lock()
	changed := r.localIP != clean
	r.localIP = clean
	r.mu.Unlock()

	if changed && clean != "" {
		r.localGamesMu.Lock()
		for k, sess := range r.localGames {
			if sess != nil && sess.hostIP != "" && sess.hostIP != clean {
				delete(r.localGames, k)
			}
		}
		r.localGamesMu.Unlock()

		r.dedupMu.Lock()
		clear(r.lastTunnelSent)
		clear(r.lastLocalPacket)
		r.dedupMu.Unlock()
	}
}

// SetAllowLocalPublish sets a gate checked before advertising locally detected worlds over the VPN tunnel.
func (r *LANDiscoveryRelay) SetAllowLocalPublish(fn func() bool) {
	r.mu.Lock()
	r.allowLocalPublish = fn
	r.mu.Unlock()
}

// SetLocalNickname updates the local player's display nickname for LAN announcements.
func (r *LANDiscoveryRelay) SetLocalNickname(nick string) {
	r.mu.Lock()
	r.localNickname = strings.TrimSpace(nick)
	r.mu.Unlock()
}

// SetPeerIP updates the remote peer's default virtual IP.
func (r *LANDiscoveryRelay) SetPeerIP(ip string) {
	r.mu.Lock()
	r.peerIP = ip
	r.mu.Unlock()
}

// SetWintunInjector sets the callback to inject raw packets directly into Wintun.
func (r *LANDiscoveryRelay) SetWintunInjector(fn func(packet []byte)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.injectWintun = fn
}

// SetOnGameExpired sets a callback invoked when a local or remote LAN game closes/expires.
func (r *LANDiscoveryRelay) SetOnGameExpired(fn func(game string, hostIP string, port int)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.onGameExpired = fn
}

// SetLogFunc configures a logger callback for bridge diagnostics.
func (r *LANDiscoveryRelay) SetLogFunc(fn LogCallback) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.logFunc = fn
}

// Start launches sniffers across all relevant game discovery ports.
func (r *LANDiscoveryRelay) Start() error {
	r.mu.Lock()
	r.running = true
	r.mu.Unlock()

	// 1. Sniff Minecraft Java (UDP 4445 / 224.0.2.60)
	go r.sniffMinecraftJava()

	// 2. Sniff Minecraft Bedrock (UDP 19132)
	go r.sniffMinecraftBedrock()

	// 3. Sniff Valve Source Engine / Left 4 Dead 1 & 2 (UDP 27015)
	go r.sniffSourceGames()

	// 4. Monitor local hosted games so closed/reopened worlds expire quickly
	go r.monitorLocalGames()

	return nil
}

// Stop shuts down the sniffer, active bridges, and timers.
func (r *LANDiscoveryRelay) Stop() {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return
	}
	r.running = false
	close(r.stopChan)

	// Close all TCP bridges and terminate active game sockets
	for port, bridge := range r.activeBridges {
		if bridge.listener != nil {
			_ = bridge.listener.Close()
		}
		bridge.connsMu.Lock()
		for c := range bridge.conns {
			_ = c.Close()
		}
		bridge.conns = make(map[net.Conn]struct{})
		bridge.connsMu.Unlock()
		delete(r.activeBridges, port)
	}
	for k, bridge := range r.remoteBridges {
		if bridge.listener != nil {
			_ = bridge.listener.Close()
		}
		bridge.connsMu.Lock()
		for c := range bridge.conns {
			_ = c.Close()
		}
		bridge.conns = make(map[net.Conn]struct{})
		bridge.connsMu.Unlock()
		delete(r.remoteBridges, k)
	}
	r.mu.Unlock()

	r.remoteGamesMu.Lock()
	for _, sess := range r.remoteGames {
		if sess.cancel != nil {
			sess.cancel()
		}
	}
	r.remoteGames = make(map[string]*remoteGameSession)
	r.remoteGamesMu.Unlock()
}

func (r *LANDiscoveryRelay) recordRecentPayload(payload []byte) {
	now := time.Now()
	r.recentMu.Lock()
	for k, ts := range r.recentPayloads {
		if now.Sub(ts) > 30*time.Second {
			delete(r.recentPayloads, k)
		}
	}
	r.recentPayloads[string(payload)] = now
	r.recentMu.Unlock()
}

func (r *LANDiscoveryRelay) isRecentPayload(payload []byte, ttl time.Duration) bool {
	now := time.Now()
	r.recentMu.Lock()
	defer r.recentMu.Unlock()
	for k, ts := range r.recentPayloads {
		if now.Sub(ts) > 30*time.Second {
			delete(r.recentPayloads, k)
		}
	}
	lastInjected, seen := r.recentPayloads[string(payload)]
	return seen && now.Sub(lastInjected) < ttl
}
type activeMulticastIface struct {
	iface net.Interface
	ip    net.IP
}

func listActiveIPv4MulticastInterfaces(includeLoopback bool) []activeMulticastIface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []activeMulticastIface
	for _, iface := range ifaces {
		if (iface.Flags & net.FlagUp) == 0 {
			continue
		}
		isLoop := (iface.Flags & net.FlagLoopback) != 0
		if isLoop && !includeLoopback {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var chosenIP net.IP
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}
			if ip4[0] == 169 && ip4[1] == 254 {
				continue
			}
			chosenIP = ip4
			break
		}
		if chosenIP == nil {
			continue
		}
		isNexus := strings.EqualFold(iface.Name, AdapterName) ||
			(chosenIP[0] == 10 && chosenIP[1] == 8 && chosenIP[2] == 0)
		if !isLoop && !isNexus && (iface.Flags&net.FlagMulticast) == 0 {
			continue
		}
		out = append(out, activeMulticastIface{iface: iface, ip: chosenIP})
	}
	return out
}

func localMachineIPv4Set() map[[4]byte]struct{} {
	set := make(map[[4]byte]struct{})
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return set
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok && ipNet.IP != nil {
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				var key [4]byte
				copy(key[:], ip4)
				set[key] = struct{}{}
			}
		}
	}
	return set
}

func isIPv4InSet(ip net.IP, set map[[4]byte]struct{}) bool {
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	var key [4]byte
	copy(key[:], ip4)
	_, ok := set[key]
	return ok
}

// listenUDPShared creates a UDP listener on 0.0.0.0:port with SO_REUSEADDR (used for Bedrock/Source).
func listenUDPShared(port int) (*net.UDPConn, error) {
	return listenUDPSharedOnAddr(fmt.Sprintf("0.0.0.0:%d", port))
}

// listenUDPSharedOnIP creates a UDP listener bound strictly to a specific non-loopback IPv4 address with SO_REUSEADDR,
// keeping 127.0.0.1:port and [::1]:port 100% free for Minecraft Java / Horizon.
func listenUDPSharedOnIP(ip net.IP, port int) (*net.UDPConn, error) {
	ip4 := ip.To4()
	if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
		return nil, fmt.Errorf("invalid non-loopback IPv4 bind address: %v", ip)
	}
	return listenUDPSharedOnAddr(fmt.Sprintf("%s:%d", ip4.String(), port))
}

func listenUDPSharedOnAddr(bindAddr string) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var opErr error
			err := c.Control(func(fd uintptr) {
				opErr = windows.SetsockoptInt(windows.Handle(fd), windows.SOL_SOCKET, windows.SO_REUSEADDR, 1)
			})
			if err != nil {
				return err
			}
			return opErr
		},
	}
	conn, err := lc.ListenPacket(context.Background(), "udp4", bindAddr)
	if err != nil {
		return nil, err
	}
	return conn.(*net.UDPConn), nil
}

type javaIfaceListener struct {
	conn *net.UDPConn
	p    *ipv4.PacketConn
	name string
	ip   string
}

func (r *LANDiscoveryRelay) syncJavaInterfaceListeners(listeners map[string]*javaIfaceListener) {
	group := &net.UDPAddr{IP: net.IPv4(224, 0, 2, 60)}
	ifaces := listActiveIPv4MulticastInterfaces(false)
	desired := make(map[string]activeMulticastIface, len(ifaces))
	for _, item := range ifaces {
		key := fmt.Sprintf("%d:%s", item.iface.Index, item.ip.String())
		desired[key] = item
	}

	// Close stale listeners whose interface went down or changed IP
	for key, l := range listeners {
		if _, ok := desired[key]; !ok {
			_ = l.conn.Close()
			delete(listeners, key)
		}
	}

	var newlyBound []string
	for key, item := range desired {
		if _, exists := listeners[key]; exists {
			continue
		}
		conn, err := listenUDPSharedOnIP(item.ip, MinecraftJavaPort)
		if err != nil {
			continue
		}
		p := ipv4.NewPacketConn(conn)
		_ = p.SetControlMessage(ipv4.FlagInterface, true)
		_ = p.JoinGroup(&item.iface, group)

		listeners[key] = &javaIfaceListener{
			conn: conn,
			p:    p,
			name: item.iface.Name,
			ip:   item.ip.String(),
		}
		newlyBound = append(newlyBound, fmt.Sprintf("%s (%s)", item.iface.Name, item.ip.String()))
		go r.readMinecraftJavaLoop(p, item.iface.Name)
	}

	if len(newlyBound) > 0 {
		r.mu.Lock()
		logFn := r.logFunc
		r.mu.Unlock()
		if logFn != nil {
			logFn("INFO", fmt.Sprintf("Sniffer Minecraft Java activo (sin bloquear 127.0.0.1:4445) en: %s", strings.Join(newlyBound, ", ")))
		}
	}
}

func (r *LANDiscoveryRelay) isRemoteBridgePort(port int) bool {
	if port <= 0 {
		return false
	}
	r.mu.Lock()
	b, ok := r.activeBridges[port]
	isRemote := ok && b != nil && b.bridgeKey != ""
	r.mu.Unlock()
	return isRemote
}

func (r *LANDiscoveryRelay) isEchoedRemoteJavaPacket(rawPayload []byte, port int) bool {
	if r.isRecentPayload(rawPayload, 5*time.Second) {
		return true
	}
	if r.isRemoteBridgePort(port) {
		return true
	}
	r.remoteGamesMu.RLock()
	defer r.remoteGamesMu.RUnlock()
	for _, sess := range r.remoteGames {
		if string(sess.msg.RawPayload) == string(rawPayload) {
			return true
		}
		if port > 0 && sess.msg.Game == "minecraft_java" && (sess.localPort == port || sess.msg.Port == port) {
			// Match same MOTD/port broadcast back from OS loopback/multicast
			if strings.Contains(string(rawPayload), fmt.Sprintf("[AD]%d[/AD]", port)) {
				return true
			}
		}
	}
	return false
}

var javaMOTDRegex = regexp.MustCompile(`\[MOTD\](.*?)\[/MOTD\]\[AD\]([0-9]+)\[/AD\]`)

// sniffMinecraftJava listens on per-interface non-loopback IP:4445 sockets (SO_REUSEADDR) and joins 224.0.2.60,
// leaving 127.0.0.1:4445 and [::1]:4445 100% free for Minecraft Java / Horizon.
func (r *LANDiscoveryRelay) sniffMinecraftJava() {
	listeners := make(map[string]*javaIfaceListener)
	defer func() {
		for _, l := range listeners {
			_ = l.conn.Close()
		}
	}()

	r.syncJavaInterfaceListeners(listeners)

	for _, delay := range []time.Duration{500 * time.Millisecond, 1500 * time.Millisecond, 3 * time.Second, 6 * time.Second} {
		select {
		case <-r.stopChan:
			return
		case <-time.After(delay):
			r.syncJavaInterfaceListeners(listeners)
		}
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.stopChan:
			return
		case <-ticker.C:
			r.syncJavaInterfaceListeners(listeners)
		}
	}
}

func (r *LANDiscoveryRelay) readMinecraftJavaLoop(p *ipv4.PacketConn, boundIfaceName string) {
	buf := make([]byte, 2048)

	for {
		select {
		case <-r.stopChan:
			return
		default:
		}

		_ = p.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, cm, srcAddr, err := p.ReadFrom(buf)
		if err != nil {
			if errorsIsClosed(err) {
				return
			}
			continue
		}

		ifaceName := boundIfaceName
		if cm != nil && cm.IfIndex > 0 {
			if iface, iErr := net.InterfaceByIndex(cm.IfIndex); iErr == nil {
				ifaceName = iface.Name
			}
		}

		r.processCapturedJavaPacket(buf[:n], srcAddr, ifaceName, localMachineIPv4Set())
	}
}

func errorsIsClosed(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "use of closed network connection")
}

// InspectOutboundWintunPacket captures outbound Minecraft Java LAN multicast packets (224.0.2.60:4445)
// routed through Wintun without binding 127.0.0.1:4445.
func (r *LANDiscoveryRelay) InspectOutboundWintunPacket(packet []byte) {
	if len(packet) < 28 || (packet[0]>>4) != 4 || packet[9] != 17 {
		return
	}
	ihl := int(packet[0]&0x0F) * 4
	if ihl < 20 || len(packet) < ihl+8 {
		return
	}
	// DstIP must be 224.0.2.60 and DstPort must be 4445
	if packet[16] != 224 || packet[17] != 0 || packet[18] != 2 || packet[19] != 60 {
		return
	}
	dstPort := int(binary.BigEndian.Uint16(packet[ihl+2 : ihl+4]))
	if dstPort != MinecraftJavaPort {
		return
	}

	srcIP := net.IPv4(packet[12], packet[13], packet[14], packet[15])
	srcPort := int(binary.BigEndian.Uint16(packet[ihl : ihl+2]))
	payload := packet[ihl+8:]
	r.processCapturedJavaPacket(payload, &net.UDPAddr{IP: srcIP, Port: srcPort}, AdapterName, localMachineIPv4Set())
}

// processCapturedJavaPacket validates source IP ownership (rejecting other PCs on the same Wi-Fi)
// and forwards authentic local Minecraft Java LAN announcements over the VPN tunnel.
func (r *LANDiscoveryRelay) processCapturedJavaPacket(rawPayload []byte, srcAddr net.Addr, ifaceName string, localIPs map[[4]byte]struct{}) bool {
	udpSrc, ok := srcAddr.(*net.UDPAddr)
	if !ok || udpSrc == nil || udpSrc.IP == nil {
		return false
	}
	srcIP4 := udpSrc.IP.To4()
	if srcIP4 == nil {
		return false
	}

	// Reject packets from other PCs on the local Wi-Fi/LAN (e.g. 172.18.66.59 != local IPs)
	if !isIPv4InSet(srcIP4, localIPs) {
		return false
	}

	r.mu.Lock()
	myIP := r.localIP
	logFn := r.logFunc
	r.mu.Unlock()

	srcIPStr := srcIP4.String()
	if strings.HasPrefix(srcIPStr, "10.8.0.") && myIP != "" && srcIPStr != myIP {
		return false
	}

	matches := javaMOTDRegex.FindSubmatch(rawPayload)
	if len(matches) < 3 {
		return false
	}
	motd := string(matches[1])
	port, _ := strconv.Atoi(string(matches[2]))

	if r.isEchoedRemoteJavaPacket(rawPayload, port) || r.isRemoteRelayBridgePort(port) {
		return false
	}
	r.mu.Lock()
	tcpVerify := r.tcpPortVerifier
	r.mu.Unlock()
	if tcpVerify != nil && !tcpVerify(port) {
		return false
	}

	if ifaceName == "" {
		ifaceName = "local"
	}
	debugKey := fmt.Sprintf("java_detect:%d", port)
	r.dedupMu.Lock()
	lastDbg := r.lastConsoleLogged[debugKey]
	shouldDbgLog := lastDbg.IsZero() || time.Since(lastDbg) >= 30*time.Second
	if shouldDbgLog {
		r.lastConsoleLogged[debugKey] = time.Now()
	}
	r.dedupMu.Unlock()
	if shouldDbgLog && logFn != nil {
		logFn("LAN", fmt.Sprintf("Mundo local Minecraft Java detectado en interfaz '%s' (%s): '%s' [Puerto %d]", ifaceName, udpSrc.String(), motd, port))
	}

	if strings.HasPrefix(myIP, "10.8.0.") && port > 0 {
		go r.ensureHostLoopbackForwarder(myIP, port)
	}

	r.handleLocalGameDetected("minecraft_java", "Minecraft Java", motd, port, rawPayload)
	return true
}

// isRemoteRelayBridgePort reports whether port belongs to any TCP bridge opened for remote peers.
func (r *LANDiscoveryRelay) isRemoteRelayBridgePort(port int) bool {
	if port <= 0 {
		return false
	}
	r.mu.Lock()
	for _, b := range r.remoteBridges {
		if b != nil && (b.localPort == port || b.remotePort == port) {
			r.mu.Unlock()
			return true
		}
	}
	if b, ok := r.activeBridges[port]; ok && b != nil {
		b.targetMu.RLock()
		target := b.targetIP
		b.targetMu.RUnlock()
		if target != "127.0.0.1" && target != "::1" {
			r.mu.Unlock()
			return true
		}
	}
	r.mu.Unlock()

	r.remoteGamesMu.RLock()
	for _, sess := range r.remoteGames {
		if sess != nil && sess.localPort == port {
			r.remoteGamesMu.RUnlock()
			return true
		}
	}
	r.remoteGamesMu.RUnlock()
	return false
}

func (r *LANDiscoveryRelay) handleLocalGameDetected(gameCode, gameTitle, motd string, port int, rawPayload []byte) {
	if !isValidTCPUDPPort(port) || r.isRemoteRelayBridgePort(port) {
		return
	}

	now := time.Now()
	dedupKey := fmt.Sprintf("local:%s:%d", gameCode, port)
	motdKey := normalizeMOTDKey(motd)

	r.mu.Lock()
	hostIP := r.localIP
	hostNick := r.localNickname
	allowPublish := r.allowLocalPublish
	tcpVerify := r.tcpPortVerifier
	r.mu.Unlock()

	if allowPublish != nil && !allowPublish() {
		return
	}
	if gameCode == "minecraft_java" && tcpVerify != nil && !tcpVerify(port) {
		return
	}

	if hostNick == "" {
		hostNick = "Tú"
	}

	// Fast dedup across interfaces (800ms)
	r.dedupMu.Lock()
	lastLocal := r.lastLocalPacket[dedupKey]
	if now.Sub(lastLocal) < 800*time.Millisecond {
		r.dedupMu.Unlock()
		return
	}
	r.lastLocalPacket[dedupKey] = now

	// Track active local game deduplicated by (gameCode, normalized MOTD) and enforce circuit breaker (<= 4 per peer)
	var replaced []*localGameSession
	r.localGamesMu.Lock()
	_, alreadyTracked := r.localGames[dedupKey]
	for k, existing := range r.localGames {
		if existing == nil || existing.gameCode != gameCode || existing.port == port {
			continue
		}
		sameMOTD := motdKey != "" && normalizeMOTDKey(existing.motd) == motdKey
		if sameMOTD || now.Sub(existing.lastSeen) > 2*time.Second {
			replaced = append(replaced, existing)
			delete(r.localGames, k)
		}
	}
	if !alreadyTracked && len(r.localGames) >= maxGamesPerPeer {
		r.localGamesMu.Unlock()
		r.dedupMu.Unlock()
		return
	}
	rawCopy := make([]byte, len(rawPayload))
	copy(rawCopy, rawPayload)
	var prevRebroadcast time.Time
	if cur, ok := r.localGames[dedupKey]; ok && cur != nil {
		prevRebroadcast = cur.lastRebroadcast
	}
	r.localGames[dedupKey] = &localGameSession{
		gameCode:        gameCode,
		gameTitle:       gameTitle,
		port:            port,
		motd:            motd,
		hostIP:          hostIP,
		hostNickname:    hostNick,
		rawPayload:      rawCopy,
		lastSeen:        now,
		lastRebroadcast: prevRebroadcast,
	}
	r.localGamesMu.Unlock()

	// UI refresh every 2.5s while active; console log only on first detection or every 30s
	lastUI := r.lastUINotified[dedupKey]
	shouldNotifyUI := lastUI.IsZero() || now.Sub(lastUI) >= 2500*time.Millisecond
	if shouldNotifyUI {
		r.lastUINotified[dedupKey] = now
	}

	lastConsole := r.lastConsoleLogged[dedupKey]
	shouldLog := lastConsole.IsZero() || now.Sub(lastConsole) >= 30*time.Second
	if shouldLog {
		r.lastConsoleLogged[dedupKey] = now
	}

	canSendTunnel := allowPublish == nil || allowPublish()
	lastTunnel := r.lastTunnelSent[dedupKey]
	shouldSendTunnel := canSendTunnel && (lastTunnel.IsZero() || now.Sub(lastTunnel) >= 1400*time.Millisecond)
	if shouldSendTunnel {
		r.lastTunnelSent[dedupKey] = now
		r.localGamesMu.Lock()
		if cur, ok := r.localGames[dedupKey]; ok && cur != nil {
			cur.lastRebroadcast = now
		}
		r.localGamesMu.Unlock()
	}
	r.dedupMu.Unlock()

	for _, oldSess := range replaced {
		r.expireLocalGame(oldSess)
	}

	if shouldNotifyUI && r.onGameFound != nil && canSendTunnel {
		r.onGameFound(LANGameEvent{
			Game:         gameTitle,
			MOTD:         motd,
			Port:         port,
			HostIP:       hostIP,
			HostNickname: hostNick,
			IsLocal:      true,
			DetectedAt:   now.Format("15:04:05"),
			ShouldLog:    shouldLog,
		})
	}

	if shouldSendTunnel {
		msg := LANDiscoveryMessage{
			Action:       "announce",
			Game:         gameCode,
			HostIP:       hostIP,
			HostNickname: hostNick,
			Port:         port,
			MOTD:         motd,
			RawPayload:   rawPayload,
		}
		if data, jErr := json.Marshal(msg); jErr == nil && r.sendToTunnel != nil {
			_ = r.sendToTunnel(PacketTypeDiscovery, data)
		}
	}
}

// GetActiveAnnouncements returns a serialized snapshot of all currently active local and remote worlds
// so newly connected clients receive active worlds immediately upon completing the handshake.
func (r *LANDiscoveryRelay) GetActiveAnnouncements() [][]byte {
	var out [][]byte

	r.localGamesMu.Lock()
	for _, sess := range r.localGames {
		if sess == nil || !isValidTCPUDPPort(sess.port) {
			continue
		}
		msg := LANDiscoveryMessage{
			Action:       "announce",
			Game:         sess.gameCode,
			HostIP:       sess.hostIP,
			HostNickname: sess.hostNickname,
			Port:         sess.port,
			MOTD:         sess.motd,
			RawPayload:   sess.rawPayload,
		}
		if data, err := json.Marshal(msg); err == nil {
			out = append(out, data)
		}
	}
	r.localGamesMu.Unlock()

	r.remoteGamesMu.RLock()
	for _, sess := range r.remoteGames {
		if sess == nil || !isValidTCPUDPPort(sess.msg.Port) {
			continue
		}
		m := sess.msg
		m.Action = "announce"
		if data, err := json.Marshal(m); err == nil {
			out = append(out, data)
		}
	}
	r.remoteGamesMu.RUnlock()

	return out
}

// checkLocalGamesOnce evaluates active local worlds: for Minecraft Java it verifies via GetExtendedTcpTable
// whether the game's TCP port is still open by an external PID before ever expiring it, renewing and
// rebroadcasting every 3s while the TCP listener remains alive.
func (r *LANDiscoveryRelay) checkLocalGamesOnce(now time.Time) {
	type candidate struct {
		key  string
		sess *localGameSession
	}
	r.localGamesMu.Lock()
	snapshot := make([]candidate, 0, len(r.localGames))
	for k, s := range r.localGames {
		if s != nil {
			copySess := *s
			snapshot = append(snapshot, candidate{key: k, sess: &copySess})
		}
	}
	r.localGamesMu.Unlock()

	r.mu.Lock()
	tcpVerify := r.tcpPortVerifier
	allowPublish := r.allowLocalPublish
	r.mu.Unlock()

	var expired []*localGameSession
	var toRebroadcast []*localGameSession

	for _, c := range snapshot {
		sess := c.sess
		age := now.Sub(sess.lastSeen)
		if sess.gameCode == "minecraft_java" {
			if age > 5*time.Second {
				// Never expire a Minecraft Java world while its external TCP listener is still open!
				stillOpen := tcpVerify != nil && tcpVerify(sess.port)
				if stillOpen {
					r.localGamesMu.Lock()
					if cur, ok := r.localGames[c.key]; ok && cur != nil {
						cur.lastSeen = now
						if now.Sub(cur.lastRebroadcast) >= localRebroadcastInterval {
							cur.lastRebroadcast = now
							reb := *cur
							toRebroadcast = append(toRebroadcast, &reb)
						}
					}
					r.localGamesMu.Unlock()
					continue
				}
				r.localGamesMu.Lock()
				if cur, ok := r.localGames[c.key]; ok && cur != nil && now.Sub(cur.lastSeen) > 5*time.Second {
					expired = append(expired, cur)
					delete(r.localGames, c.key)
				}
				r.localGamesMu.Unlock()
				continue
			}

			// Steady keepalive rebroadcast every 3s even if UDP 4445 had brief jitter
			if now.Sub(sess.lastRebroadcast) >= localRebroadcastInterval {
				r.localGamesMu.Lock()
				if cur, ok := r.localGames[c.key]; ok && cur != nil {
					cur.lastRebroadcast = now
					reb := *cur
					toRebroadcast = append(toRebroadcast, &reb)
				}
				r.localGamesMu.Unlock()
			}
		} else if age > 15*time.Second {
			r.localGamesMu.Lock()
			if cur, ok := r.localGames[c.key]; ok && cur != nil && now.Sub(cur.lastSeen) > 15*time.Second {
				expired = append(expired, cur)
				delete(r.localGames, c.key)
			}
			r.localGamesMu.Unlock()
		}
	}

	canPublish := allowPublish == nil || allowPublish()
	for _, sess := range toRebroadcast {
		if !canPublish {
			continue
		}
		if r.sendToTunnel != nil {
			msg := LANDiscoveryMessage{
				Action:       "announce",
				Game:         sess.gameCode,
				HostIP:       sess.hostIP,
				HostNickname: sess.hostNickname,
				Port:         sess.port,
				MOTD:         sess.motd,
				RawPayload:   sess.rawPayload,
			}
			if data, err := json.Marshal(msg); err == nil {
				_ = r.sendToTunnel(PacketTypeDiscovery, data)
			}
		}
		if r.onGameFound != nil {
			r.onGameFound(LANGameEvent{
				Game:         sess.gameTitle,
				MOTD:         sess.motd,
				Port:         sess.port,
				HostIP:       sess.hostIP,
				HostNickname: sess.hostNickname,
				IsLocal:      true,
				DetectedAt:   now.Format("15:04:05"),
				ShouldLog:    false,
			})
		}
	}

	for _, sess := range expired {
		r.expireLocalGame(sess)
	}
}

func (r *LANDiscoveryRelay) monitorLocalGames() {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-r.stopChan:
			return
		case <-ticker.C:
			r.checkLocalGamesOnce(time.Now())
		}
	}
}

func (r *LANDiscoveryRelay) expireLocalGame(sess *localGameSession) {
	if sess == nil {
		return
	}
	dedupKey := fmt.Sprintf("local:%s:%d", sess.gameCode, sess.port)
	r.dedupMu.Lock()
	delete(r.lastUINotified, dedupKey)
	delete(r.lastConsoleLogged, dedupKey)
	delete(r.lastTunnelSent, dedupKey)
	r.dedupMu.Unlock()

	// Close loopback forwarder if we opened one on this port
	r.mu.Lock()
	bridge, hasBridge := r.activeBridges[sess.port]
	isLoopbackBridge := false
	if hasBridge && bridge != nil {
		bridge.targetMu.RLock()
		isLoopbackBridge = bridge.targetIP == "127.0.0.1" || bridge.targetIP == "::1"
		bridge.targetMu.RUnlock()
	}
	expCb := r.onGameExpired
	r.mu.Unlock()

	if isLoopbackBridge {
		r.closeTCPBridge(sess.port)
	}

	// Alert peers immediately that this local world closed
	if r.sendToTunnel != nil {
		closedMsg := LANDiscoveryMessage{
			Action:       "closed",
			Game:         sess.gameCode,
			HostIP:       sess.hostIP,
			HostNickname: sess.hostNickname,
			Port:         sess.port,
			MOTD:         sess.motd,
		}
		if data, err := json.Marshal(closedMsg); err == nil {
			_ = r.sendToTunnel(PacketTypeDiscovery, data)
		}
	}

	if expCb != nil {
		expCb(sess.gameTitle, sess.hostIP, sess.port)
	}
}

// sniffMinecraftBedrock detects Minecraft Bedrock LAN worlds via passive UDP 19132 listening, dual-target RakNet probing, and dynamic process UDP port discovery.
func (r *LANDiscoveryRelay) sniffMinecraftBedrock() {
	// 1. Ensure UWP loopback exemption so Bedrock can communicate across localhost & virtual adapter
	go func() {
		cmdIso := exec.Command("CheckNetIsolation.exe", "LoopbackExempt", "-a", "-n=microsoft.minecraftuwp_8wekyb3d8bbwe")
		cmdIso.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: 0x08000000,
		}
		_ = cmdIso.Run()
	}()

	// 2. Passive UDP listener on 19132 with SO_REUSEADDR for LAN broadcasts from Bedrock hosts / clients
	if conn, err := listenUDPShared(MinecraftBedrockPort); err == nil {
		defer conn.Close()
		go r.readMinecraftBedrockLoop(conn)
	}

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	magic := []byte{
		0x00, 0xff, 0xff, 0x00,
		0xfe, 0xfe, 0xfe, 0xfe,
		0xfd, 0xfd, 0xfd, 0xfd,
		0x12, 0x34, 0x56, 0x78,
	}

	for {
		select {
		case <-r.stopChan:
			return
		case <-ticker.C:
			r.mu.Lock()
			localIP := r.localIP
			r.mu.Unlock()

			targets := []string{"127.0.0.1"}
			if localIP != "" && localIP != "127.0.0.1" {
				targets = append(targets, localIP)
			}

			found := false
			for _, t := range targets {
				if r.probeBedrockTarget(magic, t, MinecraftBedrockPort) {
					found = true
					break
				}
				if r.probeBedrockTarget(magic, t, 19133) {
					found = true
					break
				}
			}

			// If not found on standard ports via active RakNet ping, detect process & open game port directly
			if !found {
				if dynPort, ok := findBedrockProcessPort(); ok {
					// 1. Try probing for dynamic MOTD
					for _, t := range targets {
						if r.probeBedrockTarget(magic, t, dynPort) {
							found = true
							break
						}
					}
					// 2. If RakNet ping was blocked by Windows UWP loopback isolation, announce Bedrock directly!
					if !found {
						r.notifyBedrockFound("Mundo Minecraft Bedrock", dynPort, nil)
						found = true
					}
				}
			}
		}
	}
}

func (r *LANDiscoveryRelay) readMinecraftBedrockLoop(conn *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		select {
		case <-r.stopChan:
			return
		default:
		}

		conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, srcAddr, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}
		if udpSrc, ok := srcAddr.(*net.UDPAddr); ok && udpSrc != nil && udpSrc.IP != nil {
			if ip4 := udpSrc.IP.To4(); ip4 == nil || !isIPv4InSet(ip4, localMachineIPv4Set()) {
				continue
			}
		}

		payload := buf[:n]
		if r.isRecentPayload(payload, 2*time.Second) {
			continue
		}

		if n > 35 && payload[0] == 0x1c { // ID_UNCONNECTED_PONG
			parts := strings.Split(string(payload[35:]), ";")
			motd := "Mundo Bedrock"
			port := MinecraftBedrockPort
			if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
				motd = strings.TrimSpace(parts[1])
			}
			if len(parts) >= 5 {
				if p, pErr := strconv.Atoi(parts[4]); pErr == nil && p > 0 {
					port = p
				}
			}
			r.notifyBedrockFound(motd, port, payload)
		}
	}
}

func (r *LANDiscoveryRelay) probeBedrockTarget(magic []byte, targetIP string, port int) bool {
	conn, err := net.DialTimeout("udp4", fmt.Sprintf("%s:%d", targetIP, port), 300*time.Millisecond)
	if err != nil {
		return false
	}
	defer conn.Close()

	ping := make([]byte, 33)
	ping[0] = 0x01 // ID_UNCONNECTED_PING
	binary.BigEndian.PutUint64(ping[1:9], uint64(time.Now().UnixMilli()))
	copy(ping[9:25], magic)
	binary.BigEndian.PutUint64(ping[25:33], 12345)

	_ = conn.SetDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := conn.Write(ping); err != nil {
		return false
	}

	buf := make([]byte, 2048)
	n, err := conn.Read(buf)
	if err != nil || n <= 35 || buf[0] != 0x1c {
		return false
	}

	payload := buf[:n]
	parts := strings.Split(string(payload[35:]), ";")
	motd := "Mundo Bedrock"
	if len(parts) >= 2 && strings.TrimSpace(parts[1]) != "" {
		motd = strings.TrimSpace(parts[1])
	}

	r.notifyBedrockFound(motd, port, payload)
	return true
}

func (r *LANDiscoveryRelay) notifyBedrockFound(motd string, port int, payload []byte) {
	if len(payload) == 0 {
		payload = buildBedrockPong(motd, port)
	}
	r.handleLocalGameDetected("minecraft_bedrock", "Minecraft Bedrock", motd, port, payload)
}

// buildBedrockPong constructs an authentic RakNet ID_UNCONNECTED_PONG packet for LAN broadcast.
func buildBedrockPong(motd string, port int) []byte {
	magic := []byte{
		0x00, 0xff, 0xff, 0x00,
		0xfe, 0xfe, 0xfe, 0xfe,
		0xfd, 0xfd, 0xfd, 0xfd,
		0x12, 0x34, 0x56, 0x78,
	}
	serverStr := fmt.Sprintf("MCPE;%s;686;1.21.0;1;10;123456789;NexusLAN;Survival;1;%d;%d;", motd, port, port+1)
	strBytes := []byte(serverStr)

	buf := make([]byte, 1+8+8+16+2+len(strBytes))
	buf[0] = 0x1c // ID_UNCONNECTED_PONG
	binary.BigEndian.PutUint64(buf[1:9], uint64(time.Now().UnixMilli()))
	binary.BigEndian.PutUint64(buf[9:17], 0x12345678abcdef01)
	copy(buf[17:33], magic)
	binary.BigEndian.PutUint16(buf[33:35], uint16(len(strBytes)))
	copy(buf[35:], strBytes)
	return buf
}

// findBedrockProcessPort quickly finds the open UDP game port of Minecraft.Windows.exe via native Toolhelp32 + hidden netstat.
func findBedrockProcessPort() (int, bool) {
	pids := findBedrockPIDs()
	if len(pids) == 0 {
		return 0, false
	}

	cmdNetstat := exec.Command("netstat", "-ano", "-p", "UDP")
	cmdNetstat.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000, // CREATE_NO_WINDOW
	}
	netstatOut, err := cmdNetstat.Output()
	if err != nil {
		return 0, false
	}

	rePort := regexp.MustCompile(`(?i)UDP\s+(?:\[::\]|0\.0\.0\.0|127\.0\.0\.1):([0-9]+)\s+.*?\s+(\d+)`)
	matches := rePort.FindAllStringSubmatch(string(netstatOut), -1)

	var foundPort int
	for _, m := range matches {
		if len(m) >= 3 {
			portStr := m[1]
			pidStr := m[2]
			for _, targetPid := range pids {
				if pidStr == targetPid {
					port, _ := strconv.Atoi(portStr)
					if port > 0 && port != 5353 {
						if port == MinecraftBedrockPort {
							return MinecraftBedrockPort, true
						}
						foundPort = port
					}
				}
			}
		}
	}

	if foundPort > 0 {
		return foundPort, true
	}

	return 0, false
}

// findBedrockPIDs enumerates processes natively using Win32 API without spawning any console or tasklist processes.
func findBedrockPIDs() []string {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snapshot)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snapshot, &entry); err != nil {
		return nil
	}

	var pids []string
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		if strings.EqualFold(name, "Minecraft.Windows.exe") {
			pids = append(pids, strconv.FormatUint(uint64(entry.ProcessID), 10))
		}
		if err := windows.Process32Next(snapshot, &entry); err != nil {
			break
		}
	}
	return pids
}

// sniffSourceGames listens on UDP 27015 for Left 4 Dead 1 & 2 / CS / TF2 broadcasts.
func (r *LANDiscoveryRelay) sniffSourceGames() {
	conn, err := listenUDPShared(SourceEnginePort)
	if err != nil {
		return
	}
	defer conn.Close()

	buf := make([]byte, 2048)
	for {
		select {
		case <-r.stopChan:
			return
		default:
		}

		conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, srcAddr, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}
		if udpSrc, ok := srcAddr.(*net.UDPAddr); ok && udpSrc != nil && udpSrc.IP != nil {
			if ip4 := udpSrc.IP.To4(); ip4 == nil || !isIPv4InSet(ip4, localMachineIPv4Set()) {
				continue
			}
		}

		payload := buf[:n]
		// Source Engine A2S_INFO query (\xFF\xFF\xFF\xFFT) or response (\xFF\xFF\xFF\xFFI)
		if len(payload) > 5 && payload[0] == 0xFF && payload[1] == 0xFF && payload[2] == 0xFF && payload[3] == 0xFF {
			motd := "Partida Left 4 Dead 2 / Source"
			if payload[4] == 0x49 && len(payload) > 6 {
				// Server name is null-terminated string starting at index 6
				endIdx := 6
				for endIdx < len(payload) && payload[endIdx] != 0 {
					endIdx++
				}
				if endIdx > 6 {
					parsedName := string(payload[6:endIdx])
					if strings.TrimSpace(parsedName) != "" {
						motd = strings.TrimSpace(parsedName)
					}
				}
			}

			r.handleLocalGameDetected("source_l4d2", "Left 4 Dead 2", motd, SourceEnginePort, payload)
		}
	}
}

// HandleInboundDiscovery processes a discovery frame received through the VPN tunnel from a friend.
func (r *LANDiscoveryRelay) HandleInboundDiscovery(payload []byte) {
	var msg LANDiscoveryMessage
	if json.Unmarshal(payload, &msg) != nil {
		// Legacy plain payload fallback (Minecraft Java raw string)
		motdRegex := regexp.MustCompile(`\[MOTD\](.*?)\[/MOTD\]\[AD\]([0-9]+)\[/AD\]`)
		matches := motdRegex.FindSubmatch(payload)
		if len(matches) >= 3 {
			motd := string(matches[1])
			port, _ := strconv.Atoi(string(matches[2]))
			r.mu.Lock()
			hIP := r.peerIP
			r.mu.Unlock()
			msg = LANDiscoveryMessage{
				Game:       "minecraft_java",
				HostIP:     hIP,
				Port:       port,
				MOTD:       motd,
				RawPayload: payload,
			}
		} else {
			return
		}
	}

	r.mu.Lock()
	myIP := r.localIP
	defaultPeer := r.peerIP
	r.mu.Unlock()

	if msg.HostIP == "" {
		msg.HostIP = defaultPeer
	}
	// Strict SSRF/bounds validation: HostIP must be inside 10.8.0.0/24 and Port in 1..65535
	if !isValidVPNSubnetIP(msg.HostIP) || !isValidTCPUDPPort(msg.Port) {
		return
	}
	// Never process our own local announcements as a remote peer's world
	if msg.HostIP == myIP {
		return
	}

	key := fmt.Sprintf("%s:%s:%d", msg.Game, msg.HostIP, msg.Port)

	if msg.Action == "closed" {
		r.remoteGamesMu.Lock()
		sess, exists := r.remoteGames[key]
		if exists {
			if sess.cancel != nil {
				sess.cancel()
			}
			delete(r.remoteGames, key)
		}
		r.remoteGamesMu.Unlock()

		r.dedupMu.Lock()
		delete(r.lastUINotified, key)
		delete(r.lastConsoleLogged, key)
		r.dedupMu.Unlock()

		if msg.Game == "minecraft_java" {
			r.closeRemoteTCPBridgeSoft(msg.HostIP, msg.Port, true)
		}
		r.mu.Lock()
		expCb := r.onGameExpired
		r.mu.Unlock()
		if expCb != nil {
			expCb(formatGameTitle(msg.Game), msg.HostIP, msg.Port)
		}
		return
	}

	// Notify UI every 2.5s while alive; log to console on first detection or every 30s
	now := time.Now()
	r.dedupMu.Lock()
	lastUI := r.lastUINotified[key]
	shouldNotifyUI := lastUI.IsZero() || now.Sub(lastUI) >= 2500*time.Millisecond
	if shouldNotifyUI {
		r.lastUINotified[key] = now
	}
	lastConsole := r.lastConsoleLogged[key]
	shouldLog := lastConsole.IsZero() || now.Sub(lastConsole) >= 30*time.Second
	if shouldLog {
		r.lastConsoleLogged[key] = now
	}
	r.dedupMu.Unlock()

	if shouldNotifyUI && r.onGameFound != nil {
		r.onGameFound(LANGameEvent{
			Game:         formatGameTitle(msg.Game),
			MOTD:         msg.MOTD,
			Port:         msg.Port,
			HostIP:       msg.HostIP,
			HostNickname: msg.HostNickname,
			IsLocal:      false,
			DetectedAt:   now.Format("15:04:05"),
			ShouldLog:    shouldLog,
		})
	}

	// Start persistent local re-broadcaster session deduplicated by (HostIP, Game, MOTD) + per-peer circuit breaker
	motdKey := normalizeMOTDKey(msg.MOTD)
	var staleBridges []int

	r.remoteGamesMu.Lock()
	sess, exists := r.remoteGames[key]
	if exists {
		sess.lastSeen = time.Now()
		sess.msg = msg
		localPort := sess.localPort
		r.remoteGamesMu.Unlock()
		if msg.Game == "minecraft_java" && localPort == 0 {
			lp := r.ensureRemoteTCPBridge(msg.HostIP, msg.Port)
			r.remoteGamesMu.Lock()
			if s, ok := r.remoteGames[key]; ok {
				s.localPort = lp
			}
			r.remoteGamesMu.Unlock()
		}
		return
	}

	// Replace any older port for the same (HostIP, Game, MOTD) and enforce maxGamesPerPeer per peer
	peerActiveCount := 0
	for existingKey, existingSess := range r.remoteGames {
		if existingSess == nil {
			continue
		}
		if existingSess.msg.HostIP == msg.HostIP {
			sameMOTD := existingSess.msg.Game == msg.Game && motdKey != "" && normalizeMOTDKey(existingSess.msg.MOTD) == motdKey
			if sameMOTD {
				if existingSess.cancel != nil {
					existingSess.cancel()
				}
				if existingSess.msg.Game == "minecraft_java" {
					staleBridges = append(staleBridges, existingSess.msg.Port)
				}
				delete(r.remoteGames, existingKey)
				continue
			}
			peerActiveCount++
		}
	}
	if peerActiveCount >= maxGamesPerPeer {
		r.remoteGamesMu.Unlock()
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	newSess := &remoteGameSession{
		msg:      msg,
		lastSeen: time.Now(),
		cancel:   cancel,
	}
	r.remoteGames[key] = newSess
	r.remoteGamesMu.Unlock()

	for _, oldPort := range staleBridges {
		r.closeRemoteTCPBridgeSoft(msg.HostIP, oldPort, true)
	}

	// For Minecraft Java: ensure loopback-bound TCP bridge to friend's VPN IP (collision-safe)
	localPort := msg.Port
	if msg.Game == "minecraft_java" {
		if lp := r.ensureRemoteTCPBridge(msg.HostIP, msg.Port); lp > 0 {
			localPort = lp
			r.remoteGamesMu.Lock()
			if s, ok := r.remoteGames[key]; ok {
				s.localPort = lp
			}
			r.remoteGamesMu.Unlock()
		}
	}

	// Run re-broadcast loop every 1.5 seconds so Minecraft LAN list never flickers or disappears
	go r.runGameBroadcastLoop(ctx, key, msg, localPort)
}

func (r *LANDiscoveryRelay) runGameBroadcastLoop(ctx context.Context, key string, msg LANDiscoveryMessage, localPort int) {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	// Initial immediate broadcast
	r.dispatchSingleBroadcast(msg, localPort)

	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stopChan:
			return
		case <-ticker.C:
			r.remoteGamesMu.RLock()
			sess, exists := r.remoteGames[key]
			r.remoteGamesMu.RUnlock()

			if !exists || time.Since(sess.lastSeen) > remoteGameTTL {
				// Never tear down an in-progress game bridge while active TCP streams are still connected!
				if msg.Game == "minecraft_java" && r.hasActiveRemoteBridgeConns(msg.HostIP, msg.Port) {
					r.dispatchSingleBroadcast(msg, localPort)
					continue
				}

				// Expired LAN world with 0 active connections: clean up remote session and listener gracefully
				r.remoteGamesMu.Lock()
				delete(r.remoteGames, key)
				r.remoteGamesMu.Unlock()

				r.dedupMu.Lock()
				delete(r.lastUINotified, key)
				delete(r.lastConsoleLogged, key)
				r.dedupMu.Unlock()

				if msg.Game == "minecraft_java" {
					r.closeRemoteTCPBridgeSoft(msg.HostIP, msg.Port, false)
				}
				r.mu.Lock()
				expCb := r.onGameExpired
				r.mu.Unlock()
				if expCb != nil {
					expCb(formatGameTitle(msg.Game), msg.HostIP, msg.Port)
				}
				return
			}

			r.dispatchSingleBroadcast(msg, localPort)
		}
	}
}

func (r *LANDiscoveryRelay) dispatchSingleBroadcast(msg LANDiscoveryMessage, localPort int) {
	switch msg.Game {
	case "minecraft_java":
		r.broadcastLocallyJava(msg.HostIP, msg.Port, localPort, msg.RawPayload)
	case "minecraft_bedrock":
		r.recordRecentPayload(msg.RawPayload)
		r.broadcastLocallyBedrock(msg.RawPayload)
	case "source_l4d2":
		r.broadcastLocallySource(msg.RawPayload)
	}
}

// broadcastLocallyJava injects into Wintun with Source IP = Remote Peer VPN IP (TTL=1, full IPv4+UDP checksums)
// and sends direct UDP unicast to 127.0.0.1:4445 + [::1]:4445 so Minecraft Java / Horizon receives it reliably
// without contaminating physical Wi-Fi/Ethernet interfaces.
func (r *LANDiscoveryRelay) broadcastLocallyJava(hostIP string, remotePort int, localPort int, payload []byte) {
	r.broadcastLocallyJavaToTargets(
		hostIP,
		remotePort,
		localPort,
		payload,
		fmt.Sprintf("127.0.0.1:%d", MinecraftJavaPort),
		fmt.Sprintf("[::1]:%d", MinecraftJavaPort),
	)
}

func (r *LANDiscoveryRelay) broadcastLocallyJavaToTargets(hostIP string, remotePort int, localPort int, payload []byte, addr4 string, addr6 string) {
	r.recordRecentPayload(payload)

	r.mu.Lock()
	myIP := r.localIP
	injector := r.injectWintun
	logFn := r.logFunc
	r.mu.Unlock()

	// 1. Inject raw IP/UDP packet into Wintun with SrcIP = Remote Host VPN IP (e.g. 10.8.0.1, never localIP/127.0.0.1)
	wintunInjected := false
	if injector != nil && isValidVPNSubnetIP(hostIP) && hostIP != myIP && hostIP != "127.0.0.1" {
		srcIP := net.ParseIP(hostIP)
		dstIP := net.ParseIP("224.0.2.60")
		if srcIP != nil && dstIP != nil {
			rawPkt := buildIPv4UDPPacket(srcIP, dstIP, MinecraftJavaPort, MinecraftJavaPort, payload)
			if len(rawPkt) > 0 {
				injector(rawPkt)
				wintunInjected = true
			}
		}
	}

	// If local bridge had to bind an alternate ephemeral port due to collision, rewrite [AD]port[/AD]
	localPayload := payload
	targetLocalPort := remotePort
	if localPort > 0 && remotePort > 0 && localPort != remotePort {
		oldTag := fmt.Sprintf("[AD]%d[/AD]", remotePort)
		newTag := fmt.Sprintf("[AD]%d[/AD]", localPort)
		localPayload = []byte(strings.Replace(string(payload), oldTag, newTag, 1))
		targetLocalPort = localPort
	}
	r.recordRecentPayload(localPayload)

	// 2. Direct UDP unicast from ephemeral port to 127.0.0.1:4445 and [::1]:4445 (bypasses Firewall, Kaspersky, and MC-98598)
	var delivered []string
	if addr4 != "" {
		if c4, err := net.ListenPacket("udp4", "127.0.0.1:0"); err == nil {
			if dst4, rErr := net.ResolveUDPAddr("udp4", addr4); rErr == nil {
				if _, wErr := c4.WriteTo(localPayload, dst4); wErr == nil {
					delivered = append(delivered, addr4)
				}
			}
			_ = c4.Close()
		}
	}
	if addr6 != "" {
		if c6, err := net.ListenPacket("udp6", "[::1]:0"); err == nil {
			if dst6, rErr := net.ResolveUDPAddr("udp6", addr6); rErr == nil {
				if _, wErr := c6.WriteTo(localPayload, dst6); wErr == nil {
					delivered = append(delivered, addr6)
				}
			}
			_ = c6.Close()
		}
	}
	if wintunInjected {
		delivered = append(delivered, fmt.Sprintf("Wintun(Src=%s->224.0.2.60:4445)", hostIP))
	}

	if len(delivered) > 0 && logFn != nil {
		logKey := fmt.Sprintf("java_rebroadcast:%s:%d", hostIP, remotePort)
		r.dedupMu.Lock()
		lastLog := r.lastConsoleLogged[logKey]
		shouldLog := lastLog.IsZero() || time.Since(lastLog) >= 30*time.Second
		if shouldLog {
			r.lastConsoleLogged[logKey] = time.Now()
		}
		r.dedupMu.Unlock()
		if shouldLog {
			logFn("LAN", fmt.Sprintf("Anuncio Minecraft Java entregado (%s:%d -> bridge 0.0.0.0:%d) vía: %s",
				hostIP, remotePort, targetLocalPort, strings.Join(delivered, ", ")))
		}
	}
}

func (r *LANDiscoveryRelay) broadcastLocallyBedrock(payload []byte) {
	// Loopback-only delivery prevents echoing remote worlds onto the physical Wi-Fi/Ethernet LAN.
	dst, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", MinecraftBedrockPort))
	if err == nil {
		conn, err := net.DialUDP("udp4", nil, dst)
		if err == nil {
			_, _ = conn.Write(payload)
			conn.Close()
		}
	}
}

func (r *LANDiscoveryRelay) broadcastLocallySource(payload []byte) {
	// Loopback-only delivery prevents echoing remote worlds onto the physical Wi-Fi/Ethernet LAN.
	dst, err := net.ResolveUDPAddr("udp4", fmt.Sprintf("127.0.0.1:%d", SourceEnginePort))
	if err == nil {
		conn, err := net.DialUDP("udp4", nil, dst)
		if err == nil {
			_, _ = conn.Write(payload)
			conn.Close()
		}
	}
}

// closeTCPBridge stops accepting new connections on the given local port without severing live game streams.
func (r *LANDiscoveryRelay) closeTCPBridge(port int) {
	r.mu.Lock()
	bridge, exists := r.activeBridges[port]
	if exists {
		delete(r.activeBridges, port)
		if bridge != nil && bridge.bridgeKey != "" {
			delete(r.remoteBridges, bridge.bridgeKey)
		}
	}
	r.mu.Unlock()

	closeBridgeListenerOnly(bridge)
}

// hasActiveRemoteBridgeConns reports whether a remote peer's TCP bridge currently has live game connections.
func (r *LANDiscoveryRelay) hasActiveRemoteBridgeConns(hostIP string, remotePort int) bool {
	bridgeKey := fmt.Sprintf("%s:%d", hostIP, remotePort)
	r.mu.Lock()
	bridge := r.remoteBridges[bridgeKey]
	r.mu.Unlock()
	return bridge != nil && bridge.activeConnCount() > 0
}

// closeRemoteTCPBridgeSoft closes ONLY the TCP listener (never killing active in-game TCP connections).
// When forceListenerClose is false (TTL expiry), the bridge is kept intact if any active connection exists.
func (r *LANDiscoveryRelay) closeRemoteTCPBridgeSoft(hostIP string, remotePort int, forceListenerClose bool) {
	bridgeKey := fmt.Sprintf("%s:%d", hostIP, remotePort)
	r.mu.Lock()
	bridge, exists := r.remoteBridges[bridgeKey]
	if !exists || bridge == nil {
		r.mu.Unlock()
		return
	}
	if !forceListenerClose && bridge.activeConnCount() > 0 {
		r.mu.Unlock()
		return
	}
	delete(r.remoteBridges, bridgeKey)
	if cur, ok := r.activeBridges[bridge.localPort]; ok && cur == bridge {
		delete(r.activeBridges, bridge.localPort)
	}
	r.mu.Unlock()

	// Close ONLY the listener so ongoing Minecraft sessions are never forcibly severed.
	closeBridgeListenerOnly(bridge)
}

// closeRemoteTCPBridge stops and removes only the specific remote peer's TCP bridge (collision-safe).
func (r *LANDiscoveryRelay) closeRemoteTCPBridge(hostIP string, remotePort int) {
	r.closeRemoteTCPBridgeSoft(hostIP, remotePort, true)
}

func closeBridgeListenerOnly(bridge *tcpBridgeSession) {
	if bridge == nil {
		return
	}
	if bridge.listener != nil {
		_ = bridge.listener.Close()
	}
}

func closeBridgeSession(bridge *tcpBridgeSession) {
	if bridge == nil {
		return
	}
	if bridge.listener != nil {
		_ = bridge.listener.Close()
	}
	bridge.connsMu.Lock()
	for c := range bridge.conns {
		_ = c.Close()
	}
	bridge.conns = make(map[net.Conn]struct{})
	bridge.connsMu.Unlock()
}

// ensureHostLoopbackForwarder checks via native GetExtendedTcpTable whether a Host's game is listening
// EXCLUSIVELY on loopback (127.0.0.1 / ::1). If the game already listens on 0.0.0.0, [::], or hostIP,
// NO forwarder is ever bound on hostIP:port so incoming players connect directly without port hijacking.
func (r *LANDiscoveryRelay) ensureHostLoopbackForwarder(hostIP string, port int) {
	if hostIP == "" || hostIP == "127.0.0.1" || port <= 0 {
		return
	}
	r.mu.Lock()
	if _, exists := r.activeBridges[port]; exists {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()

	hasWildcardOrVPN, loopbackTarget, hasExternal := inspectHostTCPPortBinding(port, hostIP)
	if !hasExternal || hasWildcardOrVPN || loopbackTarget == "" {
		return
	}

	r.mu.Lock()
	if _, exists := r.activeBridges[port]; exists {
		r.mu.Unlock()
		return
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("%s:%d", hostIP, port))
	if err != nil {
		r.mu.Unlock()
		return
	}
	bridge := &tcpBridgeSession{
		listener:   listener,
		localPort:  port,
		remotePort: port,
		targetIP:   loopbackTarget,
		conns:      make(map[net.Conn]struct{}),
	}
	r.activeBridges[port] = bridge
	logFn := r.logFunc
	r.mu.Unlock()

	if logFn != nil {
		logFn("INFO", fmt.Sprintf("Juego escuchando solo en loopback (%s:%d). Puente local activado en %s:%d.", loopbackTarget, port, hostIP, port))
	}

	r.serveTCPBridge(bridge, port)
}

// ensureRemoteTCPBridge starts a wildcard TCP proxy (0.0.0.0:port) for a specific remote hostIP:remotePort
// so Minecraft Java can connect back using whichever local interface IP (127.0.0.1, 192.168.x.x, 10.8.0.x)
// delivered the multicast announcement. Falls back to an ephemeral port if remotePort is already in use.
func (r *LANDiscoveryRelay) ensureRemoteTCPBridge(targetHostIP string, remotePort int) int {
	if !isValidVPNSubnetIP(targetHostIP) || !isValidTCPUDPPort(remotePort) {
		return 0
	}

	bridgeKey := fmt.Sprintf("%s:%d", targetHostIP, remotePort)
	r.mu.Lock()
	if existing, exists := r.remoteBridges[bridgeKey]; exists && existing != nil {
		lp := existing.localPort
		r.mu.Unlock()
		return lp
	}

	listener, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", remotePort))
	if err != nil {
		listener, err = net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			r.mu.Unlock()
			return 0
		}
	}

	actualPort := listener.Addr().(*net.TCPAddr).Port
	bridge := &tcpBridgeSession{
		listener:   listener,
		localPort:  actualPort,
		remotePort: remotePort,
		bridgeKey:  bridgeKey,
		targetIP:   targetHostIP,
		conns:      make(map[net.Conn]struct{}),
	}
	r.remoteBridges[bridgeKey] = bridge
	r.activeBridges[actualPort] = bridge
	r.mu.Unlock()

	r.serveTCPBridge(bridge, remotePort)
	return actualPort
}

// ensureTCPBridge starts a local wildcard TCP proxy listening on 0.0.0.0:port bridging to targetHostIP:port.
func (r *LANDiscoveryRelay) ensureTCPBridge(targetHostIP string, port int) {
	if !isValidVPNSubnetIP(targetHostIP) || !isValidTCPUDPPort(port) {
		return
	}

	r.mu.Lock()
	if existing, exists := r.activeBridges[port]; exists {
		existing.targetMu.Lock()
		existing.targetIP = targetHostIP
		existing.targetMu.Unlock()
		r.mu.Unlock()
		return
	}

	listener, err := net.Listen("tcp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		r.mu.Unlock()
		return
	}

	bridgeKey := fmt.Sprintf("%s:%d", targetHostIP, port)
	bridge := &tcpBridgeSession{
		listener:   listener,
		localPort:  port,
		remotePort: port,
		bridgeKey:  bridgeKey,
		targetIP:   targetHostIP,
		conns:      make(map[net.Conn]struct{}),
	}
	r.activeBridges[port] = bridge
	r.remoteBridges[bridgeKey] = bridge
	r.mu.Unlock()

	r.serveTCPBridge(bridge, port)
}

var tcpRelayBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 32*1024)
		return &buf
	},
}

func tuneTCPSocket(conn net.Conn) {
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetReadBuffer(256 * 1024)
		_ = tc.SetWriteBuffer(256 * 1024)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
}

func (r *LANDiscoveryRelay) serveTCPBridge(bridge *tcpBridgeSession, targetPort int) {
	go func(b *tcpBridgeSession, port int) {
		for {
			clientConn, err := b.listener.Accept()
			if err != nil {
				return
			}
			tuneTCPSocket(clientConn)

			b.connsMu.Lock()
			b.conns[clientConn] = struct{}{}
			b.connsMu.Unlock()

			// Proxy to target IP over VPN/loopback
			go func(c net.Conn) {
				defer func() {
					_ = c.Close()
					b.connsMu.Lock()
					delete(b.conns, c)
					b.connsMu.Unlock()
				}()

				b.targetMu.RLock()
				targetIP := b.targetIP
				b.targetMu.RUnlock()

				targetEndpoint := net.JoinHostPort(targetIP, strconv.Itoa(port))
				remoteConn, err := net.DialTimeout("tcp", targetEndpoint, 6*time.Second)
				if err != nil {
					r.mu.Lock()
					lastWarn := r.lastBridgeWarn[port]
					logFn := r.logFunc
					shouldWarn := logFn != nil && time.Since(lastWarn) > 5*time.Second
					if shouldWarn {
						r.lastBridgeWarn[port] = time.Now()
					}
					r.mu.Unlock()
					if shouldWarn {
						logFn("WARN", fmt.Sprintf("No se pudo conectar al mundo en %s: %v", targetEndpoint, err))
					}
					return
				}
				tuneTCPSocket(remoteConn)

				b.connsMu.Lock()
				b.conns[remoteConn] = struct{}{}
				b.connsMu.Unlock()

				defer func() {
					_ = remoteConn.Close()
					b.connsMu.Lock()
					delete(b.conns, remoteConn)
					b.connsMu.Unlock()
				}()

				// Bidirectional copy with pooled 32 KiB buffers (zero Nagle, zero per-stream alloc)
				errChan := make(chan error, 2)
				go func() {
					bufPtr := tcpRelayBufPool.Get().(*[]byte)
					defer tcpRelayBufPool.Put(bufPtr)
					_, err := io.CopyBuffer(remoteConn, c, *bufPtr)
					errChan <- err
				}()
				go func() {
					bufPtr := tcpRelayBufPool.Get().(*[]byte)
					defer tcpRelayBufPool.Put(bufPtr)
					_, err := io.CopyBuffer(c, remoteConn, *bufPtr)
					errChan <- err
				}()

				<-errChan
			}(clientConn)
		}
	}(bridge, targetPort)
}

// buildIPv4UDPPacket constructs a synthetic IPv4 UDP datagram ready for Wintun injection.
func buildIPv4UDPPacket(srcIP, dstIP net.IP, srcPort, dstPort int, payload []byte) []byte {
	src := srcIP.To4()
	dst := dstIP.To4()
	if src == nil || dst == nil {
		return nil
	}

	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	pkt := make([]byte, totalLen)

	// IPv4 Header
	pkt[0] = 0x45                                 // Version 4, IHL 5
	pkt[1] = 0x00                                 // DSCP
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234) // ID
	binary.BigEndian.PutUint16(pkt[6:8], 0x0000) // Flags
	pkt[8] = 1                                   // TTL = 1 (RFC multicast hop limit)
	pkt[9] = 17                                  // UDP Protocol
	copy(pkt[12:16], src)
	copy(pkt[16:20], dst)

	// Calculate IPv4 Header Checksum
	var csum uint32
	for i := 0; i < 20; i += 2 {
		csum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for csum > 0xFFFF {
		csum = (csum & 0xFFFF) + (csum >> 16)
	}
	binary.BigEndian.PutUint16(pkt[10:12], ^uint16(csum))

	// UDP Header
	binary.BigEndian.PutUint16(pkt[20:22], uint16(srcPort))
	binary.BigEndian.PutUint16(pkt[22:24], uint16(dstPort))
	binary.BigEndian.PutUint16(pkt[24:26], uint16(udpLen))
	binary.BigEndian.PutUint16(pkt[26:28], 0x0000)

	// UDP Payload
	copy(pkt[28:], payload)

	// Calculate RFC 768 UDP Checksum (IPv4 pseudo-header + UDP header + payload)
	var udpCsum uint32
	udpCsum += uint32(binary.BigEndian.Uint16(src[0:2]))
	udpCsum += uint32(binary.BigEndian.Uint16(src[2:4]))
	udpCsum += uint32(binary.BigEndian.Uint16(dst[0:2]))
	udpCsum += uint32(binary.BigEndian.Uint16(dst[2:4]))
	udpCsum += uint32(17) // Protocol UDP
	udpCsum += uint32(udpLen)

	udpSection := pkt[20:]
	for i := 0; i+1 < len(udpSection); i += 2 {
		udpCsum += uint32(binary.BigEndian.Uint16(udpSection[i : i+2]))
	}
	if len(udpSection)%2 == 1 {
		udpCsum += uint32(udpSection[len(udpSection)-1]) << 8
	}
	for udpCsum > 0xFFFF {
		udpCsum = (udpCsum & 0xFFFF) + (udpCsum >> 16)
	}
	udpCheck := ^uint16(udpCsum)
	if udpCheck == 0 {
		udpCheck = 0xFFFF
	}
	binary.BigEndian.PutUint16(pkt[26:28], udpCheck)

	return pkt
}

func formatGameTitle(code string) string {
	switch code {
	case "minecraft_java":
		return "Minecraft Java"
	case "minecraft_bedrock":
		return "Minecraft Bedrock"
	case "source_l4d2":
		return "Left 4 Dead 2"
	case "terraria":
		return "Terraria"
	case "palworld":
		return "Palworld"
	case "valheim":
		return "Valheim"
	case "factorio":
		return "Factorio"
	case "source_cs":
		return "Counter-Strike"
	case "source_tf2":
		return "Team Fortress 2"
	default:
		if strings.HasPrefix(code, "game_") {
			return strings.ToUpper(strings.TrimPrefix(code, "game_"))
		}
		return "Partida Local (LAN)"
	}
}
