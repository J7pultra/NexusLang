package vpn

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// TestHostAntiFlapping_ProbeNeverHijacksLANRoute validates Block 1.1:
// A peer active on LAN (172.18.66.59) that sends a seq==0 probe or hairpinned traffic from a public IP
// (45.182.119.117) must NOT hijack peer.UDPAddr on the Host while LAN was active within 5s.
func TestHostAntiFlapping_ProbeNeverHijacksLANRoute(t *testing.T) {
	host := NewVPNEngine(nil, nil)
	host.config.Role = RoleHost

	lanAddr := &net.UDPAddr{IP: net.IPv4(172, 18, 66, 59), Port: 54321}
	pubAddr := &net.UDPAddr{IP: net.IPv4(45, 182, 119, 117), Port: 54321}

	assignedIP, isNew, err := host.assignOrUpdateClient(lanAddr, "cid-will", "WILL", HardwareInfo{})
	if err != nil || !isNew || assignedIP != "10.8.0.2" {
		t.Fatalf("initial LAN assign failed: ip=%s isNew=%v err=%v", assignedIP, isNew, err)
	}
	host.trackPeerSenderSalt(assignedIP, 0xAABBCCDD)

	// 1. Candidate probe (seq == 0) from public IP only calls updatePeerLastSeen -> must NOT touch peer.UDPAddr
	host.updatePeerLastSeen(pubAddr)
	if got := host.peerAddrByOctet[2].Load(); got == nil || got.String() != lanAddr.String() {
		t.Fatalf("seq==0 probe from public IP hijacked LAN route: got %v, want %v", got, lanAddr)
	}

	// 2. Hairpinned traffic / handshake retry from public IP within <5s of LAN traffic must NOT regress LAN->WAN
	host.touchOrMigratePeerByTraffic(pubAddr, 0xAABBCCDD)
	if got := host.peerAddrByOctet[2].Load(); got == nil || got.String() != lanAddr.String() {
		t.Fatalf("hairpinned public traffic regressed active LAN route (<5s): got %v, want %v", got, lanAddr)
	}
	if _, _, err := host.assignOrUpdateClient(pubAddr, "cid-will", "WILL", HardwareInfo{}); err != nil {
		t.Fatalf("re-handshake returned unexpected error: %v", err)
	}
	if got := host.peerAddrByOctet[2].Load(); got == nil || got.String() != lanAddr.String() {
		t.Fatalf("hairpinned handshake regressed active LAN route (<5s): got %v, want %v", got, lanAddr)
	}

	// 3. Only after >5s without LAN traffic is migration to WAN allowed
	host.peersMu.Lock()
	host.peersByIP[assignedIP].LastLANSeen = time.Now().Add(-6 * time.Second)
	host.peersByIP[assignedIP].LastSeen = time.Now().Add(-6 * time.Second)
	host.peersMu.Unlock()

	host.touchOrMigratePeerByTraffic(pubAddr, 0xAABBCCDD)
	if got := host.peerAddrByOctet[2].Load(); got == nil || got.String() != pubAddr.String() {
		t.Fatalf("expected WAN failover after >5s LAN silence, got %v, want %v", got, pubAddr)
	}
}

// TestDetectLANAddresses_ExcludesVirtualAdapters validates Block 1.3 virtual adapter filtering.
func TestDetectLANAddresses_ExcludesVirtualAdapters(t *testing.T) {
	shouldIgnore := []struct {
		name string
		ip   string
	}{
		{"NexusLAN Tunnel", "10.8.0.1"},
		{"Wi-Fi", "10.8.0.5"},
		{"vEthernet (WSL (Hyper-V firewall))", "172.24.160.1"},
		{"vEthernet (Default Switch)", "172.28.48.1"},
		{"DockerNAT", "10.0.75.1"},
		{"VMware Network Adapter VMnet8", "192.168.188.1"},
		{"VirtualBox Host-Only Network", "192.168.56.1"},
		{"Tailscale", "100.64.1.2"},
		{"ZeroTier One [abcdef]", "10.147.20.1"},
		{"Hamachi", "25.10.20.30"},
		{"Radmin VPN", "26.1.2.3"},
		{"Loopback Pseudo-Interface 1", "127.0.0.1"},
		{"Ethernet", "169.254.12.34"},
	}
	for _, tc := range shouldIgnore {
		if !isIgnoredLANInterface(tc.name, net.ParseIP(tc.ip)) {
			t.Errorf("expected virtual/invalid adapter (%q, %s) to be ignored", tc.name, tc.ip)
		}
	}

	shouldKeep := []struct {
		name string
		ip   string
	}{
		{"Wi-Fi", "172.18.65.179"},
		{"Ethernet", "192.168.1.42"},
		{"Ethernet 2", "10.0.0.15"},
	}
	for _, tc := range shouldKeep {
		if isIgnoredLANInterface(tc.name, net.ParseIP(tc.ip)) {
			t.Errorf("expected physical LAN adapter (%q, %s) to be kept", tc.name, tc.ip)
		}
	}
}

// TestTCPBridgePersistenceAndHostWorldKeepalive validates Block 4.1 and Block 4.2:
// 1) A live TCP player connected through ensureRemoteTCPBridge survives announcement refreshes, missed announcements,
//    and soft close without being disconnected.
// 2) A Host local Minecraft Java world whose TCP port is still listening does NOT expire after >5s without UDP 4445,
//    and continues rebroadcasting every 3s.
func TestTCPBridgePersistenceAndHostWorldKeepalive(t *testing.T) {
	// Part A: Active TCP connection through remote bridge survives soft close & expiry checks
	echoLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			c, aErr := echoLn.Accept()
			if aErr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	clientRelay := NewLANDiscoveryRelay("10.8.0.3", "10.8.0.1", nil, nil)
	defer clientRelay.Stop()

	bridgeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bridge listen: %v", err)
	}
	bridgePort := bridgeLn.Addr().(*net.TCPAddr).Port
	bridge := &tcpBridgeSession{
		listener:   bridgeLn,
		localPort:  bridgePort,
		remotePort: echoPort,
		bridgeKey:  fmt.Sprintf("10.8.0.1:%d", echoPort),
		targetIP:   "127.0.0.1",
		conns:      make(map[net.Conn]struct{}),
	}
	clientRelay.mu.Lock()
	clientRelay.remoteBridges[bridge.bridgeKey] = bridge
	clientRelay.activeBridges[bridgePort] = bridge
	clientRelay.mu.Unlock()
	clientRelay.serveTCPBridge(bridge, echoPort)

	playerConn, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", bridgePort), 2*time.Second)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer playerConn.Close()

	// Send initial frame through bridge so connection is active and registered
	msg1 := []byte("minecraft-chunk-1")
	if _, err := playerConn.Write(msg1); err != nil {
		t.Fatalf("write msg1: %v", err)
	}
	reply1 := make([]byte, len(msg1))
	_ = playerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(playerConn, reply1); err != nil || !bytes.Equal(reply1, msg1) {
		t.Fatalf("initial bridge echo failed: err=%v got=%q", err, reply1)
	}

	// TTL soft-close (forceListenerClose=false) must NOT remove bridge or disconnect player while activeConns > 0
	clientRelay.closeRemoteTCPBridgeSoft("10.8.0.1", echoPort, false)
	if !clientRelay.hasActiveRemoteBridgeConns("10.8.0.1", echoPort) {
		t.Fatal("expected bridge to remain tracked while active TCP player is connected")
	}

	// Even an explicit "closed" soft-close (forceListenerClose=true) closes only the listener, NEVER the active game socket
	clientRelay.closeRemoteTCPBridgeSoft("10.8.0.1", echoPort, true)
	msg2 := []byte("minecraft-chunk-2-after-close")
	if _, err := playerConn.Write(msg2); err != nil {
		t.Fatalf("active TCP connection was killed by soft close: %v", err)
	}
	reply2 := make([]byte, len(msg2))
	_ = playerConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(playerConn, reply2); err != nil || !bytes.Equal(reply2, msg2) {
		t.Fatalf("active TCP stream did not survive soft close: err=%v got=%q", err, reply2)
	}

	// Part B: Host local world stays alive and rebroadcasts while TCP port is still listening
	var mu sync.Mutex
	var sent []LANDiscoveryMessage
	tcpAlive := true

	hostRelay := NewLANDiscoveryRelay("10.8.0.1", "", func(_ byte, payload []byte) error {
		var m LANDiscoveryMessage
		if json.Unmarshal(payload, &m) == nil {
			mu.Lock()
			sent = append(sent, m)
			mu.Unlock()
		}
		return nil
	}, nil)
	hostRelay.SetLocalNickname("huam")
	hostRelay.tcpPortVerifier = func(port int) bool { return port == 8162 && tcpAlive }
	defer hostRelay.Stop()

	hostRelay.handleLocalGameDetected("minecraft_java", "Minecraft Java", "Mundo 8162", 8162, []byte("[MOTD]Mundo 8162[/MOTD][AD]8162[/AD]"))

	// Simulate 8s without UDP 4445 while TCP port 8162 is STILL open -> must NOT expire and MUST rebroadcast
	hostRelay.localGamesMu.Lock()
	sess := hostRelay.localGames["local:minecraft_java:8162"]
	sess.lastSeen = time.Now().Add(-8 * time.Second)
	sess.lastRebroadcast = time.Now().Add(-4 * time.Second)
	hostRelay.localGamesMu.Unlock()

	hostRelay.checkLocalGamesOnce(time.Now())

	hostRelay.localGamesMu.Lock()
	_, stillPresent := hostRelay.localGames["local:minecraft_java:8162"]
	hostRelay.localGamesMu.Unlock()
	if !stillPresent {
		t.Fatal("Host expired local Minecraft world even though TCP port 8162 was still listening!")
	}

	mu.Lock()
	rebCount := 0
	for _, m := range sent {
		if m.Action == "announce" && m.Port == 8162 {
			rebCount++
		}
		if m.Action == "closed" {
			t.Fatalf("unexpected closed action while TCP port 8162 was alive: %+v", m)
		}
	}
	mu.Unlock()
	if rebCount < 2 {
		t.Fatalf("expected keepalive rebroadcast when TCP port stayed open, got %d announces", rebCount)
	}

	// Once the TCP port actually closes, world MUST expire and broadcast "closed"
	tcpAlive = false
	hostRelay.localGamesMu.Lock()
	hostRelay.localGames["local:minecraft_java:8162"].lastSeen = time.Now().Add(-8 * time.Second)
	hostRelay.localGamesMu.Unlock()
	hostRelay.checkLocalGamesOnce(time.Now())

	mu.Lock()
	sawClosed := false
	for _, m := range sent {
		if m.Action == "closed" && m.Port == 8162 {
			sawClosed = true
		}
	}
	mu.Unlock()
	if !sawClosed {
		t.Fatal("expected world to emit closed once its TCP port closed")
	}
}

// TestFourNodeHighThroughputBurstStress validates Block 6 stress requirement:
// 1 Host + 3 Clients firing concurrent bursts of hundreds of PacketTypeData + PacketTypePing packets
// with 0% packet loss, 0 decrypt drops, 0 replay drops, and 0 anti-spoof drops.
func TestFourNodeHighThroughputBurstStress(t *testing.T) {
	const roomName = "Stress4Nodos"
	const password = "passwordStress1234"
	const dataBurstPerClient = 120
	const pingsPerClient = 8

	hostCrypto, err := NewCryptoEngine(roomName, password)
	if err != nil {
		t.Fatalf("host crypto: %v", err)
	}
	hostConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("host udp: %v", err)
	}
	tuneUDPSocket(hostConn)
	defer hostConn.Close()
	hostAddr := hostConn.LocalAddr().(*net.UDPAddr)

	host := NewVPNEngine(nil, nil)
	host.config = Config{Role: RoleHost, RoomName: roomName, Nickname: "huam", ListenPort: hostAddr.Port, Password: password}
	host.state = string(StateConnected)
	host.setLocalIP("10.8.0.1")
	host.crypto = hostCrypto
	host.udpConn = hostConn
	go host.udpToWintunWorker()
	defer close(host.stopChan)

	clients := make([]*VPNEngine, 3)
	for i := 0; i < 3; i++ {
		cCrypto, cErr := NewCryptoEngine(roomName, password)
		if cErr != nil {
			t.Fatalf("client %d crypto: %v", i, cErr)
		}
		cConn, cErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if cErr != nil {
			t.Fatalf("client %d udp: %v", i, cErr)
		}
		tuneUDPSocket(cConn)
		defer cConn.Close()

		ce := NewVPNEngine(nil, nil)
		ce.config = Config{Role: RoleClient, RoomName: roomName, Nickname: fmt.Sprintf("Player%d", i+1), Password: password}
		ce.clientID = fmt.Sprintf("stress-cid-%d", i+1)
		ce.state = string(StateConnecting)
		ce.crypto = cCrypto
		ce.udpConn = cConn
		ce.registerCandidate(hostAddr, "lan")
		go ce.udpToWintunWorker()
		defer close(ce.stopChan)

		ce.sendClientHandshake()
		clients[i] = ce
	}

	// Wait for all 3 clients to complete handshake
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		ready := true
		for _, ce := range clients {
			if !ce.clientHandshakeAcked.Load() || !isValidClientVPNIP(ce.getLocalIP()) {
				ready = false
				break
			}
		}
		if ready {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	for i, ce := range clients {
		if !ce.clientHandshakeAcked.Load() {
			t.Fatalf("client %d failed to complete handshake", i)
		}
	}

	// Fire concurrent bursts of PacketTypeData (valid 10.8.0.x -> 10.8.0.1) + sequenced PacketTypePing from all 3 clients
	var wg sync.WaitGroup
	for idx, ce := range clients {
		wg.Add(1)
		go func(i int, c *VPNEngine) {
			defer wg.Done()
			srcIP := net.ParseIP(c.getLocalIP()).To4()
			dstIP := net.IPv4(10, 8, 0, 1)
			payload := make([]byte, 512)
			pkt := buildIPv4ProtoPacket(srcIP, dstIP, 6, uint16(40000+i), 8162, payload)

			for p := 0; p < dataBurstPerClient; p++ {
				_ = c.broadcastTunnelPacket(PacketTypeData, pkt)
				if p%(dataBurstPerClient/pingsPerClient) == 0 {
					now := time.Now()
					seq := c.pingSeqGen.Add(1)
					c.pingTrackerMu.Lock()
					c.pingWindow[seq%pingLossWindowSize] = pingSample{seq: seq, sentAt: now, acked: false}
					c.pingTrackerMu.Unlock()
					var pingBuf [12]byte
					binary.LittleEndian.PutUint64(pingBuf[0:8], uint64(now.UnixNano()))
					binary.LittleEndian.PutUint32(pingBuf[8:12], seq)
					_ = c.broadcastTunnelPacket(PacketTypePing, pingBuf[:])
				}
			}
		}(idx, ce)
	}
	wg.Wait()

	// Wait briefly for all in-flight pongs to return
	pongDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(pongDeadline) {
		allAcked := true
		for _, ce := range clients {
			ce.pingTrackerMu.Lock()
			for k := range ce.pingWindow {
				if ce.pingWindow[k].seq > 0 && !ce.pingWindow[k].acked {
					allAcked = false
					break
				}
			}
			ce.pingTrackerMu.Unlock()
		}
		if allAcked {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	if d := host.dropsDecrypt.Load(); d != 0 {
		t.Fatalf("expected 0 host decrypt drops, got %d", d)
	}
	if d := host.dropsReplay.Load(); d != 0 {
		t.Fatalf("expected 0 host replay drops, got %d", d)
	}
	if d := host.dropsAntiSpoof.Load(); d != 0 {
		t.Fatalf("expected 0 host anti-spoof drops, got %d", d)
	}

	for i, ce := range clients {
		if d := ce.dropsDecrypt.Load(); d != 0 {
			t.Fatalf("client %d expected 0 decrypt drops, got %d", i, d)
		}
		if d := ce.dropsReplay.Load(); d != 0 {
			t.Fatalf("client %d expected 0 replay drops, got %d", i, d)
		}
		if loss := ce.GetStats().PacketLossPct; loss != 0.0 {
			t.Fatalf("client %d expected 0.0%% packet loss under burst stress, got %.1f%%", i, loss)
		}
	}
}

// TestClientDisconnectNeverKicksOtherClientsAndRoleIsolation reproduces the production bug where:
// 1) Client A discovered Client B via MQTT and got stuck reconnecting to Client B instead of Host.
// 2) Client A clicking Disconnect sent CLIENT_LEFT to Client B and kicked Client B out of the room too.
func TestClientDisconnectNeverKicksOtherClientsAndRoleIsolation(t *testing.T) {
	const roomName = "SalaAislamiento"
	const password = "passwordSegura999"

	hostCrypto, _ := NewCryptoEngine(roomName, password)
	clientACrypto, _ := NewCryptoEngine(roomName, password)
	clientBCrypto, _ := NewCryptoEngine(roomName, password)

	// 1. Signaling role isolation: Client B's NATCoordinator MUST ignore Client A's "CLIENT" announce
	clientBDiscovered := 0
	clientBCoord := NewNATCoordinator(roomName, password, "CLIENT", "Amigo", 51820, nil,
		func(sender, role string, endpoints []EndpointCandidate) {
			clientBDiscovered++
		}, nil)
	clientBCoord.SetCrypto(clientBCrypto)
	clientBCoord.mu.Lock()
	clientBCoord.running = true
	clientBCoord.mu.Unlock()

	clientAAnnounce, _ := json.Marshal(SignalingMessage{
		Type:      "announce",
		SenderID:  "client-a-sender",
		Sender:    "Amiga",
		Role:      "CLIENT",
		Timestamp: time.Now().Unix(),
		Endpoints: []EndpointCandidate{{Type: "lan", Addr: "192.168.1.99:55555"}},
	})
	sealedA, _ := clientACrypto.SealOpaque(clientAAnnounce)
	clientBCoord.processSignalingPayload(sealedA)
	if clientBDiscovered != 0 {
		t.Fatalf("Client B NATCoordinator must ignore CLIENT announcements, got discovered=%d", clientBDiscovered)
	}

	// 2. VPNEngine role isolation: handlePeerEndpointsDiscovered on Client MUST ignore role="CLIENT"
	hostConn, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer hostConn.Close()
	hostAddr := hostConn.LocalAddr().(*net.UDPAddr)

	clientAConn, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer clientAConn.Close()

	clientBConn, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer clientBConn.Close()
	clientBAddr := clientBConn.LocalAddr().(*net.UDPAddr)

	host := NewVPNEngine(nil, nil)
	host.config = Config{Role: RoleHost, RoomName: roomName, Nickname: "Huam", ListenPort: hostAddr.Port, Password: password}
	host.state = string(StateConnected)
	host.setLocalIP("10.8.0.1")
	host.crypto = hostCrypto
	host.udpConn = hostConn
	go host.udpToWintunWorker()
	defer close(host.stopChan)

	var clientBKicked bool
	var kickMu sync.Mutex
	clientB := NewVPNEngine(nil, func(ev string, _ any) {
		if ev == "host_disconnected" {
			kickMu.Lock()
			clientBKicked = true
			kickMu.Unlock()
		}
	})
	clientB.config = Config{Role: RoleClient, RoomName: roomName, Nickname: "Amigo", Password: password}
	clientB.clientID = "cid-amigo"
	clientB.state = string(StateConnecting)
	clientB.crypto = clientBCrypto
	clientB.udpConn = clientBConn
	clientB.handlePeerEndpointsDiscovered("Amiga", "CLIENT", []EndpointCandidate{{Type: "lan", Addr: "127.0.0.1:59999"}})
	clientB.peerMu.RLock()
	candCountAfterClient := len(clientB.candidates)
	clientB.peerMu.RUnlock()
	if candCountAfterClient != 0 {
		t.Fatalf("Client B registered another CLIENT as candidate (count=%d)", candCountAfterClient)
	}

	clientB.registerCandidate(hostAddr, "lan")
	go clientB.udpToWintunWorker()
	defer close(clientB.stopChan)
	clientB.sendClientHandshake()

	clientA := NewVPNEngine(nil, nil)
	clientA.config = Config{Role: RoleClient, RoomName: roomName, Nickname: "Amiga", Password: password}
	clientA.clientID = "cid-amiga"
	clientA.state = string(StateConnecting)
	clientA.crypto = clientACrypto
	clientA.udpConn = clientAConn
	clientA.registerCandidate(hostAddr, "lan")
	go clientA.udpToWintunWorker()
	clientA.sendClientHandshake()

	// Wait for both clients to connect cleanly to Host (3 peers total)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if clientA.clientHandshakeAcked.Load() && clientB.clientHandshakeAcked.Load() && len(host.GetConnectedPeers()) == 3 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(host.GetConnectedPeers()) != 3 {
		t.Fatalf("expected 3 connected peers on Host, got %d", len(host.GetConnectedPeers()))
	}

	// 3. Simulate an older/buggy Client A firing PacketTypeDisconnect("CLIENT_LEFT") AND spoofed "HOST_CLOSED" directly at Client B
	_ = clientA.sendDirectNoErrCount(PacketTypeDisconnect, []byte("CLIENT_LEFT"), clientBAddr)
	_ = clientA.sendDirectNoErrCount(PacketTypeDisconnect, []byte("HOST_CLOSED"), clientBAddr)
	time.Sleep(150 * time.Millisecond)

	kickMu.Lock()
	wasKicked := clientBKicked
	kickMu.Unlock()
	if wasKicked || clientB.GetState() != string(StateConnected) {
		t.Fatalf("Client B must NOT be kicked by Client A's disconnect packets (kicked=%v state=%s)", wasKicked, clientB.GetState())
	}

	// 4. Client A disconnects cleanly from Host -> Host removes ONLY Client A; Client B remains connected with 2 peers
	clientA.Stop()
	discDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(discDeadline) {
		if len(host.GetConnectedPeers()) == 2 && len(clientB.GetConnectedPeers()) == 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := len(host.GetConnectedPeers()); got != 2 {
		t.Fatalf("expected Host to retain 2 peers (Host + Amigo) after Amiga left, got %d", got)
	}
	if got := len(clientB.GetConnectedPeers()); got != 2 {
		t.Fatalf("expected Amigo to still see 2 peers (Host + Amigo) after Amiga left, got %d", got)
	}
	if clientB.GetState() != string(StateConnected) {
		t.Fatalf("expected Amigo to remain CONNECTED after Amiga disconnected, got %s", clientB.GetState())
	}
}

// TestHostTracksAndBroadcastsRealPeerPing verifies that newly connected peers start unmeasured (PingMs == -1)
// instead of falsely displaying "< 1 ms", and that sequenced 16-byte client heartbeats report real RTT
// (both remote high-latency peers and sub-millisecond LAN peers) to the Host and via PacketTypePeerList.
func TestHostTracksAndBroadcastsRealPeerPing(t *testing.T) {
	const roomName = "SalaPingReal"
	const password = "passwordPing123"

	hostCrypto, _ := NewCryptoEngine(roomName, password)
	clientCrypto, _ := NewCryptoEngine(roomName, password)

	hostConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("host listen failed: %v", err)
	}
	defer hostConn.Close()
	hostAddr := hostConn.LocalAddr().(*net.UDPAddr)

	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("client listen failed: %v", err)
	}
	defer clientConn.Close()

	host := NewVPNEngine(nil, nil)
	host.config = Config{Role: RoleHost, RoomName: roomName, Nickname: "Huam", Password: password}
	host.state = string(StateConnected)
	host.crypto = hostCrypto
	host.udpConn = hostConn
	go host.udpToWintunWorker()
	defer close(host.stopChan)

	client := NewVPNEngine(nil, nil)
	client.config = Config{Role: RoleClient, RoomName: roomName, Nickname: "Terry", Password: password}
	client.clientID = "cid-terry"
	client.state = string(StateConnecting)
	client.crypto = clientCrypto
	client.udpConn = clientConn
	client.registerCandidate(hostAddr, "lan")
	go client.udpToWintunWorker()
	defer close(client.stopChan)

	client.sendClientHandshake()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if client.clientHandshakeAcked.Load() && len(host.GetConnectedPeers()) == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	peers := host.GetConnectedPeers()
	if len(peers) != 2 {
		t.Fatalf("expected 2 peers on host, got %d", len(peers))
	}
	if peers[1].PingMs != -1 {
		t.Fatalf("expected newly joined peer to start with PingMs=-1 (-- ms), got %d", peers[1].PingMs)
	}

	// Send 16-byte sequenced heartbeat carrying 94,600 us (~94 ms remote RTT)
	var hb [16]byte
	binary.LittleEndian.PutUint64(hb[0:8], uint64(time.Now().UnixNano()))
	binary.LittleEndian.PutUint32(hb[8:12], 1)
	binary.LittleEndian.PutUint32(hb[12:16], 94_600)
	_ = client.broadcastTunnelPacket(PacketTypePing, hb[:])

	pingDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(pingDeadline) {
		if p := host.GetConnectedPeers(); len(p) == 2 && p[1].PingMs == 94 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := host.GetConnectedPeers()[1].PingMs; got != 94 {
		t.Fatalf("expected host to record real remote ping 94 ms, got %d", got)
	}

	// Verify genuine sub-millisecond LAN peer (300 us) reports 0 ms (< 1 ms)
	binary.LittleEndian.PutUint64(hb[0:8], uint64(time.Now().UnixNano()))
	binary.LittleEndian.PutUint32(hb[8:12], 2)
	binary.LittleEndian.PutUint32(hb[12:16], 300)
	_ = client.broadcastTunnelPacket(PacketTypePing, hb[:])

	lanDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(lanDeadline) {
		if p := host.GetConnectedPeers(); len(p) == 2 && p[1].PingMs == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := host.GetConnectedPeers()[1].PingMs; got != 0 {
		t.Fatalf("expected host to record sub-ms LAN ping 0 ms, got %d", got)
	}
}
