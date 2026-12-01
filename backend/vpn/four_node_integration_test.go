package vpn

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

// TestGetExtendedTcpTableAndBridgeGuard verifies that NexusLAN's own TCP sockets (including remote bridges)
// and non-existent ports are rejected by the local TCP ownership verifier, while external listeners work cleanly.
func TestGetExtendedTcpTableAndBridgeGuard(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	pids, err := lookupTCPListenerPIDs(port)
	if err != nil {
		t.Fatalf("lookupTCPListenerPIDs(%d) error: %v", port, err)
	}
	selfPID := uint32(os.Getpid())
	foundSelf := false
	for _, p := range pids {
		if p == selfPID {
			foundSelf = true
			break
		}
	}
	if !foundSelf {
		t.Fatalf("expected GetExtendedTcpTable to report self PID %d listening on %d, got %v", selfPID, port, pids)
	}

	// Self-owned sockets (same PID as NexusLANService) must be rejected by defaultVerifyLocalTCPListener
	if defaultVerifyLocalTCPListener(port) {
		t.Fatalf("expected port %d owned by self PID %d to be rejected", port, selfPID)
	}

	// Unbound port must also be rejected
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe listen: %v", err)
	}
	unusedPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	if defaultVerifyLocalTCPListener(unusedPort) {
		t.Fatalf("expected closed/unbound port %d to be rejected", unusedPort)
	}
}

// TestFourNodeLANRelayPeerListAndPacketLoss simulates 1 Host + 3 Clients over real encrypted UDP sockets
// and validates all 4 production bugs: zero broadcast storm, AssignedIP sync, 0% telemetry loss, and 4-peer sync.
func TestFourNodeLANRelayPeerListAndPacketLoss(t *testing.T) {
	const roomName = "Sala4Nodos"
	const password = "passwordSeguro123"

	hostCrypto, err := NewCryptoEngine(roomName, password)
	if err != nil {
		t.Fatalf("host crypto: %v", err)
	}
	hostConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("host udp listen: %v", err)
	}
	defer hostConn.Close()
	hostAddr := hostConn.LocalAddr().(*net.UDPAddr)

	hostEngine := NewVPNEngine(nil, nil)
	hostEngine.config = Config{
		Role:       RoleHost,
		RoomName:   roomName,
		Nickname:   "huam",
		ListenPort: hostAddr.Port,
		Password:   password,
	}
	hostEngine.state = string(StateConnected)
	hostEngine.setLocalIP("10.8.0.1")
	hostEngine.crypto = hostCrypto
	hostEngine.udpConn = hostConn

	var hostRelayMu sync.Mutex
	hostEvents := make([]LANGameEvent, 0, 8)
	hostRelay := NewLANDiscoveryRelay("10.8.0.1", "", func(packetType byte, payload []byte) error {
		return hostEngine.broadcastTunnelPacket(packetType, payload)
	}, func(ev LANGameEvent) {
		hostRelayMu.Lock()
		hostEvents = append(hostEvents, ev)
		hostRelayMu.Unlock()
	})
	hostRelay.SetLocalNickname("huam")
	hostRelay.tcpPortVerifier = func(port int) bool { return port == 32549 }
	hostEngine.relay = hostRelay
	defer hostRelay.Stop()

	go hostEngine.udpToWintunWorker()
	defer close(hostEngine.stopChan)

	clientNames := []string{"willian", "Peneneitor", "ALEX"}
	clients := make([]*VPNEngine, 3)
	clientEvents := make([][]LANGameEvent, 3)
	var clientEventsMu [3]sync.Mutex

	for i, nick := range clientNames {
		idx := i
		cCrypto, cErr := NewCryptoEngine(roomName, password)
		if cErr != nil {
			t.Fatalf("client %d crypto: %v", idx, cErr)
		}
		cConn, cErr := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if cErr != nil {
			t.Fatalf("client %d udp: %v", idx, cErr)
		}
		defer cConn.Close()

		ce := NewVPNEngine(nil, nil)
		ce.config = Config{
			Role:     RoleClient,
			RoomName: roomName,
			Nickname: nick,
			Password: password,
		}
		ce.clientID = fmt.Sprintf("client-id-%d", idx+1)
		ce.state = string(StateConnecting)
		ce.setLocalIP("10.8.0.2") // Initial placeholder IP before HandshakeAck (Bug 2 scenario)
		ce.crypto = cCrypto
		ce.udpConn = cConn
		ce.registerCandidate(hostAddr, "lan")

		relay := NewLANDiscoveryRelay("10.8.0.2", "10.8.0.1", func(packetType byte, payload []byte) error {
			return ce.broadcastTunnelPacket(packetType, payload)
		}, func(ev LANGameEvent) {
			clientEventsMu[idx].Lock()
			clientEvents[idx] = append(clientEvents[idx], ev)
			clientEventsMu[idx].Unlock()
		})
		relay.SetLocalNickname(nick)
		relay.SetAllowLocalPublish(func() bool {
			return ce.clientHandshakeAcked.Load() && isValidClientVPNIP(ce.getLocalIP())
		})
		// Simulates Bug 1 guard: clients reject self-owned TCP bridges via defaultVerifyLocalTCPListener
		relay.tcpPortVerifier = defaultVerifyLocalTCPListener
		ce.relay = relay
		defer relay.Stop()
		defer close(ce.stopChan)

		go ce.udpToWintunWorker()
		clients[idx] = ce

		// Bug 2 gate: pre-handshake discovery attempt on placeholder 10.8.0.2 MUST NOT emit to tunnel
		relay.handleLocalGameDetected("minecraft_bedrock", "Minecraft Bedrock", "FakePreHandshake", 19132, []byte("MCPE;Fake;19132"))

		// Send two handshake bursts to also test Bug 4 regression (duplicate HandshakeAck cannot shrink peers)
		ce.sendClientHandshake()
		time.Sleep(30 * time.Millisecond)
		ce.sendClientHandshake()
	}

	// Wait until all 3 clients receive HandshakeAck, unique IPs (10.8.0.2..4), and all 4 peers
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		allReady := len(hostEngine.GetConnectedPeers()) == 4
		if allReady {
			for i, ce := range clients {
				expectedIP := fmt.Sprintf("10.8.0.%d", i+2)
				if !ce.clientHandshakeAcked.Load() || ce.getLocalIP() != expectedIP || len(ce.GetConnectedPeers()) != 4 {
					allReady = false
					break
				}
			}
		}
		if allReady {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}

	for i, ce := range clients {
		expectedIP := fmt.Sprintf("10.8.0.%d", i+2)
		if ce.getLocalIP() != expectedIP {
			t.Fatalf("client %d (%s) localIP = %q, want %q", i, clientNames[i], ce.getLocalIP(), expectedIP)
		}
		ce.relay.mu.Lock()
		relayIP := ce.relay.localIP
		ce.relay.mu.Unlock()
		if relayIP != expectedIP {
			t.Fatalf("client %d (%s) relay.localIP = %q, want %q", i, clientNames[i], relayIP, expectedIP)
		}
		peers := ce.GetConnectedPeers()
		if len(peers) != 4 {
			t.Fatalf("client %d (%s) expected 4 peers, got %d: %+v", i, clientNames[i], len(peers), peers)
		}
	}

	// Bug 1 test: Host detects 1 Minecraft Java world on port 32549
	hostRelay.handleLocalGameDetected("minecraft_java", "Minecraft Java", "Player71073 - Nuevo mundo", 32549, []byte("[MOTD]Player71073 - Nuevo mundo[/MOTD][AD]32549[/AD]"))

	// Wait for all 3 clients to receive Host's single world and open their remote TCP bridges
	waitGameDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitGameDeadline) {
		okAll := true
		for i, ce := range clients {
			clientEventsMu[i].Lock()
			evCount := len(clientEvents[i])
			clientEventsMu[i].Unlock()
			ce.relay.remoteGamesMu.RLock()
			sess := ce.relay.remoteGames["minecraft_java:10.8.0.1:32549"]
			var bridgePort int
			if sess != nil {
				bridgePort = sess.localPort
			}
			ce.relay.remoteGamesMu.RUnlock()
			if evCount == 0 || bridgePort == 0 {
				okAll = false
				break
			}
		}
		if okAll {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Attempt to re-trigger echo storm on EVERY client:
	// 1) local Wi-Fi capture of each client's bridge ephemeral port
	// 2) cross-PC Wi-Fi capture from 172.18.66.59
	// 3) forged PacketTypeDiscovery from ALEX claiming HostIP = 10.8.0.2
	localSet := localMachineIPv4Set()
	localIP := net.IPv4(127, 0, 0, 1)
	for ipArr := range localSet {
		localIP = net.IPv4(ipArr[0], ipArr[1], ipArr[2], ipArr[3])
		break
	}
	for i, ce := range clients {
		ce.relay.remoteGamesMu.RLock()
		sess := ce.relay.remoteGames["minecraft_java:10.8.0.1:32549"]
		bridgePort := sess.localPort
		ce.relay.remoteGamesMu.RUnlock()

		stormPayload := []byte(fmt.Sprintf("[MOTD]Player71073 - Nuevo mundo[/MOTD][AD]%d[/AD]", bridgePort))
		if ce.relay.processCapturedJavaPacket(stormPayload, &net.UDPAddr{IP: localIP, Port: 4445}, "Wi-Fi", localSet) {
			t.Fatalf("client %d accepted its own TCP bridge port %d as a local world!", i, bridgePort)
		}
		if ce.relay.processCapturedJavaPacket(stormPayload, &net.UDPAddr{IP: net.IPv4(172, 18, 66, 59), Port: 4445}, "Wi-Fi", localSet) {
			t.Fatalf("client %d accepted another Wi-Fi peer's packet as a local world!", i)
		}

		ce.relay.localGamesMu.Lock()
		localCount := len(ce.relay.localGames)
		ce.relay.localGamesMu.Unlock()
		if localCount != 0 {
			t.Fatalf("client %d should have 0 local hosted worlds, got %d", i, localCount)
		}

		clientEventsMu[i].Lock()
		evs := append([]LANGameEvent(nil), clientEvents[i]...)
		clientEventsMu[i].Unlock()
		if len(evs) != 1 || evs[0].HostIP != "10.8.0.1" || evs[0].Port != 32549 {
			t.Fatalf("client %d expected exactly 1 world from 10.8.0.1:32549, got %+v", i, evs)
		}
	}

	// Host Authority check: if ALEX (10.8.0.4) announces a Bedrock game pretending to be 10.8.0.2, Host rewrites it to 10.8.0.4 + "ALEX"
	forged, _ := json.Marshal(LANDiscoveryMessage{
		Action:       "announce",
		Game:         "minecraft_bedrock",
		HostIP:       "10.8.0.2",
		HostNickname: "Impostor",
		Port:         19132,
		MOTD:         "MundoALEX",
		RawPayload:   buildBedrockPong("MundoALEX", 19132),
	})
	_ = clients[2].broadcastTunnelPacket(PacketTypeDiscovery, forged)

	authDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(authDeadline) {
		clients[0].relay.remoteGamesMu.RLock()
		_, hasAuth := clients[0].relay.remoteGames["minecraft_bedrock:10.8.0.4:19132"]
		_, hasSpoof := clients[0].relay.remoteGames["minecraft_bedrock:10.8.0.2:19132"]
		clients[0].relay.remoteGamesMu.RUnlock()
		if hasSpoof {
			t.Fatal("Host allowed forged HostIP=10.8.0.2 discovery payload through to other clients!")
		}
		if hasAuth {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	clients[0].relay.remoteGamesMu.RLock()
	authSess := clients[0].relay.remoteGames["minecraft_bedrock:10.8.0.4:19132"]
	clients[0].relay.remoteGamesMu.RUnlock()
	if authSess == nil || authSess.msg.HostNickname != "ALEX" {
		t.Fatalf("expected Host-rewritten discovery with HostIP=10.8.0.4 & HostNickname=ALEX, got %+v", authSess)
	}

	// Bug 3 test: sequenced heartbeat pings report 0.0% loss, candidate probes (seq=0) never count as lost,
	// and loss increments only after unacked sequenced pings expire > 2s.
	ce := clients[0]
	for s := 0; s < 5; s++ {
		now := time.Now()
		seq := ce.pingSeqGen.Add(1)
		ce.pingTrackerMu.Lock()
		ce.pingWindow[seq%pingLossWindowSize] = pingSample{seq: seq, sentAt: now, acked: false}
		ce.pingTrackerMu.Unlock()

		var pbuf [12]byte
		binary.LittleEndian.PutUint64(pbuf[0:8], uint64(now.UnixNano()))
		binary.LittleEndian.PutUint32(pbuf[8:12], seq)
		_ = ce.broadcastTunnelPacket(PacketTypePing, pbuf[:])
		time.Sleep(15 * time.Millisecond)
	}

	// Send probes (pingSeq == 0) to an unreachable port: must NEVER raise PacketLossPct
	blackhole, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	bhAddr := blackhole.LocalAddr().(*net.UDPAddr)
	_ = blackhole.Close()
	ce.registerCandidate(bhAddr, "public")
	ce.probeAlternateCandidates()

	lossDeadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(lossDeadline) {
		if st := ce.GetStats(); st.PacketLossPct == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got := ce.GetStats().PacketLossPct; got != 0.0 {
		t.Fatalf("expected 0.0%% packet loss when pongs arrive cleanly, got %.1f%%", got)
	}

	// Simulate 1 expired unacked ping (> 2s) out of 4 settled samples -> 25.0%
	ce.pingTrackerMu.Lock()
	expiredSeq := ce.pingSeqGen.Add(1)
	ce.pingWindow[expiredSeq%pingLossWindowSize] = pingSample{
		seq:    expiredSeq,
		sentAt: time.Now().Add(-2500 * time.Millisecond),
		acked:  false,
	}
	lossAfterExpiry := ce.computePacketLossLocked(time.Now())
	ce.pingTrackerMu.Unlock()
	if lossAfterExpiry == 0 {
		t.Fatalf("expected non-zero packet loss after ping expired (>2s), got %.1f%%", lossAfterExpiry)
	}
}
