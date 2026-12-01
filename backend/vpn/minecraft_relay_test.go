package vpn

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestRelayRejectsInvalidSubnetAndPorts(t *testing.T) {
	var found []LANGameEvent
	relay := NewLANDiscoveryRelay("10.8.0.2", "10.8.0.1", nil, func(ev LANGameEvent) {
		found = append(found, ev)
	})
	defer relay.Stop()

	invalidMsgs := []LANDiscoveryMessage{
		{Game: "minecraft_java", HostIP: "127.0.0.1", Port: 25565, MOTD: "SSRF Loopback"},
		{Game: "minecraft_java", HostIP: "192.168.1.10", Port: 25565, MOTD: "SSRF LAN"},
		{Game: "minecraft_java", HostIP: "8.8.8.8", Port: 25565, MOTD: "SSRF WAN"},
		{Game: "minecraft_java", HostIP: "10.8.0.255", Port: 25565, MOTD: "Broadcast IP"},
		{Game: "minecraft_java", HostIP: "10.8.0.1", Port: 0, MOTD: "Zero Port"},
		{Game: "minecraft_java", HostIP: "10.8.0.1", Port: 70000, MOTD: "Overflow Port"},
	}

	for _, m := range invalidMsgs {
		raw, _ := json.Marshal(m)
		relay.HandleInboundDiscovery(raw)
	}

	if len(found) != 0 {
		t.Fatalf("expected all invalid HostIP/Port discovery payloads to be rejected, got %d", len(found))
	}
	relay.mu.Lock()
	bridgesCount := len(relay.remoteBridges)
	relay.mu.Unlock()
	if bridgesCount != 0 {
		t.Fatalf("expected 0 bridges opened for invalid discovery messages, got %d", bridgesCount)
	}
}

func TestRelaySamePortCollisionAcrossTwoHosts(t *testing.T) {
	relay := NewLANDiscoveryRelay("10.8.0.4", "10.8.0.1", nil, nil)
	defer relay.Stop()

	// Pick an unused port on 127.0.0.1
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ephemeral listen: %v", err)
	}
	sharedPort := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	m1, _ := json.Marshal(LANDiscoveryMessage{
		Action: "announce",
		Game:   "minecraft_java",
		HostIP: "10.8.0.2",
		Port:   sharedPort,
		MOTD:   "World Peer 2",
	})
	m2, _ := json.Marshal(LANDiscoveryMessage{
		Action: "announce",
		Game:   "minecraft_java",
		HostIP: "10.8.0.3",
		Port:   sharedPort,
		MOTD:   "World Peer 3",
	})

	relay.HandleInboundDiscovery(m1)
	relay.HandleInboundDiscovery(m2)

	relay.mu.Lock()
	b1 := relay.remoteBridges[fmt.Sprintf("10.8.0.2:%d", sharedPort)]
	b2 := relay.remoteBridges[fmt.Sprintf("10.8.0.3:%d", sharedPort)]
	relay.mu.Unlock()

	if b1 == nil || b2 == nil {
		t.Fatalf("expected independent bridges for both peers on same remote port (b1=%v b2=%v)", b1, b2)
	}
	if b1.localPort == b2.localPort {
		t.Fatalf("expected distinct local loopback ports for colliding remote ports, both got %d", b1.localPort)
	}

	// Closing peer 2 must NOT close peer 3's bridge
	close1, _ := json.Marshal(LANDiscoveryMessage{
		Action: "closed",
		Game:   "minecraft_java",
		HostIP: "10.8.0.2",
		Port:   sharedPort,
	})
	relay.HandleInboundDiscovery(close1)

	relay.mu.Lock()
	_, b1Still := relay.remoteBridges[fmt.Sprintf("10.8.0.2:%d", sharedPort)]
	_, b2Still := relay.remoteBridges[fmt.Sprintf("10.8.0.3:%d", sharedPort)]
	relay.mu.Unlock()
	if b1Still || !b2Still {
		t.Fatalf("expected peer 2 bridge closed and peer 3 bridge still alive (b1=%v b2=%v)", b1Still, b2Still)
	}
}

func TestRelayRecentPayloadsTTLExpiration(t *testing.T) {
	relay := NewLANDiscoveryRelay("10.8.0.2", "10.8.0.1", nil, nil)
	payload := []byte("bedrock-pong-payload")

	// Insert an old entry (>30s ago) and a recent entry (<2s ago)
	relay.recentMu.Lock()
	relay.recentPayloads["stale-payload"] = time.Now().Add(-35 * time.Second)
	relay.recentPayloads[string(payload)] = time.Now().Add(-3 * time.Second)
	relay.recentMu.Unlock()

	// Checking with 2s TTL must return false AND prune >30s stale entry
	if relay.isRecentPayload(payload, 2*time.Second) {
		t.Fatal("expected payload older than 2s TTL not to be suppressed")
	}

	relay.recentMu.Lock()
	_, staleExists := relay.recentPayloads["stale-payload"]
	relay.recentMu.Unlock()
	if staleExists {
		t.Fatal("expected stale payload older than 30s to be pruned")
	}

	// Fresh record must be suppressed within 2s TTL
	relay.recordRecentPayload(payload)
	if !relay.isRecentPayload(payload, 2*time.Second) {
		t.Fatal("expected freshly recorded payload to be suppressed within 2s TTL")
	}
}

func TestBuildIPv4UDPPacket_ValidIPv4AndUDPChecksums(t *testing.T) {
	src := net.ParseIP("10.8.0.1")
	dst := net.ParseIP("224.0.2.60")
	// Odd-length payload to exercise RFC 768 odd-byte padding in UDP checksum
	payload := []byte("[MOTD]MundoLAN[/MOTD][AD]54321[/AD]")
	if len(payload)%2 == 0 {
		payload = append(payload, ' ')
	}

	pkt := buildIPv4UDPPacket(src, dst, 4445, 4445, payload)
	if len(pkt) != 28+len(payload) {
		t.Fatalf("unexpected packet length %d", len(pkt))
	}

	// Verify IPv4 header checksum sums to 0xFFFF
	var ipSum uint32
	for i := 0; i < 20; i += 2 {
		ipSum += uint32(binary.BigEndian.Uint16(pkt[i : i+2]))
	}
	for ipSum > 0xFFFF {
		ipSum = (ipSum & 0xFFFF) + (ipSum >> 16)
	}
	if uint16(ipSum) != 0xFFFF {
		t.Fatalf("invalid IPv4 checksum complement: got 0x%04x want 0xFFFF", uint16(ipSum))
	}

	// Verify non-zero UDP checksum and RFC 768 pseudo-header verification summing to 0xFFFF
	udpCsumField := binary.BigEndian.Uint16(pkt[26:28])
	if udpCsumField == 0 {
		t.Fatal("expected non-zero UDP checksum in synthetic Wintun packet")
	}

	var udpSum uint32
	udpSum += uint32(binary.BigEndian.Uint16(src.To4()[0:2]))
	udpSum += uint32(binary.BigEndian.Uint16(src.To4()[2:4]))
	udpSum += uint32(binary.BigEndian.Uint16(dst.To4()[0:2]))
	udpSum += uint32(binary.BigEndian.Uint16(dst.To4()[2:4]))
	udpSum += uint32(17)
	udpSum += uint32(8 + len(payload))
	udpSec := pkt[20:]
	for i := 0; i+1 < len(udpSec); i += 2 {
		udpSum += uint32(binary.BigEndian.Uint16(udpSec[i : i+2]))
	}
	if len(udpSec)%2 == 1 {
		udpSum += uint32(udpSec[len(udpSec)-1]) << 8
	}
	for udpSum > 0xFFFF {
		udpSum = (udpSum & 0xFFFF) + (udpSum >> 16)
	}
	if uint16(udpSum) != 0xFFFF {
		t.Fatalf("invalid UDP checksum verification: got 0x%04x want 0xFFFF", uint16(udpSum))
	}
}

func TestRelayEchoSuppressionAndWildcardBridge(t *testing.T) {
	relay := NewLANDiscoveryRelay("10.8.0.2", "10.8.0.1", nil, nil)
	defer relay.Stop()

	probe, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("ephemeral listen: %v", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()

	raw := []byte(fmt.Sprintf("[MOTD]MundoRemoto[/MOTD][AD]%d[/AD]", port))
	msg, _ := json.Marshal(LANDiscoveryMessage{
		Action:     "announce",
		Game:       "minecraft_java",
		HostIP:     "10.8.0.1",
		Port:       port,
		MOTD:       "MundoRemoto",
		RawPayload: raw,
	})
	relay.HandleInboundDiscovery(msg)

	relay.mu.Lock()
	b := relay.remoteBridges[fmt.Sprintf("10.8.0.1:%d", port)]
	relay.mu.Unlock()
	if b == nil {
		t.Fatal("expected remote TCP bridge to be created")
	}
	tcpAddr, ok := b.listener.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.Equal(net.IPv4zero) {
		t.Fatalf("expected bridge to listen on 0.0.0.0, got %v", b.listener.Addr())
	}

	// Echo of same remote world or port must be suppressed
	if !relay.isEchoedRemoteJavaPacket(raw, port) {
		t.Fatal("expected remote world packet to be suppressed as echo")
	}

	// Unrelated local world on a distinct port must NOT be suppressed
	otherPort := port + 1
	if otherPort > 65534 {
		otherPort = port - 1
	}
	localRaw := []byte(fmt.Sprintf("[MOTD]MiMundoLocal[/MOTD][AD]%d[/AD]", otherPort))
	if relay.isEchoedRemoteJavaPacket(localRaw, otherPort) {
		t.Fatal("expected genuine local world on distinct port not to be suppressed")
	}

	// Active IPv4 multicast interface list should exclude APIPA 169.254.x.x
	for _, item := range listActiveIPv4MulticastInterfaces(true) {
		if item.ip == nil || (item.ip[0] == 169 && item.ip[1] == 254) {
			t.Fatalf("unexpected invalid/APIPA IP in active multicast interfaces: %v", item.ip)
		}
	}
}

func TestRejectRemoteWiFiIPInJavaSniffer(t *testing.T) {
	found := make(chan string, 4)
	relay := NewLANDiscoveryRelay("10.8.0.1", "10.8.0.2", nil, func(event LANGameEvent) {
		found <- event.MOTD
	})
	relay.tcpPortVerifier = func(port int) bool { return true }
	defer relay.Stop()

	localIPs := map[[4]byte]struct{}{
		{172, 18, 65, 179}: {},
		{10, 8, 0, 1}:      {},
	}
	payload := []byte("[MOTD]MundoWiFi[/MOTD][AD]25565[/AD]")

	// Remote peer on the same Wi-Fi must be rejected to prevent echo loops
	remoteSrc := &net.UDPAddr{IP: net.IPv4(172, 18, 66, 59), Port: 51234}
	if relay.processCapturedJavaPacket(payload, remoteSrc, "Wi-Fi", localIPs) {
		t.Fatal("expected packet from non-local Wi-Fi IP to be rejected")
	}
	select {
	case title := <-found:
		t.Fatalf("did not expect remote Wi-Fi echo to trigger onGameFound, got %q", title)
	default:
	}

	// Local machine IP must be accepted
	localSrc := &net.UDPAddr{IP: net.IPv4(172, 18, 65, 179), Port: 51235}
	if !relay.processCapturedJavaPacket(payload, localSrc, "Wi-Fi", localIPs) {
		t.Fatal("expected packet from local machine IP to be accepted")
	}
	select {
	case title := <-found:
		if title != "MundoWiFi" {
			t.Fatalf("unexpected discovered game title: %q", title)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for local game discovery callback")
	}
}

func TestBroadcastLocallyJava_LoopbackNotBlockedBySniffer(t *testing.T) {
	// Ensure sniffer helpers never permit binding loopback (127.0.0.1:4445)
	if _, err := listenUDPSharedOnIP(net.IPv4(127, 0, 0, 1), MinecraftJavaPort); err == nil {
		t.Fatal("expected listenUDPSharedOnIP to reject 127.0.0.1")
	}
	for _, item := range listActiveIPv4MulticastInterfaces(false) {
		if item.ip.IsLoopback() || item.ip.IsUnspecified() {
			t.Fatalf("unexpected loopback/unspecified interface in active Java sniffer list: %v", item.ip)
		}
	}

	relay := NewLANDiscoveryRelay("10.8.0.2", "10.8.0.1", nil, nil)
	if err := relay.Start(); err != nil {
		t.Fatalf("relay.Start failed: %v", err)
	}
	defer relay.Stop()

	// Give sniffMinecraftJava a moment to bind per-interface listeners
	time.Sleep(150 * time.Millisecond)

	targetAddr4 := fmt.Sprintf("127.0.0.1:%d", MinecraftJavaPort)
	mcSock, err := net.ListenPacket("udp4", targetAddr4)
	if err != nil {
		// On machines where an older NexusLANService or local Minecraft process already binds 0.0.0.0:4445,
		// fall back to an ephemeral loopback listener so unicast delivery + [AD] rewriting are still verified.
		mcSock, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("failed to bind loopback test socket: %v", err)
		}
		targetAddr4 = mcSock.LocalAddr().String()
	}
	defer mcSock.Close()
	_ = mcSock.SetReadDeadline(time.Now().Add(2 * time.Second))

	payload := []byte("[MOTD]MundoRemotoHost[/MOTD][AD]54321[/AD]")
	relay.broadcastLocallyJavaToTargets("10.8.0.1", 54321, 55555, payload, targetAddr4, "")

	buf := make([]byte, 1024)
	n, _, err := mcSock.ReadFrom(buf)
	if err != nil {
		t.Fatalf("expected loopback socket %s to receive announcement: %v", targetAddr4, err)
	}
	got := string(buf[:n])
	want := "[MOTD]MundoRemotoHost[/MOTD][AD]55555[/AD]"
	if got != want {
		t.Fatalf("loopback announcement mismatch: got %q, want %q", got, want)
	}
}
