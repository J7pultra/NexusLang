package vpn

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

func TestAssignOrUpdateClient_NoNicknameHijack(t *testing.T) {
	engine := NewVPNEngine(nil, nil)

	addr1, _ := net.ResolveUDPAddr("udp4", "203.0.113.10:50001")
	addr2, _ := net.ResolveUDPAddr("udp4", "203.0.113.20:50002")

	ip1, isNew1, err := engine.assignOrUpdateClient(addr1, "client-uuid-1", "SameNick", HardwareInfo{})
	if err != nil || !isNew1 || ip1 != "10.8.0.2" {
		t.Fatalf("unexpected first assignment: ip=%s isNew=%v err=%v", ip1, isNew1, err)
	}

	// Second distinct client using the EXACT same Nickname must get a separate IP and NOT hijack client 1
	ip2, isNew2, err := engine.assignOrUpdateClient(addr2, "client-uuid-2", "SameNick", HardwareInfo{})
	if err != nil || !isNew2 || ip2 != "10.8.0.3" {
		t.Fatalf("expected second client with same nick to get 10.8.0.3, got ip=%s isNew=%v err=%v", ip2, isNew2, err)
	}

	engine.peersMu.RLock()
	p1 := engine.peersByIP["10.8.0.2"]
	p2 := engine.peersByIP["10.8.0.3"]
	engine.peersMu.RUnlock()
	if p1.UDPAddr.String() != addr1.String() || p2.UDPAddr.String() != addr2.String() {
		t.Fatalf("peer UDP addresses were hijacked or swapped: p1=%v p2=%v", p1.UDPAddr, p2.UDPAddr)
	}

	// Reconnection by client-uuid-1 from a new NAT port keeps 10.8.0.2
	addr1New, _ := net.ResolveUDPAddr("udp4", "203.0.113.10:59999")
	ip1Again, isNew1Again, err := engine.assignOrUpdateClient(addr1New, "client-uuid-1", "SameNick", HardwareInfo{})
	if err != nil || isNew1Again || ip1Again != "10.8.0.2" {
		t.Fatalf("expected client-uuid-1 reconnect to keep 10.8.0.2, got ip=%s isNew=%v err=%v", ip1Again, isNew1Again, err)
	}
}

func TestAssignOrUpdateClient_NoCollisionOnWrapAndPoolFull(t *testing.T) {
	engine := NewVPNEngine(nil, nil)

	// Fill 10.8.0.2 .. 10.8.0.254 (253 clients)
	for i := 2; i <= 254; i++ {
		addr, _ := net.ResolveUDPAddr("udp4", fmt.Sprintf("198.51.100.%d:%d", (i%200)+1, 40000+i))
		cid := fmt.Sprintf("cid-%d", i)
		ip, isNew, err := engine.assignOrUpdateClient(addr, cid, fmt.Sprintf("User%d", i), HardwareInfo{})
		if err != nil || !isNew {
			t.Fatalf("failed assigning peer %d: err=%v", i, err)
		}
		if ip != fmt.Sprintf("10.8.0.%d", i) {
			t.Fatalf("expected 10.8.0.%d got %s", i, ip)
		}
	}

	// Next client (254th) must be rejected cleanly with error instead of overwriting 10.8.0.2
	extraAddr, _ := net.ResolveUDPAddr("udp4", "198.51.100.250:55555")
	if _, _, err := engine.assignOrUpdateClient(extraAddr, "cid-overflow", "Overflow", HardwareInfo{}); err == nil {
		t.Fatal("expected error when IP pool 10.8.0.2..254 is full")
	}

	// Free 10.8.0.2 and verify wrap-around picks 10.8.0.2 without touching 10.8.0.3
	engine.peersMu.Lock()
	oldAddr := engine.peersByIP["10.8.0.2"].UDPAddr.String()
	delete(engine.peersByAddr, oldAddr)
	delete(engine.peersByIP, "10.8.0.2")
	engine.peersMu.Unlock()

	newIP, isNew, err := engine.assignOrUpdateClient(extraAddr, "cid-new", "NewPlayer", HardwareInfo{})
	if err != nil || !isNew || newIP != "10.8.0.2" {
		t.Fatalf("expected wrapped allocation to reuse free 10.8.0.2, got ip=%s isNew=%v err=%v", newIP, isNew, err)
	}
}

func TestAssignOrUpdateClient_NilAddrSafe(t *testing.T) {
	engine := NewVPNEngine(nil, nil)
	if _, _, err := engine.assignOrUpdateClient(nil, "cid", "Nick", HardwareInfo{}); err == nil {
		t.Fatal("expected error on nil UDPAddr")
	}
}

func TestValidatePeerSourceIP_AntiSpoofing(t *testing.T) {
	engine := NewVPNEngine(nil, nil)
	addr, _ := net.ResolveUDPAddr("udp4", "203.0.113.55:51820")
	ip, _, err := engine.assignOrUpdateClient(addr, "cid-spoof-test", "Player1", HardwareInfo{})
	if err != nil || ip != "10.8.0.2" {
		t.Fatalf("assign failed: %v", err)
	}

	// Valid IPv4 packet with src = 10.8.0.2 -> 10.8.0.1
	validPkt := buildIPv4UDPPacket(net.ParseIP("10.8.0.2"), net.ParseIP("10.8.0.1"), 12345, 25565, []byte("ok"))
	if _, _, ok := engine.validatePeerSourceIP(addr, validPkt); !ok {
		t.Fatal("expected valid source IP 10.8.0.2 to pass")
	}

	// Spoofed IPv4 packet claiming src = 10.8.0.1 (Host) or 10.8.0.3 (other peer)
	spoofHost := buildIPv4UDPPacket(net.ParseIP("10.8.0.1"), net.ParseIP("10.8.0.3"), 12345, 25565, []byte("spoof"))
	if expected, actual, ok := engine.validatePeerSourceIP(addr, spoofHost); ok {
		t.Fatalf("expected spoofed source IP to be rejected (expected=%s actual=%s)", expected, actual)
	}

	// Unknown UDP address
	unknownAddr, _ := net.ResolveUDPAddr("udp4", "203.0.113.99:51820")
	if _, _, ok := engine.validatePeerSourceIP(unknownAddr, validPkt); ok {
		t.Fatal("expected unknown UDP source address to be rejected")
	}
}

func TestIsValidClientVPNIP(t *testing.T) {
	valid := []string{"10.8.0.2", "10.8.0.100", "10.8.0.254"}
	for _, ip := range valid {
		if !isValidClientVPNIP(ip) {
			t.Fatalf("expected %s to be valid client VPN IP", ip)
		}
	}
	invalid := []string{"", "10.8.0.0", "10.8.0.1", "10.8.0.255", "192.168.1.2", "10.8.0.2 --bad", "::1"}
	for _, ip := range invalid {
		if isValidClientVPNIP(ip) {
			t.Fatalf("expected %q to be rejected as client VPN IP", ip)
		}
	}
}

func TestPeerReconnectResetsOldReplayWindow(t *testing.T) {
	hostCrypto, err := NewCryptoEngine("SalaRecon", "StrongReconPass123")
	if err != nil {
		t.Fatalf("host crypto: %v", err)
	}
	engine := NewVPNEngine(nil, nil)
	engine.crypto = hostCrypto

	c1, _ := NewCryptoEngine("SalaRecon", "StrongReconPass123")
	c2, _ := NewCryptoEngine("SalaRecon", "StrongReconPass123")
	if c1.SenderSalt() == c2.SenderSalt() {
		t.Skip("colliding random 32-bit salts")
	}

	addr1, _ := net.ResolveUDPAddr("udp4", "203.0.113.10:50001")
	pkt1, _ := c1.EncryptPacket(PacketTypeHandshake, []byte("hs1"))
	_, _, salt1, err := hostCrypto.DecryptPacketWithSalt(pkt1)
	if err != nil {
		t.Fatalf("decrypt pkt1: %v", err)
	}

	ip1, _, err := engine.assignOrUpdateClient(addr1, "cid-reconnect", "Player", HardwareInfo{})
	if err != nil {
		t.Fatalf("assign 1: %v", err)
	}
	engine.trackPeerSenderSalt(ip1, salt1)

	// Reconnect with same ClientID (or same NAT port) and a brand new CryptoEngine (new senderSalt)
	addr2, _ := net.ResolveUDPAddr("udp4", "203.0.113.10:50002")
	pkt2, _ := c2.EncryptPacket(PacketTypeHandshake, []byte("hs2"))
	_, _, salt2, err := hostCrypto.DecryptPacketWithSalt(pkt2)
	if err != nil {
		t.Fatalf("decrypt pkt2: %v", err)
	}

	ip2, _, err := engine.assignOrUpdateClient(addr2, "cid-reconnect", "Player", HardwareInfo{})
	if err != nil || ip2 != ip1 {
		t.Fatalf("expected same IP %s on reconnect, got %s err=%v", ip1, ip2, err)
	}
	engine.trackPeerSenderSalt(ip2, salt2)

	hostCrypto.windowsMu.Lock()
	_, oldStillPresent := hostCrypto.windows[salt1]
	_, newPresent := hostCrypto.windows[salt2]
	hostCrypto.windowsMu.Unlock()

	if oldStillPresent {
		t.Fatal("expected old senderSalt replay window to be purged on peer reconnect")
	}
	if !newPresent {
		t.Fatal("expected new senderSalt replay window to be active")
	}
}

func buildIPv4ProtoPacket(srcIP, dstIP net.IP, proto byte, srcPort, dstPort uint16, payload []byte) []byte {
	totalLen := 20
	if proto == 17 {
		totalLen += 8 + len(payload)
	}
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	pkt[8] = 64
	pkt[9] = proto
	copy(pkt[12:16], srcIP.To4())
	copy(pkt[16:20], dstIP.To4())
	if proto == 17 {
		binary.BigEndian.PutUint16(pkt[20:22], srcPort)
		binary.BigEndian.PutUint16(pkt[22:24], dstPort)
		binary.BigEndian.PutUint16(pkt[24:26], uint16(8+len(payload)))
		copy(pkt[28:], payload)
	}
	return pkt
}

func TestShouldDropNoisePacket(t *testing.T) {
	// IPv6 packet (multicast solicitation) must always be dropped on IPv4 tunnel
	ipv6Pkt := make([]byte, 40)
	ipv6Pkt[0] = 0x60
	if !shouldDropNoisePacket(ipv6Pkt, false) || !shouldDropNoisePacket(ipv6Pkt, true) {
		t.Fatal("expected IPv6 packet to be dropped")
	}

	src := net.ParseIP("10.8.0.2")
	// Windows background noise in LAN mode (fullExitNode=false) must be dropped
	noiseCases := []struct {
		name string
		pkt  []byte
	}{
		{"SSDP", buildIPv4ProtoPacket(src, net.ParseIP("239.255.255.250"), 17, 50000, 1900, []byte("M-SEARCH"))},
		{"NetBIOS-NS", buildIPv4ProtoPacket(src, net.ParseIP("10.8.0.255"), 17, 137, 137, []byte("nbns"))},
		{"NetBIOS-DGM", buildIPv4ProtoPacket(src, net.ParseIP("10.8.0.255"), 17, 138, 138, []byte("nbdgm"))},
		{"LLMNR", buildIPv4ProtoPacket(src, net.ParseIP("224.0.0.252"), 17, 55000, 5355, []byte("llmnr"))},
		{"mDNS", buildIPv4ProtoPacket(src, net.ParseIP("224.0.0.251"), 17, 5353, 5353, []byte("mdns"))},
		{"IGMP", buildIPv4ProtoPacket(src, net.ParseIP("224.0.0.22"), 2, 0, 0, nil)},
	}
	for _, tc := range noiseCases {
		if !shouldDropNoisePacket(tc.pkt, false) {
			t.Fatalf("expected %s noise packet to be dropped in LAN mode", tc.name)
		}
	}

	// Valid game traffic and 10.8.0.0/24 unicast must NEVER be dropped
	gameCases := []struct {
		name string
		pkt  []byte
	}{
		{"MinecraftJava-Mcast", buildIPv4UDPPacket(src, net.ParseIP("224.0.2.60"), 4445, 4445, []byte("[MOTD]Test[/MOTD][AD]25565[/AD]"))},
		{"MinecraftBedrock-Bcast", buildIPv4UDPPacket(src, net.ParseIP("255.255.255.255"), 19132, 19132, []byte("raknet"))},
		{"SourceEngine-Bcast", buildIPv4UDPPacket(src, net.ParseIP("10.8.0.255"), 27015, 27015, []byte("source"))},
		{"VPN-Unicast-TCP", buildIPv4ProtoPacket(src, net.ParseIP("10.8.0.1"), 6, 51234, 25565, nil)},
		{"VPN-Unicast-UDP", buildIPv4UDPPacket(src, net.ParseIP("10.8.0.3"), 51234, 19132, []byte("game"))},
	}
	for _, tc := range gameCases {
		if shouldDropNoisePacket(tc.pkt, false) {
			t.Fatalf("expected valid game packet %s to be preserved in LAN mode", tc.name)
		}
	}
}

func TestSmartEndpointSelection_LANVsPublicAndRoaming(t *testing.T) {
	e := NewVPNEngine(nil, nil)
	e.config.Role = RoleClient

	pubAddr, _ := net.ResolveUDPAddr("udp4", "186.28.12.45:51820")
	pubAltAddr, _ := net.ResolveUDPAddr("udp4", "186.28.12.46:51820")
	lanAddr, _ := net.ResolveUDPAddr("udp4", "192.168.1.50:51820")

	e.registerCandidate(pubAddr, "public")
	e.registerCandidate(pubAltAddr, "public")
	e.registerCandidate(lanAddr, "lan")

	now := time.Now()

	// 1. Public responds first (45 ms) -> active is Public
	_, active, rtype := e.recordCandidatePong(pubAddr, 45000, now)
	if active.String() != pubAddr.String() || rtype != "P2P Directo" {
		t.Fatalf("expected initial active public endpoint, got %v (%s)", active, rtype)
	}

	// 2. LAN responds (1.5 ms) -> anti-hairpinning switches immediately to LAN Directa
	switched, active, rtype := e.recordCandidatePong(lanAddr, 1500, now.Add(10*time.Millisecond))
	if !switched || active.String() != lanAddr.String() || rtype != "LAN Directa" {
		t.Fatalf("expected anti-hairpinning switch to LAN %v, got switched=%v active=%v (%s)", lanAddr, switched, active, rtype)
	}

	// 3. Subsequent Public pong (40 ms) must NOT override faster LAN endpoint
	switched, active, rtype = e.recordCandidatePong(pubAddr, 40000, now.Add(20*time.Millisecond))
	if switched || active.String() != lanAddr.String() || rtype != "LAN Directa" {
		t.Fatalf("expected LAN endpoint to remain active, got switched=%v active=%v", switched, active)
	}

	// 4. Test strict 3-pong hysteresis, 10s cooldown & stale failover on WAN endpoints
	e2 := NewVPNEngine(nil, nil)
	e2.config.Role = RoleClient
	e2.registerCandidate(pubAddr, "public")
	e2.registerCandidate(pubAltAddr, "public")

	e2.recordCandidatePong(pubAddr, 60000, now)
	// Marginally faster (58ms vs 60ms) should NOT flap
	switched, active, _ = e2.recordCandidatePong(pubAltAddr, 58000, now.Add(50*time.Millisecond))
	if switched || active.String() != pubAddr.String() {
		t.Fatalf("expected hysteresis to prevent flapping on 2ms difference, switched=%v active=%v", switched, active)
	}
	// First two significantly faster pongs (30ms vs 60ms) must NOT switch yet (needs 3 consecutive)
	switched, active, _ = e2.recordCandidatePong(pubAltAddr, 30000, now.Add(100*time.Millisecond))
	if switched || active.String() != pubAddr.String() {
		t.Fatalf("expected 1st better pong not to switch yet, switched=%v active=%v", switched, active)
	}
	switched, active, _ = e2.recordCandidatePong(pubAltAddr, 30000, now.Add(150*time.Millisecond))
	if switched || active.String() != pubAddr.String() {
		t.Fatalf("expected 2nd better pong not to switch yet, switched=%v active=%v", switched, active)
	}
	// 3rd consecutive significantly faster pong (>=15ms / >=25% better) switches smoothly
	switched, active, _ = e2.recordCandidatePong(pubAltAddr, 30000, now.Add(200*time.Millisecond))
	if !switched || active.String() != pubAltAddr.String() {
		t.Fatalf("expected smooth roaming after 3 consecutive faster pongs, switched=%v active=%v", switched, active)
	}
	// Cooldown (10s) blocks immediate switch-back while current is still fresh
	for k := 1; k <= 3; k++ {
		switched, active, _ = e2.recordCandidatePong(pubAddr, 10000, now.Add(time.Duration(250+k*50)*time.Millisecond))
		if switched || active.String() != pubAltAddr.String() {
			t.Fatalf("expected 10s migration cooldown to block flapping, switched=%v active=%v", switched, active)
		}
	}
	// Stale failover (>3s silence on pubAltAddr) switches immediately to healthy pubAddr
	switched, active, _ = e2.recordCandidatePong(pubAddr, 55000, now.Add(4*time.Second))
	if !switched || active.String() != pubAddr.String() {
		t.Fatalf("expected failover to healthy pubAddr after >3s silence, switched=%v active=%v", switched, active)
	}
}

func TestPongTelemetry_JitterAndPacketLoss(t *testing.T) {
	e := NewVPNEngine(nil, nil)
	e.mu.Lock()
	e.state = string(StateConnected)
	e.config.Role = RoleClient
	e.mu.Unlock()

	now := time.Now()
	// Record 4 sent pings: seq 1, 2, 3, 4; seq 2 is old (>2000ms) and unacked -> 25% loss
	e.pingTrackerMu.Lock()
	e.pingWindow[1] = pingSample{seq: 1, sentAt: now.Add(-3 * time.Second), acked: false}
	e.pingWindow[2] = pingSample{seq: 2, sentAt: now.Add(-2500 * time.Millisecond), acked: false}
	e.pingWindow[3] = pingSample{seq: 3, sentAt: now.Add(-500 * time.Millisecond), acked: false}
	e.pingWindow[4] = pingSample{seq: 4, sentAt: now, acked: false}
	e.pingTrackerMu.Unlock()

	e.recordPongTelemetry(20000, 1) // 20 ms
	e.recordPongTelemetry(32000, 3) // 32 ms (delta 12 ms -> jitter 12.0 ms)
	e.recordPongTelemetry(24000, 4) // 24 ms (delta 8 ms -> jitter 11.0 ms)

	stats := e.GetStats()
	if stats.PingMs != 24 {
		t.Fatalf("expected PingMs=24, got %d", stats.PingMs)
	}
	if stats.JitterMs != 11.0 {
		t.Fatalf("expected JitterMs=11.0, got %.1f", stats.JitterMs)
	}
	if stats.PacketLossPct != 25.0 {
		t.Fatalf("expected PacketLossPct=25.0, got %.1f", stats.PacketLossPct)
	}
}
