package vpn

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"
)

func buildMqttPublishFrame(topic string, payload []byte, qos byte, packetID uint16) []byte {
	var varHeader []byte
	varHeader = append(varHeader, byte(len(topic)>>8), byte(len(topic)&0xFF))
	varHeader = append(varHeader, []byte(topic)...)
	if qos > 0 {
		varHeader = append(varHeader, byte(packetID>>8), byte(packetID&0xFF))
	}
	remLen := len(varHeader) + len(payload)
	headerByte := byte(0x30) | ((qos & 0x03) << 1)
	pkt := []byte{headerByte}
	pkt = append(pkt, encodeRemainingLength(remLen)...)
	pkt = append(pkt, varHeader...)
	pkt = append(pkt, payload...)
	return pkt
}

type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func TestMqttFraming_CoalescedAndFragmentedPackets(t *testing.T) {
	// SUBACK (type 9) + QoS 0 PUBLISH + QoS 1 PUBLISH coalesced back-to-back, then read 1 byte at a time
	suback := []byte{0x90, 0x03, 0x00, 0x01, 0x00}
	pub1 := buildMqttPublishFrame("nexuslan/v2/test", []byte("first-payload"), 0, 0)
	pub2 := buildMqttPublishFrame("nexuslan/v2/test", []byte("second-qos1-payload"), 1, 42)

	stream := append(append([]byte{}, suback...), pub1...)
	stream = append(stream, pub2...)

	br := bufio.NewReader(&oneByteReader{data: stream})

	h1, b1, err := readMqttPacket(br)
	if err != nil || (h1>>4) != 9 || len(b1) != 3 {
		t.Fatalf("failed reading SUBACK: h=%x len=%d err=%v", h1, len(b1), err)
	}

	h2, b2, err := readMqttPacket(br)
	if err != nil || (h2>>4) != 3 {
		t.Fatalf("failed reading first PUBLISH: h=%x err=%v", h2, err)
	}
	if p1 := parseMqttPublishBody(h2, b2); string(p1) != "first-payload" {
		t.Fatalf("unexpected first payload: %q", string(p1))
	}

	h3, b3, err := readMqttPacket(br)
	if err != nil || (h3>>4) != 3 {
		t.Fatalf("failed reading second PUBLISH: h=%x err=%v", h3, err)
	}
	if p2 := parseMqttPublishBody(h3, b3); string(p2) != "second-qos1-payload" {
		t.Fatalf("unexpected second QoS1 payload: %q", string(p2))
	}
}

func TestNATSignalingEncryptionAndAuth(t *testing.T) {
	hostCrypto, err := NewCryptoEngine("SalaTest", "PasswordSegura123")
	if err != nil {
		t.Fatalf("crypto init: %v", err)
	}
	clientCrypto, err := NewCryptoEngine("SalaTest", "PasswordSegura123")
	if err != nil {
		t.Fatalf("crypto init: %v", err)
	}
	wrongCrypto, err := NewCryptoEngine("SalaTest", "OtraClaveDistinta123")
	if err != nil {
		t.Fatalf("crypto init: %v", err)
	}

	discoveredCount := 0
	hostClosedCount := 0

	clientCoord := NewNATCoordinator("SalaTest", "PasswordSegura123", "CLIENT", "SameNick", 51820, nil,
		func(sender, role string, endpoints []EndpointCandidate) {
			discoveredCount++
		}, nil)
	clientCoord.SetCrypto(clientCrypto)
	clientCoord.mu.Lock()
	clientCoord.running = true
	clientCoord.mu.Unlock()
	clientCoord.SetOnHostClosed(func() {
		hostClosedCount++
	})

	// 1. Plaintext JSON must be rejected
	plainJSON, _ := json.Marshal(SignalingMessage{
		Type:      "disconnect",
		SenderID:  "attacker",
		Role:      "HOST",
		Timestamp: time.Now().Unix(),
	})
	if stop := clientCoord.processSignalingPayload(plainJSON); stop || hostClosedCount != 0 {
		t.Fatal("plaintext signaling payload must be rejected")
	}

	// 2. Payload encrypted with wrong key must be rejected
	wrongMsg, _ := json.Marshal(SignalingMessage{
		Type:      "announce",
		SenderID:  "attacker",
		Role:      "HOST",
		Timestamp: time.Now().Unix(),
		Endpoints: []EndpointCandidate{{Type: "public", Addr: "198.51.100.1:51820"}},
	})
	wrongSealed, _ := wrongCrypto.SealOpaque(wrongMsg)
	clientCoord.processSignalingPayload(wrongSealed)
	if discoveredCount != 0 {
		t.Fatal("wrong-key signaling payload must be rejected")
	}

	// 3. Expired timestamp (>600s) must be rejected
	staleMsg, _ := json.Marshal(SignalingMessage{
		Type:      "announce",
		SenderID:  "host-id-1",
		Sender:    "SameNick", // even with same nickname, distinct SenderID should work when fresh
		Role:      "HOST",
		Timestamp: time.Now().Unix() - 1000,
		Endpoints: []EndpointCandidate{{Type: "public", Addr: "203.0.113.10:51820"}},
	})
	staleSealed, _ := hostCrypto.SealOpaque(staleMsg)
	clientCoord.processSignalingPayload(staleSealed)
	if discoveredCount != 0 {
		t.Fatal("stale signaling payload must be rejected")
	}

	// 4. Valid encrypted Host announce (even with same nickname as client) must succeed and pin Host SenderID
	validMsg, _ := json.Marshal(SignalingMessage{
		Type:      "announce",
		SenderID:  "host-id-1",
		Sender:    "SameNick",
		Role:      "HOST",
		Timestamp: time.Now().Unix(),
		Endpoints: []EndpointCandidate{{Type: "public", Addr: "203.0.113.10:51820"}},
	})
	validSealed, _ := hostCrypto.SealOpaque(validMsg)
	clientCoord.processSignalingPayload(validSealed)
	if discoveredCount != 1 {
		t.Fatalf("expected valid encrypted host announce to be accepted, got count=%d", discoveredCount)
	}

	// 5. Self announcement (matching clientCoord.senderID) must be ignored
	selfMsg, _ := json.Marshal(SignalingMessage{
		Type:      "announce",
		SenderID:  clientCoord.senderID,
		Sender:    "SameNick",
		Role:      "CLIENT",
		Timestamp: time.Now().Unix(),
		Endpoints: []EndpointCandidate{{Type: "lan", Addr: "192.168.1.50:51820"}},
	})
	selfSealed, _ := clientCrypto.SealOpaque(selfMsg)
	clientCoord.processSignalingPayload(selfSealed)
	if discoveredCount != 1 {
		t.Fatal("self announcement must be ignored")
	}

	// 6. Disconnect from different SenderID than pinned Host must be ignored
	spoofDisc, _ := json.Marshal(SignalingMessage{
		Type:      "disconnect",
		SenderID:  "other-sender-id",
		Role:      "HOST",
		Timestamp: time.Now().Unix(),
	})
	spoofDiscSealed, _ := clientCrypto.SealOpaque(spoofDisc)
	if stop := clientCoord.processSignalingPayload(spoofDiscSealed); stop || hostClosedCount != 0 {
		t.Fatal("disconnect from unpinned SenderID must be ignored")
	}

	// 7. Authentic disconnect from pinned Host SenderID must succeed
	realDisc, _ := json.Marshal(SignalingMessage{
		Type:      "disconnect",
		SenderID:  "host-id-1",
		Role:      "HOST",
		Timestamp: time.Now().Unix(),
	})
	realDiscSealed, _ := hostCrypto.SealOpaque(realDisc)
	if stop := clientCoord.processSignalingPayload(realDiscSealed); !stop || hostClosedCount != 1 {
		t.Fatalf("expected authentic host disconnect to trigger callback (stop=%v count=%d)", stop, hostClosedCount)
	}
}

func TestSTUNParserPaddingAndTransactionID(t *testing.T) {
	txID := [12]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	// Build STUN Binding Success Response with an unaligned 5-byte SOFTWARE attribute (padded to 8 bytes)
	// followed by XOR-MAPPED-ADDRESS for 203.0.113.42:51820
	var attrs bytes.Buffer
	// Attr 1: SOFTWARE (0x8022), len=5 ("Nexus"), padded to 8 bytes with 3 zero bytes
	binary.Write(&attrs, binary.BigEndian, uint16(0x8022))
	binary.Write(&attrs, binary.BigEndian, uint16(5))
	attrs.Write([]byte("Nexus"))
	attrs.Write([]byte{0, 0, 0})

	// Attr 2: XOR-MAPPED-ADDRESS (0x0020), len=8, family=0x01, port=51820^0x2112, ip=203.0.113.42 ^ 0x2112A442
	binary.Write(&attrs, binary.BigEndian, uint16(0x0020))
	binary.Write(&attrs, binary.BigEndian, uint16(8))
	attrs.WriteByte(0x00)
	attrs.WriteByte(0x01)
	binary.Write(&attrs, binary.BigEndian, uint16(51820)^0x2112)
	attrs.Write([]byte{203 ^ 0x21, 0 ^ 0x12, 113 ^ 0xA4, 42 ^ 0x42})

	pkt := make([]byte, 20+attrs.Len())
	binary.BigEndian.PutUint16(pkt[0:2], 0x0101)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(attrs.Len()))
	binary.BigEndian.PutUint32(pkt[4:8], 0x2112A442)
	copy(pkt[8:20], txID[:])
	copy(pkt[20:], attrs.Bytes())

	// Direct parser check (verifies 4-byte padding alignment)
	parsed := parseSTUNResponse(pkt)
	if parsed == nil || !parsed.IP.Equal(net.ParseIP("203.0.113.42")) || parsed.Port != 51820 {
		t.Fatalf("STUN parser failed with padded attribute: got %v", parsed)
	}

	// Coordinator Transaction ID verification
	coord := NewNATCoordinator("SalaTest", "PasswordSegura123", "HOST", "Host", 51820, nil, nil, nil)
	// Without matching txID recorded, HandleSTUNResponse must ignore it
	coord.HandleSTUNResponse(pkt)
	if coord.publicAddr != nil {
		t.Fatal("expected STUN response with unknown transaction ID to be rejected")
	}

	// Record txID and verify acceptance
	coord.mu.Lock()
	coord.stunTxIDs = append(coord.stunTxIDs, txID)
	coord.mu.Unlock()
	coord.HandleSTUNResponse(pkt)
	if coord.publicAddr == nil || coord.publicAddr.String() != "203.0.113.42:51820" {
		t.Fatalf("expected matching STUN response to set publicAddr 203.0.113.42:51820, got %v", coord.publicAddr)
	}
}
