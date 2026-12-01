package vpn

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestNewCryptoEnginePasswordValidation(t *testing.T) {
	if _, err := NewCryptoEngine("SalaTest", ""); err == nil {
		t.Fatal("expected error for empty password")
	}
	if _, err := NewCryptoEngine("SalaTest", "1234567"); err == nil {
		t.Fatal("expected error for short password (<8 chars)")
	}
	ce, err := NewCryptoEngine("SalaTest", "SecurePass2026!")
	if err != nil {
		t.Fatalf("expected valid password to succeed: %v", err)
	}
	if ce == nil {
		t.Fatal("expected non-nil CryptoEngine")
	}
}

func TestCryptoEngineRoomSaltAndWrongPassword(t *testing.T) {
	sender, err := NewCryptoEngine("SalaAlpha", "SuperSecret123")
	if err != nil {
		t.Fatalf("failed to init sender: %v", err)
	}
	receiverSameRoom, err := NewCryptoEngine("  salaalpha ", "SuperSecret123")
	if err != nil {
		t.Fatalf("failed to init same-room receiver: %v", err)
	}
	receiverDifferentRoom, err := NewCryptoEngine("SalaBeta", "SuperSecret123")
	if err != nil {
		t.Fatalf("failed to init different-room receiver: %v", err)
	}
	receiverWrongPass, err := NewCryptoEngine("SalaAlpha", "WrongSecret123")
	if err != nil {
		t.Fatalf("failed to init wrong-pass receiver: %v", err)
	}

	pkt, err := sender.EncryptPacket(PacketTypeData, []byte("hello-nexuslan"))
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}

	pType, plain, err := receiverSameRoom.DecryptPacket(pkt)
	if err != nil {
		t.Fatalf("same room decrypt failed: %v", err)
	}
	if pType != PacketTypeData || string(plain) != "hello-nexuslan" {
		t.Fatalf("unexpected decrypted data: type=%d plain=%q", pType, string(plain))
	}

	if _, _, err := receiverDifferentRoom.DecryptPacket(pkt); err == nil {
		t.Fatal("expected different room salt to fail decryption")
	}
	if _, _, err := receiverWrongPass.DecryptPacket(pkt); err == nil {
		t.Fatal("expected wrong password to fail decryption")
	}
}

func TestReplayWindowSlidingBehavior(t *testing.T) {
	var rw ReplayWindow

	if rw.CheckAndAccept(0) {
		t.Fatal("sequence 0 must be rejected")
	}
	if !rw.CheckAndAccept(1) || !rw.CheckAndAccept(2) || !rw.CheckAndAccept(5) {
		t.Fatal("expected increasing sequences to be accepted")
	}
	// Out-of-order within window
	if !rw.CheckAndAccept(3) || !rw.CheckAndAccept(4) {
		t.Fatal("expected out-of-order sequences within 2048-packet window to be accepted")
	}
	// Duplicate rejection
	if rw.CheckAndAccept(3) || rw.CheckAndAccept(5) {
		t.Fatal("expected duplicate sequences to be rejected")
	}
	// Jump to 2048: seq=1..2048 is 2047 apart (< 2048), so seq=6..2047 must still be valid!
	if !rw.CheckAndAccept(2048) {
		t.Fatal("expected seq 2048 to advance window")
	}
	if rw.CheckAndAccept(1) || rw.CheckAndAccept(5) {
		t.Fatal("expected already-seen seq 1 and 5 to still be rejected as duplicates")
	}
	if !rw.CheckAndAccept(6) || !rw.CheckAndAccept(1500) {
		t.Fatal("expected unseen seq 6 and 1500 within 2048-packet window to be accepted")
	}
	if rw.CheckAndAccept(1500) {
		t.Fatal("expected duplicate out-of-order seq 1500 to be rejected")
	}
	// Advance to 3000: window covers [953..3000] (3000 - 2047 = 953)
	if !rw.CheckAndAccept(3000) {
		t.Fatal("expected seq 3000 to advance window")
	}
	if rw.CheckAndAccept(952) {
		t.Fatal("expected seq 952 (maxSeq - 2048) to be rejected as too old")
	}
	if !rw.CheckAndAccept(953) {
		t.Fatal("expected seq 953 (maxSeq - 2047) to still be accepted")
	}
	// Huge jump >= 2048 resets window cleanly
	if !rw.CheckAndAccept(10000) {
		t.Fatal("expected large jump to seq 10000 to succeed")
	}
	if rw.CheckAndAccept(7952) {
		t.Fatal("expected seq 7952 (10000 - 2048) to be rejected after large jump")
	}
	if !rw.CheckAndAccept(7953) {
		t.Fatal("expected seq 7953 (10000 - 2047) to be accepted after large jump")
	}
	// Verify all 2048 positions across multiple blocks work without collision
	rw.Reset()
	if !rw.CheckAndAccept(5000) {
		t.Fatal("expected initial seq 5000 after reset to succeed")
	}
	for s := uint64(2953); s < 5000; s++ {
		if !rw.CheckAndAccept(s) {
			t.Fatalf("expected out-of-order seq %d inside 2048 window to be accepted", s)
		}
		if rw.CheckAndAccept(s) {
			t.Fatalf("expected duplicate seq %d inside 2048 window to be rejected", s)
		}
	}
	if rw.CheckAndAccept(2952) {
		t.Fatal("expected seq 2952 (5000 - 2048) to be rejected")
	}
}

func TestCryptoEngineZeroAllocRoundTrip(t *testing.T) {
	sender, err := NewCryptoEngine("ZeroAllocRoom", "StrongZeroAlloc123")
	if err != nil {
		t.Fatalf("sender init: %v", err)
	}
	receiver, err := NewCryptoEngine("ZeroAllocRoom", "StrongZeroAlloc123")
	if err != nil {
		t.Fatalf("receiver init: %v", err)
	}

	encBuf := make([]byte, 0, 2048)
	decBuf := make([]byte, 0, 2048)
	payload := []byte("minecraft-chunk-burst-payload")

	for i := 0; i < 10; i++ {
		enc, err := sender.EncryptPacketTo(encBuf, PacketTypeData, payload)
		if err != nil {
			t.Fatalf("EncryptPacketTo failed: %v", err)
		}
		encBuf = enc[:0]

		pType, dec, salt, err := receiver.DecryptPacketWithSaltTo(decBuf, enc)
		if err != nil {
			t.Fatalf("DecryptPacketWithSaltTo failed: %v", err)
		}
		decBuf = dec[:0]
		if pType != PacketTypeData || salt != sender.SenderSalt() || !bytes.Equal(dec, payload) {
			t.Fatalf("unexpected decoded frame: type=%d salt=%d dec=%q", pType, salt, dec)
		}
	}
}

func TestCryptoEnginePerPeerReplayIsolation(t *testing.T) {
	host, err := NewCryptoEngine("SalaMulti", "StrongPassword123")
	if err != nil {
		t.Fatalf("init host: %v", err)
	}
	clientA, err := NewCryptoEngine("SalaMulti", "StrongPassword123")
	if err != nil {
		t.Fatalf("init clientA: %v", err)
	}
	clientB, err := NewCryptoEngine("SalaMulti", "StrongPassword123")
	if err != nil {
		t.Fatalf("init clientB: %v", err)
	}
	// Ensure distinct senderSalts even in the 1-in-2^32 test chance
	if clientA.SenderSalt() == clientB.SenderSalt() {
		binary.BigEndian.PutUint32(clientB.senderSalt[:], clientA.SenderSalt()+1)
	}

	// Advance clientA well past seq 100
	var lastPktA []byte
	for i := 0; i < 100; i++ {
		lastPktA, err = clientA.EncryptPacket(PacketTypeData, []byte("from-A"))
		if err != nil {
			t.Fatalf("encrypt A: %v", err)
		}
	}
	if _, _, err := host.DecryptPacket(lastPktA); err != nil {
		t.Fatalf("host failed to accept clientA seq 100: %v", err)
	}
	// Replay of clientA packet must fail
	if _, _, err := host.DecryptPacket(lastPktA); err == nil {
		t.Fatal("expected replay of clientA packet to be rejected")
	}

	// clientB starts at seq 1 and must NOT be rejected due to clientA's high sequence
	pktB1, err := clientB.EncryptPacket(PacketTypeData, []byte("from-B"))
	if err != nil {
		t.Fatalf("encrypt B: %v", err)
	}
	_, plainB, err := host.DecryptPacket(pktB1)
	if err != nil {
		t.Fatalf("host rejected valid clientB seq 1 due to shared replay window: %v", err)
	}
	if string(plainB) != "from-B" {
		t.Fatalf("unexpected payload: %q", string(plainB))
	}
}

func TestSealAndOpenOpaque(t *testing.T) {
	c1, _ := NewCryptoEngine("SignalRoom", "SignalingPass123")
	c2, _ := NewCryptoEngine("SignalRoom", "SignalingPass123")
	msg := []byte(`{"type":"announce","senderId":"abc"}`)

	sealed, err := c1.SealOpaque(msg)
	if err != nil {
		t.Fatalf("SealOpaque failed: %v", err)
	}
	opened, err := c2.OpenOpaque(sealed)
	if err != nil {
		t.Fatalf("OpenOpaque failed: %v", err)
	}
	if !bytes.Equal(opened, msg) {
		t.Fatalf("mismatch: got %q want %q", opened, msg)
	}

	// Tamper with ciphertext
	sealed[len(sealed)-1] ^= 0xFF
	if _, err := c2.OpenOpaque(sealed); err == nil {
		t.Fatal("expected tampered opaque message to fail authentication")
	}
}
