package vpn

import (
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// Packet types
	PacketTypeData         byte = 0x01 // Raw IP packet (Layer 3)
	PacketTypePing         byte = 0x02 // Heartbeat ping
	PacketTypePong         byte = 0x03 // Heartbeat pong
	PacketTypeDiscovery    byte = 0x04 // Broadcast/Multicast LAN Relay (Minecraft/L4D2)
	PacketTypeHandshake    byte = 0x05 // Client joining room with Nickname/ClientID
	PacketTypeHandshakeAck byte = 0x06 // Host assigns IP address to Client
	PacketTypePeerList     byte = 0x07 // Broadcast of connected players list
	PacketTypeDisconnect   byte = 0x08 // Peer or Host disconnecting gracefully

	MinPasswordLength = 8
	HeaderSize        = 1 + chacha20poly1305.NonceSize // 1 byte type + 12 bytes nonce = 13 bytes

	ReplayWindowBits  = 2048
	replayWindowWords = (ReplayWindowBits / 64) + 1 // 33 words per RFC 6479 redundant-word ring

	maxTrackedReplayPeers = 1024
)

// ErrReplayRejected is returned when an authenticated packet fails the 2048-packet anti-replay window.
var ErrReplayRejected = errors.New("replayed or out-of-window packet rejected")

// ReplayWindow implements a 2048-packet sliding anti-replay window (RFC 6479) per sender in O(1) with zero heap allocations.
type ReplayWindow struct {
	mu           sync.Mutex
	initialized  bool
	maxSeq       uint64
	bitmap       [replayWindowWords]uint64
	lastUsedUnix atomic.Int64
}

// CheckAndAccept validates a 1-based sequence number against the 2048-packet sliding window.
// Returns true if the packet is fresh and has not been seen before.
func (rw *ReplayWindow) CheckAndAccept(seq uint64) bool {
	if seq == 0 {
		return false
	}

	rw.mu.Lock()
	defer rw.mu.Unlock()

	if !rw.initialized {
		rw.initialized = true
		rw.maxSeq = seq
		rw.bitmap = [replayWindowWords]uint64{}
		rw.bitmap[(seq>>6)%replayWindowWords] = uint64(1) << (seq & 63)
		rw.lastUsedUnix.Store(time.Now().UnixNano())
		return true
	}

	if seq > rw.maxSeq {
		diff := seq - rw.maxSeq
		if diff >= ReplayWindowBits {
			rw.bitmap = [replayWindowWords]uint64{}
		} else {
			curBlock := rw.maxSeq >> 6
			newBlock := seq >> 6
			blockDiff := newBlock - curBlock
			for i := uint64(1); i <= blockDiff; i++ {
				rw.bitmap[(curBlock+i)%replayWindowWords] = 0
			}
		}
		rw.bitmap[(seq>>6)%replayWindowWords] |= uint64(1) << (seq & 63)
		rw.maxSeq = seq
		rw.lastUsedUnix.Store(time.Now().UnixNano())
		return true
	}

	diff := rw.maxSeq - seq
	if diff >= ReplayWindowBits {
		return false
	}

	wordIdx := (seq >> 6) % replayWindowWords
	mask := uint64(1) << (seq & 63)
	if (rw.bitmap[wordIdx] & mask) != 0 {
		return false
	}
	rw.bitmap[wordIdx] |= mask
	rw.lastUsedUnix.Store(time.Now().UnixNano())
	return true
}

// Reset clears the replay state (e.g. when a peer starts a new session).
func (rw *ReplayWindow) Reset() {
	rw.mu.Lock()
	rw.initialized = false
	rw.maxSeq = 0
	rw.bitmap = [replayWindowWords]uint64{}
	rw.mu.Unlock()
}

// CryptoEngine handles AEAD encryption & decryption using ChaCha20-Poly1305
// with Argon2id key derivation and per-sender anti-replay sliding windows.
type CryptoEngine struct {
	aead       cipher.AEAD
	senderSalt [4]byte
	sendSeq    atomic.Uint64

	windowsMu sync.RWMutex
	windows   map[uint32]*ReplayWindow
}

// NewCryptoEngine initializes a ChaCha20-Poly1305 cipher using Argon2id derived from roomName and password.
func NewCryptoEngine(roomName, password string) (*CryptoEngine, error) {
	if len(password) == 0 {
		return nil, errors.New("la contraseña de la sala es obligatoria")
	}
	if len(password) < MinPasswordLength {
		return nil, fmt.Errorf("la contraseña debe tener al menos %d caracteres", MinPasswordLength)
	}

	normRoom := strings.ToLower(strings.TrimSpace(roomName))
	salt := []byte("NexusLAN-v2:" + normRoom)

	// Argon2id (t=2, m=64 MiB, p=4, 32-byte key)
	key := argon2.IDKey([]byte(password), salt, 2, 64*1024, 4, chacha20poly1305.KeySize)

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create ChaCha20-Poly1305 cipher: %w", err)
	}

	var senderSalt [4]byte
	if _, err := io.ReadFull(rand.Reader, senderSalt[:]); err != nil {
		return nil, fmt.Errorf("failed to generate sender salt: %w", err)
	}

	return &CryptoEngine{
		aead:       aead,
		senderSalt: senderSalt,
		windows:    make(map[uint32]*ReplayWindow),
	}, nil
}

// SenderSalt returns the 32-bit random session salt used in outgoing packet nonces.
func (c *CryptoEngine) SenderSalt() uint32 {
	return binary.BigEndian.Uint32(c.senderSalt[:])
}

// ResetReplayWindow resets the anti-replay window for a specific sender salt.
func (c *CryptoEngine) ResetReplayWindow(senderSalt uint32) {
	c.windowsMu.Lock()
	delete(c.windows, senderSalt)
	c.windowsMu.Unlock()
}

// EncryptPacket serializes: [1 Byte Type] + [12 Bytes Nonce (4B senderSalt + 8B seq)] + [Ciphertext + 16B Tag].
func (c *CryptoEngine) EncryptPacket(packetType byte, plaintext []byte) ([]byte, error) {
	return c.EncryptPacketTo(nil, packetType, plaintext)
}

// EncryptPacketTo serializes and encrypts into dst (reusing its backing array when capacity allows) for zero-allocation hot paths.
func (c *CryptoEngine) EncryptPacketTo(dst []byte, packetType byte, plaintext []byte) ([]byte, error) {
	seq := c.sendSeq.Add(1)

	var nonce [chacha20poly1305.NonceSize]byte
	copy(nonce[0:4], c.senderSalt[:])
	binary.BigEndian.PutUint64(nonce[4:12], seq)

	needed := HeaderSize + len(plaintext) + c.aead.Overhead()
	if cap(dst) < needed {
		dst = make([]byte, HeaderSize, needed)
	} else {
		dst = dst[:HeaderSize]
	}
	dst[0] = packetType
	copy(dst[1:HeaderSize], nonce[:])

	var aad [1]byte
	aad[0] = packetType
	return c.aead.Seal(dst, nonce[:], plaintext, aad[:]), nil
}

// DecryptPacket parses header, authenticates & decrypts payload, and enforces per-sender anti-replay.
func (c *CryptoEngine) DecryptPacket(wirePacket []byte) (byte, []byte, error) {
	pType, payload, _, err := c.DecryptPacketWithSaltTo(nil, wirePacket)
	return pType, payload, err
}

// DecryptPacketWithSalt behaves like DecryptPacket and also returns the authenticated 32-bit senderSalt.
func (c *CryptoEngine) DecryptPacketWithSalt(wirePacket []byte) (byte, []byte, uint32, error) {
	return c.DecryptPacketWithSaltTo(nil, wirePacket)
}

// DecryptPacketWithSaltTo authenticates and decrypts into dst (reusing its backing array) with minimal allocations.
func (c *CryptoEngine) DecryptPacketWithSaltTo(dst []byte, wirePacket []byte) (byte, []byte, uint32, error) {
	if len(wirePacket) < HeaderSize+c.aead.Overhead() {
		return 0, nil, 0, errors.New("packet too short to be valid NexusLAN frame")
	}

	packetType := wirePacket[0]
	nonce := wirePacket[1:HeaderSize]
	ciphertext := wirePacket[HeaderSize:]

	var aad [1]byte
	aad[0] = packetType
	plainLen := len(ciphertext) - c.aead.Overhead()
	if cap(dst) < plainLen {
		dst = make([]byte, 0, plainLen)
	} else {
		dst = dst[:0]
	}

	plaintext, err := c.aead.Open(dst, nonce, ciphertext, aad[:])
	if err != nil {
		return 0, nil, 0, fmt.Errorf("failed to authenticate/decrypt packet: %w", err)
	}

	senderSalt := binary.BigEndian.Uint32(nonce[0:4])
	seq := binary.BigEndian.Uint64(nonce[4:12])

	win := c.getOrCreateWindow(senderSalt)
	if !win.CheckAndAccept(seq) {
		return 0, nil, 0, ErrReplayRejected
	}

	return packetType, plaintext, senderSalt, nil
}

func (c *CryptoEngine) getOrCreateWindow(senderSalt uint32) *ReplayWindow {
	c.windowsMu.RLock()
	win, ok := c.windows[senderSalt]
	c.windowsMu.RUnlock()
	if ok {
		return win
	}

	c.windowsMu.Lock()
	defer c.windowsMu.Unlock()

	if win, ok := c.windows[senderSalt]; ok {
		return win
	}
	if len(c.windows) >= maxTrackedReplayPeers {
		// Evict the oldest inactive entry (LRU) rather than a random active peer
		var oldestKey uint32
		var oldestTS int64
		first := true
		for k, w := range c.windows {
			ts := w.lastUsedUnix.Load()
			if first || ts < oldestTS {
				first = false
				oldestKey = k
				oldestTS = ts
			}
		}
		if !first {
			delete(c.windows, oldestKey)
		}
	}
	win = &ReplayWindow{}
	win.lastUsedUnix.Store(time.Now().UnixNano())
	c.windows[senderSalt] = win
	return win
}

// SealOpaque encrypts and authenticates an arbitrary payload using a random 96-bit nonce
// (used for MQTT signaling where retained messages are handled via explicit timestamps).
func (c *CryptoEngine) SealOpaque(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate random nonce: %w", err)
	}
	out := make([]byte, len(nonce), len(nonce)+len(plaintext)+c.aead.Overhead())
	copy(out, nonce)
	return c.aead.Seal(out, nonce, plaintext, []byte("NexusLAN-Signaling-v2")), nil
}

// OpenOpaque authenticates and decrypts a payload sealed with SealOpaque.
func (c *CryptoEngine) OpenOpaque(sealed []byte) ([]byte, error) {
	if len(sealed) < chacha20poly1305.NonceSize+c.aead.Overhead() {
		return nil, errors.New("sealed signaling payload too short")
	}
	nonce := sealed[:chacha20poly1305.NonceSize]
	ciphertext := sealed[chacha20poly1305.NonceSize:]
	plaintext, err := c.aead.Open(nil, nonce, ciphertext, []byte("NexusLAN-Signaling-v2"))
	if err != nil {
		return nil, fmt.Errorf("failed to authenticate signaling payload: %w", err)
	}
	return plaintext, nil
}
