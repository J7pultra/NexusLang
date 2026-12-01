package telemetry

import (
	"sync"
	"sync/atomic"
	"time"
)

// BandwidthTracker tracks live upload and download throughput in bytes per second.
type BandwidthTracker struct {
	bytesInTotal  atomic.Uint64
	bytesOutTotal atomic.Uint64

	mu            sync.Mutex
	lastInTotal   uint64
	lastOutTotal  uint64
	lastTimestamp time.Time

	currentSpeedIn  atomic.Uint64 // Bytes per second
	currentSpeedOut atomic.Uint64 // Bytes per second
}

// NewBandwidthTracker creates a new initialized bandwidth tracker.
func NewBandwidthTracker() *BandwidthTracker {
	return &BandwidthTracker{
		lastTimestamp: time.Now(),
	}
}

// AddBytesIn registers incoming bytes from network or tunnel.
func (b *BandwidthTracker) AddBytesIn(n uint64) {
	b.bytesInTotal.Add(n)
}

// AddBytesOut registers outgoing bytes to network or tunnel.
func (b *BandwidthTracker) AddBytesOut(n uint64) {
	b.bytesOutTotal.Add(n)
}

// UpdateTick updates the calculated speed per second. Should be called periodically (e.g., every 1s).
func (b *BandwidthTracker) UpdateTick() {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(b.lastTimestamp).Seconds()
	if elapsed <= 0 {
		return
	}

	totalIn := b.bytesInTotal.Load()
	totalOut := b.bytesOutTotal.Load()

	var diffIn, diffOut uint64
	if totalIn >= b.lastInTotal {
		diffIn = totalIn - b.lastInTotal
	}
	if totalOut >= b.lastOutTotal {
		diffOut = totalOut - b.lastOutTotal
	}

	speedIn := uint64(float64(diffIn) / elapsed)
	speedOut := uint64(float64(diffOut) / elapsed)

	b.currentSpeedIn.Store(speedIn)
	b.currentSpeedOut.Store(speedOut)

	b.lastInTotal = totalIn
	b.lastOutTotal = totalOut
	b.lastTimestamp = now
}

// BandwidthStats holds the point-in-time statistics.
type BandwidthStats struct {
	SpeedInBytesPerSec  uint64  `json:"speedIn"`
	SpeedOutBytesPerSec uint64  `json:"speedOut"`
	SpeedInKBps         float64 `json:"speedInKBps"`
	SpeedOutKBps        float64 `json:"speedOutKBps"`
	SpeedInMBps         float64 `json:"speedInMBps"`
	SpeedOutMBps        float64 `json:"speedOutMBps"`
	TotalBytesIn        uint64  `json:"totalBytesIn"`
	TotalBytesOut       uint64  `json:"totalBytesOut"`
}

// GetStats returns the current speed and totals.
func (b *BandwidthTracker) GetStats() BandwidthStats {
	speedIn := b.currentSpeedIn.Load()
	speedOut := b.currentSpeedOut.Load()
	totalIn := b.bytesInTotal.Load()
	totalOut := b.bytesOutTotal.Load()

	return BandwidthStats{
		SpeedInBytesPerSec:  speedIn,
		SpeedOutBytesPerSec: speedOut,
		SpeedInKBps:         float64(speedIn) / 1024.0,
		SpeedOutKBps:        float64(speedOut) / 1024.0,
		SpeedInMBps:         float64(speedIn) / (1024.0 * 1024.0),
		SpeedOutMBps:        float64(speedOut) / (1024.0 * 1024.0),
		TotalBytesIn:        totalIn,
		TotalBytesOut:       totalOut,
	}
}

// Reset zeroes all counters safely.
func (b *BandwidthTracker) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.bytesInTotal.Store(0)
	b.bytesOutTotal.Store(0)
	b.currentSpeedIn.Store(0)
	b.currentSpeedOut.Store(0)
	b.lastInTotal = 0
	b.lastOutTotal = 0
	b.lastTimestamp = time.Now()
}
