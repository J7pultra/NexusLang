package telemetry

import (
	"sync"
	"testing"
	"time"
)

func TestBandwidthTrackerConcurrency(t *testing.T) {
	bt := NewBandwidthTracker()

	var wg sync.WaitGroup
	stop := make(chan struct{})

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					bt.AddBytesIn(512)
					bt.AddBytesOut(256)
				}
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				bt.UpdateTick()
				_ = bt.GetStats()
				time.Sleep(time.Millisecond)
			}
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			time.Sleep(2 * time.Millisecond)
			bt.Reset()
		}
	}()

	time.Sleep(30 * time.Millisecond)
	close(stop)
	wg.Wait()

	stats := bt.GetStats()
	if stats.SpeedInKBps < 0 || stats.SpeedOutKBps < 0 {
		t.Fatalf("unexpected negative bandwidth stats: %+v", stats)
	}
}
