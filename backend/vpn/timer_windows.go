package vpn

import (
	"sync/atomic"
	"syscall"
)

var (
	winmm               = syscall.NewLazyDLL("winmm.dll")
	procTimeBeginPeriod = winmm.NewProc("timeBeginPeriod")
	procTimeEndPeriod   = winmm.NewProc("timeEndPeriod")
	highResTimerActive  atomic.Bool
)

// enableHighResTimer requests 1 ms Windows multimedia timer resolution while the VPN tunnel is active.
func enableHighResTimer() {
	if highResTimerActive.CompareAndSwap(false, true) {
		if procTimeBeginPeriod.Find() == nil {
			_, _, _ = procTimeBeginPeriod.Call(1)
		}
	}
}

// disableHighResTimer releases the 1 ms Windows timer resolution request symmetrically.
func disableHighResTimer() {
	if highResTimerActive.CompareAndSwap(true, false) {
		if procTimeEndPeriod.Find() == nil {
			_, _, _ = procTimeEndPeriod.Call(1)
		}
	}
}
