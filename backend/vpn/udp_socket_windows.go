package vpn

import (
	"errors"
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// Windows UDP socket ioctls to prevent asynchronous ICMP Port/Net Unreachable errors
	// from poisoning subsequent ReadFromUDP calls on the same socket (Go issue #68614).
	sioUDPConnReset = windows.IOC_IN | windows.IOC_VENDOR | 12
	sioUDPNetReset  = windows.IOC_IN | windows.IOC_VENDOR | 15
)

// tuneUDPSocket enlarges OS UDP buffers to 4 MiB and disables Windows ICMP WSAECONNRESET / WSAENETRESET.
func tuneUDPSocket(conn *net.UDPConn) {
	if conn == nil {
		return
	}
	_ = conn.SetReadBuffer(4 * 1024 * 1024)
	_ = conn.SetWriteBuffer(4 * 1024 * 1024)

	rawConn, err := conn.SyscallConn()
	if err != nil {
		return
	}
	_ = rawConn.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		var zero uint32
		var bytesReturned uint32
		_ = windows.WSAIoctl(
			handle,
			sioUDPConnReset,
			(*byte)(unsafe.Pointer(&zero)),
			uint32(unsafe.Sizeof(zero)),
			nil,
			0,
			&bytesReturned,
			nil,
			0,
		)
		_ = windows.WSAIoctl(
			handle,
			sioUDPNetReset,
			(*byte)(unsafe.Pointer(&zero)),
			uint32(unsafe.Sizeof(zero)),
			nil,
			0,
			&bytesReturned,
			nil,
			0,
		)
	})
}

// isTransientUDPReadError reports whether a ReadFromUDP error is a recoverable datagram/ICMP error
// that must be ignored immediately without sleeping, restarting the tunnel, or triggering recovery.
func isTransientUDPReadError(err error) bool {
	if err == nil {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var sysErr windows.Errno
	if errors.As(err, &sysErr) {
		switch sysErr {
		case windows.WSAECONNRESET,
			windows.WSAENETRESET,
			windows.WSAEMSGSIZE,
			windows.WSAEHOSTUNREACH,
			windows.WSAENETUNREACH:
			return true
		}
	}
	var scErr syscall.Errno
	if errors.As(err, &scErr) {
		switch windows.Errno(scErr) {
		case windows.WSAECONNRESET,
			windows.WSAENETRESET,
			windows.WSAEMSGSIZE,
			windows.WSAEHOSTUNREACH,
			windows.WSAENETUNREACH:
			return true
		}
	}
	return false
}
