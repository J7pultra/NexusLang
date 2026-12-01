package vpn

import (
	"net"
	"os"
	"syscall"
	"unsafe"
)

const (
	tcpTableOwnerPIDListener = 3
	afInet                   = 2
	afInet6                  = 23
	errInsufficientBuffer    = 122
)

var procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeId  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeId uint32
	RemotePort    uint32
	State         uint32
	OwningPid     uint32
}

// tcpListenerInfo captures the exact local bind address and owning PID of a Windows TCP listener.
type tcpListenerInfo struct {
	LocalIP    net.IP
	IsWildcard bool
	IsLoopback bool
	OwningPID  uint32
}

func decodeNetworkPort(rawPort uint32) int {
	// Windows stores port in network byte order in the low 16 bits of the DWORD.
	return (int(rawPort&0xFF) << 8) | int((rawPort>>8)&0xFF)
}

func queryTCPListenersForFamily(family uint32, targetPort int, out *[]tcpListenerInfo) error {
	var size uint32
	r1, _, _ := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		uintptr(tcpTableOwnerPIDListener),
		0,
	)
	if r1 != uintptr(errInsufficientBuffer) && r1 != 0 {
		return syscall.Errno(r1)
	}
	if size < 4 {
		return nil
	}

	buf := make([]byte, size)
	r1, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(family),
		uintptr(tcpTableOwnerPIDListener),
		0,
	)
	if r1 != 0 {
		return syscall.Errno(r1)
	}

	count := int(*(*uint32)(unsafe.Pointer(&buf[0])))
	offset := 4

	switch family {
	case afInet:
		rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
		for i := 0; i < count && offset+rowSize <= len(buf); i++ {
			row := (*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[offset]))
			if decodeNetworkPort(row.LocalPort) == targetPort {
				ip := net.IPv4(
					byte(row.LocalAddr&0xFF),
					byte((row.LocalAddr>>8)&0xFF),
					byte((row.LocalAddr>>16)&0xFF),
					byte((row.LocalAddr>>24)&0xFF),
				)
				*out = append(*out, tcpListenerInfo{
					LocalIP:    ip,
					IsWildcard: ip.IsUnspecified(),
					IsLoopback: ip.IsLoopback(),
					OwningPID:  row.OwningPid,
				})
			}
			offset += rowSize
		}
	case afInet6:
		rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
		for i := 0; i < count && offset+rowSize <= len(buf); i++ {
			row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[offset]))
			if decodeNetworkPort(row.LocalPort) == targetPort {
				ip := make(net.IP, net.IPv6len)
				copy(ip, row.LocalAddr[:])
				*out = append(*out, tcpListenerInfo{
					LocalIP:    ip,
					IsWildcard: ip.IsUnspecified(),
					IsLoopback: ip.IsLoopback(),
					OwningPID:  row.OwningPid,
				})
			}
			offset += rowSize
		}
	}
	return nil
}

// lookupTCPListeners returns all IPv4 and IPv6 TCP listeners (LocalIP + OwningPID) bound to port.
func lookupTCPListeners(port int) ([]tcpListenerInfo, error) {
	if !isValidTCPUDPPort(port) {
		return nil, nil
	}
	var out []tcpListenerInfo
	err4 := queryTCPListenersForFamily(afInet, port, &out)
	err6 := queryTCPListenersForFamily(afInet6, port, &out)
	if err4 != nil && err6 != nil {
		return nil, err4
	}
	return out, nil
}

// lookupTCPListenerPIDs returns all unique PIDs currently listening on the given local TCP port across IPv4 and IPv6.
func lookupTCPListenerPIDs(port int) ([]uint32, error) {
	listeners, err := lookupTCPListeners(port)
	if err != nil {
		return nil, err
	}
	pidSet := make(map[uint32]struct{}, len(listeners))
	for _, l := range listeners {
		pidSet[l.OwningPID] = struct{}{}
	}
	result := make([]uint32, 0, len(pidSet))
	for pid := range pidSet {
		result = append(result, pid)
	}
	return result, nil
}

// defaultVerifyLocalTCPListener verifies using GetExtendedTcpTable (TCP_TABLE_OWNER_PID_LISTENER)
// that a real non-NexusLAN local process is actually listening on the announced TCP port.
func defaultVerifyLocalTCPListener(port int) bool {
	pids, err := lookupTCPListenerPIDs(port)
	if err != nil || len(pids) == 0 {
		return false
	}
	selfPID := uint32(os.Getpid())
	for _, pid := range pids {
		if pid != 0 && pid != selfPID {
			return true
		}
	}
	return false
}

// inspectHostTCPPortBinding inspects external (non-NexusLAN) TCP listeners on port using native GetExtendedTcpTable.
// It returns hasWildcardOrVPN=true if the game already listens on 0.0.0.0, [::], or hostVPNIP (meaning NO forwarder
// may be created on hostVPNIP:port), or loopbackTarget="127.0.0.1"/"::1" if bound exclusively to loopback.
func inspectHostTCPPortBinding(port int, hostVPNIP string) (hasWildcardOrVPN bool, loopbackTarget string, hasExternal bool) {
	listeners, err := lookupTCPListeners(port)
	if err != nil {
		return false, "", false
	}
	selfPID := uint32(os.Getpid())
	vpnIP := net.ParseIP(hostVPNIP)
	for _, l := range listeners {
		if l.OwningPID == 0 || l.OwningPID == selfPID {
			continue
		}
		hasExternal = true
		if l.IsWildcard || (vpnIP != nil && l.LocalIP != nil && l.LocalIP.Equal(vpnIP)) {
			hasWildcardOrVPN = true
			continue
		}
		if l.IsLoopback {
			if l.LocalIP.To4() != nil {
				loopbackTarget = "127.0.0.1"
			} else if loopbackTarget == "" {
				loopbackTarget = "::1"
			}
		}
	}
	return hasWildcardOrVPN, loopbackTarget, hasExternal
}
