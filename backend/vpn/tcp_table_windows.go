package vpn

import (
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

func decodeNetworkPort(rawPort uint32) int {
	// Windows stores port in network byte order in the low 16 bits of the DWORD.
	return (int(rawPort&0xFF) << 8) | int((rawPort>>8)&0xFF)
}

func queryTCPListenerPIDsForFamily(family uint32, targetPort int, pids map[uint32]struct{}) error {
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
				pids[row.OwningPid] = struct{}{}
			}
			offset += rowSize
		}
	case afInet6:
		rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
		for i := 0; i < count && offset+rowSize <= len(buf); i++ {
			row := (*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[offset]))
			if decodeNetworkPort(row.LocalPort) == targetPort {
				pids[row.OwningPid] = struct{}{}
			}
			offset += rowSize
		}
	}
	return nil
}

// lookupTCPListenerPIDs returns all PIDs currently listening on the given local TCP port across IPv4 and IPv6.
func lookupTCPListenerPIDs(port int) ([]uint32, error) {
	if !isValidTCPUDPPort(port) {
		return nil, nil
	}
	pidSet := make(map[uint32]struct{})
	err4 := queryTCPListenerPIDsForFamily(afInet, port, pidSet)
	err6 := queryTCPListenerPIDsForFamily(afInet6, port, pidSet)
	if err4 != nil && err6 != nil {
		return nil, err4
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
