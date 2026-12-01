package vpn

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const ipv6LeakRuleName = "NexusLAN_Block_IPv6_Leak"

var (
	iphlpapi              = syscall.NewLazyDLL("iphlpapi.dll")
	procGetIpForwardTable = iphlpapi.NewProc("GetIpForwardTable")
)

type mibIPForwardRow struct {
	ForwardDest      uint32
	ForwardMask      uint32
	ForwardPolicy    uint32
	ForwardNextHop   uint32
	ForwardIfIndex   uint32
	ForwardType      uint32
	ForwardProto     uint32
	ForwardAge       uint32
	ForwardNextHopAS uint32
	ForwardMetric1   uint32
	ForwardMetric2   uint32
	ForwardMetric3   uint32
	ForwardMetric4   uint32
	ForwardMetric5   uint32
}

// WindowsRoutingManager handles Windows routing tables, NAT, scoped IP forwarding, IPv6 leak protection, and firewall rules.
type WindowsRoutingManager struct {
	mu sync.Mutex

	physicalGateway      string
	physicalInterfaceIdx int
	remoteEndpointIP     string
	routesConfigured     bool
	ipv6LeakBlocked      bool
	natConfigured        bool
	firewallPort         int
}

// NewWindowsRoutingManager initializes the routing manager.
func NewWindowsRoutingManager() *WindowsRoutingManager {
	return &WindowsRoutingManager{}
}

// PhysicalRouteDetails holds detailed information about the active physical route.
type PhysicalRouteDetails struct {
	Gateway        string
	Interface      string
	InterfaceIndex int
	InterfaceAlias string
	Metric         int
}

type physicalAdapterCandidate struct {
	Alias  string
	IP     string
	Metric uint32
}

func isVirtualAdapterAlias(alias string) bool {
	lower := strings.ToLower(alias)
	for _, token := range []string{"nexuslan", "wintun", "vethernet", "wsl", "docker", "virtualbox", "vmware", "wireguard", "loopback"} {
		if strings.Contains(lower, token) {
			return true
		}
	}
	return false
}

func collectPhysicalAdaptersNative() map[uint32]physicalAdapterCandidate {
	result := make(map[uint32]physicalAdapterCandidate)

	var bufLen uint32 = 16 * 1024
	var buf []byte
	for i := 0; i < 3; i++ {
		buf = make([]byte, bufLen)
		err := windows.GetAdaptersAddresses(windows.AF_INET, windows.GAA_FLAG_INCLUDE_PREFIX, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &bufLen)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return result
		}
	}

	aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
	for aa != nil {
		if aa.OperStatus == windows.IfOperStatusUp && aa.IfType != windows.IF_TYPE_SOFTWARE_LOOPBACK {
			alias := ""
			if aa.FriendlyName != nil {
				alias = windows.UTF16PtrToString(aa.FriendlyName)
			}
			if !isVirtualAdapterAlias(alias) {
				ipStr := ""
				ua := aa.FirstUnicastAddress
				for ua != nil {
					if sa := ua.Address.Sockaddr; sa != nil && sa.Addr.Family == windows.AF_INET {
						raw := (*windows.RawSockaddrInet4)(unsafe.Pointer(sa))
						ip := net.IPv4(raw.Addr[0], raw.Addr[1], raw.Addr[2], raw.Addr[3]).String()
						if !strings.HasPrefix(ip, "169.254.") && !strings.HasPrefix(ip, "10.8.0.") {
							ipStr = ip
							break
						}
					}
					ua = ua.Next
				}
				result[aa.IfIndex] = physicalAdapterCandidate{
					Alias:  alias,
					IP:     ipStr,
					Metric: aa.Ipv4Metric,
				}
			}
		}
		aa = aa.Next
	}
	return result
}

func dwordToIPv4String(v uint32) string {
	b := (*[4]byte)(unsafe.Pointer(&v))
	return net.IPv4(b[0], b[1], b[2], b[3]).String()
}

func (r *WindowsRoutingManager) getPhysicalRouteDetailsNative() (PhysicalRouteDetails, bool) {
	if procGetIpForwardTable.Find() != nil {
		return PhysicalRouteDetails{}, false
	}

	adapters := collectPhysicalAdaptersNative()
	if len(adapters) == 0 {
		return PhysicalRouteDetails{}, false
	}

	var size uint32
	ret, _, _ := procGetIpForwardTable.Call(0, uintptr(unsafe.Pointer(&size)), 0)
	if ret != uintptr(windows.ERROR_INSUFFICIENT_BUFFER) && size == 0 {
		return PhysicalRouteDetails{}, false
	}

	buf := make([]byte, size)
	ret, _, _ = procGetIpForwardTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0)
	if ret != 0 || len(buf) < 4 {
		return PhysicalRouteDetails{}, false
	}

	numEntries := *(*uint32)(unsafe.Pointer(&buf[0]))
	rowSize := uint32(unsafe.Sizeof(mibIPForwardRow{}))
	if uint64(len(buf)) < 4+uint64(numEntries)*uint64(rowSize) {
		return PhysicalRouteDetails{}, false
	}

	var best *PhysicalRouteDetails
	for i := uint32(0); i < numEntries; i++ {
		row := (*mibIPForwardRow)(unsafe.Pointer(&buf[4+i*rowSize]))
		if row.ForwardDest != 0 || row.ForwardMask != 0 {
			continue
		}
		gw := dwordToIPv4String(row.ForwardNextHop)
		if gw == "0.0.0.0" || gw == "10.8.0.1" || gw == "10.8.0.2" || strings.HasPrefix(gw, "127.") {
			continue
		}
		ad, ok := adapters[row.ForwardIfIndex]
		if !ok {
			continue
		}
		metric := int(row.ForwardMetric1) + int(ad.Metric)
		if best == nil || metric < best.Metric {
			ifaceIP := ad.IP
			if ifaceIP == "" {
				ifaceIP = "0.0.0.0"
			}
			best = &PhysicalRouteDetails{
				Gateway:        gw,
				Interface:      ifaceIP,
				InterfaceIndex: int(row.ForwardIfIndex),
				InterfaceAlias: ad.Alias,
				Metric:         metric,
			}
		}
	}

	if best == nil {
		return PhysicalRouteDetails{}, false
	}
	return *best, true
}

// GetPhysicalRouteDetails queries Windows routing table ordered by lowest effective metric using native iphlpapi.dll,
// excluding virtual adapters (NexusLAN, Wintun, Hyper-V, WSL, Docker, VirtualBox, VMware).
func (r *WindowsRoutingManager) GetPhysicalRouteDetails() (PhysicalRouteDetails, error) {
	if details, ok := r.getPhysicalRouteDetailsNative(); ok && net.ParseIP(details.Gateway) != nil {
		r.mu.Lock()
		r.physicalGateway = details.Gateway
		r.physicalInterfaceIdx = details.InterfaceIndex
		r.mu.Unlock()
		return details, nil
	}

	// Fallback: parse 'route print 0.0.0.0' and pick the candidate with the LOWEST metric
	cmd := exec.Command("route", "print", "0.0.0.0")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	var out bytes.Buffer
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return PhysicalRouteDetails{}, fmt.Errorf("failed to execute route print: %w", err)
	}

	lines := strings.Split(out.String(), "\n")
	re := regexp.MustCompile(`^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+([0-9]+)`)
	var best *PhysicalRouteDetails
	for _, line := range lines {
		matches := re.FindStringSubmatch(line)
		if len(matches) >= 4 {
			gw := strings.TrimSpace(matches[1])
			iface := strings.TrimSpace(matches[2])
			var metric int
			_, _ = fmt.Sscanf(matches[3], "%d", &metric)

			if gw != "10.8.0.1" && gw != "10.8.0.2" && !strings.HasPrefix(gw, "127.") && net.ParseIP(gw) != nil {
				if best == nil || metric < best.Metric {
					best = &PhysicalRouteDetails{
						Gateway:   gw,
						Interface: iface,
						Metric:    metric,
					}
				}
			}
		}
	}

	if best != nil {
		r.mu.Lock()
		r.physicalGateway = best.Gateway
		r.mu.Unlock()
		return *best, nil
	}

	return PhysicalRouteDetails{}, fmt.Errorf("could not automatically detect physical default gateway")
}

// DetectPhysicalGateway finds the default physical gateway with lowest metric currently used for internet access.
func (r *WindowsRoutingManager) DetectPhysicalGateway() (string, error) {
	details, err := r.GetPhysicalRouteDetails()
	if err != nil {
		return "", err
	}
	return details.Gateway, nil
}

// SetupClientRouting configures Windows routing for client mode with atomic rollback on partial failure.
// If fullExitNode is true, it overrides the default IPv4 route using 0.0.0.0/1 + 128.0.0.0/1 and blocks IPv6 leaks.
func (r *WindowsRoutingManager) SetupClientRouting(remoteServerIP string, fullExitNode bool) error {
	if net.ParseIP(strings.TrimSpace(remoteServerIP)) == nil {
		return fmt.Errorf("invalid remote server IP: %q", remoteServerIP)
	}

	gw, err := r.DetectPhysicalGateway()
	if err != nil {
		return fmt.Errorf("cannot configure routing: %w", err)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.remoteEndpointIP = remoteServerIP

	// Clean any stale IPv6 leak rule first
	removeIPv6LeakBlockRule()

	// 1. Add static host route to friend's IP through physical router
	cmdHostRoute := exec.Command("route", "add", remoteServerIP, "mask", "255.255.255.255", gw, "metric", "1")
	cmdHostRoute.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdHostRoute.Run()

	if fullExitNode {
		// 2. Hijack all IPv4 internet traffic using split /1 routes:
		cmdRoute1 := exec.Command("route", "add", "0.0.0.0", "mask", "128.0.0.0", "10.8.0.1", "metric", "1")
		cmdRoute1.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		if out, err := cmdRoute1.CombinedOutput(); err != nil {
			deleteClientRoutesLocked(remoteServerIP)
			return fmt.Errorf("failed to add 0.0.0.0/1 route: %s (%w)", string(out), err)
		}

		cmdRoute2 := exec.Command("route", "add", "128.0.0.0", "mask", "128.0.0.0", "10.8.0.1", "metric", "1")
		cmdRoute2.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		if out, err := cmdRoute2.CombinedOutput(); err != nil {
			// Atomic rollback of partial 0.0.0.0/1 route!
			deleteClientRoutesLocked(remoteServerIP)
			return fmt.Errorf("failed to add 128.0.0.0/1 route: %s (%w)", string(out), err)
		}

		// 3. Block global unicast IPv6 traffic (2000::/3) outside the tunnel to prevent IPv6 leaks
		if err := addIPv6LeakBlockRule(); err == nil {
			r.ipv6LeakBlocked = true
		}
	}

	r.routesConfigured = true
	return nil
}

func addIPv6LeakBlockRule() error {
	cmd := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
		"name="+ipv6LeakRuleName,
		"dir=out",
		"action=block",
		"protocol=any",
		"remoteip=2000::/3",
	)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return cmd.Run()
}

func removeIPv6LeakBlockRule() {
	cmd := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ipv6LeakRuleName)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Run()
}

func deleteClientRoutesLocked(remoteEndpointIP string) {
	cmdDel1 := exec.Command("route", "delete", "0.0.0.0", "mask", "128.0.0.0", "10.8.0.1")
	cmdDel1.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdDel1.Run()

	cmdDel2 := exec.Command("route", "delete", "128.0.0.0", "mask", "128.0.0.0", "10.8.0.1")
	cmdDel2.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdDel2.Run()

	if remoteEndpointIP != "" {
		cmdDelHost := exec.Command("route", "delete", remoteEndpointIP, "mask", "255.255.255.255")
		cmdDelHost.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = cmdDelHost.Run()
	}
}

// RestoreOriginalRoutes removes injected routes and restores IPv6 connectivity.
func (r *WindowsRoutingManager) RestoreOriginalRoutes() {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Always attempt to remove IPv6 leak rule so leftover rules from prior crashes are also cleaned
	removeIPv6LeakBlockRule()
	r.ipv6LeakBlocked = false

	if !r.routesConfigured {
		return
	}

	deleteClientRoutesLocked(r.remoteEndpointIP)
	r.routesConfigured = false
}

// SetupHostNAT enables scoped IPv4 forwarding (only on NexusLAN Tunnel & primary physical interface),
// creates Windows NAT for 10.8.0.0/24, isolates Host private LAN, and opens Windows Firewall.
// Returns an actionable warning string if NetNat is unavailable on this Windows edition.
func (r *WindowsRoutingManager) SetupHostNAT(listenPort int) (string, error) {
	physDetails, _ := r.GetPhysicalRouteDetails()

	r.mu.Lock()
	defer r.mu.Unlock()

	r.firewallPort = listenPort

	// 1. Enable IPv4 forwarding ONLY on NexusLAN Tunnel and primary physical WAN interface via netsh (no PowerShell)
	netshTunnelFwd := exec.Command("netsh", "interface", "ipv4", "set", "interface", AdapterName, "forwarding=enabled")
	netshTunnelFwd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = netshTunnelFwd.Run()

	if physDetails.InterfaceIndex > 0 {
		netshPhysFwd := exec.Command("netsh", "interface", "ipv4", "set", "interface", strconv.Itoa(physDetails.InterfaceIndex), "forwarding=enabled")
		netshPhysFwd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = netshPhysFwd.Run()
	}

	// 2. Clean any stale firewall rules first via netsh, then open incoming UDP port
	removeHostFirewallRules()

	fwRule := exec.Command("netsh", "advfirewall", "firewall", "add", "rule",
		"name=NexusLAN_Inbound_UDP",
		"dir=in",
		"action=allow",
		"protocol=UDP",
		fmt.Sprintf("localport=%d", listenPort),
	)
	fwRule.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = fwRule.Run()

	// 3. Single PowerShell invocation: recreate Windows NetNat for 10.8.0.0/24 and isolate Host private RFC1918 LAN
	var natWarning string
	psCombined := fmt.Sprintf(
		"$natErr = $null; "+
			"Get-NetNat -Name 'NexusNAT' -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false -ErrorAction SilentlyContinue; "+
			"try { New-NetNat -Name 'NexusNAT' -InternalIPInterfaceAddressPrefix '10.8.0.0/24' -ErrorAction Stop | Out-Null } catch { $natErr = $_.Exception.Message }; "+
			"New-NetFirewallRule -Name 'NexusLAN_Isolate_Host_LAN' -DisplayName 'NexusLAN_Isolate_Host_LAN' -Direction Inbound -Action Block -InterfaceAlias '%s' -RemoteAddress '10.8.0.0/24' -LocalAddress @('192.168.0.0/16','172.16.0.0/12') -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; "+
			"if ($natErr) { Write-Error $natErr; exit 1 }",
		AdapterName,
	)
	psCmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psCombined)
	psCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	if out, err := psCmd.CombinedOutput(); err != nil {
		outStr := strings.TrimSpace(string(out))
		natWarning = fmt.Sprintf("Windows NetNat (New-NetNat) no pudo inicializarse (%v: %s). El modo LAN funcionará normalmente, pero los clientes en modo Exit Node podrían no tener salida a Internet si esta edición de Windows no soporta WinNAT/Hyper-V.", err, outStr)
	}

	r.natConfigured = true
	return natWarning, nil
}

func removeHostFirewallRules() {
	for _, ruleName := range []string{"NexusLAN_Inbound_UDP", "NexusLAN_Isolate_Host_LAN"} {
		cmdFW := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName)
		cmdFW.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = cmdFW.Run()
	}
}

// CleanupHostNAT tears down NAT rules, scoped forwarding, LAN isolation rule, and firewall port.
func (r *WindowsRoutingManager) CleanupHostNAT() {
	r.mu.Lock()
	defer r.mu.Unlock()

	// Always clean firewall rules even if natConfigured was false after partial init
	removeHostFirewallRules()

	if !r.natConfigured {
		return
	}

	if r.physicalInterfaceIdx > 0 {
		netshPhysFwdOff := exec.Command("netsh", "interface", "ipv4", "set", "interface", strconv.Itoa(r.physicalInterfaceIdx), "forwarding=disabled")
		netshPhysFwdOff.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = netshPhysFwdOff.Run()
	}

	psCleanNAT := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
		"Get-NetNat -Name 'NexusNAT' -ErrorAction SilentlyContinue | Remove-NetNat -Confirm:$false")
	psCleanNAT.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = psCleanNAT.Run()

	r.natConfigured = false
}

// EnsureCleanFirewallState silently removes all pre-existing NexusLAN* firewall rules
// (including legacy duplicates and stale temporary rules from abrupt shutdowns) in a single
// hidden PowerShell call, and recreates one clean copy of the permanent base rules.
func EnsureCleanFirewallState(serviceExePath, guiExePath string) error {
	var sb strings.Builder
	sb.WriteString("Get-NetFirewallRule -DisplayName 'NexusLAN*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue; ")
	sb.WriteString("New-NetFirewallRule -Name 'NexusLAN_Tunnel_UDP' -DisplayName 'NexusLAN_Tunnel_UDP' -Direction Inbound -Action Allow -Protocol UDP -LocalPort 51820 -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; ")
	sb.WriteString("New-NetFirewallRule -Name 'NexusLAN_Minecraft_LAN' -DisplayName 'NexusLAN_Minecraft_LAN' -Direction Inbound -Action Allow -Protocol UDP -LocalPort @('4445','19132') -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null; ")
	sb.WriteString("New-NetFirewallRule -Name 'NexusLAN_Minecraft_Server' -DisplayName 'NexusLAN_Minecraft_Server' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 25565 -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null")

	if serviceExePath != "" {
		if _, err := os.Stat(serviceExePath); err == nil {
			escaped := strings.ReplaceAll(serviceExePath, "'", "''")
			sb.WriteString(fmt.Sprintf("; New-NetFirewallRule -Name 'NexusLAN_Service_Exe' -DisplayName 'NexusLAN_Service_Exe' -Direction Inbound -Action Allow -Program '%s' -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null", escaped))
		}
	}
	if guiExePath != "" {
		if _, err := os.Stat(guiExePath); err == nil {
			escaped := strings.ReplaceAll(guiExePath, "'", "''")
			sb.WriteString(fmt.Sprintf("; New-NetFirewallRule -Name 'NexusLAN_App_Exe' -DisplayName 'NexusLAN_App_Exe' -Direction Inbound -Action Allow -Program '%s' -Profile Any -Enabled True -ErrorAction SilentlyContinue | Out-Null", escaped))
		}
	}

	cmd := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", sb.String())
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("EnsureCleanFirewallState failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
