package vpn

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
)

const (
	AdapterName  = "NexusLAN Tunnel"
	TunnelType   = "Wintun"
	RingCapacity = 0x800000 // 8 MiB Ring Buffer for high performance
	DefaultMTU   = 1360     // Safe MTU accounting for 57B tunnel/UDP overhead + PPPoE/international links
)

// WintunDevice encapsulates the Wintun adapter and its active ring buffer session.
type WintunDevice struct {
	mu           sync.Mutex
	Adapter      *wintun.Adapter
	Session      wintun.Session
	configuredIP string
}

// CreateOrOpenWintunAdapter initializes the Wintun driver and starts an active session.
func CreateOrOpenWintunAdapter() (*WintunDevice, error) {
	// Auto-extract and verify embedded wintun.dll if needed so the application is standalone
	if err := EnsureWintunDLL(); err != nil {
		return nil, fmt.Errorf("error ensuring wintun.dll availability: %w", err)
	}

	// Deterministic GUID for NexusLAN: {e053f312-7013-4a6c-9407-742880b952bc}
	guid := windows.GUID{
		Data1: 0xe053f312,
		Data2: 0x7013,
		Data3: 0x4a6c,
		Data4: [8]byte{0x94, 0x07, 0x74, 0x28, 0x80, 0xb9, 0x52, 0xbc},
	}

	adapter, err := wintun.OpenAdapter(AdapterName)
	if err != nil {
		adapter, err = wintun.CreateAdapter(AdapterName, TunnelType, &guid)
		if err != nil {
			return nil, fmt.Errorf("failed to create Wintun adapter '%s': %w", AdapterName, err)
		}
	}

	session, err := adapter.StartSession(RingCapacity)
	if err != nil {
		adapter.Close()
		return nil, fmt.Errorf("failed to start Wintun session: %w", err)
	}

	return &WintunDevice{
		Adapter: adapter,
		Session: session,
	}, nil
}

// ConfigureIP configures IPv4 address, Subnet Mask, MTU, Private profile, and multicast/broadcast routes.
func (w *WintunDevice) ConfigureIP(ipAddress string, subnetMask string) error {
	var lastErr error
	for attempt := 1; attempt <= 6; attempt++ {
		time.Sleep(time.Duration(attempt*400) * time.Millisecond)

		cmdSetIP := exec.Command("netsh", "interface", "ip", "set", "address",
			"name="+AdapterName,
			"source=static",
			"addr="+ipAddress,
			"mask="+subnetMask,
		)
		cmdSetIP.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		out, err := cmdSetIP.CombinedOutput()
		if err == nil || strings.Contains(string(out), "already exists") || strings.Contains(string(out), "same") {
			lastErr = nil
			break
		}
		lastErr = fmt.Errorf("%s (%w)", strings.TrimSpace(string(out)), err)
	}

	if lastErr != nil {
		return fmt.Errorf("failed to set IP address (%s): %w", ipAddress, lastErr)
	}

	// Clean up any previous multicast/broadcast routes if IP changed
	w.mu.Lock()
	prevIP := w.configuredIP
	w.configuredIP = ipAddress
	w.mu.Unlock()
	if prevIP != "" && prevIP != ipAddress {
		deleteTunnelAuxRoutes(prevIP)
	}

	// Set MTU to 1420
	cmdMTU := exec.Command("netsh", "interface", "ipv4", "set", "subinterface",
		AdapterName,
		fmt.Sprintf("mtu=%d", DefaultMTU),
		"store=persistent",
	)
	cmdMTU.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdMTU.Run()

	// Prioritize Wintun adapter (metric 1) and configure Private Network profile
	w.SetNetworkCategoryPrivate()

	// Add multicast route (224.0.0.0/4) through Wintun so Minecraft Java (224.0.2.60) routes via tunnel
	cmdMcast := exec.Command("route", "add", "224.0.0.0", "mask", "240.0.0.0", ipAddress, "metric", "1")
	cmdMcast.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdMcast.Run()

	// Add broadcast routes (10.8.0.255 and 255.255.255.255) for Bedrock, L4D2, and general LAN games
	cmdBcast1 := exec.Command("route", "add", "10.8.0.255", "mask", "255.255.255.255", ipAddress, "metric", "1")
	cmdBcast1.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdBcast1.Run()

	cmdBcast2 := exec.Command("route", "add", "255.255.255.255", "mask", "255.255.255.255", ipAddress, "metric", "1")
	cmdBcast2.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdBcast2.Run()

	return nil
}

func deleteTunnelAuxRoutes(ipAddress string) {
	routes := [][]string{
		{"delete", "224.0.0.0", "mask", "240.0.0.0", ipAddress},
		{"delete", "10.8.0.255", "mask", "255.255.255.255", ipAddress},
		{"delete", "255.255.255.255", "mask", "255.255.255.255", ipAddress},
	}
	for _, args := range routes {
		cmd := exec.Command("route", args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = cmd.Run()
	}
}

// SetNetworkCategoryPrivate sets the connection profile of NexusLAN Tunnel to Private, sets metric 1 via netsh, and configures firewall rules.
func (w *WintunDevice) SetNetworkCategoryPrivate() {
	cmdMetric := exec.Command("netsh", "interface", "ipv4", "set", "interface", AdapterName, "metric=1")
	cmdMetric.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdMetric.Run()

	psCombined := fmt.Sprintf(
		"Get-NetConnectionProfile -InterfaceAlias '%s' -ErrorAction SilentlyContinue | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue; "+
			"Remove-NetFirewallRule -DisplayName 'NexusLAN_Allow_Inbound','NexusLAN_Allow_Outbound' -ErrorAction SilentlyContinue; "+
			"New-NetFirewallRule -Name 'NexusLAN_Allow_Inbound' -DisplayName 'NexusLAN_Allow_Inbound' -Direction Inbound -InterfaceAlias '%s' -Action Allow -Profile Any -ErrorAction SilentlyContinue | Out-Null; "+
			"New-NetFirewallRule -Name 'NexusLAN_Allow_Outbound' -DisplayName 'NexusLAN_Allow_Outbound' -Direction Outbound -InterfaceAlias '%s' -Action Allow -Profile Any -ErrorAction SilentlyContinue | Out-Null",
		AdapterName, AdapterName, AdapterName,
	)
	cmdPS := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", psCombined)
	cmdPS.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdPS.Run()
}

// SetDNSConfig configures Cloudflare (1.1.1.1) and Google (8.8.8.8) on Wintun to prevent DNS leaks.
func (w *WintunDevice) SetDNSConfig() error {
	cmdPrimary := exec.Command("netsh", "interface", "ip", "set", "dns",
		"name="+AdapterName,
		"static",
		"1.1.1.1",
	)
	cmdPrimary.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdPrimary.Run()

	cmdSecondary := exec.Command("netsh", "interface", "ip", "add", "dns",
		"name="+AdapterName,
		"8.8.8.8",
		"index=2",
	)
	cmdSecondary.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmdSecondary.Run()

	return nil
}

// Close gracefully terminates the Wintun session, removes aux routes & firewall rules, and closes the adapter handle.
func (w *WintunDevice) Close() error {
	w.mu.Lock()
	ip := w.configuredIP
	w.configuredIP = ""
	w.mu.Unlock()

	if ip != "" {
		deleteTunnelAuxRoutes(ip)
	}

	for _, ruleName := range []string{"NexusLAN_Allow_Inbound", "NexusLAN_Allow_Outbound"} {
		cmdDelFw := exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+ruleName)
		cmdDelFw.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
		_ = cmdDelFw.Run()
	}

	w.Session.End()
	if w.Adapter != nil {
		w.Adapter.Close()
		w.Adapter = nil
	}
	return nil
}
