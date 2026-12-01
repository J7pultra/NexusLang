package vpn

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// HardwareInfo represents safe, silent system hardware specs without triggering antivirus.
type HardwareInfo struct {
	CPU        string `json:"cpu"`
	CPUCores   string `json:"cpuCores"`
	RAM        string `json:"ram"`
	GPU        string `json:"gpu"`
	OS         string `json:"os"`
	DeviceType string `json:"deviceType"`
	PublicIP   string `json:"publicIp"`
	Country    string `json:"country"`
	City       string `json:"city"`
}

type memoryStatusEx struct {
	cbSize                  uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

type systemPowerStatus struct {
	acLineStatus        byte
	batteryFlag         byte
	batteryLifePercent  byte
	systemStatusFlag    byte
	batteryLifeTime     uint32
	batteryFullLifeTime uint32
}

type systemLogicalProcessorInfo struct {
	ProcessorMask uintptr
	Relationship  uint32
	Data          [2]uint64
}

var (
	cachedGeoIP   HardwareInfo
	cachedGeoOnce sync.Once
)

func countryCodeToFlag(code string) string {
	code = strings.ToUpper(strings.TrimSpace(code))
	if len(code) != 2 {
		return ""
	}
	r1 := rune(0x1F1E6) + rune(code[0]-'A')
	r2 := rune(0x1F1E6) + rune(code[1]-'A')
	return string([]rune{r1, r2})
}

// ResolveIPLocation queries the public GeoIP location for any IP address over HTTPS.
func ResolveIPLocation(ip string) (country string, city string) {
	cleanIP := strings.TrimSpace(ip)
	if cleanIP != "" {
		parsed := net.ParseIP(cleanIP)
		if parsed == nil || parsed.IsLoopback() || parsed.IsPrivate() {
			cleanIP = ""
		}
	}

	client := &http.Client{Timeout: 3 * time.Second}

	// Primary HTTPS provider: ipwho.is
	primaryURL := "https://ipwho.is/"
	if cleanIP != "" {
		primaryURL = "https://ipwho.is/" + url.PathEscape(cleanIP)
	}
	if resp, err := client.Get(primaryURL); err == nil {
		defer resp.Body.Close()
		var res struct {
			Success     bool   `json:"success"`
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			City        string `json:"city"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&res) == nil && res.Success && res.Country != "" {
			flag := countryCodeToFlag(res.CountryCode)
			if flag != "" {
				return fmt.Sprintf("%s %s", flag, res.Country), res.City
			}
			return res.Country, res.City
		}
	}

	// Secondary HTTPS fallback: ipapi.co
	fallbackURL := "https://ipapi.co/json/"
	if cleanIP != "" {
		fallbackURL = fmt.Sprintf("https://ipapi.co/%s/json/", url.PathEscape(cleanIP))
	}
	req, err := http.NewRequest(http.MethodGet, fallbackURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", "NexusLAN/1.0")
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			var res struct {
				Error       bool   `json:"error"`
				CountryName string `json:"country_name"`
				CountryCode string `json:"country_code"`
				City        string `json:"city"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&res) == nil && !res.Error && res.CountryName != "" {
				flag := countryCodeToFlag(res.CountryCode)
				if flag != "" {
					return fmt.Sprintf("%s %s", flag, res.CountryName), res.City
				}
				return res.CountryName, res.City
			}
		}
	}

	return "Desconocido", ""
}

func fetchLocalGeoIP() (publicIP string, country string, city string) {
	client := &http.Client{Timeout: 3 * time.Second}

	// Primary HTTPS GeoIP: ipwho.is
	if resp, err := client.Get("https://ipwho.is/"); err == nil {
		defer resp.Body.Close()
		var res struct {
			Success     bool   `json:"success"`
			IP          string `json:"ip"`
			Country     string `json:"country"`
			CountryCode string `json:"country_code"`
			City        string `json:"city"`
		}
		if json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&res) == nil && res.Success && net.ParseIP(res.IP) != nil {
			flag := countryCodeToFlag(res.CountryCode)
			countryStr := res.Country
			if flag != "" {
				countryStr = fmt.Sprintf("%s %s", flag, res.Country)
			}
			return res.IP, countryStr, res.City
		}
	}

	// Secondary HTTPS GeoIP: ipapi.co
	if req, err := http.NewRequest(http.MethodGet, "https://ipapi.co/json/", nil); err == nil {
		req.Header.Set("User-Agent", "NexusLAN/1.0")
		if resp, err := client.Do(req); err == nil {
			defer resp.Body.Close()
			var res struct {
				Error       bool   `json:"error"`
				IP          string `json:"ip"`
				CountryName string `json:"country_name"`
				CountryCode string `json:"country_code"`
				City        string `json:"city"`
			}
			if json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&res) == nil && !res.Error && net.ParseIP(res.IP) != nil {
				flag := countryCodeToFlag(res.CountryCode)
				countryStr := res.CountryName
				if flag != "" {
					countryStr = fmt.Sprintf("%s %s", flag, res.CountryName)
				}
				return res.IP, countryStr, res.City
			}
		}
	}

	// Final HTTPS IP-only fallback: ipify
	if fbResp, fbErr := client.Get("https://api.ipify.org?format=json"); fbErr == nil {
		defer fbResp.Body.Close()
		var r struct {
			IP string `json:"ip"`
		}
		if json.NewDecoder(io.LimitReader(fbResp.Body, 1024)).Decode(&r) == nil && net.ParseIP(r.IP) != nil {
			return r.IP, "Detectada", ""
		}
	}
	return "No detectada", "Desconocido", ""
}

func getCPUCoresInfo() string {
	logical := runtime.NumCPU()
	k32 := syscall.NewLazyDLL("kernel32.dll")
	procGetInfo := k32.NewProc("GetLogicalProcessorInformation")

	var length uint32
	procGetInfo.Call(0, uintptr(unsafe.Pointer(&length)))
	if length == 0 {
		return fmt.Sprintf("%d Núcleos", logical)
	}

	elemSize := uint32(unsafe.Sizeof(systemLogicalProcessorInfo{}))
	count := length / elemSize
	buf := make([]systemLogicalProcessorInfo, count)

	r1, _, _ := procGetInfo.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&length)))
	if r1 == 0 {
		return fmt.Sprintf("%d Núcleos", logical)
	}

	physical := 0
	for _, info := range buf {
		if info.Relationship == 0 { // RelationProcessorCore
			physical++
		}
	}

	if physical == 0 {
		return fmt.Sprintf("%d Núcleos", logical)
	}

	if physical == logical {
		return fmt.Sprintf("%d Núcleos", physical)
	}

	return fmt.Sprintf("%d Núcleos (%d Hilos)", physical, logical)
}

// GetLocalHardwareInfo performs clean, direct Win32 registry and kernel32 queries.
// Completely silent, standard Windows OS calls, zero external processes or scripts.
func GetLocalHardwareInfo() HardwareInfo {
	info := HardwareInfo{
		CPU:        "Procesador Genérico",
		CPUCores:   getCPUCoresInfo(),
		RAM:        "8.0 GB",
		GPU:        "Adaptador Gráfico",
		OS:         "Windows",
		DeviceType: "PC de Escritorio",
		PublicIP:   "Detectando...",
		Country:    "Consultando...",
		City:       "",
	}

	// 1. CPU Name from Registry
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `HARDWARE\DESCRIPTION\System\CentralProcessor\0`, registry.QUERY_VALUE); err == nil {
		if proc, _, err := k.GetStringValue("ProcessorNameString"); err == nil && strings.TrimSpace(proc) != "" {
			info.CPU = strings.TrimSpace(proc)
		}
		k.Close()
	}

	// 2. RAM capacity via kernel32 GlobalMemoryStatusEx
	k32 := windows.NewLazySystemDLL("kernel32.dll")
	procGlobalMemoryStatusEx := k32.NewProc("GlobalMemoryStatusEx")
	var mem memoryStatusEx
	mem.cbSize = uint32(unsafe.Sizeof(mem))
	if r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&mem))); r1 != 0 {
		totalGB := float64(mem.ullTotalPhys) / (1024 * 1024 * 1024)
		availGB := float64(mem.ullAvailPhys) / (1024 * 1024 * 1024)
		info.RAM = fmt.Sprintf("%.1f GB (%.1f GB libres)", math.Round(totalGB*10)/10, math.Round(availGB*10)/10)
	}

	// 3. GPU from Video Display Class in Registry
	if baseKey, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}`, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE); err == nil {
		for i := 0; i < 12; i++ {
			subName := fmt.Sprintf("%04d", i)
			if subKey, err := registry.OpenKey(baseKey, subName, registry.QUERY_VALUE); err == nil {
				if desc, _, err := subKey.GetStringValue("DriverDesc"); err == nil && strings.TrimSpace(desc) != "" {
					d := strings.TrimSpace(desc)
					dLower := strings.ToLower(d)
					if !strings.Contains(dLower, "sharing") && !strings.Contains(dLower, "remote") && !strings.Contains(dLower, "virtual") {
						info.GPU = d
						subKey.Close()
						break
					}
				}
				subKey.Close()
			}
		}
		baseKey.Close()
	}

	// 4. Windows Version from Registry
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE); err == nil {
		prod, _, _ := k.GetStringValue("ProductName")
		disp, _, _ := k.GetStringValue("DisplayVersion")
		if prod != "" {
			if strings.Contains(prod, "Windows 10") {
				if buildStr, _, err := k.GetStringValue("CurrentBuildNumber"); err == nil {
					var b int
					fmt.Sscanf(buildStr, "%d", &b)
					if b >= 22000 {
						prod = strings.Replace(prod, "Windows 10", "Windows 11", 1)
					}
				}
			}
			if disp != "" {
				info.OS = fmt.Sprintf("%s (%s)", prod, disp)
			} else {
				info.OS = prod
			}
		}
		k.Close()
	}

	// 5. Laptop vs Desktop check via GetSystemPowerStatus
	procGetSystemPowerStatus := k32.NewProc("GetSystemPowerStatus")
	var sps systemPowerStatus
	if r1, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&sps))); r1 != 0 {
		if sps.batteryFlag != 128 && sps.batteryFlag != 255 {
			info.DeviceType = "Laptop Portátil"
		} else {
			info.DeviceType = "PC de Escritorio"
		}
	}

	// 6. Public IP & Country via fast GeoIP
	cachedGeoOnce.Do(func() {
		pub, ctry, city := fetchLocalGeoIP()
		cachedGeoIP.PublicIP = pub
		cachedGeoIP.Country = ctry
		cachedGeoIP.City = city
	})
	info.PublicIP = cachedGeoIP.PublicIP
	info.Country = cachedGeoIP.Country
	info.City = cachedGeoIP.City

	return info
}
