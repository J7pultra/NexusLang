package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// SavedSession stores active connection parameters for persistent auto-reconnection (Tailscale style).
type SavedSession struct {
	Role              string `json:"role"` // "HOST" or "CLIENT"
	RoomName          string `json:"room_name"`
	InviteCode        string `json:"invite_code"`
	Password          string `json:"password"`
	Nickname          string `json:"nickname"`
	FullExitNode      bool   `json:"full_exit_node"`
	Port         int    `json:"port"`
	Active       bool   `json:"active"`
}

type dpapiSessionEnvelope struct {
	DPAPI bool   `json:"dpapi"`
	Blob  string `json:"blob"`
}

var sessionFileMu sync.Mutex

func getSessionFilePath() string {
	appData := os.Getenv("APPDATA")
	if appData == "" {
		appData = "."
	}
	dir := filepath.Join(appData, "NexusLAN")
	_ = os.MkdirAll(dir, 0700)
	return filepath.Join(dir, "session.json")
}

func dpapiProtect(plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("empty plaintext")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(plaintext)),
		Data: &plaintext[0],
	}
	var outBlob windows.DataBlob
	desc, _ := windows.UTF16PtrFromString("NexusLAN Session")
	if err := windows.CryptProtectData(&inBlob, desc, nil, 0, nil, 0, &outBlob); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))

	protected := make([]byte, outBlob.Size)
	copy(protected, unsafe.Slice(outBlob.Data, outBlob.Size))
	return protected, nil
}

func dpapiUnprotect(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, errors.New("empty ciphertext")
	}
	inBlob := windows.DataBlob{
		Size: uint32(len(ciphertext)),
		Data: &ciphertext[0],
	}
	var outBlob windows.DataBlob
	if err := windows.CryptUnprotectData(&inBlob, nil, nil, 0, nil, 0, &outBlob); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(outBlob.Data)))

	plaintext := make([]byte, outBlob.Size)
	copy(plaintext, unsafe.Slice(outBlob.Data, outBlob.Size))
	return plaintext, nil
}

// SaveSession encrypts the current active room state with Windows DPAPI and writes it to disk.
func SaveSession(s SavedSession) error {
	sessionFileMu.Lock()
	defer sessionFileMu.Unlock()

	return saveSessionLocked(s)
}

func saveSessionLocked(s SavedSession) error {
	plain, err := json.Marshal(s)
	if err != nil {
		return err
	}

	protected, err := dpapiProtect(plain)
	if err != nil {
		return err
	}

	env := dpapiSessionEnvelope{
		DPAPI: true,
		Blob:  base64.StdEncoding.EncodeToString(protected),
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(getSessionFilePath(), data, 0600)
}

// LoadSession reads and decrypts the saved active session, migrating legacy plaintext sessions safely.
// Legacy or corrupted sessions with passwords shorter than 8 characters are silently discarded.
func LoadSession() (*SavedSession, error) {
	sessionFileMu.Lock()
	defer sessionFileMu.Unlock()

	path := getSessionFilePath()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}

	var env dpapiSessionEnvelope
	if json.Unmarshal(data, &env) == nil && env.DPAPI && env.Blob != "" {
		rawBlob, decErr := base64.StdEncoding.DecodeString(env.Blob)
		if decErr != nil {
			_ = os.Remove(path)
			return nil, nil
		}
		plain, unpErr := dpapiUnprotect(rawBlob)
		if unpErr != nil {
			_ = os.Remove(path)
			return nil, nil
		}
		var s SavedSession
		if err := json.Unmarshal(plain, &s); err != nil || len(s.Password) < 8 {
			_ = os.Remove(path)
			return nil, nil
		}
		return &s, nil
	}

	// Legacy plaintext session migration: parse and immediately re-encrypt with DPAPI, or discard silently if invalid/weak
	var legacy SavedSession
	if err := json.Unmarshal(data, &legacy); err != nil || len(legacy.Password) < 8 {
		_ = os.Remove(path)
		return nil, nil
	}
	_ = saveSessionLocked(legacy)
	return &legacy, nil
}

// ClearSession deletes the saved session when the user explicitly clicks "Desconectarse".
func ClearSession() {
	sessionFileMu.Lock()
	defer sessionFileMu.Unlock()

	_ = os.Remove(getSessionFilePath())
}

const autoStartTaskName = "NexusLAN_AutoStart"

func removeLegacyRunKey() {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.ALL_ACCESS)
	if err == nil {
		defer k.Close()
		_ = k.DeleteValue("NexusLAN")
	}
}

func cleanupLegacyScheduledAutostart() {
	cmd := exec.Command("schtasks", "/Delete", "/TN", autoStartTaskName, "/F")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	_ = cmd.Run()
}

// SetWindowsAutostart configures native HKCU\...\Run autostart (compatible with asInvoker) and cleans legacy scheduled tasks.
func SetWindowsAutostart(enable bool) error {
	// Best-effort silent cleanup of legacy elevated Task Scheduler entry from older versions
	go cleanupLegacyScheduledAutostart()

	const runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	if enable {
		exePath, err := os.Executable()
		if err != nil {
			return err
		}
		k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
		if err != nil {
			return err
		}
		defer k.Close()
		return k.SetStringValue("NexusLAN", fmt.Sprintf(`"%s" --minimized`, exePath))
	}

	removeLegacyRunKey()
	return nil
}
