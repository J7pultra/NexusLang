package vpn

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

const expectedWintunSHA256Hex = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

var (
	kernel32            = syscall.NewLazyDLL("kernel32.dll")
	procSetDllDirectory = kernel32.NewProc("SetDllDirectoryW")
)

// SetDllDirectory sets the directory that Windows searches for DLLs.
func SetDllDirectory(dir string) error {
	if procSetDllDirectory.Find() != nil {
		return fmt.Errorf("SetDllDirectoryW procedure not found in kernel32.dll")
	}
	utf16Ptr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	r1, _, err := procSetDllDirectory.Call(uintptr(unsafe.Pointer(utf16Ptr)))
	if r1 == 0 {
		return fmt.Errorf("failed to call SetDllDirectoryW: %w", err)
	}
	return nil
}

func resolveExpectedWintunHash(embedded []byte) [32]byte {
	if len(embedded) > 0 {
		return sha256.Sum256(embedded)
	}
	var out [32]byte
	if decoded, err := hex.DecodeString(expectedWintunSHA256Hex); err == nil && len(decoded) == 32 {
		copy(out[:], decoded)
	}
	return out
}

func fileMatchesSHA256(path string, expectedHash [32]byte) bool {
	existing, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	actualHash := sha256.Sum256(existing)
	return bytes.Equal(actualHash[:], expectedHash[:])
}

// EnsureWintunDLL checks existing controlled directories first (zero disk writes when already valid),
// and only extracts embedded wintun.dll if missing or mismatched (unless built with -tags noembedwintun).
func EnsureWintunDLL() error {
	embedded := getEmbeddedWintunDLL()
	expectedHash := resolveExpectedWintunHash(embedded)

	// 1. Read-only check across known install/runtime directories before touching disk
	var candidateDirs []string
	if exePath, err := os.Executable(); err == nil {
		candidateDirs = append(candidateDirs, filepath.Dir(exePath))
	}
	if progFiles := os.Getenv("ProgramFiles"); progFiles != "" {
		candidateDirs = append(candidateDirs, filepath.Join(progFiles, "NexusLAN"))
	}
	if progData := os.Getenv("ProgramData"); progData != "" {
		candidateDirs = append(candidateDirs, filepath.Join(progData, "NexusLAN"))
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		candidateDirs = append(candidateDirs, filepath.Join(localAppData, "NexusLAN"))
	}

	for _, dir := range candidateDirs {
		target := filepath.Join(dir, "wintun.dll")
		if fileMatchesSHA256(target, expectedHash) {
			_ = SetDllDirectory(dir)
			return nil
		}
	}

	// 2. If built with -tags noembedwintun, do not carry or drop an embedded DLL
	if len(embedded) == 0 {
		return fmt.Errorf("wintun.dll no encontrado o no coincide con SHA-256 oficial; ejecuta NexusLAN_Instalador.exe para repararlo")
	}

	// 3. Fallback extraction for standalone/portable builds
	if exePath, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exePath)
		target := filepath.Join(exeDir, "wintun.dll")
		if os.WriteFile(target, embedded, 0644) == nil {
			_ = SetDllDirectory(exeDir)
			return nil
		}
	}
	if progData := os.Getenv("ProgramData"); progData != "" {
		pdDir := filepath.Join(progData, "NexusLAN")
		if os.MkdirAll(pdDir, 0755) == nil {
			pdTarget := filepath.Join(pdDir, "wintun.dll")
			if os.WriteFile(pdTarget, embedded, 0644) == nil {
				_ = SetDllDirectory(pdDir)
				return nil
			}
		}
	}
	if localAppData := os.Getenv("LOCALAPPDATA"); localAppData != "" {
		laDir := filepath.Join(localAppData, "NexusLAN")
		if os.MkdirAll(laDir, 0700) == nil {
			laTarget := filepath.Join(laDir, "wintun.dll")
			if os.WriteFile(laTarget, embedded, 0644) == nil {
				_ = SetDllDirectory(laDir)
				return nil
			}
		}
	}

	return fmt.Errorf("failed to extract and verify embedded wintun.dll in any controlled directory")
}
