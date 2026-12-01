package main

import (
	"os"
	"strings"
	"testing"
)

func TestDPAPISessionRoundTripAndLegacyMigration(t *testing.T) {
	tmpDir := t.TempDir()
	t.Setenv("APPDATA", tmpDir)

	orig := SavedSession{
		Role:              "HOST",
		RoomName:          "SalaDPAPI",
		Password:          "SuperSecret2026!",
		Nickname:          "Tester",
		FullExitNode: true,
		Port:         51820,
		Active:       true,
	}

	if err := SaveSession(orig); err != nil {
		t.Fatalf("SaveSession failed: %v", err)
	}

	rawBytes, err := os.ReadFile(getSessionFilePath())
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	rawStr := string(rawBytes)
	if strings.Contains(rawStr, orig.Password) || !strings.Contains(rawStr, `"dpapi": true`) {
		t.Fatalf("session.json must be DPAPI-encrypted and never contain plaintext password: %s", rawStr)
	}

	loaded, err := LoadSession()
	if err != nil {
		t.Fatalf("LoadSession failed: %v", err)
	}
	if loaded.Password != orig.Password || loaded.RoomName != orig.RoomName || loaded.Role != orig.Role {
		t.Fatalf("loaded session mismatch: got %+v want %+v", loaded, orig)
	}

	// Legacy plaintext session migration
	legacyJSON := `{"role":"CLIENT","room_name":"Legacy","invite_code":"NX-LEGACY","password":"LegacyPass123","nickname":"Old","full_exit_node":false,"port":51820,"active":true}`
	if err := os.WriteFile(getSessionFilePath(), []byte(legacyJSON), 0600); err != nil {
		t.Fatalf("write legacy failed: %v", err)
	}
	migrated, err := LoadSession()
	if err != nil || migrated.Password != "LegacyPass123" {
		t.Fatalf("expected legacy session migration to succeed: migrated=%+v err=%v", migrated, err)
	}
	reEncrypted, _ := os.ReadFile(getSessionFilePath())
	if strings.Contains(string(reEncrypted), "LegacyPass123") || !strings.Contains(string(reEncrypted), `"dpapi": true`) {
		t.Fatalf("legacy session should be re-encrypted with DPAPI on load: %s", string(reEncrypted))
	}

	ClearSession()
	if _, err := os.Stat(getSessionFilePath()); !os.IsNotExist(err) {
		t.Fatal("expected ClearSession to remove session.json")
	}

	// Legacy plaintext session with password < 8 chars must be silently cleaned without error
	weakPlain := `{"role":"HOST","room_name":"Old","password":"1234","nickname":"OldHost","port":51820,"active":true}`
	if err := os.WriteFile(getSessionFilePath(), []byte(weakPlain), 0600); err != nil {
		t.Fatalf("write weak plaintext session failed: %v", err)
	}
	sessWeakPlain, err := LoadSession()
	if err != nil || sessWeakPlain != nil {
		t.Fatalf("expected weak plaintext session to return nil, nil; got sess=%+v err=%v", sessWeakPlain, err)
	}
	if _, statErr := os.Stat(getSessionFilePath()); !os.IsNotExist(statErr) {
		t.Fatal("expected weak plaintext session.json to be deleted silently")
	}

	// DPAPI-encrypted legacy session with password < 8 chars must also be silently cleaned without error
	if err := SaveSession(SavedSession{
		Role:     "CLIENT",
		RoomName: "WeakDPAPI",
		Password: "123",
		Nickname: "OldClient",
		Active:   true,
	}); err != nil {
		t.Fatalf("SaveSession weak DPAPI failed: %v", err)
	}
	sessWeakDPAPI, err := LoadSession()
	if err != nil || sessWeakDPAPI != nil {
		t.Fatalf("expected weak DPAPI session to return nil, nil; got sess=%+v err=%v", sessWeakDPAPI, err)
	}
	if _, statErr := os.Stat(getSessionFilePath()); !os.IsNotExist(statErr) {
		t.Fatal("expected weak DPAPI session.json to be deleted silently")
	}
}
