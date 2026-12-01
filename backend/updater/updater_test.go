package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompareSemVerAndIsNewerVersion(t *testing.T) {
	tests := []struct {
		latest  string
		current string
		newer   bool
	}{
		{"v2.0.1", "2.0.0", true},
		{"2.1.0", "2.0.9", true},
		{"v3.0.0", "2.9.9", true},
		{"2.0.0", "2.0.0", false},
		{"v2.0.0", "2.0.0", false},
		{"1.9.9", "2.0.0", false},
		{"2.0.1", "2.0.1-beta.1", true},
		{"2.0.1-alpha", "2.0.1", false},
		{"invalid", "2.0.0", false},
	}

	for _, tc := range tests {
		got := IsNewerVersion(tc.latest, tc.current)
		if got != tc.newer {
			t.Errorf("IsNewerVersion(%q, %q) = %v, want %v", tc.latest, tc.current, got, tc.newer)
		}
	}

	if cmp, err := CompareSemVer("v2.0.10", "2.0.2"); err != nil || cmp != 1 {
		t.Fatalf("expected 2.0.10 > 2.0.2, got cmp=%d err=%v", cmp, err)
	}
}

func TestParseSHA256Sums(t *testing.T) {
	validHash := strings.Repeat("a1b2c3d4", 8) // 64 hex chars
	manifest := fmt.Sprintf("# NexusLAN Checksums\n%s  %s\n%s *other.exe\n",
		strings.ToUpper(validHash), InstallerAssetName, strings.Repeat("ff", 32))

	got, err := ParseSHA256Sums(manifest, InstallerAssetName)
	if err != nil {
		t.Fatalf("ParseSHA256Sums failed: %v", err)
	}
	if got != validHash {
		t.Fatalf("got hash %q, want %q", got, validHash)
	}

	// Supports path-prefixed or binary-marked entries
	manifest2 := fmt.Sprintf("%s *build/bin/%s\n", validHash, InstallerAssetName)
	got2, err := ParseSHA256Sums(manifest2, InstallerAssetName)
	if err != nil || got2 != validHash {
		t.Fatalf("expected binary/path entry to parse, got=%q err=%v", got2, err)
	}

	if _, err := ParseSHA256Sums(manifest, "missing.exe"); err == nil {
		t.Fatal("expected error when asset is missing from SHA256SUMS.txt")
	}

	if _, err := ParseSHA256Sums("not_hex  "+InstallerAssetName+"\n", InstallerAssetName); err == nil {
		t.Fatal("expected error on invalid SHA-256 hex digest")
	}
}

func TestIsAllowedGitHubDownloadURL(t *testing.T) {
	allowed := []string{
		"https://github.com/J7pultra/NexusLang/releases/download/v2.0.1/NexusLAN_Instalador.exe",
		"https://objects.githubusercontent.com/github-production-release-asset-123/asset",
		"https://release-assets.githubusercontent.com/github-production-release-asset-123/asset",
	}
	for _, u := range allowed {
		if !IsAllowedGitHubDownloadURL(u) {
			t.Errorf("expected URL to be allowed: %s", u)
		}
	}

	blocked := []string{
		"",
		"http://github.com/J7pultra/NexusLang/releases/download/v2.0.1/NexusLAN_Instalador.exe",
		"https://evil.example.com/NexusLAN_Instalador.exe",
		"https://github.com.evil.com/NexusLAN_Instalador.exe",
		"file:///C:/temp/NexusLAN_Instalador.exe",
	}
	for _, u := range blocked {
		if IsAllowedGitHubDownloadURL(u) {
			t.Errorf("expected URL to be rejected: %s", u)
		}
	}
}

func TestCheckForUpdatesAndDownloadVerifyRoundTrip(t *testing.T) {
	installerBytes := []byte("MZ-fake-nexuslan-installer-payload-v2.0.1")
	sum := sha256.Sum256(installerBytes)
	validHash := hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/releases/latest":
			rel := githubReleaseResponse{
				TagName:     "v2.0.1",
				Name:        "NexusLAN v2.0.1",
				Body:        "### Novedades\n- Descubrimiento LAN definitivo\n- Auto-updater",
				HTMLURL:     "https://github.com/J7pultra/NexusLang/releases/tag/v2.0.1",
				PublishedAt: "2026-12-01T12:00:00Z",
				Assets: []githubReleaseAsset{
					{
						Name:               InstallerAssetName,
						BrowserDownloadURL: srv.URL + "/download/" + InstallerAssetName,
						Size:               int64(len(installerBytes)),
					},
					{
						Name:               ChecksumsAssetName,
						BrowserDownloadURL: srv.URL + "/download/" + ChecksumsAssetName,
						Size:               128,
					},
				},
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(rel)
		case "/download/" + ChecksumsAssetName:
			fmt.Fprintf(w, "%s  %s\n", validHash, InstallerAssetName)
		case "/download/" + InstallerAssetName:
			_, _ = w.Write(installerBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	info, err := checkForUpdatesWithClient(ctx, srv.Client(), srv.URL+"/releases/latest", "2.0.0", false)
	if err != nil {
		t.Fatalf("checkForUpdatesWithClient failed: %v", err)
	}
	if !info.Available {
		t.Fatal("expected update to be reported as available")
	}
	if info.LatestVersion != "2.0.1" || info.ExpectedSHA256 != validHash {
		t.Fatalf("unexpected UpdateInfo: %+v", info)
	}

	tmpDir := t.TempDir()
	var stages []string
	downloadedPath, err := downloadAndVerifyToDir(ctx, srv.Client(), info, tmpDir, func(stage string, dl, total int64, pct float64) {
		stages = append(stages, stage)
	})
	if err != nil {
		t.Fatalf("downloadAndVerifyToDir failed: %v", err)
	}
	if filepath.Dir(downloadedPath) != tmpDir || filepath.Base(downloadedPath) != InstallerAssetName {
		t.Fatalf("unexpected downloaded path: %s", downloadedPath)
	}
	gotData, err := os.ReadFile(downloadedPath)
	if err != nil || string(gotData) != string(installerBytes) {
		t.Fatalf("downloaded file contents mismatch: err=%v len=%d", err, len(gotData))
	}
	if len(stages) == 0 {
		t.Fatal("expected progress callback to be invoked")
	}

	// Verify hash mismatch deletes temporary artifact and fails loudly
	badInfo := *info
	badInfo.ExpectedSHA256 = strings.Repeat("0", 64)
	badDir := t.TempDir()
	if _, err := downloadAndVerifyToDir(ctx, srv.Client(), &badInfo, badDir, nil); err == nil {
		t.Fatal("expected checksum mismatch error")
	}
	if _, err := os.Stat(filepath.Join(badDir, InstallerAssetName)); !os.IsNotExist(err) {
		t.Fatalf("expected invalid installer not to remain on disk, stat err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(badDir, InstallerAssetName+".part")); !os.IsNotExist(err) {
		t.Fatalf("expected .part file to be cleaned up, stat err=%v", err)
	}
}
