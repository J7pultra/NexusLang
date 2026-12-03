package updater

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

const (
	// CurrentVersion is the compiled NexusLAN application version.
	CurrentVersion = "2.0.3"

	// GitHubOwner and GitHubRepo point to the GitHub repository used for Releases auto-update.
	// Update these constants if the repository is moved or renamed before publishing a release.
	GitHubOwner = "J7pultra"
	GitHubRepo  = "NexusLang"

	// InstallerAssetName and ChecksumsAssetName are the expected GitHub Release assets.
	InstallerAssetName = "NexusLAN_Instalador.exe"
	ChecksumsAssetName = "SHA256SUMS.txt"

	userAgentString     = "NexusLAN-AutoUpdater/" + CurrentVersion
	maxChecksumsSize    = 1 << 20   // 1 MiB safety limit for SHA256SUMS.txt
	maxInstallerSize    = 512 << 20 // 512 MiB safety limit for installer download
	defaultHTTPTimeout  = 25 * time.Second
	downloadHTTPTimeout = 15 * time.Minute
)

var allowedDownloadHosts = map[string]struct{}{
	"github.com":                         {},
	"objects.githubusercontent.com":      {},
	"release-assets.githubusercontent.com": {},
}

// UpdateInfo describes the latest release metadata returned to the frontend and updater pipeline.
type UpdateInfo struct {
	Available      bool   `json:"available"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	TagName        string `json:"tagName"`
	ReleaseNotes   string `json:"releaseNotes"`
	DownloadURL    string `json:"downloadUrl"`
	SHA256URL      string `json:"sha256Url"`
	ExpectedSHA256 string `json:"expectedSha256"`
	AssetSize      int64  `json:"assetSize"`
	ReleaseURL     string `json:"releaseUrl"`
	PublishedAt    string `json:"publishedAt"`
}

// ProgressCallback reports download & verification stages to the UI.
type ProgressCallback func(stage string, downloadedBytes int64, totalBytes int64, percent float64)

type githubReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type githubReleaseResponse struct {
	TagName     string               `json:"tag_name"`
	Name        string               `json:"name"`
	Body        string               `json:"body"`
	HTMLURL     string               `json:"html_url"`
	PublishedAt string               `json:"published_at"`
	Draft       bool                 `json:"draft"`
	Prerelease  bool                 `json:"prerelease"`
	Assets      []githubReleaseAsset `json:"assets"`
}

// DefaultLatestReleaseAPIURL builds the GitHub REST API endpoint for the latest release.
func DefaultLatestReleaseAPIURL() string {
	return fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/latest", GitHubOwner, GitHubRepo)
}

// IsAllowedGitHubDownloadURL verifies that rawURL uses HTTPS and targets GitHub's official release hosts.
func IsAllowedGitHubDownloadURL(rawURL string) bool {
	if strings.TrimSpace(rawURL) == "" {
		return false
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	if !strings.EqualFold(parsed.Scheme, "https") {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	_, ok := allowedDownloadHosts[host]
	return ok
}

// CompareSemVer compares two SemVer strings (with optional leading 'v').
// Returns 1 if a > b, -1 if a < b, 0 if equal.
func CompareSemVer(a, b string) (int, error) {
	pa, preA, err := parseSemVer(a)
	if err != nil {
		return 0, fmt.Errorf("invalid version %q: %w", a, err)
	}
	pb, preB, err := parseSemVer(b)
	if err != nil {
		return 0, fmt.Errorf("invalid version %q: %w", b, err)
	}

	for i := 0; i < 3; i++ {
		if pa[i] > pb[i] {
			return 1, nil
		}
		if pa[i] < pb[i] {
			return -1, nil
		}
	}

	// Same major.minor.patch: stable release (pre == "") > prerelease (pre != "").
	if preA == "" && preB != "" {
		return 1, nil
	}
	if preA != "" && preB == "" {
		return -1, nil
	}
	if preA > preB {
		return 1, nil
	}
	if preA < preB {
		return -1, nil
	}
	return 0, nil
}

// IsNewerVersion reports whether latest is strictly newer than current.
func IsNewerVersion(latest, current string) bool {
	cmp, err := CompareSemVer(latest, current)
	if err != nil {
		return false
	}
	return cmp > 0
}

func normalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "v")
	v = strings.TrimPrefix(v, "V")
	return v
}

func parseSemVer(v string) ([3]int, string, error) {
	var parts [3]int
	clean := normalizeVersion(v)
	if clean == "" {
		return parts, "", errors.New("empty version")
	}
	if idx := strings.IndexByte(clean, '+'); idx >= 0 {
		clean = clean[:idx]
	}
	prerelease := ""
	if idx := strings.IndexByte(clean, '-'); idx >= 0 {
		prerelease = clean[idx+1:]
		clean = clean[:idx]
	}

	segs := strings.Split(clean, ".")
	if len(segs) < 1 || len(segs) > 3 {
		return parts, "", fmt.Errorf("unexpected segment count in %q", v)
	}
	for i := 0; i < len(segs); i++ {
		if segs[i] == "" {
			return parts, "", fmt.Errorf("empty numeric segment in %q", v)
		}
		n, err := strconv.Atoi(segs[i])
		if err != nil || n < 0 {
			return parts, "", fmt.Errorf("non-numeric segment %q", segs[i])
		}
		parts[i] = n
	}
	return parts, prerelease, nil
}

// ParseSHA256Sums parses a sha256sum-formatted manifest and returns the lowercase 64-hex hash for assetName.
func ParseSHA256Sums(content string, assetName string) (string, error) {
	targetBase := strings.ToLower(filepath.Base(strings.TrimSpace(assetName)))
	if targetBase == "" {
		return "", errors.New("asset name is required")
	}

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		hashCandidate := strings.ToLower(strings.TrimSpace(fields[0]))
		fileField := strings.TrimSpace(fields[len(fields)-1])
		fileField = strings.TrimPrefix(fileField, "*")
		fileBase := strings.ToLower(filepath.Base(fileField))
		if fileBase != targetBase {
			continue
		}
		if !isValidSHA256Hex(hashCandidate) {
			return "", fmt.Errorf("invalid sha256 digest for %s", assetName)
		}
		return hashCandidate, nil
	}
	if err := scanner.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("checksum entry for %s not found in %s", assetName, ChecksumsAssetName)
}

func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

// CheckForUpdates queries GitHub Releases for the latest NexusLAN release.
func CheckForUpdates(ctx context.Context) (*UpdateInfo, error) {
	return CheckForUpdatesFromURL(ctx, DefaultLatestReleaseAPIURL(), CurrentVersion)
}

// CheckForUpdatesFromURL queries a GitHub-compatible release API endpoint and compares against currentVer.
func CheckForUpdatesFromURL(ctx context.Context, apiURL string, currentVer string) (*UpdateInfo, error) {
	client := &http.Client{Timeout: defaultHTTPTimeout}
	return checkForUpdatesWithClient(ctx, client, apiURL, currentVer, true)
}

func checkForUpdatesWithClient(ctx context.Context, client *http.Client, apiURL string, currentVer string, enforceGitHubHost bool) (*UpdateInfo, error) {
	info := &UpdateInfo{
		Available:      false,
		CurrentVersion: normalizeVersion(currentVer),
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return info, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", userAgentString)

	resp, err := client.Do(req)
	if err != nil {
		return info, fmt.Errorf("error consultando GitHub Releases: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		// No published releases yet on GitHub.
		return info, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return info, fmt.Errorf("GitHub Releases respondió HTTP %d", resp.StatusCode)
	}

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return info, fmt.Errorf("error leyendo respuesta de release: %w", err)
	}

	var release githubReleaseResponse
	if err := json.Unmarshal(bodyBytes, &release); err != nil {
		return info, fmt.Errorf("JSON de release inválido: %w", err)
	}

	if release.Draft || release.Prerelease || strings.TrimSpace(release.TagName) == "" {
		return info, nil
	}

	info.TagName = strings.TrimSpace(release.TagName)
	info.LatestVersion = normalizeVersion(release.TagName)
	info.ReleaseNotes = strings.TrimSpace(release.Body)
	info.ReleaseURL = strings.TrimSpace(release.HTMLURL)
	info.PublishedAt = strings.TrimSpace(release.PublishedAt)

	for _, asset := range release.Assets {
		switch {
		case strings.EqualFold(strings.TrimSpace(asset.Name), InstallerAssetName):
			info.DownloadURL = strings.TrimSpace(asset.BrowserDownloadURL)
			info.AssetSize = asset.Size
		case strings.EqualFold(strings.TrimSpace(asset.Name), ChecksumsAssetName):
			info.SHA256URL = strings.TrimSpace(asset.BrowserDownloadURL)
		}
	}

	if info.DownloadURL == "" {
		return info, nil
	}
	if enforceGitHubHost && !IsAllowedGitHubDownloadURL(info.DownloadURL) {
		return info, fmt.Errorf("URL de descarga fuera de dominio GitHub permitido: %s", info.DownloadURL)
	}

	if !IsNewerVersion(info.TagName, currentVer) {
		return info, nil
	}

	if info.SHA256URL != "" {
		if enforceGitHubHost && !IsAllowedGitHubDownloadURL(info.SHA256URL) {
			return info, fmt.Errorf("URL de SHA256SUMS fuera de dominio GitHub permitido: %s", info.SHA256URL)
		}
		sumsClient := client
		if enforceGitHubHost {
			sumsClient = newGitHubSafeHTTPClient(defaultHTTPTimeout)
		}
		checksumsText, err := fetchText(ctx, sumsClient, info.SHA256URL, maxChecksumsSize)
		if err != nil {
			return info, fmt.Errorf("error descargando %s: %w", ChecksumsAssetName, err)
		}
		expectedHash, err := ParseSHA256Sums(checksumsText, InstallerAssetName)
		if err != nil {
			return info, fmt.Errorf("error verificando %s: %w", ChecksumsAssetName, err)
		}
		info.ExpectedSHA256 = expectedHash
	}

	info.Available = true
	return info, nil
}

func fetchText(ctx context.Context, client *http.Client, targetURL string, maxBytes int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgentString)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
	if err != nil {
		return "", err
	}
	return string(data), nil
}

func newGitHubSafeHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("demasiadas redirecciones HTTP")
			}
			if !IsAllowedGitHubDownloadURL(req.URL.String()) {
				return fmt.Errorf("redirección bloqueada hacia host no permitido: %s", req.URL.Host)
			}
			return nil
		},
	}
}

// DownloadAndVerify downloads the installer asset from GitHub, checks its SHA-256 hash against ExpectedSHA256
// (fetching SHA256URL if needed), and returns the local path to the verified installer executable.
func DownloadAndVerify(ctx context.Context, info *UpdateInfo, onProgress ProgressCallback) (string, error) {
	if info == nil {
		return "", errors.New("información de actualización vacía")
	}
	if !IsAllowedGitHubDownloadURL(info.DownloadURL) {
		return "", fmt.Errorf("dominio de descarga no permitido: %s", info.DownloadURL)
	}

	client := newGitHubSafeHTTPClient(downloadHTTPTimeout)
	if strings.TrimSpace(info.ExpectedSHA256) == "" && strings.TrimSpace(info.SHA256URL) != "" {
		if !IsAllowedGitHubDownloadURL(info.SHA256URL) {
			return "", fmt.Errorf("dominio de SHA256SUMS no permitido: %s", info.SHA256URL)
		}
		sumsText, err := fetchText(ctx, client, info.SHA256URL, maxChecksumsSize)
		if err != nil {
			return "", fmt.Errorf("no se pudo descargar %s: %w", ChecksumsAssetName, err)
		}
		parsedHash, err := ParseSHA256Sums(sumsText, InstallerAssetName)
		if err != nil {
			return "", err
		}
		info.ExpectedSHA256 = parsedHash
	}

	destDir := filepath.Join(os.TempDir(), "NexusLAN-Update")
	return downloadAndVerifyToDir(ctx, client, info, destDir, onProgress)
}

func downloadAndVerifyToDir(ctx context.Context, client *http.Client, info *UpdateInfo, destDir string, onProgress ProgressCallback) (string, error) {
	if info == nil || strings.TrimSpace(info.DownloadURL) == "" {
		return "", errors.New("URL de descarga de actualización vacía")
	}
	expectedHash := strings.ToLower(strings.TrimSpace(info.ExpectedSHA256))
	if !isValidSHA256Hex(expectedHash) {
		return "", errors.New("el release no incluye un hash SHA-256 válido en SHA256SUMS.txt; actualización abortada por seguridad")
	}

	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", fmt.Errorf("no se pudo crear directorio temporal de actualización: %w", err)
	}

	destPath := filepath.Join(destDir, InstallerAssetName)
	tmpPath := destPath + ".part"
	_ = os.Remove(tmpPath)

	if onProgress != nil {
		onProgress("downloading", 0, info.AssetSize, 0)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, info.DownloadURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", userAgentString)

	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("error descargando instalador: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("la descarga devolvió HTTP %d", resp.StatusCode)
	}

	totalBytes := resp.ContentLength
	if totalBytes <= 0 {
		totalBytes = info.AssetSize
	}

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return "", fmt.Errorf("error creando archivo temporal: %w", err)
	}

	hasher := sha256.New()
	buf := make([]byte, 64*1024)
	var downloaded int64
	lastReport := time.Now()

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if downloaded+int64(n) > maxInstallerSize {
				_ = f.Close()
				_ = os.Remove(tmpPath)
				return "", errors.New("el instalador excede el tamaño máximo permitido")
			}
			if _, writeErr := f.Write(buf[:n]); writeErr != nil {
				_ = f.Close()
				_ = os.Remove(tmpPath)
				return "", fmt.Errorf("error escribiendo instalador: %w", writeErr)
			}
			_, _ = hasher.Write(buf[:n])
			downloaded += int64(n)

			if onProgress != nil && (time.Since(lastReport) >= 120*time.Millisecond || (totalBytes > 0 && downloaded >= totalBytes)) {
				pct := 0.0
				if totalBytes > 0 {
					pct = float64(downloaded) * 100.0 / float64(totalBytes)
					if pct > 100 {
						pct = 100
					}
				}
				onProgress("downloading", downloaded, totalBytes, pct)
				lastReport = time.Now()
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = f.Close()
			_ = os.Remove(tmpPath)
			return "", fmt.Errorf("descarga interrumpida: %w", readErr)
		}
	}

	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("error cerrando instalador temporal: %w", err)
	}

	if onProgress != nil {
		onProgress("verifying", downloaded, totalBytes, 100)
	}

	actualHash := strings.ToLower(hex.EncodeToString(hasher.Sum(nil)))
	if actualHash != expectedHash {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("verificación SHA-256 fallida (esperado %s, obtenido %s)", expectedHash, actualHash)
	}

	_ = os.Remove(destPath)
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return "", fmt.Errorf("no se pudo finalizar el archivo del instalador: %w", err)
	}

	return destPath, nil
}

// LaunchSilentInstaller executes the verified Inno Setup installer elevated via UAC ("runas")
// in silent mode so NexusLANService and NexusLAN.exe are updated cleanly and relaunched.
func LaunchSilentInstaller(installerPath string) error {
	cleanPath := filepath.Clean(strings.TrimSpace(installerPath))
	if cleanPath == "" || cleanPath == "." {
		return errors.New("ruta de instalador inválida")
	}
	if _, err := os.Stat(cleanPath); err != nil {
		return fmt.Errorf("instalador verificado no encontrado: %w", err)
	}

	verbPtr, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := windows.UTF16PtrFromString(cleanPath)
	if err != nil {
		return err
	}
	paramsPtr, err := windows.UTF16PtrFromString("/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /SP-")
	if err != nil {
		return err
	}
	dirPtr, err := windows.UTF16PtrFromString(filepath.Dir(cleanPath))
	if err != nil {
		return err
	}

	if err := windows.ShellExecute(0, verbPtr, filePtr, paramsPtr, dirPtr, windows.SW_SHOWNORMAL); err != nil {
		return fmt.Errorf("no se pudo lanzar el instalador elevado: %w", err)
	}
	return nil
}
