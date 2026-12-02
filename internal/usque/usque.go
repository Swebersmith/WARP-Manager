package usque

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/Swebersmith/WARP-Manager/internal/cmdexec"
	"github.com/Swebersmith/WARP-Manager/internal/config"
	"github.com/Swebersmith/WARP-Manager/internal/helperclient"
	"github.com/Swebersmith/WARP-Manager/internal/logging"
)

const (
	// ServiceName is the systemd unit managed by WARP Manager for usque.
	ServiceName = "warp-manager-usque"
	// DefaultBinaryPath is where usque is installed.
	DefaultBinaryPath = "/usr/local/bin/usque"
	// LatestReleaseAPI fetches official Diniboy1123/usque release metadata.
	LatestReleaseAPI = "https://api.github.com/repos/Diniboy1123/usque/releases/latest"
)

// ReleaseInfo describes the matching official usque release artifact.
type ReleaseInfo struct {
	TagName     string `json:"tag_name"`
	AssetName   string `json:"asset_name"`
	DownloadURL string `json:"download_url"`
	SHA256      string `json:"sha256"`
}

// ConfigSummary exposes non-sensitive metadata from usque's config.json.
type ConfigSummary struct {
	Exists     bool   `json:"exists"`
	Path       string `json:"path"`
	AccountID  string `json:"account_id,omitempty"`
	EndpointV4 string `json:"endpoint_v4,omitempty"`
	EndpointV6 string `json:"endpoint_v6,omitempty"`
	IPv4       string `json:"ipv4,omitempty"`
	IPv6       string `json:"ipv6,omitempty"`
	HasKey     bool   `json:"has_key"`
}

// Status reports current usque installation, service, and config state.
type Status struct {
	Installed     bool          `json:"installed"`
	Version       string        `json:"version"`
	BinaryPath    string        `json:"binary_path"`
	ServiceActive bool          `json:"service_active"`
	ServiceState  string        `json:"service_state"`
	ActiveMode    string        `json:"active_mode"` // "socks" or "l4-socks" or ""
	ListenAddr    string        `json:"listen_addr"`
	Registered    bool          `json:"registered"`
	Config        ConfigSummary `json:"config"`
}

// Manager manages the usque binary, registration, config, and systemd daemon.
type Manager struct {
	runner     cmdexec.Runner
	helper     *helperclient.Client
	store      *config.Store
	logs       *logging.Store
	httpClient *http.Client
	releaseAPI string
}

// NewManager creates an usque Manager.
func NewManager(runner cmdexec.Runner, helper *helperclient.Client, store *config.Store, logs *logging.Store) *Manager {
	return &Manager{
		runner: runner,
		helper: helper,
		store:  store,
		logs:   logs,
		httpClient: &http.Client{
			Timeout: 20 * time.Second,
		},
		releaseAPI: LatestReleaseAPI,
	}
}

// Status inspects local usque installation, version, config, and systemd status.
func (m *Manager) Status(ctx context.Context) Status {
	st := m.store.Get()
	binPath := st.Usque.BinaryPath
	if binPath == "" {
		binPath = DefaultBinaryPath
	}

	out := Status{
		BinaryPath: binPath,
		Config:     m.ReadConfigSummary(st.Usque.ConfigPath),
	}
	out.Registered = out.Config.Exists && out.Config.HasKey

	if _, err := m.runner.LookPath(binPath); err == nil {
		out.Installed = true
	} else if _, statErr := os.Stat(binPath); statErr == nil {
		out.Installed = true
	}

	if out.Installed {
		if res, err := m.runner.Run(ctx, binPath, "version"); err == nil {
			out.Version = strings.TrimSpace(res.Stdout)
			if out.Version == "" {
				out.Version = strings.TrimSpace(res.Stderr)
			}
		}
	}

	if res, err := m.runner.Run(ctx, "systemctl", "is-active", ServiceName); err == nil {
		state := strings.TrimSpace(res.Stdout)
		out.ServiceState = state
		out.ServiceActive = state == "active"
	} else {
		state := strings.TrimSpace(res.Stdout)
		if state == "" {
			state = "inactive"
		}
		out.ServiceState = state
	}

	switch st.WARPImpl {
	case config.ImplUsqueSocks:
		out.ActiveMode = "socks"
		out.ListenAddr = fmt.Sprintf("127.0.0.1:%d", st.PortForImpl(config.ImplUsqueSocks))
	case config.ImplUsqueL4:
		out.ActiveMode = "l4-socks"
		out.ListenAddr = fmt.Sprintf("127.0.0.1:%d", st.PortForImpl(config.ImplUsqueL4))
	}
	return out
}

// ReadConfigSummary parses non-sensitive fields from usque's config.json.
func (m *Manager) ReadConfigSummary(path string) ConfigSummary {
	sum := ConfigSummary{Path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		return sum
	}
	sum.Exists = true
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return sum
	}
	if v, ok := raw["id"].(string); ok {
		sum.AccountID = maskMiddle(v)
	}
	if v, ok := raw["endpoint_v4"].(string); ok {
		sum.EndpointV4 = v
	}
	if v, ok := raw["endpoint_v6"].(string); ok {
		sum.EndpointV6 = v
	}
	if v, ok := raw["ipv4"].(string); ok {
		sum.IPv4 = v
	}
	if v, ok := raw["ipv6"].(string); ok {
		sum.IPv6 = v
	}
	if v, ok := raw["private_key"].(string); ok && v != "" {
		sum.HasKey = true
	}
	return sum
}

// FetchLatestRelease queries Diniboy1123/usque GitHub Releases and matches the current OS/arch zip & SHA256.
func (m *Manager) FetchLatestRelease(ctx context.Context, archOverride string) (ReleaseInfo, error) {
	arch := archOverride
	if arch == "" {
		arch = runtime.GOARCH
	}
	if arch != "amd64" && arch != "arm64" {
		return ReleaseInfo{}, fmt.Errorf("unsupported architecture for usque: %s", arch)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.releaseAPI, nil)
	if err != nil {
		return ReleaseInfo{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "warp-manager/"+config.Version)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return ReleaseInfo{}, fmt.Errorf("query usque releases: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ReleaseInfo{}, fmt.Errorf("github api returned HTTP %d", resp.StatusCode)
	}

	var rel struct {
		TagName string `json:"tag_name"`
		Assets  []struct {
			Name               string `json:"name"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return ReleaseInfo{}, fmt.Errorf("decode release json: %w", err)
	}

	wantSuffix := fmt.Sprintf("_linux_%s.zip", arch)
	var assetName, assetURL, checksumURL string
	for _, a := range rel.Assets {
		if strings.HasSuffix(a.Name, wantSuffix) {
			assetName = a.Name
			assetURL = a.BrowserDownloadURL
		}
		if a.Name == "checksums.txt" {
			checksumURL = a.BrowserDownloadURL
		}
	}
	if assetURL == "" {
		return ReleaseInfo{}, fmt.Errorf("no linux/%s asset found in usque release %s", arch, rel.TagName)
	}
	if checksumURL == "" {
		return ReleaseInfo{}, fmt.Errorf("checksums.txt not found in usque release %s", rel.TagName)
	}

	sha, err := m.fetchChecksum(ctx, checksumURL, assetName)
	if err != nil {
		return ReleaseInfo{}, err
	}
	return ReleaseInfo{
		TagName:     rel.TagName,
		AssetName:   assetName,
		DownloadURL: assetURL,
		SHA256:      sha,
	}, nil
}

func (m *Manager) fetchChecksum(ctx context.Context, checksumURL, assetName string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, checksumURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "warp-manager/"+config.Version)
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("download checksums.txt: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("checksums.txt returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.TrimPrefix(fields[1], "*") == assetName {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("checksum for %s not found in checksums.txt", assetName)
}

// InstallOrUpdate fetches the latest usque release, verifies SHA256, and installs via helper.
func (m *Manager) InstallOrUpdate(ctx context.Context) (ReleaseInfo, error) {
	rel, err := m.FetchLatestRelease(ctx, "")
	if err != nil {
		m.logs.Add(logging.SourceUsque, logging.LevelError, "install", err.Error())
		return ReleaseInfo{}, err
	}
	res, err := m.helper.InstallUsque(ctx, rel.DownloadURL, rel.SHA256)
	if err != nil {
		msg := fmt.Sprintf("install usque %s failed: %v (%s)", rel.TagName, err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceUsque, logging.LevelError, "install", msg)
		return rel, errors.New(msg)
	}
	m.logs.Add(logging.SourceUsque, logging.LevelInfo, "install", fmt.Sprintf("installed usque %s (%s)", rel.TagName, rel.AssetName))
	return rel, nil
}

// Register creates a new usque MASQUE account & enrolls key into config.json.
func (m *Manager) Register(ctx context.Context, deviceName string) error {
	st := m.store.Get()
	if deviceName == "" {
		deviceName = st.Usque.DeviceName
	}
	if deviceName == "" {
		deviceName = "warp-manager"
	}
	res, err := m.helper.RegisterUsque(ctx, st.Usque.ConfigPath, deviceName)
	if err != nil {
		msg := fmt.Sprintf("usque register failed: %v (%s)", err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceUsque, logging.LevelError, "register", msg)
		return errors.New(msg)
	}
	_ = m.store.Update(func(s *config.AppState) error {
		s.Usque.DeviceName = deviceName
		return nil
	})
	m.logs.Add(logging.SourceUsque, logging.LevelInfo, "register", "registered new usque MASQUE device")
	return nil
}

// StartMode configures the systemd service for either "socks" (full SOCKS5 TCP+UDP) or "l4-socks" (L4 TCP-only) and starts it.
func (m *Manager) StartMode(ctx context.Context, mode string, port int) error {
	if mode != "socks" && mode != "l4-socks" {
		return fmt.Errorf("invalid usque mode %q", mode)
	}
	st := m.store.Get()
	if res, err := m.helper.ConfigureUsqueService(ctx, mode, port, st.Usque.ConfigPath, st.Usque.Username, st.Usque.Password, st.Usque.DNS); err != nil {
		msg := fmt.Sprintf("configure usque service (%s:%d) failed: %v (%s)", mode, port, err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceUsque, logging.LevelError, "configure", msg)
		return errors.New(msg)
	}
	if _, err := m.helper.ServiceAction(ctx, ServiceName, "enable"); err != nil {
		m.logs.Add(logging.SourceUsque, logging.LevelWarn, "enable", err.Error())
	}
	if res, err := m.helper.ServiceAction(ctx, ServiceName, "restart"); err != nil {
		msg := fmt.Sprintf("start usque (%s) failed: %v (%s)", mode, err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceUsque, logging.LevelError, "start", msg)
		return errors.New(msg)
	}
	m.logs.Add(logging.SourceUsque, logging.LevelInfo, "start", fmt.Sprintf("started usque in %s mode on 127.0.0.1:%d", mode, port))
	return nil
}

// ControlService runs start, stop, or restart on the usque systemd service.
func (m *Manager) ControlService(ctx context.Context, action string) error {
	if action != "start" && action != "stop" && action != "restart" {
		return fmt.Errorf("invalid service action %q", action)
	}
	res, err := m.helper.ServiceAction(ctx, ServiceName, action)
	if err != nil {
		msg := fmt.Sprintf("usque %s failed: %v (%s)", action, err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceUsque, logging.LevelError, action, msg)
		return errors.New(msg)
	}
	m.logs.Add(logging.SourceUsque, logging.LevelInfo, action, fmt.Sprintf("usque service %s succeeded", action))
	return nil
}

// Uninstall removes usque binary and systemd service.
func (m *Manager) Uninstall(ctx context.Context, removeConfig bool) error {
	res, err := m.helper.UninstallUsque(ctx, removeConfig)
	if err != nil {
		msg := fmt.Sprintf("uninstall usque failed: %v (%s)", err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceUsque, logging.LevelError, "uninstall", msg)
		return errors.New(msg)
	}
	m.logs.Add(logging.SourceUsque, logging.LevelInfo, "uninstall", "uninstalled usque")
	return nil
}

// Logs reads recent journalctl output for warp-manager-usque.
func (m *Manager) Logs(ctx context.Context, lines int) (string, error) {
	out, err := m.helper.JournalLogs(ctx, ServiceName, lines)
	return logging.Redact(out), err
}

func maskMiddle(s string) string {
	if len(s) <= 8 {
		return "****"
	}
	return s[:4] + "..." + s[len(s)-4:]
}
