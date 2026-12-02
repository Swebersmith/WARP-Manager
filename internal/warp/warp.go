package warp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/Swebersmith/WARP-Manager/internal/cmdexec"
	"github.com/Swebersmith/WARP-Manager/internal/config"
	"github.com/Swebersmith/WARP-Manager/internal/helperclient"
	"github.com/Swebersmith/WARP-Manager/internal/logging"
	"github.com/Swebersmith/WARP-Manager/internal/usque"
)

const OfficialServiceName = "warp-svc"

// OfficialStatus describes the official Cloudflare WARP client state.
type OfficialStatus struct {
	Installed     bool   `json:"installed"`
	Version       string `json:"version"`
	ServiceActive bool   `json:"service_active"`
	ServiceState  string `json:"service_state"`
	Connected     bool   `json:"connected"`
	StatusText    string `json:"status_text"`
	ProxyPort     int    `json:"proxy_port"`
	ListenAddr    string `json:"listen_addr"`
	OSArch        string `json:"os_arch"`
}

// CombinedStatus aggregates official WARP, usque, and the active implementation selection.
type CombinedStatus struct {
	ActiveImpl  config.Implementation `json:"active_impl"`
	ActivePort  int                   `json:"active_port"`
	ActiveAddr  string                `json:"active_addr"`
	SupportsUDP bool                  `json:"supports_udp"`
	Ports       config.WARPPorts      `json:"ports"`
	Official    OfficialStatus        `json:"official"`
	Usque       usque.Status          `json:"usque"`
}

// ProxyVerifier checks whether a local SOCKS5 proxy reaches Cloudflare WARP successfully.
type ProxyVerifier func(ctx context.Context, socksAddr string) error

// Manager coordinates official Cloudflare WARP and implementation switching with usque.
type Manager struct {
	runner cmdexec.Runner
	helper *helperclient.Client
	store  *config.Store
	logs   *logging.Store
	usque  *usque.Manager
}

// NewManager creates a WARP manager.
func NewManager(runner cmdexec.Runner, helper *helperclient.Client, store *config.Store, logs *logging.Store, usqueMgr *usque.Manager) *Manager {
	return &Manager{
		runner: runner,
		helper: helper,
		store:  store,
		logs:   logs,
		usque:  usqueMgr,
	}
}

// OfficialStatus inspects official warp-cli and warp-svc state.
func (m *Manager) OfficialStatus(ctx context.Context) OfficialStatus {
	st := m.store.Get()
	port := st.PortForImpl(config.ImplOfficial)
	out := OfficialStatus{
		ProxyPort:  port,
		ListenAddr: fmt.Sprintf("127.0.0.1:%d", port),
		OSArch:     runtime.GOOS + "/" + runtime.GOARCH,
	}

	if _, err := m.runner.LookPath("warp-cli"); err == nil {
		out.Installed = true
	}
	if res, err := m.runner.Run(ctx, "systemctl", "is-active", OfficialServiceName); err == nil {
		out.ServiceState = strings.TrimSpace(res.Stdout)
		out.ServiceActive = out.ServiceState == "active"
	} else {
		state := strings.TrimSpace(res.Stdout)
		if state == "" {
			state = "inactive"
		}
		out.ServiceState = state
	}

	if !out.Installed {
		return out
	}

	if res, err := m.runner.Run(ctx, "warp-cli", "--version"); err == nil {
		out.Version = strings.TrimSpace(res.Stdout)
	}
	if res, err := m.runner.Run(ctx, "warp-cli", "--accept-tos", "status"); err == nil {
		text := strings.TrimSpace(res.Stdout)
		out.StatusText = text
		lower := strings.ToLower(text)
		out.Connected = strings.Contains(lower, "connected") && !strings.Contains(lower, "disconnected")
	} else if res.Stdout != "" || res.Stderr != "" {
		out.StatusText = strings.TrimSpace(res.Stdout + " " + res.Stderr)
	}
	return out
}

// CombinedStatus returns full status for both Official WARP and usque.
func (m *Manager) CombinedStatus(ctx context.Context) CombinedStatus {
	st := m.store.Get()
	port := st.PortForImpl(st.WARPImpl)
	addr := ""
	if port > 0 {
		addr = fmt.Sprintf("127.0.0.1:%d", port)
	}
	return CombinedStatus{
		ActiveImpl:  st.WARPImpl,
		ActivePort:  port,
		ActiveAddr:  addr,
		SupportsUDP: config.SupportsUDP(st.WARPImpl),
		Ports:       st.WARPPorts,
		Official:    m.OfficialStatus(ctx),
		Usque:       m.usque.Status(ctx),
	}
}

// InstallOfficial installs Cloudflare official WARP via APT helper and enables warp-svc.
func (m *Manager) InstallOfficial(ctx context.Context) error {
	res, err := m.helper.InstallOfficialWARP(ctx)
	if err != nil {
		msg := fmt.Sprintf("install official WARP failed: %v (%s)", err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceWARP, logging.LevelError, "install", msg)
		return errors.New(msg)
	}
	m.logs.Add(logging.SourceWARP, logging.LevelInfo, "install", "installed official Cloudflare WARP client")
	return nil
}

// UpdateOfficial updates official WARP via APT.
func (m *Manager) UpdateOfficial(ctx context.Context) error {
	res, err := m.helper.UpdateOfficialWARP(ctx)
	if err != nil {
		msg := fmt.Sprintf("update official WARP failed: %v (%s)", err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceWARP, logging.LevelError, "update", msg)
		return errors.New(msg)
	}
	m.logs.Add(logging.SourceWARP, logging.LevelInfo, "update", "updated official Cloudflare WARP client")
	return nil
}

// UninstallOfficial disconnects and removes official WARP package.
func (m *Manager) UninstallOfficial(ctx context.Context) error {
	_, _ = m.helper.WarpCLI(ctx, "disconnect", "")
	res, err := m.helper.UninstallOfficialWARP(ctx)
	if err != nil {
		msg := fmt.Sprintf("uninstall official WARP failed: %v (%s)", err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceWARP, logging.LevelError, "uninstall", msg)
		return errors.New(msg)
	}
	m.logs.Add(logging.SourceWARP, logging.LevelInfo, "uninstall", "uninstalled official Cloudflare WARP client")
	return nil
}

// RegisterOfficial registers (or re-registers) official WARP and enforces local SOCKS5 proxy mode without touching routes.
func (m *Manager) RegisterOfficial(ctx context.Context, reregister bool) error {
	action := "register"
	if reregister {
		action = "reregister"
	}
	if res, err := m.helper.WarpCLI(ctx, action, ""); err != nil {
		msg := fmt.Sprintf("official WARP %s failed: %v (%s)", action, err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceWARP, logging.LevelError, action, msg)
		return errors.New(msg)
	}
	if err := m.ConfigureOfficialProxy(ctx); err != nil {
		return err
	}
	m.logs.Add(logging.SourceWARP, logging.LevelInfo, action, "official WARP registered in local proxy mode")
	return nil
}

// ConfigureOfficialProxy enforces `warp-cli mode proxy` and dedicated localhost proxy port (never modifies default route).
func (m *Manager) ConfigureOfficialProxy(ctx context.Context) error {
	port := m.store.Get().PortForImpl(config.ImplOfficial)
	if res, err := m.helper.WarpCLI(ctx, "mode-proxy", ""); err != nil {
		return fmt.Errorf("set warp proxy mode failed: %w (%s)", err, strings.TrimSpace(res.Stderr))
	}
	if res, err := m.helper.WarpCLI(ctx, "proxy-port", fmt.Sprintf("%d", port)); err != nil {
		return fmt.Errorf("set warp proxy port %d failed: %w (%s)", port, err, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// ConnectOfficial enforces local proxy mode first, then connects official WARP.
func (m *Manager) ConnectOfficial(ctx context.Context) error {
	if err := m.ConfigureOfficialProxy(ctx); err != nil {
		m.logs.Add(logging.SourceWARP, logging.LevelError, "connect", err.Error())
		return err
	}
	res, err := m.helper.WarpCLI(ctx, "connect", "")
	if err != nil {
		msg := fmt.Sprintf("warp-cli connect failed: %v (%s)", err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceWARP, logging.LevelError, "connect", msg)
		return errors.New(msg)
	}
	m.logs.Add(logging.SourceWARP, logging.LevelInfo, "connect", "official WARP connected in local proxy mode")
	return nil
}

// DisconnectOfficial disconnects official WARP.
func (m *Manager) DisconnectOfficial(ctx context.Context) error {
	res, err := m.helper.WarpCLI(ctx, "disconnect", "")
	if err != nil {
		msg := fmt.Sprintf("warp-cli disconnect failed: %v (%s)", err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceWARP, logging.LevelError, "disconnect", msg)
		return errors.New(msg)
	}
	m.logs.Add(logging.SourceWARP, logging.LevelInfo, "disconnect", "official WARP disconnected")
	return nil
}

// ControlOfficialService starts, stops, or restarts warp-svc.
func (m *Manager) ControlOfficialService(ctx context.Context, action string) error {
	if action != "start" && action != "stop" && action != "restart" {
		return fmt.Errorf("invalid action: %q", action)
	}
	res, err := m.helper.ServiceAction(ctx, OfficialServiceName, action)
	if err != nil {
		msg := fmt.Sprintf("warp-svc %s failed: %v (%s)", action, err, strings.TrimSpace(res.Stderr))
		m.logs.Add(logging.SourceWARP, logging.LevelError, action, msg)
		return errors.New(msg)
	}
	m.logs.Add(logging.SourceWARP, logging.LevelInfo, action, fmt.Sprintf("warp-svc %s succeeded", action))
	return nil
}

// OfficialLogs reads warp-svc logs via journalctl.
func (m *Manager) OfficialLogs(ctx context.Context, lines int) (string, error) {
	out, err := m.helper.JournalLogs(ctx, OfficialServiceName, lines)
	return logging.Redact(out), err
}

// SwitchImplementation safely switches between Official WARP, usque full SOCKS5, and usque L4-SOCKS:
// 1. Starts the target implementation on its own dedicated localhost port (no port collision).
// 2. Verifies real SOCKS5 connectivity through the new port before committing.
// 3. Updates persisted active implementation (caller updates HY2 outbound).
// 4. Stops the previous implementation only after the new one is verified.
func (m *Manager) SwitchImplementation(ctx context.Context, target config.Implementation, verify ProxyVerifier) (int, error) {
	st := m.store.Get()
	prevImpl := st.WARPImpl

	if target == config.ImplNone {
		if err := m.store.Update(func(s *config.AppState) error {
			s.WARPImpl = config.ImplNone
			return nil
		}); err != nil {
			return 0, err
		}
		m.stopImplBestEffort(ctx, prevImpl)
		return 0, nil
	}

	targetPort := st.PortForImpl(target)
	if targetPort == 0 {
		return 0, fmt.Errorf("unsupported WARP implementation: %q", target)
	}

	// Ensure no port collision across implementations.
	if st.WARPPorts.Official == st.WARPPorts.UsqueSocks ||
		st.WARPPorts.Official == st.WARPPorts.UsqueL4 ||
		st.WARPPorts.UsqueSocks == st.WARPPorts.UsqueL4 {
		return 0, errors.New("WARP implementation ports must be distinct to avoid conflicts")
	}

	// If switching between usque-socks and usque-l4, they share the same systemd unit so restart with new mode & dedicated port.
	switch target {
	case config.ImplOfficial:
		if err := m.ConnectOfficial(ctx); err != nil {
			return 0, err
		}
	case config.ImplUsqueSocks:
		if err := m.usque.StartMode(ctx, "socks", targetPort); err != nil {
			return 0, err
		}
	case config.ImplUsqueL4:
		if err := m.usque.StartMode(ctx, "l4-socks", targetPort); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("unsupported WARP implementation: %q", target)
	}

	addr := fmt.Sprintf("127.0.0.1:%d", targetPort)
	if err := waitPortListening(ctx, addr, 10*time.Second); err != nil {
		m.rollbackStart(ctx, target, prevImpl)
		return 0, fmt.Errorf("new WARP implementation %s did not listen on %s: %w", target, addr, err)
	}

	if verify != nil {
		var verifyErr error
		for attempt := 0; attempt < 3; attempt++ {
			verifyErr = verify(ctx, addr)
			if verifyErr == nil {
				break
			}
			select {
			case <-ctx.Done():
				m.rollbackStart(ctx, target, prevImpl)
				return 0, ctx.Err()
			case <-time.After(1500 * time.Millisecond):
			}
		}
		if verifyErr != nil {
			m.rollbackStart(ctx, target, prevImpl)
			return 0, fmt.Errorf("connectivity check failed on %s (%s): %w", target, addr, verifyErr)
		}
	}

	if err := m.store.Update(func(s *config.AppState) error {
		s.WARPImpl = target
		return nil
	}); err != nil {
		return 0, err
	}

	// Stop old implementation if it uses a different daemon.
	if prevImpl != target && prevImpl != config.ImplNone {
		if !(isUsque(prevImpl) && isUsque(target)) {
			m.stopImplBestEffort(ctx, prevImpl)
		}
	}

	m.logs.Add(logging.SourceWARP, logging.LevelInfo, "switch", fmt.Sprintf("switched active WARP implementation from %s to %s (%s)", prevImpl, target, addr))
	return targetPort, nil
}

func (m *Manager) rollbackStart(ctx context.Context, failed, prev config.Implementation) {
	if failed == config.ImplOfficial {
		_ = m.DisconnectOfficial(ctx)
	} else if isUsque(failed) {
		if isUsque(prev) {
			mode := "socks"
			if prev == config.ImplUsqueL4 {
				mode = "l4-socks"
			}
			_ = m.usque.StartMode(ctx, mode, m.store.Get().PortForImpl(prev))
		} else {
			_ = m.usque.ControlService(ctx, "stop")
		}
	}
}

func (m *Manager) stopImplBestEffort(ctx context.Context, impl config.Implementation) {
	switch impl {
	case config.ImplOfficial:
		_ = m.DisconnectOfficial(ctx)
	case config.ImplUsqueSocks, config.ImplUsqueL4:
		_ = m.usque.ControlService(ctx, "stop")
	}
}

func isUsque(impl config.Implementation) bool {
	return impl == config.ImplUsqueSocks || impl == config.ImplUsqueL4
}

func waitPortListening(ctx context.Context, addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		d := net.Dialer{Timeout: 500 * time.Millisecond}
		conn, err := d.DialContext(ctx, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	return fmt.Errorf("timeout waiting for %s", addr)
}
