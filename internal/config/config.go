package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Build-time version metadata injected via -ldflags.
var (
	Version   = "0.1.0-dev"
	Commit    = "none"
	BuildDate = "unknown"
	RepoOwner = "Swebersmith"
	RepoName  = "WARP-Manager"
)

// Implementation identifies the active WARP client implementation.
type Implementation string

const (
	ImplNone       Implementation = "none"
	ImplOfficial   Implementation = "official"
	ImplUsqueSocks Implementation = "usque-socks"
	ImplUsqueL4    Implementation = "usque-l4"
)

// RoutingMode determines how Hysteria2 routes traffic with respect to WARP.
type RoutingMode string

const (
	ModeDirect RoutingMode = "direct"
	ModeSmart  RoutingMode = "smart"
	ModeGlobal RoutingMode = "global"
)

// UDPPolicy determines how UDP is handled in Global WARP mode when the WARP backend lacks UDP support.
type UDPPolicy string

const (
	UDPPolicyDirect UDPPolicy = "direct"
	UDPPolicyReject UDPPolicy = "reject"
)

// FailoverAction determines what happens when WARP fails health checks.
type FailoverAction string

const (
	FailoverDirect FailoverAction = "direct"
	FailoverBlock  FailoverAction = "block"
)

// RuleAction defines the routing target of a rule.
type RuleAction string

const (
	ActionDirect RuleAction = "DIRECT"
	ActionWARP   RuleAction = "WARP"
	ActionReject RuleAction = "REJECT"
)

// RuleType defines what a routing rule matches.
type RuleType string

const (
	RuleTypeDomain       RuleType = "domain"
	RuleTypeDomainSuffix RuleType = "domain_suffix"
	RuleTypeIP           RuleType = "ip"
	RuleTypeCIDR         RuleType = "cidr"
)

// RuleProto defines the transport protocol filter.
type RuleProto string

const (
	ProtoAll RuleProto = "all"
	ProtoTCP RuleProto = "tcp"
	ProtoUDP RuleProto = "udp"
)

// RoutingRule represents a single user-configurable routing rule.
type RoutingRule struct {
	ID       string     `json:"id"`
	Group    string     `json:"group"`
	Type     RuleType   `json:"type"`
	Value    string     `json:"value"`
	Proto    RuleProto  `json:"proto"`
	Action   RuleAction `json:"action"`
	Enabled  bool       `json:"enabled"`
	Priority int        `json:"priority"`
	Comment  string     `json:"comment,omitempty"`
}

// FailoverConfig configures health checking and automatic fallback.
type FailoverConfig struct {
	Enabled           bool           `json:"enabled"`
	CheckIntervalSec  int            `json:"check_interval_sec"`
	TimeoutSec        int            `json:"timeout_sec"`
	FailureThreshold  int            `json:"failure_threshold"`
	RecoveryThreshold int            `json:"recovery_threshold"`
	CooldownSec       int            `json:"cooldown_sec"`
	Action            FailoverAction `json:"action"`
	AutoRecover       bool           `json:"auto_recover"`
}

// FailoverRuntime records current failover status.
type FailoverRuntime struct {
	InFailover        bool        `json:"in_failover"`
	PreviousMode      RoutingMode `json:"previous_mode,omitempty"`
	ConsecutiveFails  int         `json:"consecutive_fails"`
	ConsecutivePasses int         `json:"consecutive_passes"`
	LastCheckAt       time.Time   `json:"last_check_at,omitempty"`
	LastSwitchAt      time.Time   `json:"last_switch_at,omitempty"`
	LastError         string      `json:"last_error,omitempty"`
}

// HysteriaConfig stores detected or user-overridden Hysteria2 locations.
type HysteriaConfig struct {
	ServiceName    string `json:"service_name"`
	ConfigPath     string `json:"config_path"`
	BinaryPath     string `json:"binary_path"`
	ManualOverride bool   `json:"manual_override"`
	OutboundName   string `json:"outbound_name"`
	InitialBackup  string `json:"initial_backup,omitempty"`
	Integrated     bool   `json:"integrated"`
}

// WARPPorts stores dedicated localhost ports for each implementation to avoid port conflicts.
type WARPPorts struct {
	Official   int `json:"official"`
	UsqueSocks int `json:"usque_socks"`
	UsqueL4    int `json:"usque_l4"`
}

// UsqueSettings stores usque runtime options.
type UsqueSettings struct {
	BinaryPath string `json:"binary_path"`
	ConfigPath string `json:"config_path"`
	DeviceName string `json:"device_name"`
	Username   string `json:"username,omitempty"`
	Password   string `json:"password,omitempty"`
	DNS        string `json:"dns,omitempty"`
}

// PanelSettings holds panel server settings.
type PanelSettings struct {
	ListenAddr       string `json:"listen_addr"`
	DataDir          string `json:"data_dir"`
	HelperPath       string `json:"helper_path"`
	UseSudoForHelper bool   `json:"use_sudo_for_helper"`
	SessionTTLHours  int    `json:"session_ttl_hours"`
	TrustProxy       bool   `json:"trust_proxy"`
	Language         string `json:"language"`
	Theme            string `json:"theme"`
}

// AuthRecord stores the admin credentials hash.
type AuthRecord struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// AppState is the persisted root state saved in state.json.
type AppState struct {
	Panel         PanelSettings   `json:"panel"`
	WARPImpl      Implementation  `json:"warp_impl"`
	WARPPorts     WARPPorts       `json:"warp_ports"`
	Usque         UsqueSettings   `json:"usque"`
	Hysteria      HysteriaConfig  `json:"hysteria"`
	RoutingMode   RoutingMode     `json:"routing_mode"`
	GlobalUDP     UDPPolicy       `json:"global_udp"`
	Rules         []RoutingRule   `json:"rules"`
	Failover      FailoverConfig  `json:"failover"`
	FailoverState FailoverRuntime `json:"failover_state"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// DefaultState returns safe, conservative defaults.
func DefaultState(dataDir string) AppState {
	if dataDir == "" {
		dataDir = "/var/lib/warp-manager"
	}
	return AppState{
		Panel: PanelSettings{
			ListenAddr:       "127.0.0.1:18080",
			DataDir:          dataDir,
			HelperPath:       "/usr/local/libexec/warp-manager-helper",
			UseSudoForHelper: true,
			SessionTTLHours:  24,
			TrustProxy:       true,
			Language:         "zh",
			Theme:            "light",
		},
		WARPImpl: ImplNone,
		WARPPorts: WARPPorts{
			Official:   40000,
			UsqueSocks: 40001,
			UsqueL4:    40002,
		},
		Usque: UsqueSettings{
			BinaryPath: "/usr/local/bin/usque",
			ConfigPath: "/etc/warp-manager/usque/config.json",
			DeviceName: "warp-manager",
		},
		Hysteria: HysteriaConfig{
			ServiceName:  "hysteria-server",
			ConfigPath:   "/etc/hysteria/config.yaml",
			BinaryPath:   "/usr/local/bin/hysteria",
			OutboundName: "warp_manager_warp",
		},
		RoutingMode: ModeDirect,
		GlobalUDP:   UDPPolicyDirect,
		Rules: []RoutingRule{
			{
				ID:       "preset-tg-api-my",
				Group:    "telegram_api",
				Type:     RuleTypeDomain,
				Value:    "my.telegram.org",
				Proto:    ProtoAll,
				Action:   ActionWARP,
				Enabled:  true,
				Priority: 10,
				Comment:  "Recommended default: my.telegram.org via WARP",
			},
		},
		Failover: FailoverConfig{
			Enabled:           false, // Explicitly disabled by default
			CheckIntervalSec:  30,
			TimeoutSec:        8,
			FailureThreshold:  3,
			RecoveryThreshold: 3,
			CooldownSec:       120,
			Action:            FailoverDirect,
			AutoRecover:       true,
		},
		UpdatedAt: time.Now().UTC(),
	}
}

// ActivePort returns the dedicated local SOCKS5 port for a given WARP implementation.
func (s AppState) PortForImpl(impl Implementation) int {
	switch impl {
	case ImplOfficial:
		if s.WARPPorts.Official > 0 {
			return s.WARPPorts.Official
		}
		return 40000
	case ImplUsqueSocks:
		if s.WARPPorts.UsqueSocks > 0 {
			return s.WARPPorts.UsqueSocks
		}
		return 40001
	case ImplUsqueL4:
		if s.WARPPorts.UsqueL4 > 0 {
			return s.WARPPorts.UsqueL4
		}
		return 40002
	default:
		return 0
	}
}

// SupportsUDP reports whether the given WARP implementation supports SOCKS5 UDP ASSOCIATE.
func SupportsUDP(impl Implementation) bool {
	switch impl {
	case ImplUsqueSocks:
		return true
	case ImplOfficial, ImplUsqueL4:
		// Official warp-cli local proxy is TCP-focused in many setups; usque l4-socks is strictly TCP-only.
		return false
	default:
		return false
	}
}

// Store manages thread-safe atomic persistence of state.json and auth.json.
type Store struct {
	mu        sync.RWMutex
	dataDir   string
	statePath string
	authPath  string
	state     AppState
}

// OpenStore initializes or loads state from dataDir.
func OpenStore(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	st := &Store{
		dataDir:   dataDir,
		statePath: filepath.Join(dataDir, "state.json"),
		authPath:  filepath.Join(dataDir, "auth.json"),
		state:     DefaultState(dataDir),
	}
	if data, err := os.ReadFile(st.statePath); err == nil {
		var loaded AppState
		if err := json.Unmarshal(data, &loaded); err != nil {
			return nil, fmt.Errorf("parse state.json: %w", err)
		}
		st.mergeDefaults(&loaded)
		st.state = loaded
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read state.json: %w", err)
	} else {
		if err := st.saveLocked(); err != nil {
			return nil, err
		}
	}
	return st, nil
}

func (s *Store) mergeDefaults(st *AppState) {
	def := DefaultState(s.dataDir)
	if st.Panel.ListenAddr == "" {
		st.Panel.ListenAddr = def.Panel.ListenAddr
	}
	if st.Panel.DataDir == "" {
		st.Panel.DataDir = s.dataDir
	}
	if st.Panel.HelperPath == "" {
		st.Panel.HelperPath = def.Panel.HelperPath
	}
	if st.Panel.SessionTTLHours <= 0 {
		st.Panel.SessionTTLHours = def.Panel.SessionTTLHours
	}
	if st.Panel.Language == "" {
		st.Panel.Language = def.Panel.Language
	}
	if st.Panel.Theme == "" {
		st.Panel.Theme = def.Panel.Theme
	}
	if st.WARPPorts.Official == 0 {
		st.WARPPorts.Official = def.WARPPorts.Official
	}
	if st.WARPPorts.UsqueSocks == 0 {
		st.WARPPorts.UsqueSocks = def.WARPPorts.UsqueSocks
	}
	if st.WARPPorts.UsqueL4 == 0 {
		st.WARPPorts.UsqueL4 = def.WARPPorts.UsqueL4
	}
	if st.Usque.BinaryPath == "" {
		st.Usque.BinaryPath = def.Usque.BinaryPath
	}
	if st.Usque.ConfigPath == "" {
		st.Usque.ConfigPath = def.Usque.ConfigPath
	}
	if st.Usque.DeviceName == "" {
		st.Usque.DeviceName = def.Usque.DeviceName
	}
	if st.Hysteria.OutboundName == "" {
		st.Hysteria.OutboundName = def.Hysteria.OutboundName
	}
	if st.RoutingMode == "" {
		st.RoutingMode = ModeDirect
	}
	if st.GlobalUDP == "" {
		st.GlobalUDP = UDPPolicyDirect
	}
	if st.Failover.CheckIntervalSec <= 0 {
		st.Failover.CheckIntervalSec = def.Failover.CheckIntervalSec
	}
	if st.Failover.TimeoutSec <= 0 {
		st.Failover.TimeoutSec = def.Failover.TimeoutSec
	}
	if st.Failover.FailureThreshold <= 0 {
		st.Failover.FailureThreshold = def.Failover.FailureThreshold
	}
	if st.Failover.RecoveryThreshold <= 0 {
		st.Failover.RecoveryThreshold = def.Failover.RecoveryThreshold
	}
	if st.Failover.CooldownSec <= 0 {
		st.Failover.CooldownSec = def.Failover.CooldownSec
	}
	if st.Failover.Action == "" {
		st.Failover.Action = FailoverDirect
	}
}

// DataDir returns the store directory.
func (s *Store) DataDir() string {
	return s.dataDir
}

// Get returns a deep copy of the current state.
func (s *Store) Get() AppState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.state
	cp.Rules = append([]RoutingRule(nil), s.state.Rules...)
	return cp
}

// Update mutates state atomically and persists to disk.
func (s *Store) Update(fn func(*AppState) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	draft := s.state
	draft.Rules = append([]RoutingRule(nil), s.state.Rules...)
	if err := fn(&draft); err != nil {
		return err
	}
	draft.UpdatedAt = time.Now().UTC()
	prev := s.state
	s.state = draft
	if err := s.saveLocked(); err != nil {
		s.state = prev
		return err
	}
	return nil
}

func (s *Store) saveLocked() error {
	data, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	return AtomicWriteFile(s.statePath, data, 0o600)
}

// LoadAuth reads auth.json.
func (s *Store) LoadAuth() (AuthRecord, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, err := os.ReadFile(s.authPath)
	if err != nil {
		return AuthRecord{}, err
	}
	var rec AuthRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return AuthRecord{}, fmt.Errorf("parse auth.json: %w", err)
	}
	return rec, nil
}

// SaveAuth atomically persists auth.json with 0600 permissions.
func (s *Store) SaveAuth(rec AuthRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal auth: %w", err)
	}
	return AtomicWriteFile(s.authPath, data, 0o600)
}

// AtomicWriteFile writes data to a temporary file in the same directory, syncs, and renames.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("atomic rename: %w", err)
	}
	cleanup = false
	return nil
}
