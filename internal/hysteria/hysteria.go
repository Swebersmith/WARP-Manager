package hysteria

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Swebersmith/WARP-Manager/internal/cmdexec"
	"github.com/Swebersmith/WARP-Manager/internal/config"
	"github.com/Swebersmith/WARP-Manager/internal/helperclient"
	"github.com/Swebersmith/WARP-Manager/internal/logging"
	"github.com/Swebersmith/WARP-Manager/internal/routing"
	"gopkg.in/yaml.v3"
)

const managedMarker = "warp-manager:managed"

var (
	ErrACLModeConflict = errors.New("existing Hysteria2 config uses acl.file, acl.rules, or acl.rulesFile; refusing to overwrite automatically")
	ErrNotDetected     = errors.New("Hysteria2 configuration file not found")
	execConfigFlagRe   = regexp.MustCompile(`(?:-c|--config)[=\s]+([^\s"']+)`)
)

// Status describes the detected Hysteria2 installation and configuration summary.
type Status struct {
	Installed           bool     `json:"installed"`
	Version             string   `json:"version"`
	BinaryPath          string   `json:"binary_path"`
	ServiceName         string   `json:"service_name"`
	ServiceActive       bool     `json:"service_active"`
	ServiceState        string   `json:"service_state"`
	ConfigPath          string   `json:"config_path"`
	ConfigExists        bool     `json:"config_exists"`
	Listen              string   `json:"listen"`
	ACLMode             string   `json:"acl_mode"` // "none", "inline", "file", "rules", "rulesFile"
	ACLConflict         bool     `json:"acl_conflict"`
	OutboundNames       []string `json:"outbound_names"`
	ManagedOutbound     bool     `json:"managed_outbound"`
	ManagedOutboundAddr string   `json:"managed_outbound_addr,omitempty"`
	ManagedRuleCount    int      `json:"managed_rule_count"`
	ManagedRules        []string `json:"managed_rules,omitempty"`
	UserRuleCount       int      `json:"user_rule_count"`
	Integrated          bool     `json:"integrated"`
}

// ApplyParams defines parameters for applying WARP routing to Hysteria2 config.
type ApplyParams struct {
	Mode            config.RoutingMode
	WARPPort        int
	WARPUsername    string
	WARPPassword    string
	WARPSupportsUDP bool
	GlobalUDP       config.UDPPolicy
	FailoverBlock   bool
	Rules           []config.RoutingRule
	SkipRestart     bool
}

// BackupEntry represents a stored Hysteria2 config backup.
type BackupEntry struct {
	Name      string    `json:"name"`
	Path      string    `json:"path"`
	Size      int64     `json:"size"`
	CreatedAt time.Time `json:"created_at"`
}

// Manager handles Hysteria2 detection, safe YAML patching, backup, validation, and rollback.
type Manager struct {
	mu     sync.Mutex // Serializes concurrent YAML modifications and restarts
	runner cmdexec.Runner
	helper *helperclient.Client
	store  *config.Store
	logs   *logging.Store
}

// NewManager creates a Hysteria2 integration manager.
func NewManager(runner cmdexec.Runner, helper *helperclient.Client, store *config.Store, logs *logging.Store) *Manager {
	return &Manager{
		runner: runner,
		helper: helper,
		store:  store,
		logs:   logs,
	}
}

// Detect discovers Hysteria2 binary, systemd service, config path, and parses non-sensitive config details.
func (m *Manager) Detect(ctx context.Context) Status {
	st := m.store.Get()
	hy := st.Hysteria
	if hy.OutboundName == "" {
		hy.OutboundName = "warp_manager_warp"
	}

	out := Status{
		BinaryPath:  hy.BinaryPath,
		ServiceName: hy.ServiceName,
		ConfigPath:  hy.ConfigPath,
		Integrated:  hy.Integrated,
	}

	// 1. Detect binary
	if !hy.ManualOverride || out.BinaryPath == "" {
		for _, candidate := range []string{"hysteria", "/usr/local/bin/hysteria", "/usr/bin/hysteria"} {
			if p, err := m.runner.LookPath(candidate); err == nil {
				out.BinaryPath = p
				out.Installed = true
				break
			}
		}
	} else {
		if _, err := m.runner.LookPath(out.BinaryPath); err == nil {
			out.Installed = true
		}
	}

	if out.Installed {
		if res, err := m.runner.Run(ctx, out.BinaryPath, "version"); err == nil {
			for _, line := range strings.Split(res.Stdout, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "Version:") {
					out.Version = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Version:"))
					break
				}
			}
			if out.Version == "" {
				firstLine := strings.Split(strings.TrimSpace(res.Stdout), "\n")[0]
				out.Version = strings.TrimSpace(firstLine)
			}
		}
	}

	// 2. Detect systemd service name
	if !hy.ManualOverride {
		if detected := m.detectServiceName(ctx); detected != "" {
			out.ServiceName = detected
		}
	}
	if out.ServiceName == "" {
		out.ServiceName = "hysteria-server"
	}

	if res, err := m.runner.Run(ctx, "systemctl", "is-active", out.ServiceName); err == nil {
		out.ServiceState = strings.TrimSpace(res.Stdout)
		out.ServiceActive = out.ServiceState == "active"
	} else {
		state := strings.TrimSpace(res.Stdout)
		if state == "" {
			state = "inactive"
		}
		out.ServiceState = state
	}

	// 3. Detect config path from systemd ExecStart if not manually overridden
	if !hy.ManualOverride {
		if cfgFromUnit := m.detectConfigPathFromUnit(ctx, out.ServiceName); cfgFromUnit != "" {
			out.ConfigPath = cfgFromUnit
		}
		if out.ConfigPath == "" {
			for _, p := range []string{"/etc/hysteria/config.yaml", "/etc/hysteria/server.yaml", "/etc/hysteria/config.yml"} {
				if _, err := os.Stat(p); err == nil {
					out.ConfigPath = p
					break
				}
			}
		}
	}

	// 4. Inspect YAML config (via direct read or helper)
	if out.ConfigPath != "" {
		raw, err := m.readConfig(ctx, out.ConfigPath)
		if err == nil && len(strings.TrimSpace(raw)) > 0 {
			out.ConfigExists = true
			inspectYAML(raw, hy.OutboundName, &out)
		}
	}
	return out
}

func (m *Manager) detectServiceName(ctx context.Context) string {
	res, err := m.runner.Run(ctx, "systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager")
	if err == nil {
		for _, line := range strings.Split(res.Stdout, "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			unit := strings.TrimSuffix(fields[0], ".service")
			lower := strings.ToLower(unit)
			if lower == "hysteria-server" || strings.HasPrefix(lower, "hysteria-server@") || lower == "hysteria" || lower == "hy2" {
				return unit
			}
		}
	}
	return ""
}

func (m *Manager) detectConfigPathFromUnit(ctx context.Context, unit string) string {
	res, err := m.runner.Run(ctx, "systemctl", "show", "-p", "ExecStart", "--value", unit)
	if err != nil {
		return ""
	}
	matches := execConfigFlagRe.FindStringSubmatch(res.Stdout)
	if len(matches) >= 2 {
		return strings.TrimRight(matches[1], ";}")
	}
	return ""
}

func (m *Manager) readConfig(ctx context.Context, path string) (string, error) {
	if b, err := os.ReadFile(path); err == nil {
		return string(b), nil
	}
	if m.helper != nil {
		return m.helper.ReadHY2Config(ctx, path)
	}
	return "", ErrNotDetected
}

func inspectYAML(raw, outboundName string, out *Status) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil || len(doc.Content) == 0 {
		return
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return
	}
	if listen := findMapVal(root, "listen"); listen != nil && listen.Kind == yaml.ScalarNode {
		out.Listen = listen.Value
	}
	if obs := findMapVal(root, "outbounds"); obs != nil && obs.Kind == yaml.SequenceNode {
		for _, item := range obs.Content {
			if name := findMapVal(item, "name"); name != nil && name.Kind == yaml.ScalarNode {
				out.OutboundNames = append(out.OutboundNames, name.Value)
				if name.Value == outboundName {
					out.ManagedOutbound = true
					if s5 := findMapVal(item, "socks5"); s5 != nil {
						if addr := findMapVal(s5, "addr"); addr != nil && addr.Kind == yaml.ScalarNode {
							out.ManagedOutboundAddr = addr.Value
						}
					}
				}
			}
		}
	}
	out.ACLMode = "none"
	if acl := findMapVal(root, "acl"); acl != nil && acl.Kind == yaml.MappingNode {
		if findMapVal(acl, "file") != nil {
			out.ACLMode = "file"
			out.ACLConflict = true
		} else if findMapVal(acl, "rules") != nil {
			out.ACLMode = "rules"
			out.ACLConflict = true
		} else if findMapVal(acl, "rulesFile") != nil {
			out.ACLMode = "rulesFile"
			out.ACLConflict = true
		} else if inl := findMapVal(acl, "inline"); inl != nil && inl.Kind == yaml.SequenceNode {
			out.ACLMode = "inline"
			for _, item := range inl.Content {
				if isManagedRuleNode(item) {
					out.ManagedRuleCount++
					out.ManagedRules = append(out.ManagedRules, item.Value)
				} else {
					out.UserRuleCount++
				}
			}
		}
	}
}

// PatchConfigYAML safely edits a Hysteria2 YAML document using yaml.Node AST.
// It preserves all unrelated fields (TLS, auth, obfs, bandwidth, masquerade, comments, user outbounds, user acl.inline rules).
func PatchConfigYAML(originalYAML string, outboundName string, params ApplyParams) (string, error) {
	if outboundName == "" {
		outboundName = "warp_manager_warp"
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(originalYAML), &doc); err != nil {
		return "", fmt.Errorf("invalid Hysteria2 YAML: %w", err)
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return "", errors.New("Hysteria2 config root must be a YAML mapping")
	}
	root := doc.Content[0]

	// Check for conflicting ACL syntax (file / rules / rulesFile) when WARP routing is active.
	aclNode := findMapVal(root, "acl")
	if params.Mode != config.ModeDirect && aclNode != nil && aclNode.Kind == yaml.MappingNode {
		if findMapVal(aclNode, "file") != nil || findMapVal(aclNode, "rules") != nil || findMapVal(aclNode, "rulesFile") != nil {
			return "", ErrACLModeConflict
		}
	}

	// Compile target inline ACL rules.
	compiledRules, err := routing.CompileHY2Inline(params.Rules, routing.CompileOptions{
		Mode:            params.Mode,
		OutboundName:    outboundName,
		WarpSupportsUDP: params.WARPSupportsUDP,
		GlobalUDP:       params.GlobalUDP,
		FailoverBlock:   params.FailoverBlock,
	})
	if err != nil {
		return "", err
	}

	// 1. Update outbounds (preserve all user-defined outbounds; upsert or remove only managed outbound).
	if params.Mode == config.ModeDirect {
		removeManagedOutbound(root, outboundName)
	} else {
		if params.WARPPort < 1024 || params.WARPPort > 65535 {
			return "", fmt.Errorf("invalid WARP port %d", params.WARPPort)
		}
		upsertManagedOutbound(root, outboundName, params.WARPPort, params.WARPUsername, params.WARPPassword)
	}

	// 2. Update acl.inline (preserve all unmanaged user rules!).
	updateManagedACL(root, compiledRules)

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return "", fmt.Errorf("encode patched YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", err
	}
	result := buf.String()

	// Validate generated YAML is parseable and structurally sound.
	if err := ValidateYAML(result); err != nil {
		return "", fmt.Errorf("post-patch YAML validation failed: %w", err)
	}
	return result, nil
}

// ValidateYAML performs structural validation on a Hysteria2 server config.
func ValidateYAML(content string) error {
	var parsed map[string]any
	if err := yaml.Unmarshal([]byte(content), &parsed); err != nil {
		return fmt.Errorf("YAML syntax error: %w", err)
	}
	if len(parsed) == 0 {
		return errors.New("empty YAML configuration")
	}
	// Verify outbounds uniqueness if present.
	if rawObs, ok := parsed["outbounds"]; ok && rawObs != nil {
		list, ok := rawObs.([]any)
		if !ok {
			return errors.New("outbounds must be a sequence")
		}
		seen := map[string]bool{}
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				return errors.New("each outbound entry must be a mapping")
			}
			name, _ := m["name"].(string)
			if name == "" {
				return errors.New("outbound entry missing name")
			}
			if seen[name] {
				return fmt.Errorf("duplicate outbound name %q", name)
			}
			seen[name] = true
		}
	}
	// Verify mutually exclusive ACL fields.
	if rawACL, ok := parsed["acl"]; ok && rawACL != nil {
		m, ok := rawACL.(map[string]any)
		if !ok {
			return errors.New("acl must be a mapping")
		}
		count := 0
		for _, k := range []string{"inline", "file", "rules", "rulesFile"} {
			if v, exists := m[k]; exists && v != nil {
				count++
			}
		}
		if count > 1 {
			return errors.New("acl cannot specify multiple mutually exclusive sources (inline/file/rules/rulesFile)")
		}
	}
	return nil
}

// Apply safely backs up, patches, writes, restarts Hysteria2, checks health, and rolls back automatically on failure.
func (m *Manager) Apply(ctx context.Context, params ApplyParams) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	st := m.store.Get()
	cfgPath := st.Hysteria.ConfigPath
	serviceName := st.Hysteria.ServiceName
	outboundName := st.Hysteria.OutboundName
	if outboundName == "" {
		outboundName = "warp_manager_warp"
	}
	if cfgPath == "" {
		return ErrNotDetected
	}

	originalYAML, err := m.readConfig(ctx, cfgPath)
	if err != nil {
		return fmt.Errorf("read current Hysteria2 config: %w", err)
	}

	// Create backup before any modification.
	backupPath, err := m.saveBackup(originalYAML, st.Hysteria.InitialBackup == "")
	if err != nil {
		return fmt.Errorf("backup Hysteria2 config: %w", err)
	}
	if st.Hysteria.InitialBackup == "" {
		_ = m.store.Update(func(s *config.AppState) error {
			s.Hysteria.InitialBackup = backupPath
			return nil
		})
	}

	patchedYAML, err := PatchConfigYAML(originalYAML, outboundName, params)
	if err != nil {
		m.logs.Add(logging.SourceConfig, logging.LevelError, "hy2-patch", err.Error())
		return err
	}

	if err := m.helper.WriteHY2Config(ctx, cfgPath, patchedYAML); err != nil {
		m.logs.Add(logging.SourceConfig, logging.LevelError, "hy2-write", err.Error())
		return err
	}

	if !params.SkipRestart {
		if err := m.restartAndCheckHealth(ctx, serviceName); err != nil {
			m.logs.Add(logging.SourceConfig, logging.LevelError, "hy2-rollback", fmt.Sprintf("Hysteria2 failed health check after change (%v); rolling back to %s", err, filepath.Base(backupPath)))
			// Automatic rollback
			if rbErr := m.helper.WriteHY2Config(ctx, cfgPath, originalYAML); rbErr != nil {
				return fmt.Errorf("Hysteria2 restart failed (%v) AND rollback write failed (%v)", err, rbErr)
			}
			_, _ = m.helper.ServiceAction(ctx, serviceName, "restart")
			return fmt.Errorf("Hysteria2 restart health check failed, automatically rolled back: %w", err)
		}
	}

	_ = m.store.Update(func(s *config.AppState) error {
		s.Hysteria.Integrated = params.Mode != config.ModeDirect
		return nil
	})
	m.logs.Add(logging.SourceConfig, logging.LevelInfo, "hy2-apply", fmt.Sprintf("applied Hysteria2 routing mode=%s (backup=%s)", params.Mode, filepath.Base(backupPath)))
	return nil
}

// RestoreBackup restores a previously saved Hysteria2 YAML backup and restarts the service.
func (m *Manager) RestoreBackup(ctx context.Context, backupName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if strings.Contains(backupName, "/") || strings.Contains(backupName, "\\") || strings.Contains(backupName, "..") {
		return errors.New("invalid backup name")
	}
	st := m.store.Get()
	backupPath := filepath.Join(m.backupDir(), backupName)
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return fmt.Errorf("read backup %s: %w", backupName, err)
	}
	if err := ValidateYAML(string(data)); err != nil {
		return fmt.Errorf("backup YAML invalid: %w", err)
	}
	if err := m.helper.WriteHY2Config(ctx, st.Hysteria.ConfigPath, string(data)); err != nil {
		return err
	}
	if err := m.restartAndCheckHealth(ctx, st.Hysteria.ServiceName); err != nil {
		return fmt.Errorf("restored backup file, but Hysteria2 restart failed: %w", err)
	}
	m.logs.Add(logging.SourceConfig, logging.LevelInfo, "hy2-restore", fmt.Sprintf("restored Hysteria2 config from backup %s", backupName))
	return nil
}

// ListBackups returns all stored Hysteria2 YAML backups newest-first.
func (m *Manager) ListBackups() ([]BackupEntry, error) {
	dir := m.backupDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []BackupEntry{}, nil
		}
		return nil, err
	}
	out := make([]BackupEntry, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		e := entries[i]
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, BackupEntry{
			Name:      e.Name(),
			Path:      filepath.Join(dir, e.Name()),
			Size:      info.Size(),
			CreatedAt: info.ModTime().UTC(),
		})
	}
	return out, nil
}

// Logs reads Hysteria2 systemd journal output.
func (m *Manager) Logs(ctx context.Context, lines int) (string, error) {
	unit := m.store.Get().Hysteria.ServiceName
	if unit == "" {
		unit = "hysteria-server"
	}
	out, err := m.helper.JournalLogs(ctx, unit, lines)
	return logging.Redact(out), err
}

func (m *Manager) restartAndCheckHealth(ctx context.Context, serviceName string) error {
	if serviceName == "" {
		serviceName = "hysteria-server"
	}
	res, err := m.helper.ServiceAction(ctx, serviceName, "restart")
	if err != nil {
		return fmt.Errorf("systemctl restart %s failed: %w (%s)", serviceName, err, strings.TrimSpace(res.Stderr))
	}
	// Wait briefly and confirm Hysteria2 did not crash-loop immediately after config reload.
	for i := 0; i < 3; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(600 * time.Millisecond):
		}
		check, err := m.runner.Run(ctx, "systemctl", "is-active", serviceName)
		if err != nil || strings.TrimSpace(check.Stdout) != "active" {
			return fmt.Errorf("service %s is not active after restart (state=%q)", serviceName, strings.TrimSpace(check.Stdout))
		}
	}
	return nil
}

func (m *Manager) backupDir() string {
	return filepath.Join(m.store.DataDir(), "backups", "hy2")
}

func (m *Manager) saveBackup(content string, isInitial bool) (string, error) {
	dir := m.backupDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	ts := time.Now().UTC().Format("20060102-150405")
	name := fmt.Sprintf("config-%s.yaml", ts)
	if isInitial {
		initPath := filepath.Join(dir, "initial-pre-warp.yaml")
		if _, err := os.Stat(initPath); errors.Is(err, os.ErrNotExist) {
			if err := config.AtomicWriteFile(initPath, []byte(content), 0o600); err != nil {
				return "", err
			}
			return initPath, nil
		}
	}
	path := filepath.Join(dir, name)
	if err := config.AtomicWriteFile(path, []byte(content), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// --- YAML AST Helpers ---

func findMapVal(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func setMapVal(m *yaml.Node, key string, val *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = val
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Value: key},
		val,
	)
}

func deleteMapKey(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}

func isManagedRuleNode(n *yaml.Node) bool {
	return n != nil && (strings.Contains(n.LineComment, managedMarker) || strings.Contains(n.HeadComment, managedMarker))
}

func upsertManagedOutbound(root *yaml.Node, outboundName string, port int, username, password string) {
	obs := findMapVal(root, "outbounds")
	if obs == nil || obs.Kind != yaml.SequenceNode {
		obs = &yaml.Node{Kind: yaml.SequenceNode}
		setMapVal(root, "outbounds", obs)
	}

	hasDirect := false
	warpIdx := -1
	for i, item := range obs.Content {
		if nameNode := findMapVal(item, "name"); nameNode != nil {
			if nameNode.Value == "direct" {
				hasDirect = true
			}
			if nameNode.Value == outboundName {
				warpIdx = i
			}
		}
	}

	// Ensure `direct` outbound exists first so default outbound stays direct when no ACL matches.
	if !hasDirect {
		directNode := &yaml.Node{
			Kind: yaml.MappingNode,
			Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Value: "name"},
				{Kind: yaml.ScalarNode, Value: "direct"},
				{Kind: yaml.ScalarNode, Value: "type"},
				{Kind: yaml.ScalarNode, Value: "direct"},
			},
		}
		obs.Content = append([]*yaml.Node{directNode}, obs.Content...)
		if warpIdx >= 0 {
			warpIdx++
		}
	}

	socksCfg := &yaml.Node{
		Kind: yaml.MappingNode,
		Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Value: "addr"},
			{Kind: yaml.ScalarNode, Value: fmt.Sprintf("127.0.0.1:%d", port)},
		},
	}
	if username != "" {
		socksCfg.Content = append(socksCfg.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: "username"},
			&yaml.Node{Kind: yaml.ScalarNode, Value: username},
		)
	}
	if password != "" {
		socksCfg.Content = append(socksCfg.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Value: "password"},
			&yaml.Node{Kind: yaml.ScalarNode, Value: password},
		)
	}

	warpNode := &yaml.Node{
		Kind: yaml.MappingNode,
		Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Value: "name"},
			{Kind: yaml.ScalarNode, Value: outboundName},
			{Kind: yaml.ScalarNode, Value: "type"},
			{Kind: yaml.ScalarNode, Value: "socks5"},
			{Kind: yaml.ScalarNode, Value: "socks5"},
			socksCfg,
		},
	}
	if warpIdx >= 0 {
		obs.Content[warpIdx] = warpNode
	} else {
		obs.Content = append(obs.Content, warpNode)
	}
}

func removeManagedOutbound(root *yaml.Node, outboundName string) {
	obs := findMapVal(root, "outbounds")
	if obs == nil || obs.Kind != yaml.SequenceNode {
		return
	}
	kept := make([]*yaml.Node, 0, len(obs.Content))
	for _, item := range obs.Content {
		if nameNode := findMapVal(item, "name"); nameNode != nil && nameNode.Value == outboundName {
			continue
		}
		kept = append(kept, item)
	}
	obs.Content = kept
}

func updateManagedACL(root *yaml.Node, compiledRules []string) {
	acl := findMapVal(root, "acl")

	// Extract existing user-authored (unmanaged) inline rules so they are preserved.
	var userRules []*yaml.Node
	if acl != nil && acl.Kind == yaml.MappingNode {
		if inl := findMapVal(acl, "inline"); inl != nil && inl.Kind == yaml.SequenceNode {
			for _, item := range inl.Content {
				if !isManagedRuleNode(item) {
					userRules = append(userRules, item)
				}
			}
		}
	}

	// If switching back to native direct (no compiled rules):
	if len(compiledRules) == 0 {
		if acl != nil && acl.Kind == yaml.MappingNode {
			if inl := findMapVal(acl, "inline"); inl != nil {
				if len(userRules) == 0 {
					deleteMapKey(acl, "inline")
					if len(acl.Content) == 0 {
						deleteMapKey(root, "acl")
					}
				} else {
					inl.Content = userRules
				}
			}
		}
		return
	}

	if acl == nil || acl.Kind != yaml.MappingNode {
		acl = &yaml.Node{Kind: yaml.MappingNode}
		setMapVal(root, "acl", acl)
	}

	// Build final inline list:
	// 1. User's pre-existing non-fallback rules first (preserving user's own reject/custom rules)
	// 2. Managed WARP rules (excluding duplicate fallback if user already has one, or placing user's non-fallback above)
	var userPre, userFallback []*yaml.Node
	for _, u := range userRules {
		trim := strings.TrimSpace(u.Value)
		if trim == "direct(all)" || trim == "reject(all)" {
			userFallback = append(userFallback, u)
		} else {
			userPre = append(userPre, u)
		}
	}

	merged := make([]*yaml.Node, 0, len(userPre)+len(compiledRules)+len(userFallback))
	merged = append(merged, userPre...)
	for _, rule := range compiledRules {
		merged = append(merged, &yaml.Node{
			Kind:        yaml.ScalarNode,
			Value:       rule,
			LineComment: "# " + managedMarker,
		})
	}
	if len(userFallback) > 0 && len(compiledRules) > 0 && compiledRules[len(compiledRules)-1] != "direct(all)" {
		merged = append(merged, userFallback...)
	}

	setMapVal(acl, "inline", &yaml.Node{
		Kind:    yaml.SequenceNode,
		Content: merged,
	})
}
