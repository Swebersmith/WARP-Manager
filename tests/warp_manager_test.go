package tests

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Swebersmith/WARP-Manager/internal/auth"
	"github.com/Swebersmith/WARP-Manager/internal/cmdexec"
	"github.com/Swebersmith/WARP-Manager/internal/config"
	"github.com/Swebersmith/WARP-Manager/internal/failover"
	"github.com/Swebersmith/WARP-Manager/internal/helperclient"
	"github.com/Swebersmith/WARP-Manager/internal/hysteria"
	"github.com/Swebersmith/WARP-Manager/internal/logging"
	"github.com/Swebersmith/WARP-Manager/internal/monitor"
	"github.com/Swebersmith/WARP-Manager/internal/network"
	"github.com/Swebersmith/WARP-Manager/internal/routing"
	"github.com/Swebersmith/WARP-Manager/internal/server"
	"github.com/Swebersmith/WARP-Manager/internal/usque"
	"github.com/Swebersmith/WARP-Manager/internal/warp"
	"github.com/Swebersmith/WARP-Manager/web"
)

// mockRunner implements cmdexec.Runner to simulate system commands and fault injection.
type mockRunner struct {
	mu      sync.Mutex
	calls   []string
	handler func(stdin, name string, args ...string) (cmdexec.Result, error)
}

func (m *mockRunner) Run(ctx context.Context, name string, args ...string) (cmdexec.Result, error) {
	return m.RunWithInput(ctx, "", name, args...)
}

func (m *mockRunner) RunWithInput(_ context.Context, stdin string, name string, args ...string) (cmdexec.Result, error) {
	m.mu.Lock()
	m.calls = append(m.calls, name+" "+strings.Join(args, " "))
	m.mu.Unlock()
	if m.handler != nil {
		return m.handler(stdin, name, args...)
	}
	return cmdexec.Result{Stdout: "active\n"}, nil
}

func (m *mockRunner) LookPath(file string) (string, error) {
	return "/usr/local/bin/" + filepath.Base(file), nil
}

// 1. Auth: Argon2id, Password Reset, Rate Limit, CSRF
func TestAuthSecurityAndRateLimit(t *testing.T) {
	dir := t.TempDir()
	store, err := config.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	mgr := auth.NewManager(store, time.Hour)
	created, initPass, err := mgr.EnsureAdmin()
	if err != nil || !created || len(initPass) < 16 {
		t.Fatalf("EnsureAdmin unexpected result: created=%v len=%d err=%v", created, len(initPass), err)
	}

	// Valid login
	sess, err := mgr.Login("127.0.0.1", "admin", initPass)
	if err != nil {
		t.Fatalf("expected valid login, got: %v", err)
	}
	if !auth.ValidateCSRF(sess, sess.CSRFToken) {
		t.Fatal("expected valid CSRF token")
	}
	if auth.ValidateCSRF(sess, "wrong-token") {
		t.Fatal("expected invalid CSRF token to be rejected")
	}

	// Password reset invalidates old sessions
	if err := mgr.SetPassword("admin", "NewStrongPassword!123"); err != nil {
		t.Fatalf("SetPassword failed: %v", err)
	}
	if _, err := mgr.ValidateSession(sess.ID); err == nil {
		t.Fatal("expected old session to be invalidated after password reset")
	}

	// Weak password rejected
	if err := mgr.SetPassword("admin", "short"); !errors.Is(err, auth.ErrWeakPassword) {
		t.Fatalf("expected ErrWeakPassword, got: %v", err)
	}

	// Rate limiting after 5 failed attempts
	for i := 0; i < 5; i++ {
		if _, err := mgr.Login("192.0.2.50", "admin", "wrong-pass"); !errors.Is(err, auth.ErrInvalidCredentials) {
			t.Fatalf("attempt %d: expected ErrInvalidCredentials, got %v", i, err)
		}
	}
	if _, err := mgr.Login("192.0.2.50", "admin", "NewStrongPassword!123"); !errors.Is(err, auth.ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on 6th attempt, got %v", err)
	}
}

// 2. Command Injection & Path Traversal Prevention in HelperClient
func TestHelperValidationGuards(t *testing.T) {
	badUnits := []string{
		"hysteria; rm -rf /",
		"$(whoami)",
		"../etc/passwd",
		"-oProxyCommand=id",
		"unit\nnewline",
	}
	for _, u := range badUnits {
		if err := helperclient.ValidateUnitName(u); err == nil {
			t.Errorf("expected unit name %q to be rejected", u)
		}
	}

	badPaths := []string{
		"relative/config.yaml",
		"/etc/hysteria/../../etc/shadow",
		"/root/.ssh/authorized_keys",
		"/etc/passwd",
		"/tmp/evil.yaml",
	}
	for _, p := range badPaths {
		if err := helperclient.ValidateConfigPath(p); err == nil {
			t.Errorf("expected config path %q to be rejected", p)
		}
	}

	if err := helperclient.ValidateConfigPath("/etc/hysteria/config.yaml"); err != nil {
		t.Errorf("expected valid config path to pass: %v", err)
	}

	mr := &mockRunner{}
	hc := helperclient.New(mr, "/usr/local/libexec/warp-manager-helper", false)
	if _, err := hc.InstallUsque(context.Background(), "https://evil.example.com/usque.zip", strings.Repeat("a", 64)); err == nil {
		t.Error("expected non-official usque URL to be rejected")
	}
	if _, err := hc.WarpCLI(context.Background(), "arbitrary-cmd;id", ""); err == nil {
		t.Error("expected disallowed warp-cli subcommand to be rejected")
	}
}

// 3. SSRF Protection
func TestSSRFProtection(t *testing.T) {
	ctx := context.Background()
	blocked := []string{
		"http://127.0.0.1:18080/api/overview",
		"http://localhost:18080",
		"http://[::1]:18080/",
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/",
		"http://172.16.0.5/",
		"http://192.168.1.1/",
		"http://100.64.0.1/",
		"http://metadata.google.internal/computeMetadata/v1/",
		"http://internal.local/",
		"file:///etc/passwd",
		"gopher://127.0.0.1:6379/_INFO",
	}
	for _, raw := range blocked {
		if _, err := network.ValidatePublicURL(ctx, raw); err == nil {
			t.Errorf("SSRF guard failed to block %q", raw)
		}
	}
}

// 4. Log Credential Redaction
func TestLogRedaction(t *testing.T) {
	raw := `password=MySuperSecret123 token="abc123xyz" Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U socks5://alice:topsecret@127.0.0.1:40001`
	redacted := logging.Redact(raw)
	for _, secret := range []string{"MySuperSecret123", "abc123xyz", "eyJhbGciOi", "topsecret"} {
		if strings.Contains(redacted, secret) {
			t.Errorf("secret %q leaked in redacted output: %s", secret, redacted)
		}
	}
}

// 5. Hysteria2 YAML AST Preservation, Conflict Detection, UDP Policy & Rollback
func TestHysteriaYAMLPatchPreservationAndConflicts(t *testing.T) {
	original := `# My Hysteria2 Server Config
listen: :8443
tls:
  cert: /etc/hysteria/fullchain.pem
  key: /etc/hysteria/privkey.pem
auth:
  type: password
  password: keep-my-auth-password
obfs:
  type: salamander
  salamander:
    password: keep-my-obfs-password
bandwidth:
  up: 100 mbps
  down: 500 mbps
masquerade:
  type: proxy
  proxy:
    url: https://example.com
    rewriteHost: true
acl:
  inline:
    - reject(suffix:ads.example.com)
`
	rules := []config.RoutingRule{
		{ID: "1", Type: config.RuleTypeDomain, Value: "my.telegram.org", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 10},
		{ID: "2", Type: config.RuleTypeCIDR, Value: "149.154.160.0/20", Proto: config.ProtoTCP, Action: config.ActionWARP, Enabled: true, Priority: 20},
	}

	patched, err := hysteria.PatchConfigYAML(original, "warp_manager_warp", hysteria.ApplyParams{
		Mode:            config.ModeSmart,
		WARPPort:        40001,
		WARPSupportsUDP: true,
		GlobalUDP:       config.UDPPolicyDirect,
		Rules:           rules,
	})
	if err != nil {
		t.Fatalf("PatchConfigYAML smart mode failed: %v", err)
	}

	// Verify existing settings & custom user ACL rule were preserved
	for _, mustKeep := range []string{
		"listen: :8443",
		"/etc/hysteria/fullchain.pem",
		"keep-my-auth-password",
		"keep-my-obfs-password",
		"down: 500 mbps",
		"https://example.com",
		"reject(suffix:ads.example.com)",
		"127.0.0.1:40001",
		"warp_manager_warp(my.telegram.org)",
		"warp_manager_warp(149.154.160.0/20, tcp)",
	} {
		if !strings.Contains(patched, mustKeep) {
			t.Errorf("patched YAML missing expected content %q:\n%s", mustKeep, patched)
		}
	}

	// Verify Global mode with TCP-only WARP and UDPPolicyReject does NOT silently leak UDP
	globalReject, err := hysteria.PatchConfigYAML(patched, "warp_manager_warp", hysteria.ApplyParams{
		Mode:            config.ModeGlobal,
		WARPPort:        40002,
		WARPSupportsUDP: false,
		GlobalUDP:       config.UDPPolicyReject,
		Rules:           rules,
	})
	if err != nil {
		t.Fatalf("PatchConfigYAML global reject failed: %v", err)
	}
	if !strings.Contains(globalReject, "warp_manager_warp(all, tcp)") || !strings.Contains(globalReject, "reject(all, udp)") {
		t.Fatalf("expected explicit TCP WARP + UDP reject in global mode:\n%s", globalReject)
	}

	// Verify switching back to Direct removes managed rules and outbound while keeping user's custom rule
	backDirect, err := hysteria.PatchConfigYAML(globalReject, "warp_manager_warp", hysteria.ApplyParams{
		Mode: config.ModeDirect,
	})
	if err != nil {
		t.Fatalf("PatchConfigYAML direct mode failed: %v", err)
	}
	if strings.Contains(backDirect, "warp_manager_warp") {
		t.Errorf("expected managed outbound/rules removed in direct mode:\n%s", backDirect)
	}
	if !strings.Contains(backDirect, "reject(suffix:ads.example.com)") {
		t.Errorf("expected custom user ACL rule preserved in direct mode:\n%s", backDirect)
	}

	// Verify ACL conflict detection when acl.file or acl.rules is used
	withFileACL := "listen: :443\nacl:\n  file: /etc/hysteria/custom.acl\n"
	if _, err := hysteria.PatchConfigYAML(withFileACL, "warp_manager_warp", hysteria.ApplyParams{
		Mode:     config.ModeSmart,
		WARPPort: 40001,
		Rules:    rules,
	}); !errors.Is(err, hysteria.ErrACLModeConflict) {
		t.Fatalf("expected ErrACLModeConflict for acl.file, got: %v", err)
	}
}

func TestHysteriaAutomaticRollbackOnRestartFailure(t *testing.T) {
	dir := t.TempDir()
	store, err := config.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	logs := logging.NewStore(filepath.Join(dir, "events.jsonl"), 100)

	initialYAML := "listen: :443\nauth:\n  type: password\n  password: secret\n"
	currentDiskYAML := initialYAML

	_ = store.Update(func(s *config.AppState) error {
		s.Hysteria.ConfigPath = "/etc/hysteria/config.yaml"
		s.Hysteria.ServiceName = "hysteria-server"
		return nil
	})

	restartCalls := 0
	mr := &mockRunner{
		handler: func(stdin, name string, args ...string) (cmdexec.Result, error) {
			if len(args) >= 1 && args[0] == "hy2-read" {
				return cmdexec.Result{Stdout: currentDiskYAML}, nil
			}
			if len(args) >= 1 && args[0] == "hy2-write" {
				raw, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(stdin))
				if decErr != nil {
					return cmdexec.Result{}, decErr
				}
				currentDiskYAML = string(raw)
				return cmdexec.Result{}, nil
			}
			if len(args) >= 3 && args[0] == "service" && args[1] == "restart" {
				restartCalls++
				if restartCalls == 1 {
					return cmdexec.Result{Stderr: "simulated config load failure"}, errors.New("restart failed")
				}
				return cmdexec.Result{}, nil
			}
			return cmdexec.Result{Stdout: "active\n"}, nil
		},
	}

	hc := helperclient.New(mr, "/usr/local/libexec/warp-manager-helper", false)
	hyMgr := hysteria.NewManager(mr, hc, store, logs)

	err = hyMgr.Apply(context.Background(), hysteria.ApplyParams{
		Mode:     config.ModeSmart,
		WARPPort: 40001,
		Rules:    store.Get().Rules,
	})
	if err == nil {
		t.Fatal("expected Apply to return error when restart fails")
	}
	if currentDiskYAML != initialYAML {
		t.Fatalf("expected automatic rollback to initial YAML, got:\n%s", currentDiskYAML)
	}
	if restartCalls < 2 {
		t.Fatalf("expected rollback restart to be invoked, restartCalls=%d", restartCalls)
	}
	backups, err := hyMgr.ListBackups()
	if err != nil || len(backups) == 0 {
		t.Fatalf("expected backup to be created before modification, got len=%d err=%v", len(backups), err)
	}
}

// 6. Routing Conflict Detection
func TestRoutingConflictDetection(t *testing.T) {
	rules := []config.RoutingRule{
		{ID: "r1", Type: config.RuleTypeDomainSuffix, Value: "google.com", Proto: config.ProtoAll, Action: config.ActionDirect, Enabled: true, Priority: 10},
		{ID: "r2", Type: config.RuleTypeDomain, Value: "gemini.google.com", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 20},
	}
	conflicts := routing.DetectConflicts(rules)
	if len(conflicts) == 0 || conflicts[0].Kind != "shadowed" {
		t.Fatalf("expected shadowed conflict between suffix:google.com and gemini.google.com, got: %+v", conflicts)
	}
}

func TestRoutingMatchTarget(t *testing.T) {
	rules := []config.RoutingRule{
		{ID: "r1", Group: "telegram_api", Type: config.RuleTypeDomain, Value: "my.telegram.org", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 10},
		{ID: "r2", Group: "telegram", Type: config.RuleTypeCIDR, Value: "149.154.160.0/20", Proto: config.ProtoAll, Action: config.ActionWARP, Enabled: true, Priority: 20},
	}
	opts := routing.CompileOptions{
		Mode:            config.ModeSmart,
		OutboundName:    "warp_manager_warp",
		WarpSupportsUDP: false,
		GlobalUDP:       config.UDPPolicyReject,
	}

	m1, err := routing.MatchTarget(rules, opts, "https://my.telegram.org/auth", config.ProtoTCP)
	if err != nil || m1.Outcome != "WARP" {
		t.Fatalf("expected WARP for my.telegram.org TCP, got %+v err=%v", m1, err)
	}
	m2, err := routing.MatchTarget(rules, opts, "example.com", config.ProtoTCP)
	if err != nil || m2.Outcome != "DIRECT" {
		t.Fatalf("expected DIRECT for unmatched example.com, got %+v err=%v", m2, err)
	}
	m3, err := routing.MatchTarget(rules, opts, "149.154.167.51", config.ProtoUDP)
	if err != nil || m3.Outcome != "REJECT" {
		t.Fatalf("expected REJECT for UDP on TCP-only WARP with UDPPolicyReject, got %+v err=%v", m3, err)
	}
}

// 7. Failover Hysteresis, Block Policy & Auto-Recovery
func TestFailoverAndRecovery(t *testing.T) {
	dir := t.TempDir()
	store, err := config.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	logs := logging.NewStore("", 100)

	_ = store.Update(func(s *config.AppState) error {
		s.WARPImpl = config.ImplUsqueSocks
		s.RoutingMode = config.ModeSmart
		s.Failover.Enabled = true
		s.Failover.FailureThreshold = 2
		s.Failover.RecoveryThreshold = 2
		s.Failover.CooldownSec = 1
		s.Failover.Action = config.FailoverBlock
		s.Failover.AutoRecover = true
		return nil
	})

	warpHealthy := false
	var appliedEvents []string
	fo := failover.NewManager(
		store,
		logs,
		func(_ context.Context, _, _, _ string) error {
			if !warpHealthy {
				return errors.New("socks5 timeout")
			}
			return nil
		},
		func(_ context.Context, mode config.RoutingMode, block bool) error {
			appliedEvents = append(appliedEvents, string(mode)+":"+map[bool]string{true: "block", false: "normal"}[block])
			return nil
		},
	)

	// 1st failure: below threshold
	_ = fo.Step(context.Background())
	if store.Get().FailoverState.InFailover {
		t.Fatal("should not trigger failover after 1 failure when threshold is 2")
	}

	// 2nd failure: triggers FailoverBlock (preventing native IP leak)
	_ = fo.Step(context.Background())
	if !store.Get().FailoverState.InFailover {
		t.Fatal("expected failover to trigger after 2 consecutive failures")
	}
	if len(appliedEvents) != 1 || appliedEvents[0] != "smart:block" {
		t.Fatalf("expected smart:block applier call, got: %v", appliedEvents)
	}

	// Wait cooldown & simulate recovery
	time.Sleep(1100 * time.Millisecond)
	warpHealthy = true
	_ = fo.Step(context.Background())
	if !store.Get().FailoverState.InFailover {
		t.Fatal("should require 2 consecutive passes before recovery")
	}
	_ = fo.Step(context.Background())
	if store.Get().FailoverState.InFailover {
		t.Fatal("expected automatic recovery after 2 consecutive passes")
	}
	if len(appliedEvents) != 2 || appliedEvents[1] != "smart:normal" {
		t.Fatalf("expected smart:normal recovery call, got: %v", appliedEvents)
	}
}

// 8. End-to-End HTTP API Auth, CSRF, Rules CRUD & SSRF Rejection
func TestHTTPAPIEndToEnd(t *testing.T) {
	dir := t.TempDir()
	store, err := config.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	authMgr := auth.NewManager(store, time.Hour)
	_, initPass, err := authMgr.EnsureAdmin()
	if err != nil {
		t.Fatal(err)
	}
	logs := logging.NewStore(filepath.Join(dir, "events.jsonl"), 100)
	mr := &mockRunner{}
	hc := helperclient.New(mr, "/usr/local/libexec/warp-manager-helper", false)
	usqMgr := usque.NewManager(mr, hc, store, logs)
	warpMgr := warp.NewManager(mr, hc, store, logs, usqMgr)
	hyMgr := hysteria.NewManager(mr, hc, store, logs)
	netTester := network.NewTester()

	app := &server.App{
		Store:   store,
		Auth:    authMgr,
		Logs:    logs,
		WARP:    warpMgr,
		Usque:   usqMgr,
		HY2:     hyMgr,
		Network: netTester,
		Monitor: monitor.NewCollector(),
		Static:  web.StaticFS(),
	}
	app.Failover = failover.NewManager(store, logs, netTester.ProbeWARPQuick, app.ApplyFromFailover)

	ts := httptest.NewServer(server.New(app))
	defer ts.Close()

	// Unauthenticated request must return 401
	resp, err := http.Get(ts.URL + "/api/overview")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated /api/overview, got %d", resp.StatusCode)
	}

	// Health endpoint is public
	resp, err = http.Get(ts.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /api/health, got %d", resp.StatusCode)
	}

	// Login
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": initPass})
	resp, err = http.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login failed with status %d", resp.StatusCode)
	}
	cookies := resp.Cookies()
	var loginRes struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&loginRes)
	if loginRes.CSRFToken == "" || len(cookies) == 0 {
		t.Fatal("expected CSRF token and session cookie on login")
	}

	// POST without CSRF token must fail with 403
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/rules", strings.NewReader(`{"type":"domain","value":"example.com","action":"WARP","enabled":true}`))
	for _, c := range cookies {
		req.AddCookie(c)
	}
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when CSRF header missing, got %d", r2.StatusCode)
	}

	// POST SSRF URL with valid auth+CSRF must return 400
	reqSSRF, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/network/check-url", strings.NewReader(`{"url":"http://169.254.169.254/latest/meta-data/"}`))
	reqSSRF.Header.Set("X-CSRF-Token", loginRes.CSRFToken)
	for _, c := range cookies {
		reqSSRF.AddCookie(c)
	}
	r3, err := http.DefaultClient.Do(reqSSRF)
	if err != nil {
		t.Fatal(err)
	}
	r3.Body.Close()
	if r3.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF URL check, got %d", r3.StatusCode)
	}

	// Verify static UI index.html served cleanly with security headers
	rUI, err := http.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	rUI.Body.Close()
	if rUI.StatusCode != http.StatusOK || rUI.Header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected 200 & X-Frame-Options: DENY on /, got status=%d xfo=%q", rUI.StatusCode, rUI.Header.Get("X-Frame-Options"))
	}
}
