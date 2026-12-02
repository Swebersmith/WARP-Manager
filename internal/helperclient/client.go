package helperclient

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/Swebersmith/WARP-Manager/internal/cmdexec"
)

var (
	validUnitRe     = regexp.MustCompile(`^[a-zA-Z0-9@_.-]{1,64}$`)
	validDeviceRe   = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
	validSHA256Re   = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
	allowedActions  = map[string]bool{"start": true, "stop": true, "restart": true, "enable": true, "disable": true, "is-active": true, "status": true}
	allowedUsqueMod = map[string]bool{"socks": true, "l4-socks": true}
)

// Client invokes the restricted privileged helper binary with strict argument validation.
type Client struct {
	runner     cmdexec.Runner
	helperPath string
	useSudo    bool
}

// New creates a new Helper client.
func New(runner cmdexec.Runner, helperPath string, useSudo bool) *Client {
	if helperPath == "" {
		helperPath = "/usr/local/libexec/warp-manager-helper"
	}
	return &Client{
		runner:     runner,
		helperPath: helperPath,
		useSudo:    useSudo,
	}
}

func (c *Client) exec(ctx context.Context, stdin string, args ...string) (cmdexec.Result, error) {
	if c.useSudo {
		full := append([]string{"-n", c.helperPath}, args...)
		return c.runner.RunWithInput(ctx, stdin, "sudo", full...)
	}
	return c.runner.RunWithInput(ctx, stdin, c.helperPath, args...)
}

// ValidateUnitName validates a systemd service unit name against command injection.
func ValidateUnitName(unit string) error {
	unit = strings.TrimSpace(unit)
	if !validUnitRe.MatchString(unit) || strings.HasPrefix(unit, "-") || strings.Contains(unit, "..") {
		return fmt.Errorf("invalid systemd unit name: %q", unit)
	}
	return nil
}

// ValidateConfigPath validates an absolute YAML config path under allowed system roots.
func ValidateConfigPath(p string) error {
	if p == "" || !strings.HasPrefix(p, "/") {
		return fmt.Errorf("config path must be absolute: %q", p)
	}
	if strings.Contains(p, "..") || strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("invalid config path: %q", p)
	}
	clean := filepath.ToSlash(filepath.Clean(p))
	allowedPrefix := strings.HasPrefix(clean, "/etc/") ||
		strings.HasPrefix(clean, "/opt/") ||
		strings.HasPrefix(clean, "/usr/local/etc/") ||
		strings.HasPrefix(clean, "/var/lib/warp-manager/")
	if !allowedPrefix {
		return fmt.Errorf("config path outside allowed directories: %q", clean)
	}
	ext := strings.ToLower(filepath.Ext(clean))
	if ext != ".yaml" && ext != ".yml" && ext != ".json" {
		return fmt.Errorf("unsupported config extension: %q", ext)
	}
	return nil
}

// ValidatePort ensures port is in safe non-privileged range 1024-65535.
func ValidatePort(port int) error {
	if port < 1024 || port > 65535 {
		return fmt.Errorf("port must be between 1024 and 65535, got %d", port)
	}
	return nil
}

// ServiceAction runs a safe systemd action on an allowlisted service.
func (c *Client) ServiceAction(ctx context.Context, unit, action string) (cmdexec.Result, error) {
	if err := ValidateUnitName(unit); err != nil {
		return cmdexec.Result{}, err
	}
	if !allowedActions[action] {
		return cmdexec.Result{}, fmt.Errorf("unsupported service action: %q", action)
	}
	return c.exec(ctx, "", "service", action, unit)
}

// ReadHY2Config reads the Hysteria2 YAML configuration file via helper.
func (c *Client) ReadHY2Config(ctx context.Context, path string) (string, error) {
	if err := ValidateConfigPath(path); err != nil {
		return "", err
	}
	res, err := c.exec(ctx, "", "hy2-read", path)
	if err != nil {
		return "", fmt.Errorf("read hysteria2 config: %w (%s)", err, strings.TrimSpace(res.Stderr))
	}
	return res.Stdout, nil
}

// WriteHY2Config atomically writes the Hysteria2 YAML configuration via helper.
func (c *Client) WriteHY2Config(ctx context.Context, path, content string) error {
	if err := ValidateConfigPath(path); err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(content))
	res, err := c.exec(ctx, encoded, "hy2-write", path)
	if err != nil {
		return fmt.Errorf("write hysteria2 config: %w (%s)", err, strings.TrimSpace(res.Stderr))
	}
	return nil
}

// InstallOfficialWARP installs Cloudflare official warp client via APT.
func (c *Client) InstallOfficialWARP(ctx context.Context) (cmdexec.Result, error) {
	return c.exec(ctx, "", "warp-install")
}

// UpdateOfficialWARP updates Cloudflare official warp client via APT.
func (c *Client) UpdateOfficialWARP(ctx context.Context) (cmdexec.Result, error) {
	return c.exec(ctx, "", "warp-update")
}

// UninstallOfficialWARP removes Cloudflare official warp client via APT.
func (c *Client) UninstallOfficialWARP(ctx context.Context) (cmdexec.Result, error) {
	return c.exec(ctx, "", "warp-uninstall")
}

// WarpCLI invokes strictly allowlisted warp-cli subcommands.
func (c *Client) WarpCLI(ctx context.Context, action string, arg string) (cmdexec.Result, error) {
	switch action {
	case "status", "version", "register", "reregister", "mode-proxy", "connect", "disconnect":
		return c.exec(ctx, "", "warp-cli", action)
	case "proxy-port":
		port, err := strconv.Atoi(arg)
		if err != nil || ValidatePort(port) != nil {
			return cmdexec.Result{}, fmt.Errorf("invalid proxy port: %q", arg)
		}
		return c.exec(ctx, "", "warp-cli", "proxy-port", strconv.Itoa(port))
	default:
		return cmdexec.Result{}, fmt.Errorf("disallowed warp-cli action: %q", action)
	}
}

// InstallUsque downloads, SHA256-verifies, and installs the usque binary from official GitHub Release.
func (c *Client) InstallUsque(ctx context.Context, downloadURL, sha256Hex string) (cmdexec.Result, error) {
	if !strings.HasPrefix(downloadURL, "https://github.com/Diniboy1123/usque/releases/download/") {
		return cmdexec.Result{}, errors.New("usque download URL must originate from official Diniboy1123/usque releases")
	}
	if !validSHA256Re.MatchString(sha256Hex) {
		return cmdexec.Result{}, errors.New("invalid SHA256 checksum format")
	}
	return c.exec(ctx, "", "usque-install", downloadURL, strings.ToLower(sha256Hex))
}

// RegisterUsque registers a new usque MASQUE identity and writes config.json.
func (c *Client) RegisterUsque(ctx context.Context, configPath, deviceName string) (cmdexec.Result, error) {
	if err := ValidateConfigPath(configPath); err != nil {
		return cmdexec.Result{}, err
	}
	if deviceName == "" {
		deviceName = "warp-manager"
	}
	if !validDeviceRe.MatchString(deviceName) {
		return cmdexec.Result{}, fmt.Errorf("invalid device name: %q", deviceName)
	}
	return c.exec(ctx, "", "usque-register", configPath, deviceName)
}

// ConfigureUsqueService writes and enables the systemd unit for usque socks / l4-socks on 127.0.0.1.
func (c *Client) ConfigureUsqueService(ctx context.Context, mode string, port int, configPath, username, password, dns string) (cmdexec.Result, error) {
	if !allowedUsqueMod[mode] {
		return cmdexec.Result{}, fmt.Errorf("invalid usque mode: %q", mode)
	}
	if err := ValidatePort(port); err != nil {
		return cmdexec.Result{}, err
	}
	if err := ValidateConfigPath(configPath); err != nil {
		return cmdexec.Result{}, err
	}
	if strings.ContainsAny(username+password+dns, "\n\r\x00'\"`$;|&") {
		return cmdexec.Result{}, errors.New("invalid characters in usque options")
	}
	payload := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("%s\n%s\n%s", username, password, dns)))
	return c.exec(ctx, payload, "usque-service", mode, strconv.Itoa(port), configPath)
}

// UninstallUsque stops and removes usque binary, systemd unit, and optionally its config.
func (c *Client) UninstallUsque(ctx context.Context, removeConfig bool) (cmdexec.Result, error) {
	flag := "keep-config"
	if removeConfig {
		flag = "remove-config"
	}
	return c.exec(ctx, "", "usque-uninstall", flag)
}

// JournalLogs fetches recent systemd journal entries for an allowlisted unit.
func (c *Client) JournalLogs(ctx context.Context, unit string, lines int) (string, error) {
	if err := ValidateUnitName(unit); err != nil {
		return "", err
	}
	if lines <= 0 || lines > 500 {
		lines = 100
	}
	res, err := c.exec(ctx, "", "journal", unit, strconv.Itoa(lines))
	if err != nil {
		return res.Stdout, fmt.Errorf("read journal for %s: %w", unit, err)
	}
	return res.Stdout, nil
}
