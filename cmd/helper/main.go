package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Swebersmith/WARP-Manager/internal/config"
	"github.com/Swebersmith/WARP-Manager/internal/helperclient"
)

// warp-manager-helper is a strictly allowlisted root helper invoked by the unprivileged
// warp-manager web server via sudoers. It never invokes a shell (`sh -c`) and rejects
// any paths, service names, URLs, or subcommands outside its fixed allowlist.

const (
	usqueBinaryPath      = "/usr/local/bin/usque"
	usqueServiceFile     = "/etc/systemd/system/warp-manager-usque.service"
	usqueConfigDir       = "/etc/warp-manager/usque"
	warpKeyringPath      = "/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg"
	warpAptSourcePath    = "/etc/apt/sources.list.d/cloudflare-client.list"
	maxHY2ConfigBytes    = 2 * 1024 * 1024
	maxUsqueArchiveBytes = 64 * 1024 * 1024
)

var validCodenameRe = regexp.MustCompile(`^[a-z]{3,20}$`)

func main() {
	if len(os.Args) < 2 {
		fail("usage: warp-manager-helper <command> [args...]")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "service":
		err = handleService(ctx, args)
	case "hy2-read":
		err = handleHY2Read(args)
	case "hy2-write":
		err = handleHY2Write(args)
	case "warp-install":
		err = handleWarpInstall(ctx)
	case "warp-update":
		err = handleWarpUpdate(ctx)
	case "warp-uninstall":
		err = handleWarpUninstall(ctx)
	case "warp-cli":
		err = handleWarpCLI(ctx, args)
	case "usque-install":
		err = handleUsqueInstall(ctx, args)
	case "usque-register":
		err = handleUsqueRegister(ctx, args)
	case "usque-service":
		err = handleUsqueService(ctx, args)
	case "usque-uninstall":
		err = handleUsqueUninstall(ctx, args)
	case "journal":
		err = handleJournal(ctx, args)
	case "version":
		fmt.Printf("warp-manager-helper %s\n", config.Version)
		return
	default:
		fail(fmt.Sprintf("disallowed helper command: %q", cmd))
	}
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) {
	fmt.Fprintln(os.Stderr, msg)
	os.Exit(1)
}

func runCmd(ctx context.Context, bin string, args ...string) error {
	c := exec.CommandContext(ctx, bin, args...)
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}

func isAllowedService(unit string) bool {
	if err := helperclient.ValidateUnitName(unit); err != nil {
		return false
	}
	lower := strings.ToLower(unit)
	if lower == "warp-svc" || lower == "warp-manager-usque" || lower == "warp-manager" {
		return true
	}
	if lower == "hysteria-server" || strings.HasPrefix(lower, "hysteria-server@") || lower == "hysteria" || lower == "hy2" {
		return true
	}
	return false
}

func handleService(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: service <action> <unit>")
	}
	action, unit := args[0], args[1]
	allowed := map[string]bool{"start": true, "stop": true, "restart": true, "enable": true, "disable": true, "is-active": true, "status": true}
	if !allowed[action] {
		return fmt.Errorf("disallowed service action: %q", action)
	}
	if !isAllowedService(unit) {
		return fmt.Errorf("disallowed systemd unit: %q", unit)
	}
	return runCmd(ctx, "systemctl", action, unit)
}

func handleHY2Read(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: hy2-read <config-path>")
	}
	p := args[0]
	if err := helperclient.ValidateConfigPath(p); err != nil {
		return err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	if len(data) > maxHY2ConfigBytes {
		return errors.New("config file exceeds safety limit")
	}
	_, err = os.Stdout.Write(data)
	return err
}

func handleHY2Write(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: hy2-write <config-path>")
	}
	p := args[0]
	if err := helperclient.ValidateConfigPath(p); err != nil {
		return err
	}
	encoded, err := io.ReadAll(io.LimitReader(os.Stdin, maxHY2ConfigBytes*2))
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return fmt.Errorf("decode config payload: %w", err)
	}
	if len(raw) == 0 || len(raw) > maxHY2ConfigBytes {
		return errors.New("invalid config payload size")
	}
	perm := os.FileMode(0o640)
	if info, err := os.Stat(p); err == nil {
		perm = info.Mode().Perm()
	}
	return config.AtomicWriteFile(p, raw, perm)
}

func detectOSCodename() (string, error) {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "", fmt.Errorf("read /etc/os-release: %w", err)
	}
	var id, codename string
	for _, line := range strings.Split(string(data), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			v = strings.Trim(v, `"`)
			if k == "ID" {
				id = strings.ToLower(v)
			}
			if k == "VERSION_CODENAME" {
				codename = strings.ToLower(v)
			}
		}
	}
	if id != "ubuntu" && id != "debian" {
		return "", fmt.Errorf("unsupported OS %q for official WARP apt repo (supported: ubuntu, debian)", id)
	}
	if !validCodenameRe.MatchString(codename) {
		return "", fmt.Errorf("invalid OS codename %q", codename)
	}
	// Debian 13 (trixie) fallback note: Cloudflare repo may use bookworm if trixie is not yet published.
	return codename, nil
}

func handleWarpInstall(ctx context.Context) error {
	codename, err := detectOSCodename()
	if err != nil {
		return err
	}
	// Fetch Cloudflare GPG key over HTTPS and dearmor via gpg without shell pipes.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://pkg.cloudflareclient.com/pubkey.gpg", nil)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download cloudflare GPG key: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download cloudflare GPG key: HTTP %d", resp.StatusCode)
	}
	keyData, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if err != nil {
		return err
	}

	gpgCmd := exec.CommandContext(ctx, "gpg", "--yes", "--dearmor", "--output", warpKeyringPath)
	gpgCmd.Stdin = bytes.NewReader(keyData)
	gpgCmd.Stderr = os.Stderr
	if err := gpgCmd.Run(); err != nil {
		return fmt.Errorf("dearmor cloudflare GPG key: %w", err)
	}

	repoLine := fmt.Sprintf("deb [signed-by=%s] https://pkg.cloudflareclient.com/ %s main\n", warpKeyringPath, codename)
	if err := config.AtomicWriteFile(warpAptSourcePath, []byte(repoLine), 0o644); err != nil {
		return err
	}

	if err := runApt(ctx, "update"); err != nil {
		// If codename (e.g. Debian 13 trixie) is not published yet on pkg.cloudflareclient.com, fallback to bookworm.
		if codename == "trixie" {
			fallback := fmt.Sprintf("deb [signed-by=%s] https://pkg.cloudflareclient.com/ bookworm main\n", warpKeyringPath)
			_ = config.AtomicWriteFile(warpAptSourcePath, []byte(fallback), 0o644)
			if err2 := runApt(ctx, "update"); err2 != nil {
				return err2
			}
		} else {
			return err
		}
	}
	if err := runApt(ctx, "install", "-y", "cloudflare-warp"); err != nil {
		return err
	}
	return runCmd(ctx, "systemctl", "enable", "--now", "warp-svc")
}

func handleWarpUpdate(ctx context.Context) error {
	if err := runApt(ctx, "update"); err != nil {
		return err
	}
	return runApt(ctx, "install", "-y", "--only-upgrade", "cloudflare-warp")
}

func handleWarpUninstall(ctx context.Context) error {
	_ = runCmd(ctx, "systemctl", "disable", "--now", "warp-svc")
	return runApt(ctx, "remove", "-y", "cloudflare-warp")
}

func runApt(ctx context.Context, args ...string) error {
	c := exec.CommandContext(ctx, "apt-get", args...)
	c.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	return c.Run()
}

func handleWarpCLI(ctx context.Context, args []string) error {
	if len(args) < 1 {
		return errors.New("usage: warp-cli <action> [arg]")
	}
	switch args[0] {
	case "status":
		return runCmd(ctx, "warp-cli", "--accept-tos", "status")
	case "version":
		return runCmd(ctx, "warp-cli", "--version")
	case "register":
		return runCmd(ctx, "warp-cli", "--accept-tos", "registration", "new")
	case "reregister":
		_ = runCmd(ctx, "warp-cli", "--accept-tos", "disconnect")
		_ = runCmd(ctx, "warp-cli", "--accept-tos", "registration", "delete")
		return runCmd(ctx, "warp-cli", "--accept-tos", "registration", "new")
	case "mode-proxy":
		return runCmd(ctx, "warp-cli", "--accept-tos", "mode", "proxy")
	case "proxy-port":
		if len(args) != 2 {
			return errors.New("proxy-port requires port argument")
		}
		port, err := strconv.Atoi(args[1])
		if err != nil || helperclient.ValidatePort(port) != nil {
			return fmt.Errorf("invalid port: %q", args[1])
		}
		return runCmd(ctx, "warp-cli", "--accept-tos", "proxy", "port", strconv.Itoa(port))
	case "connect":
		return runCmd(ctx, "warp-cli", "--accept-tos", "connect")
	case "disconnect":
		return runCmd(ctx, "warp-cli", "--accept-tos", "disconnect")
	default:
		return fmt.Errorf("disallowed warp-cli action: %q", args[0])
	}
}

func handleUsqueInstall(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: usque-install <url> <sha256>")
	}
	dlURL, wantSHA := args[0], strings.ToLower(args[1])
	if !strings.HasPrefix(dlURL, "https://github.com/Diniboy1123/usque/releases/download/") {
		return errors.New("disallowed usque download URL")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "warp-manager-helper/"+config.Version)
	client := &http.Client{Timeout: 2 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download usque archive: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download usque archive: HTTP %d", resp.StatusCode)
	}
	zipBytes, err := io.ReadAll(io.LimitReader(resp.Body, maxUsqueArchiveBytes))
	if err != nil {
		return err
	}

	sum := sha256.Sum256(zipBytes)
	gotSHA := hex.EncodeToString(sum[:])
	if gotSHA != wantSHA {
		return fmt.Errorf("usque SHA256 mismatch: expected %s, got %s", wantSHA, gotSHA)
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return fmt.Errorf("open usque zip: %w", err)
	}
	var binData []byte
	for _, f := range zr.File {
		if filepath.Base(f.Name) == "usque" && !f.FileInfo().IsDir() {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			binData, err = io.ReadAll(io.LimitReader(rc, maxUsqueArchiveBytes))
			_ = rc.Close()
			if err != nil {
				return err
			}
			break
		}
	}
	if len(binData) == 0 {
		return errors.New("usque binary not found inside release archive")
	}
	return config.AtomicWriteFile(usqueBinaryPath, binData, 0o755)
}

func handleUsqueRegister(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: usque-register <config-path> <device-name>")
	}
	cfgPath, devName := args[0], args[1]
	if err := helperclient.ValidateConfigPath(cfgPath); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o750); err != nil {
		return err
	}
	// Register to a fresh temp config path so usque does not prompt for overwrite interactively,
	// then atomically move into place with 0640 permissions.
	tmpCfg := cfgPath + ".new"
	_ = os.Remove(tmpCfg)
	defer os.Remove(tmpCfg)

	if err := runCmd(ctx, usqueBinaryPath, "-c", tmpCfg, "register", "--accept-tos", "-n", devName); err != nil {
		return err
	}
	data, err := os.ReadFile(tmpCfg)
	if err != nil {
		return err
	}
	if err := config.AtomicWriteFile(cfgPath, data, 0o600); err != nil {
		return err
	}
	if u, err := user.Lookup("warp-manager"); err == nil {
		uid, errU := strconv.Atoi(u.Uid)
		gid, errG := strconv.Atoi(u.Gid)
		if errU == nil && errG == nil {
			_ = os.Chown(filepath.Dir(cfgPath), uid, gid)
			_ = os.Chown(cfgPath, uid, gid)
		}
	}
	return nil
}

func handleUsqueService(ctx context.Context, args []string) error {
	if len(args) != 3 {
		return errors.New("usage: usque-service <mode> <port> <config-path>")
	}
	mode, portStr, cfgPath := args[0], args[1], args[2]
	if mode != "socks" && mode != "l4-socks" {
		return fmt.Errorf("invalid usque mode: %q", mode)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || helperclient.ValidatePort(port) != nil {
		return fmt.Errorf("invalid port: %q", portStr)
	}
	if err := helperclient.ValidateConfigPath(cfgPath); err != nil {
		return err
	}

	encoded, _ := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	var username, password, dns string
	if decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded))); err == nil {
		parts := strings.Split(string(decoded), "\n")
		if len(parts) >= 1 {
			username = strings.TrimSpace(parts[0])
		}
		if len(parts) >= 2 {
			password = strings.TrimSpace(parts[1])
		}
		if len(parts) >= 3 {
			dns = strings.TrimSpace(parts[2])
		}
	}

	execLine := fmt.Sprintf("%s -c %s %s -b 127.0.0.1 -p %d", usqueBinaryPath, cfgPath, mode, port)
	if username != "" {
		execLine += fmt.Sprintf(" -u %s", username)
	}
	if password != "" {
		execLine += fmt.Sprintf(" -w %s", password)
	}
	if dns != "" {
		execLine += fmt.Sprintf(" -d %s", dns)
	}

	unit := fmt.Sprintf(`[Unit]
Description=WARP Manager - usque Cloudflare WARP MASQUE Proxy (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=warp-manager
Group=warp-manager
ExecStart=%s
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=%s

[Install]
WantedBy=multi-user.target
`, mode, execLine, filepath.Dir(cfgPath))

	if err := config.AtomicWriteFile(usqueServiceFile, []byte(unit), 0o644); err != nil {
		return err
	}
	return runCmd(ctx, "systemctl", "daemon-reload")
}

func handleUsqueUninstall(ctx context.Context, args []string) error {
	removeCfg := len(args) > 0 && args[0] == "remove-config"
	_ = runCmd(ctx, "systemctl", "disable", "--now", "warp-manager-usque")
	_ = os.Remove(usqueServiceFile)
	_ = runCmd(ctx, "systemctl", "daemon-reload")
	_ = os.Remove(usqueBinaryPath)
	if removeCfg {
		_ = os.RemoveAll(usqueConfigDir)
	}
	return nil
}

func handleJournal(ctx context.Context, args []string) error {
	if len(args) != 2 {
		return errors.New("usage: journal <unit> <lines>")
	}
	unit := args[0]
	if !isAllowedService(unit) {
		return fmt.Errorf("disallowed unit: %q", unit)
	}
	lines, err := strconv.Atoi(args[1])
	if err != nil || lines < 1 || lines > 500 {
		lines = 100
	}
	return runCmd(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(lines), "--no-pager", "-o", "short-iso")
}
