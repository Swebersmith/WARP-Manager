package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Swebersmith/WARP-Manager/internal/auth"
	"github.com/Swebersmith/WARP-Manager/internal/config"
	"github.com/Swebersmith/WARP-Manager/internal/failover"
	"github.com/Swebersmith/WARP-Manager/internal/helperclient"
	"github.com/Swebersmith/WARP-Manager/internal/hysteria"
	"github.com/Swebersmith/WARP-Manager/internal/logging"
	"github.com/Swebersmith/WARP-Manager/internal/monitor"
	"github.com/Swebersmith/WARP-Manager/internal/network"
	"github.com/Swebersmith/WARP-Manager/internal/routing"
	"github.com/Swebersmith/WARP-Manager/internal/usque"
	"github.com/Swebersmith/WARP-Manager/internal/warp"
)

const sessionCookieName = "wm_session"

// App wires together all subsystems and exposes the HTTP handler.
type App struct {
	Store    *config.Store
	Auth     *auth.Manager
	Logs     *logging.Store
	WARP     *warp.Manager
	Usque    *usque.Manager
	HY2      *hysteria.Manager
	Network  *network.Tester
	Monitor  *monitor.Collector
	Failover *failover.Manager
	Static   fs.FS
	mux      *http.ServeMux
}

// New constructs the HTTP server and registers all routes.
func New(app *App) http.Handler {
	app.mux = http.NewServeMux()
	app.registerRoutes()
	return app.securityHeaders(app.mux)
}

func (a *App) registerRoutes() {
	// Public endpoints
	a.mux.HandleFunc("GET /api/health", a.handleHealth)
	a.mux.HandleFunc("POST /api/auth/login", a.handleLogin)
	a.mux.HandleFunc("POST /api/auth/logout", a.requireAuth(a.handleLogout, true))
	a.mux.HandleFunc("GET /api/auth/me", a.requireAuth(a.handleAuthMe, false))
	a.mux.HandleFunc("POST /api/auth/password", a.requireAuth(a.handleChangePassword, true))

	// Overview & routing mode
	a.mux.HandleFunc("GET /api/overview", a.requireAuth(a.handleOverview, false))
	a.mux.HandleFunc("POST /api/mode", a.requireAuth(a.handleSwitchMode, true))

	// WARP & usque
	a.mux.HandleFunc("GET /api/warp/status", a.requireAuth(a.handleWARPStatus, false))
	a.mux.HandleFunc("POST /api/warp/switch", a.requireAuth(a.handleWARPSwitch, true))
	a.mux.HandleFunc("POST /api/warp/official/{action}", a.requireAuth(a.handleOfficialAction, true))
	a.mux.HandleFunc("POST /api/warp/usque/{action}", a.requireAuth(a.handleUsqueAction, true))
	a.mux.HandleFunc("PUT /api/warp/usque/config", a.requireAuth(a.handleUsqueConfig, true))
	a.mux.HandleFunc("PUT /api/warp/ports", a.requireAuth(a.handleWARPPorts, true))

	// Hysteria2 integration
	a.mux.HandleFunc("GET /api/hysteria/status", a.requireAuth(a.handleHY2Status, false))
	a.mux.HandleFunc("PUT /api/hysteria/settings", a.requireAuth(a.handleHY2Settings, true))
	a.mux.HandleFunc("GET /api/hysteria/backups", a.requireAuth(a.handleHY2Backups, false))
	a.mux.HandleFunc("POST /api/hysteria/restore", a.requireAuth(a.handleHY2Restore, true))
	a.mux.HandleFunc("POST /api/hysteria/apply", a.requireAuth(a.handleHY2Apply, true))

	// Routing rules
	a.mux.HandleFunc("GET /api/rules", a.requireAuth(a.handleListRules, false))
	a.mux.HandleFunc("POST /api/rules", a.requireAuth(a.handleAddRule, true))
	a.mux.HandleFunc("PUT /api/rules/{id}", a.requireAuth(a.handleUpdateRule, true))
	a.mux.HandleFunc("DELETE /api/rules/{id}", a.requireAuth(a.handleDeleteRule, true))
	a.mux.HandleFunc("POST /api/rules/preset", a.requireAuth(a.handleApplyPreset, true))
	a.mux.HandleFunc("POST /api/rules/import", a.requireAuth(a.handleImportRules, true))
	a.mux.HandleFunc("GET /api/rules/export", a.requireAuth(a.handleExportRules, false))
	a.mux.HandleFunc("GET /api/rules/preview", a.requireAuth(a.handlePreviewACL, false))
	a.mux.HandleFunc("POST /api/rules/test", a.requireAuth(a.handleTestRuleMatch, true))

	// Network diagnostics
	a.mux.HandleFunc("GET /api/network/quick-sites", a.requireAuth(a.handleQuickSites, false))
	a.mux.HandleFunc("POST /api/network/egress", a.requireAuth(a.handleCheckEgress, true))
	a.mux.HandleFunc("POST /api/network/check-url", a.requireAuth(a.handleCheckURL, true))
	a.mux.HandleFunc("POST /api/network/speedtest", a.requireAuth(a.handleSpeedTest, true))

	// System monitor
	a.mux.HandleFunc("GET /api/monitor", a.requireAuth(a.handleMonitor, false))

	// Failover settings
	a.mux.HandleFunc("GET /api/failover", a.requireAuth(a.handleGetFailover, false))
	a.mux.HandleFunc("PUT /api/failover", a.requireAuth(a.handleUpdateFailover, true))
	a.mux.HandleFunc("POST /api/failover/check-now", a.requireAuth(a.handleFailoverCheckNow, true))

	// Logs
	a.mux.HandleFunc("GET /api/logs", a.requireAuth(a.handleLogs, false))

	// Settings & update check
	a.mux.HandleFunc("GET /api/settings", a.requireAuth(a.handleGetSettings, false))
	a.mux.HandleFunc("PUT /api/settings", a.requireAuth(a.handleUpdateSettings, true))
	a.mux.HandleFunc("GET /api/update/check", a.requireAuth(a.handleCheckUpdate, false))

	// Embedded Web UI
	if a.Static != nil {
		fileServer := http.FileServer(http.FS(a.Static))
		a.mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				writeError(w, http.StatusNotFound, "endpoint not found")
				return
			}
			// Serve static file if present, otherwise SPA index.html
			clean := strings.TrimPrefix(r.URL.Path, "/")
			if clean == "" {
				clean = "index.html"
			}
			if _, err := fs.Stat(a.Static, clean); err != nil {
				r.URL.Path = "/"
			}
			fileServer.ServeHTTP(w, r)
		})
	}
}

func (a *App) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'")
		next.ServeHTTP(w, r)
	})
}

type authedHandler func(w http.ResponseWriter, r *http.Request, sess auth.Session)

func (a *App) requireAuth(fn authedHandler, checkCSRF bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookieName)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		sess, err := a.Auth.ValidateSession(c.Value)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "session expired or invalid")
			return
		}
		if checkCSRF {
			token := r.Header.Get("X-CSRF-Token")
			if !auth.ValidateCSRF(sess, token) {
				writeError(w, http.StatusForbidden, "invalid CSRF token")
				return
			}
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
				writeError(w, http.StatusForbidden, "cross-site request blocked")
				return
			}
		}
		fn(w, r, sess)
	}
}

func (a *App) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": config.Version,
	})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	clientIP := a.clientIP(r)
	sess, err := a.Auth.Login(clientIP, strings.TrimSpace(body.Username), body.Password)
	if err != nil {
		if errors.Is(err, auth.ErrRateLimited) {
			a.Logs.Add(logging.SourcePanel, logging.LevelWarn, "login-rate-limit", fmt.Sprintf("rate limited login from %s", clientIP))
			writeError(w, http.StatusTooManyRequests, err.Error())
			return
		}
		a.Logs.Add(logging.SourcePanel, logging.LevelWarn, "login-failed", fmt.Sprintf("failed login attempt from %s", clientIP))
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	isHTTPS := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   isHTTPS,
		SameSite: http.SameSiteStrictMode,
		Expires:  sess.ExpiresAt,
	})
	a.Logs.Add(logging.SourcePanel, logging.LevelInfo, "login", fmt.Sprintf("user %s logged in from %s", sess.Username, clientIP))
	writeJSON(w, http.StatusOK, map[string]any{
		"username":   sess.Username,
		"csrf_token": sess.CSRFToken,
		"expires_at": sess.ExpiresAt,
	})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	a.Auth.Logout(sess.ID)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	a.Logs.Add(logging.SourcePanel, logging.LevelInfo, "logout", fmt.Sprintf("user %s logged out", sess.Username))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *App) handleAuthMe(w http.ResponseWriter, _ *http.Request, sess auth.Session) {
	st := a.Store.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"username":   sess.Username,
		"csrf_token": sess.CSRFToken,
		"expires_at": sess.ExpiresAt,
		"language":   st.Panel.Language,
		"theme":      st.Panel.Theme,
		"version":    config.Version,
	})
}

func (a *App) handleChangePassword(w http.ResponseWriter, r *http.Request, sess auth.Session) {
	var body struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	if err := a.Auth.ChangePassword(body.CurrentPassword, body.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	a.Logs.Add(logging.SourcePanel, logging.LevelInfo, "password-change", fmt.Sprintf("user %s updated admin password", sess.Username))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *App) handleOverview(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	ctx := r.Context()
	st := a.Store.Get()
	hyStatus := a.HY2.Detect(ctx)
	warpStatus := a.WARP.CombinedStatus(ctx)
	sysSnap := a.Monitor.Sample()
	lastNative, lastWARP := a.Network.LastReports()

	writeJSON(w, http.StatusOK, map[string]any{
		"version":        config.Version,
		"routing_mode":   st.RoutingMode,
		"global_udp":     st.GlobalUDP,
		"hysteria":       hyStatus,
		"warp":           warpStatus,
		"system":         sysSnap,
		"last_native":    lastNative,
		"last_warp":      lastWARP,
		"failover":       st.Failover,
		"failover_state": st.FailoverState,
		"rules_count":    len(st.Rules),
		"conflicts":      routing.DetectConflicts(st.Rules),
	})
}

func (a *App) handleSwitchMode(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Mode      config.RoutingMode `json:"mode"`
		GlobalUDP config.UDPPolicy   `json:"global_udp"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request payload")
		return
	}
	switch body.Mode {
	case config.ModeDirect, config.ModeSmart, config.ModeGlobal:
	default:
		writeError(w, http.StatusBadRequest, "invalid routing mode")
		return
	}

	st := a.Store.Get()
	udpPolicy := body.GlobalUDP
	if udpPolicy == "" {
		udpPolicy = st.GlobalUDP
	}
	if udpPolicy != config.UDPPolicyDirect && udpPolicy != config.UDPPolicyReject {
		writeError(w, http.StatusBadRequest, "global_udp must be 'direct' or 'reject'")
		return
	}

	if body.Mode != config.ModeDirect && st.WARPImpl == config.ImplNone {
		writeError(w, http.StatusBadRequest, "please install and enable a WARP implementation before switching to Smart or Global WARP mode")
		return
	}

	if err := a.applyHY2(r.Context(), body.Mode, udpPolicy, false); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := a.Store.Update(func(s *config.AppState) error {
		s.RoutingMode = body.Mode
		s.GlobalUDP = udpPolicy
		s.FailoverState.InFailover = false
		s.FailoverState.PreviousMode = ""
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"routing_mode": body.Mode,
		"global_udp":   udpPolicy,
	})
}

func (a *App) applyHY2(ctx context.Context, mode config.RoutingMode, udpPolicy config.UDPPolicy, failoverBlock bool) error {
	st := a.Store.Get()
	port := st.PortForImpl(st.WARPImpl)
	var user, pass string
	if st.WARPImpl == config.ImplUsqueSocks || st.WARPImpl == config.ImplUsqueL4 {
		user = st.Usque.Username
		pass = st.Usque.Password
	}
	return a.HY2.Apply(ctx, hysteria.ApplyParams{
		Mode:            mode,
		WARPPort:        port,
		WARPUsername:    user,
		WARPPassword:    pass,
		WARPSupportsUDP: config.SupportsUDP(st.WARPImpl),
		GlobalUDP:       udpPolicy,
		FailoverBlock:   failoverBlock,
		Rules:           st.Rules,
	})
}

// ApplyFromFailover is wired into failover.Manager.
func (a *App) ApplyFromFailover(ctx context.Context, mode config.RoutingMode, failoverBlock bool) error {
	st := a.Store.Get()
	return a.applyHY2(ctx, mode, st.GlobalUDP, failoverBlock)
}

func (a *App) handleWARPStatus(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	writeJSON(w, http.StatusOK, a.WARP.CombinedStatus(r.Context()))
}

func (a *App) handleWARPSwitch(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Implementation config.Implementation `json:"implementation"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	st := a.Store.Get()
	verifier := func(ctx context.Context, addr string) error {
		var u, p string
		if body.Implementation == config.ImplUsqueSocks || body.Implementation == config.ImplUsqueL4 {
			u = st.Usque.Username
			p = st.Usque.Password
		}
		return a.Network.ProbeWARPQuick(ctx, addr, u, p)
	}

	port, err := a.WARP.SwitchImplementation(r.Context(), body.Implementation, verifier)
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	// If HY2 is currently integrated in Smart or Global mode, update HY2 outbound to the new port.
	updatedSt := a.Store.Get()
	if updatedSt.RoutingMode != config.ModeDirect {
		if body.Implementation == config.ImplNone {
			_ = a.applyHY2(r.Context(), config.ModeDirect, updatedSt.GlobalUDP, false)
			_ = a.Store.Update(func(s *config.AppState) error {
				s.RoutingMode = config.ModeDirect
				return nil
			})
		} else if err := a.applyHY2(r.Context(), updatedSt.RoutingMode, updatedSt.GlobalUDP, false); err != nil {
			writeError(w, http.StatusInternalServerError, fmt.Sprintf("WARP switched to %s:%d, but updating Hysteria2 failed: %v", body.Implementation, port, err))
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"implementation": body.Implementation,
		"port":           port,
	})
}

func (a *App) handleOfficialAction(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	action := r.PathValue("action")
	ctx := r.Context()
	var err error
	switch action {
	case "install":
		err = a.WARP.InstallOfficial(ctx)
	case "update":
		err = a.WARP.UpdateOfficial(ctx)
	case "uninstall":
		err = a.WARP.UninstallOfficial(ctx)
	case "register":
		err = a.WARP.RegisterOfficial(ctx, false)
	case "reregister":
		err = a.WARP.RegisterOfficial(ctx, true)
	case "connect":
		err = a.WARP.ConnectOfficial(ctx)
	case "disconnect":
		err = a.WARP.DisconnectOfficial(ctx)
	case "start", "stop", "restart":
		err = a.WARP.ControlOfficialService(ctx, action)
	default:
		writeError(w, http.StatusBadRequest, "unsupported official WARP action")
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "official": a.WARP.OfficialStatus(ctx)})
}

func (a *App) handleUsqueAction(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	action := r.PathValue("action")
	ctx := r.Context()
	st := a.Store.Get()
	switch action {
	case "install", "update":
		rel, err := a.Usque.InstallOrUpdate(ctx)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "release": rel, "usque": a.Usque.Status(ctx)})
		return
	case "register":
		var body struct {
			DeviceName string `json:"device_name"`
		}
		_ = decodeJSON(r, &body)
		if err := a.Usque.Register(ctx, body.DeviceName); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	case "start-socks":
		if err := a.Usque.StartMode(ctx, "socks", st.PortForImpl(config.ImplUsqueSocks)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	case "start-l4":
		if err := a.Usque.StartMode(ctx, "l4-socks", st.PortForImpl(config.ImplUsqueL4)); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	case "start", "stop", "restart":
		if err := a.Usque.ControlService(ctx, action); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	case "uninstall":
		var body struct {
			RemoveConfig bool `json:"remove_config"`
		}
		_ = decodeJSON(r, &body)
		if err := a.Usque.Uninstall(ctx, body.RemoveConfig); err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	default:
		writeError(w, http.StatusBadRequest, "unsupported usque action")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "usque": a.Usque.Status(ctx)})
}

func (a *App) handleUsqueConfig(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		DeviceName string `json:"device_name"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		DNS        string `json:"dns"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	if err := a.Store.Update(func(s *config.AppState) error {
		if body.DeviceName != "" {
			s.Usque.DeviceName = body.DeviceName
		}
		s.Usque.Username = body.Username
		s.Usque.Password = body.Password
		s.Usque.DNS = body.DNS
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Logs.Add(logging.SourceUsque, logging.LevelInfo, "config-update", "updated usque runtime settings")
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *App) handleWARPPorts(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body config.WARPPorts
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid ports payload")
		return
	}
	if err := helperclient.ValidatePort(body.Official); err != nil {
		writeError(w, http.StatusBadRequest, "official port: "+err.Error())
		return
	}
	if err := helperclient.ValidatePort(body.UsqueSocks); err != nil {
		writeError(w, http.StatusBadRequest, "usque_socks port: "+err.Error())
		return
	}
	if err := helperclient.ValidatePort(body.UsqueL4); err != nil {
		writeError(w, http.StatusBadRequest, "usque_l4 port: "+err.Error())
		return
	}
	if body.Official == body.UsqueSocks || body.Official == body.UsqueL4 || body.UsqueSocks == body.UsqueL4 {
		writeError(w, http.StatusBadRequest, "all three WARP implementation ports must be distinct")
		return
	}
	if err := a.Store.Update(func(s *config.AppState) error {
		s.WARPPorts = body
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Logs.Add(logging.SourceConfig, logging.LevelInfo, "ports-update", fmt.Sprintf("updated WARP ports official=%d usque_socks=%d usque_l4=%d", body.Official, body.UsqueSocks, body.UsqueL4))
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "ports": body})
}

func (a *App) handleHY2Status(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	writeJSON(w, http.StatusOK, a.HY2.Detect(r.Context()))
}

func (a *App) handleHY2Settings(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		ServiceName    string `json:"service_name"`
		ConfigPath     string `json:"config_path"`
		BinaryPath     string `json:"binary_path"`
		ManualOverride bool   `json:"manual_override"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	if body.ServiceName != "" {
		if err := helperclient.ValidateUnitName(body.ServiceName); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if body.ConfigPath != "" {
		if err := helperclient.ValidateConfigPath(body.ConfigPath); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := a.Store.Update(func(s *config.AppState) error {
		if body.ServiceName != "" {
			s.Hysteria.ServiceName = body.ServiceName
		}
		if body.ConfigPath != "" {
			s.Hysteria.ConfigPath = body.ConfigPath
		}
		if body.BinaryPath != "" {
			s.Hysteria.BinaryPath = body.BinaryPath
		}
		s.Hysteria.ManualOverride = body.ManualOverride
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Logs.Add(logging.SourceConfig, logging.LevelInfo, "hy2-settings", "updated Hysteria2 detection settings")
	writeJSON(w, http.StatusOK, a.HY2.Detect(r.Context()))
}

func (a *App) handleHY2Backups(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	list, err := a.HY2.ListBackups()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": list})
}

func (a *App) handleHY2Restore(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(r, &body); err != nil || body.Name == "" {
		writeError(w, http.StatusBadRequest, "backup name required")
		return
	}
	if err := a.HY2.RestoreBackup(r.Context(), body.Name); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *App) handleHY2Apply(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	st := a.Store.Get()
	if err := a.applyHY2(r.Context(), st.RoutingMode, st.GlobalUDP, st.FailoverState.InFailover && st.Failover.Action == config.FailoverBlock); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *App) handleListRules(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	st := a.Store.Get()
	sorted := routing.SortRules(st.Rules)
	writeJSON(w, http.StatusOK, map[string]any{
		"rules":     sorted,
		"presets":   routing.Presets(),
		"conflicts": routing.DetectConflicts(sorted),
	})
}

func (a *App) handleAddRule(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var rule config.RoutingRule
	if err := decodeJSON(r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule payload")
		return
	}
	if err := routing.NormalizeAndValidate(&rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if rule.ID == "" {
		rule.ID = fmt.Sprintf("rule-%d", time.Now().UnixNano())
	}
	if rule.Priority == 0 {
		rule.Priority = 100
	}
	if err := a.Store.Update(func(s *config.AppState) error {
		s.Rules = append(s.Rules, rule)
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Logs.Add(logging.SourceConfig, logging.LevelInfo, "rule-add", fmt.Sprintf("added rule %s:%s -> %s", rule.Type, rule.Value, rule.Action))
	writeJSON(w, http.StatusCreated, map[string]any{"rule": rule, "conflicts": routing.DetectConflicts(a.Store.Get().Rules)})
}

func (a *App) handleUpdateRule(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id := r.PathValue("id")
	var rule config.RoutingRule
	if err := decodeJSON(r, &rule); err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule payload")
		return
	}
	rule.ID = id
	if err := routing.NormalizeAndValidate(&rule); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	found := false
	if err := a.Store.Update(func(s *config.AppState) error {
		for i := range s.Rules {
			if s.Rules[i].ID == id {
				s.Rules[i] = rule
				found = true
				break
			}
		}
		if !found {
			return errors.New("rule not found")
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	a.Logs.Add(logging.SourceConfig, logging.LevelInfo, "rule-update", fmt.Sprintf("updated rule %s (%s -> %s)", id, rule.Value, rule.Action))
	writeJSON(w, http.StatusOK, map[string]any{"rule": rule, "conflicts": routing.DetectConflicts(a.Store.Get().Rules)})
}

func (a *App) handleDeleteRule(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	id := r.PathValue("id")
	if err := a.Store.Update(func(s *config.AppState) error {
		kept := s.Rules[:0]
		found := false
		for _, item := range s.Rules {
			if item.ID == id {
				found = true
				continue
			}
			kept = append(kept, item)
		}
		if !found {
			return errors.New("rule not found")
		}
		s.Rules = kept
		return nil
	}); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	a.Logs.Add(logging.SourceConfig, logging.LevelInfo, "rule-delete", fmt.Sprintf("deleted rule %s", id))
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "conflicts": routing.DetectConflicts(a.Store.Get().Rules)})
}

func (a *App) handleApplyPreset(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		GroupID string `json:"group_id"`
		Enable  bool   `json:"enable"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	var target *routing.PresetGroup
	for _, g := range routing.Presets() {
		if g.ID == body.GroupID {
			cp := g
			target = &cp
			break
		}
	}
	if target == nil {
		writeError(w, http.StatusNotFound, "preset group not found")
		return
	}
	if err := a.Store.Update(func(s *config.AppState) error {
		if !body.Enable {
			kept := make([]config.RoutingRule, 0, len(s.Rules))
			for _, item := range s.Rules {
				if item.Group == body.GroupID {
					continue
				}
				kept = append(kept, item)
			}
			s.Rules = kept
			return nil
		}
		existing := map[string]bool{}
		for _, item := range s.Rules {
			existing[item.ID] = true
		}
		for _, pr := range target.Rules {
			if !existing[pr.ID] {
				s.Rules = append(s.Rules, pr)
			}
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Logs.Add(logging.SourceConfig, logging.LevelInfo, "preset-toggle", fmt.Sprintf("preset group %s enable=%v", body.GroupID, body.Enable))
	writeJSON(w, http.StatusOK, map[string]any{"rules": routing.SortRules(a.Store.Get().Rules), "conflicts": routing.DetectConflicts(a.Store.Get().Rules)})
}

func (a *App) handleImportRules(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 512*1024))
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read import payload")
		return
	}
	var wrapper struct {
		Replace bool                 `json:"replace"`
		Rules   []config.RoutingRule `json:"rules"`
	}
	var imported []config.RoutingRule
	replace := false
	if err := json.Unmarshal(body, &wrapper); err == nil && wrapper.Rules != nil {
		replace = wrapper.Replace
		raw, _ := json.Marshal(wrapper.Rules)
		imported, err = routing.ImportRulesJSON(raw)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	} else {
		imported, err = routing.ImportRulesJSON(body)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := a.Store.Update(func(s *config.AppState) error {
		if replace {
			s.Rules = imported
		} else {
			s.Rules = append(s.Rules, imported...)
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Logs.Add(logging.SourceConfig, logging.LevelInfo, "rules-import", fmt.Sprintf("imported %d routing rules (replace=%v)", len(imported), replace))
	writeJSON(w, http.StatusOK, map[string]any{"count": len(imported), "rules": routing.SortRules(a.Store.Get().Rules)})
}

func (a *App) handleExportRules(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	data, err := routing.ExportRulesJSON(a.Store.Get().Rules)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="warp-manager-rules.json"`)
	_, _ = w.Write(data)
}

func (a *App) handlePreviewACL(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	st := a.Store.Get()
	failoverBlock := st.FailoverState.InFailover && st.Failover.Action == config.FailoverBlock
	lines, err := routing.CompileHY2Inline(st.Rules, routing.CompileOptions{
		Mode:            st.RoutingMode,
		OutboundName:    st.Hysteria.OutboundName,
		WarpSupportsUDP: config.SupportsUDP(st.WARPImpl),
		GlobalUDP:       st.GlobalUDP,
		FailoverBlock:   failoverBlock,
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	hy := a.HY2.Detect(r.Context())
	expectedAddr := ""
	if st.RoutingMode != config.ModeDirect && st.PortForImpl(st.WARPImpl) > 0 {
		expectedAddr = fmt.Sprintf("127.0.0.1:%d", st.PortForImpl(st.WARPImpl))
	}
	inSync := equalStringSlices(lines, hy.ManagedRules) &&
		((st.RoutingMode == config.ModeDirect && !hy.ManagedOutbound) ||
			(st.RoutingMode != config.ModeDirect && hy.ManagedOutbound && hy.ManagedOutboundAddr == expectedAddr))

	writeJSON(w, http.StatusOK, map[string]any{
		"mode":                  st.RoutingMode,
		"lines":                 lines,
		"hy2_active":            hy.ServiceActive,
		"hy2_config_path":       hy.ConfigPath,
		"applied_outbound":      hy.ManagedOutbound,
		"applied_outbound_addr": hy.ManagedOutboundAddr,
		"applied_rules":         hy.ManagedRules,
		"in_sync":               inSync,
	})
}

func (a *App) handleTestRuleMatch(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Target string           `json:"target"`
		Proto  config.RuleProto `json:"proto"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	st := a.Store.Get()
	res, err := routing.MatchTarget(st.Rules, routing.CompileOptions{
		Mode:            st.RoutingMode,
		OutboundName:    st.Hysteria.OutboundName,
		WarpSupportsUDP: config.SupportsUDP(st.WARPImpl),
		GlobalUDP:       st.GlobalUDP,
		FailoverBlock:   st.FailoverState.InFailover && st.Failover.Action == config.FailoverBlock,
	}, body.Target, body.Proto)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (a *App) handleQuickSites(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	writeJSON(w, http.StatusOK, map[string]any{"sites": network.QuickSites()})
}

func (a *App) activeWARPProxy(st config.AppState) (addr, user, pass string) {
	port := st.PortForImpl(st.WARPImpl)
	if port == 0 {
		return "", "", ""
	}
	addr = fmt.Sprintf("127.0.0.1:%d", port)
	if st.WARPImpl == config.ImplUsqueSocks || st.WARPImpl == config.ImplUsqueL4 {
		user = st.Usque.Username
		pass = st.Usque.Password
	}
	return addr, user, pass
}

func (a *App) handleCheckEgress(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Target string `json:"target"` // "both", "native", "warp"
	}
	_ = decodeJSON(r, &body)
	if body.Target == "" {
		body.Target = "both"
	}
	st := a.Store.Get()
	socksAddr, user, pass := a.activeWARPProxy(st)
	resp := map[string]any{}

	if body.Target == "both" || body.Target == "native" {
		resp["native"] = a.Network.CheckEgress(r.Context(), "native", "", "", "")
	}
	if body.Target == "both" || body.Target == "warp" {
		if socksAddr == "" {
			resp["warp"] = network.EgressReport{Egress: "warp", Available: false, Error: "no active WARP implementation", CheckedAt: time.Now().UTC()}
		} else {
			resp["warp"] = a.Network.CheckEgress(r.Context(), "warp", socksAddr, user, pass)
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (a *App) handleCheckURL(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Name string `json:"name"`
		URL  string `json:"url"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	st := a.Store.Get()
	socksAddr, user, pass := a.activeWARPProxy(st)
	res, err := a.Network.CheckURL(r.Context(), body.Name, body.URL, socksAddr, user, pass)
	if err != nil {
		if errors.Is(err, network.ErrSSRFBlocked) || errors.Is(err, network.ErrInvalidURL) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *App) handleSpeedTest(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Egress string `json:"egress"` // "native" or "warp"
		SizeMB int64  `json:"size_mb"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	if body.Egress != "native" && body.Egress != "warp" {
		writeError(w, http.StatusBadRequest, "egress must be 'native' or 'warp'")
		return
	}
	bytesCount := body.SizeMB * 1024 * 1024
	var socksAddr, user, pass string
	if body.Egress == "warp" {
		socksAddr, user, pass = a.activeWARPProxy(a.Store.Get())
		if socksAddr == "" {
			writeError(w, http.StatusBadRequest, "no active WARP implementation")
			return
		}
	}
	res, err := a.Network.RunSpeedTest(r.Context(), body.Egress, socksAddr, user, pass, bytesCount)
	if err != nil {
		if errors.Is(err, network.ErrBusySpeedTest) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (a *App) handleMonitor(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	writeJSON(w, http.StatusOK, a.Monitor.Sample())
}

func (a *App) handleGetFailover(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	st := a.Store.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"config": st.Failover,
		"state":  st.FailoverState,
	})
}

func (a *App) handleUpdateFailover(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var cfg config.FailoverConfig
	if err := decodeJSON(r, &cfg); err != nil {
		writeError(w, http.StatusBadRequest, "invalid failover config")
		return
	}
	if cfg.CheckIntervalSec < 10 || cfg.CheckIntervalSec > 3600 {
		writeError(w, http.StatusBadRequest, "check_interval_sec must be between 10 and 3600")
		return
	}
	if cfg.TimeoutSec < 2 || cfg.TimeoutSec > 30 {
		writeError(w, http.StatusBadRequest, "timeout_sec must be between 2 and 30")
		return
	}
	if cfg.FailureThreshold < 1 || cfg.FailureThreshold > 20 {
		writeError(w, http.StatusBadRequest, "failure_threshold must be between 1 and 20")
		return
	}
	if cfg.RecoveryThreshold < 1 || cfg.RecoveryThreshold > 20 {
		writeError(w, http.StatusBadRequest, "recovery_threshold must be between 1 and 20")
		return
	}
	if cfg.CooldownSec < 30 || cfg.CooldownSec > 3600 {
		writeError(w, http.StatusBadRequest, "cooldown_sec must be between 30 and 3600")
		return
	}
	if cfg.Action != config.FailoverDirect && cfg.Action != config.FailoverBlock {
		writeError(w, http.StatusBadRequest, "action must be 'direct' or 'block'")
		return
	}
	if err := a.Store.Update(func(s *config.AppState) error {
		s.Failover = cfg
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Logs.Add(logging.SourceFailover, logging.LevelInfo, "config-update", fmt.Sprintf("updated failover enabled=%v action=%s interval=%ds", cfg.Enabled, cfg.Action, cfg.CheckIntervalSec))
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "config": cfg})
}

func (a *App) handleFailoverCheckNow(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	if err := a.Failover.Step(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	st := a.Store.Get()
	writeJSON(w, http.StatusOK, map[string]any{"config": st.Failover, "state": st.FailoverState})
}

func (a *App) handleLogs(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	source := r.URL.Query().Get("source")
	level := r.URL.Query().Get("level")
	search := r.URL.Query().Get("search")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 300 {
		limit = 120
	}

	switch source {
	case "hysteria2":
		raw, err := a.HY2.Logs(r.Context(), limit)
		writeJSON(w, http.StatusOK, map[string]any{"source": source, "raw": raw, "error": errString(err)})
		return
	case "warp":
		raw, err := a.WARP.OfficialLogs(r.Context(), limit)
		writeJSON(w, http.StatusOK, map[string]any{"source": source, "raw": raw, "error": errString(err)})
		return
	case "usque":
		raw, err := a.Usque.Logs(r.Context(), limit)
		writeJSON(w, http.StatusOK, map[string]any{"source": source, "raw": raw, "error": errString(err)})
		return
	}

	var since time.Time
	if sinceStr := r.URL.Query().Get("since"); sinceStr != "" {
		if dur, err := time.ParseDuration(sinceStr); err == nil {
			since = time.Now().UTC().Add(-dur)
		}
	}

	entries := a.Logs.List(logging.Query{
		Source: logging.Source(source),
		Level:  logging.Level(level),
		Since:  since,
		Search: search,
		Limit:  limit,
	})
	writeJSON(w, http.StatusOK, map[string]any{"source": source, "entries": entries})
}

func (a *App) handleGetSettings(w http.ResponseWriter, _ *http.Request, _ auth.Session) {
	st := a.Store.Get()
	writeJSON(w, http.StatusOK, map[string]any{
		"panel":      st.Panel,
		"warp_ports": st.WARPPorts,
		"hysteria":   st.Hysteria,
		"usque": map[string]any{
			"binary_path":  st.Usque.BinaryPath,
			"config_path":  st.Usque.ConfigPath,
			"device_name":  st.Usque.DeviceName,
			"username":     st.Usque.Username,
			"has_password": st.Usque.Password != "",
			"dns":          st.Usque.DNS,
		},
		"version":    config.Version,
		"commit":     config.Commit,
		"build_date": config.BuildDate,
	})
}

func (a *App) handleUpdateSettings(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	var body struct {
		Language        string `json:"language"`
		Theme           string `json:"theme"`
		SessionTTLHours int    `json:"session_ttl_hours"`
	}
	if err := decodeJSON(r, &body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid payload")
		return
	}
	if err := a.Store.Update(func(s *config.AppState) error {
		if body.Language == "zh" || body.Language == "en" {
			s.Panel.Language = body.Language
		}
		if body.Theme == "light" || body.Theme == "dark" {
			s.Panel.Theme = body.Theme
		}
		if body.SessionTTLHours >= 1 && body.SessionTTLHours <= 168 {
			s.Panel.SessionTTLHours = body.SessionTTLHours
		}
		return nil
	}); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *App) handleCheckUpdate(w http.ResponseWriter, r *http.Request, _ auth.Session) {
	apiURL := fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/latest", config.RepoOwner, config.RepoName)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, apiURL, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "warp-manager/"+config.Version)
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"current_version": config.Version,
			"available":       false,
			"error":           "unable to reach GitHub Releases API: " + err.Error(),
		})
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, http.StatusOK, map[string]any{
			"current_version": config.Version,
			"available":       false,
			"error":           fmt.Sprintf("GitHub API returned HTTP %d", resp.StatusCode),
		})
		return
	}
	var rel struct {
		TagName     string `json:"tag_name"`
		HTMLURL     string `json:"html_url"`
		PublishedAt string `json:"published_at"`
		Body        string `json:"body"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256*1024)).Decode(&rel); err != nil {
		writeError(w, http.StatusInternalServerError, "invalid release response")
		return
	}
	cur := strings.TrimPrefix(config.Version, "v")
	latest := strings.TrimPrefix(rel.TagName, "v")
	writeJSON(w, http.StatusOK, map[string]any{
		"current_version": config.Version,
		"latest_version":  rel.TagName,
		"available":       latest != "" && latest != cur,
		"release_url":     rel.HTMLURL,
		"published_at":    rel.PublishedAt,
		"notes":           rel.Body,
	})
}

func (a *App) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if a.Store.Get().Panel.TrustProxy && (host == "127.0.0.1" || host == "::1") {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return first
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	return host
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 512*1024))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
