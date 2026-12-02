package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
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
	"github.com/Swebersmith/WARP-Manager/internal/server"
	"github.com/Swebersmith/WARP-Manager/internal/usque"
	"github.com/Swebersmith/WARP-Manager/internal/warp"
	"github.com/Swebersmith/WARP-Manager/web"
)

func main() {
	var (
		listenAddr    = flag.String("listen", "", "HTTP listen address (default from state or 127.0.0.1:18080)")
		dataDir       = flag.String("data-dir", "/var/lib/warp-manager", "Directory for state, auth, logs, and backups")
		helperPath    = flag.String("helper", "/usr/local/libexec/warp-manager-helper", "Path to restricted privileged helper")
		noSudo        = flag.Bool("no-sudo", false, "Invoke helper directly without sudo")
		resetPassword = flag.Bool("reset-password", false, "Generate and set a new random admin password, then exit")
		setPassword   = flag.String("set-password", "", "Set a specific admin password (>=10 chars), then exit")
		showVersion   = flag.Bool("version", false, "Print version information and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("warp-manager %s (commit=%s, built=%s)\n", config.Version, config.Commit, config.BuildDate)
		return
	}

	store, err := config.OpenStore(*dataDir)
	if err != nil {
		log.Fatalf("failed to open config store in %s: %v", *dataDir, err)
	}

	st := store.Get()
	authMgr := auth.NewManager(store, time.Duration(st.Panel.SessionTTLHours)*time.Hour)

	if *resetPassword {
		pw, err := auth.GenerateRandomPassword(20)
		if err != nil {
			log.Fatalf("generate password: %v", err)
		}
		if err := authMgr.SetPassword("admin", pw); err != nil {
			log.Fatalf("set password: %v", err)
		}
		fmt.Printf("Admin username: admin\nNew password: %s\n", pw)
		return
	}
	if *setPassword != "" {
		if err := authMgr.SetPassword("admin", *setPassword); err != nil {
			log.Fatalf("set password: %v", err)
		}
		fmt.Println("Admin password updated successfully.")
		return
	}

	created, initPass, err := authMgr.EnsureAdmin()
	if err != nil {
		log.Fatalf("initialize admin account: %v", err)
	}
	if created {
		fmt.Printf("[INIT] Generated initial admin credentials -> username: admin  password: %s\n", initPass)
	}

	addr := *listenAddr
	if addr == "" {
		addr = st.Panel.ListenAddr
	}
	if addr == "" {
		addr = "127.0.0.1:18080"
	}

	useSudo := st.Panel.UseSudoForHelper && !*noSudo && os.Geteuid() != 0
	runner := cmdexec.NewOSRunner()
	helper := helperclient.New(runner, *helperPath, useSudo)
	logStore := logging.NewStore(filepath.Join(*dataDir, "events.jsonl"), 1000)

	usqueMgr := usque.NewManager(runner, helper, store, logStore)
	warpMgr := warp.NewManager(runner, helper, store, logStore, usqueMgr)
	hy2Mgr := hysteria.NewManager(runner, helper, store, logStore)
	netTester := network.NewTester()
	monCollector := monitor.NewCollector()

	app := &server.App{
		Store:   store,
		Auth:    authMgr,
		Logs:    logStore,
		WARP:    warpMgr,
		Usque:   usqueMgr,
		HY2:     hy2Mgr,
		Network: netTester,
		Monitor: monCollector,
		Static:  web.StaticFS(),
	}

	foMgr := failover.NewManager(store, logStore, netTester.ProbeWARPQuick, app.ApplyFromFailover)
	app.Failover = foMgr

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	foMgr.Start(ctx)

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           server.New(app),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 * 1024,
	}

	logStore.Add(logging.SourcePanel, logging.LevelInfo, "startup", fmt.Sprintf("WARP Manager %s listening on %s", config.Version, addr))
	log.Printf("WARP Manager %s listening on http://%s", config.Version, addr)

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpSrv.ListenAndServe()
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("received signal %s, shutting down...", sig)
		cancel()
		foMgr.Stop()
		shCtx, shCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shCancel()
		_ = httpSrv.Shutdown(shCtx)
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("HTTP server error: %v", err)
		}
	}
}
