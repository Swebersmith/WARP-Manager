# Changelog

All notable changes to WARP Manager will be documented in this file.

## [0.1.3] - 2026-12-02

### Added
- Live Hysteria2 applied-state inspection on Overview and Routing Rules pages (shows real `warp_manager_warp` outbound address, applied managed ACL rules read back from `config.yaml`, and In Sync / Pending Changes status badge).
- Interactive Rule Match Tester (`POST /api/rules/test`) to test any domain, URL, or IP (TCP/UDP) and see the exact matched rule and resulting outbound (`WARP` / `DIRECT` / `REJECT`).

### Fixed
- Preserved `warp-manager:warp-manager` ownership on `/var/lib/warp-manager/backups` during `update.sh` and CLI backups.

## [0.1.2] - 2026-12-02

### Fixed
- Removed `ProtectSystem=full` from `warp-manager.service` so the allowlisted `warp-manager-helper` subprocess does not inherit a read-only mount namespace for `/usr` and `/etc` when installing WARP/usque or updating Hysteria2 config (the server remains unprivileged as user `warp-manager`).
- Set `warp-manager:warp-manager` ownership (`0600`) on `/etc/warp-manager/usque/config.json` after `usque register` so `warp-manager-usque.service` can read it reliably.
- Fixed duplicate `vv` version prefix in the sidebar footer.

## [0.1.1] - 2026-12-02

### Security
- Upgraded Go toolchain to 1.27 and updated `golang.org/x/crypto` (v0.59.0), `golang.org/x/net` (v0.63.0), and `golang.org/x/sys` (v0.50.0) to clear `govulncheck` security scans cleanly.

## [0.1.0] - 2026-12-02

### Added
- Initial release of WARP Manager (`warp-manager-server`, `warp-manager-helper`, and `warp-manager` CLI).
- Official Cloudflare WARP (`warp-cli`) management: install via official APT repo, proxy mode registration, connect/disconnect, service control, re-register, update, uninstall.
- `usque` MASQUE management: official GitHub release download with SHA256 verification, registration, full SOCKS5 (TCP+UDP) and L4-SOCKS (TCP-only) modes, systemd unit with auto-start.
- Conflict-free multi-implementation switching on dedicated localhost ports (`40000` / `40001` / `40002`) with pre-switch connectivity verification.
- Safe Hysteria2 integration: auto-detection, manual override, lossless YAML AST editing, ACL conflict detection, automatic backup, validation, restart health check, and automatic rollback on failure.
- Visual routing rule management with optional presets (default recommends only `my.telegram.org`), conflict detection, JSON import/export, and explicit UDP policy for TCP-only WARP backends.
- Dual-egress network diagnostics and bounded on-demand speed test with strict SSRF protection.
- Lightweight Linux `/proc` system & process monitor with honest traffic accounting.
- Opt-in WARP health monitoring and cooldown-protected failover (Direct fallback or Block policy) with optional auto-recovery.
- Minimalist Linear/Apple-inspired light & dark bilingual (ZH/EN) Web UI with zero external CDN dependencies.
- One-click `install.sh`, rollback-capable `update.sh`, safe `uninstall.sh`, interactive `warp-manager` CLI, and GitHub Actions CI + Release workflows.
