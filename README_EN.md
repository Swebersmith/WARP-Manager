# WARP Manager

Lightweight open-source Web management panel for installing, configuring, and managing **Cloudflare WARP** (Official `warp-cli` and [usque](https://github.com/Diniboy1123/usque) MASQUE) on Linux VPSes, with safe integration as an optional outbound for [Hysteria2](https://github.com/apernet/hysteria).

> **Disclaimer**: Cloudflare WARP provides datacenter/edge egress IPs, **not residential IPs**. WARP Manager does not guarantee streaming unlocks or approval for services such as `my.telegram.org`.

## Highlights

- **Lightweight & Self-Contained**: Single Go binary with embedded Vanilla HTML/CSS/JS UI (no Node.js, no Docker required, zero external CDNs). Designed for 1 vCPU / 1 GB RAM VPSes.
- **Multi-Implementation WARP**: Supports Official `warp-cli` (`127.0.0.1:40000`), `usque socks` TCP+UDP (`127.0.0.1:40001`), and `usque l4-socks` TCP-only (`127.0.0.1:40002`). Always runs in local proxy mode without modifying default system routes. Verifies new egress connectivity before switching.
- **Lossless Hysteria2 Integration**: Auto-detects binary, systemd unit, and YAML config path. Uses `yaml.v3` AST editing to preserve TLS, auth, obfs, bandwidth, masquerade, and user-authored `acl.inline` rules. Backs up before every edit, validates YAML, health-checks after restart, and rolls back automatically on failure.
- **Visual Routing & Explicit UDP Policy**: Domain, suffix, IPv4/IPv6, CIDR, TCP/UDP matching with conflict detection, presets (default recommends only `my.telegram.org`), JSON import/export, and explicit Direct/Reject UDP policy when the WARP backend is TCP-only.
- **Hardened Security**: Listens only on `127.0.0.1:18080`, runs as unprivileged user `warp-manager`, delegates privileged actions exclusively to an allowlisted `warp-manager-helper` binary, uses Argon2id passwords, CSRF protection, login rate limiting, log redaction, and strict SSRF protection.

## Quick Install

```bash
curl -fsSL https://raw.githubusercontent.com/Swebersmith/WARP-Manager/main/install.sh -o /tmp/warp-manager-install.sh && sudo bash /tmp/warp-manager-install.sh
```

Access securely via SSH tunnel:

```bash
ssh -L 18080:127.0.0.1:18080 root@YOUR_VPS_IP
```

See [README.md](README.md) for full Chinese documentation, [docs/REVERSE_PROXY.md](docs/REVERSE_PROXY.md) for 1Panel/Nginx HTTPS setup, and [SECURITY.md](SECURITY.md) for the security model.

## License

MIT License. Third-party projects retain their original licenses.
