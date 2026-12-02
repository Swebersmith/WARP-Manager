# WARP Manager Architecture & Security Design

## Process & Privilege Model

```text
Browser (127.0.0.1:18080 via SSH Tunnel or HTTPS Reverse Proxy)
   │
   ▼
warp-manager-server  (user: warp-manager, non-root, embedded static UI)
   ├── /var/lib/warp-manager/{state.json, auth.json, events.jsonl, backups/}
   ├── Localhost SOCKS5 probes (127.0.0.1:40000 / 40001 / 40002)
   └── sudo -n /usr/local/libexec/warp-manager-helper  (strict allowlist, no shell)
          ├── systemctl {start|stop|restart|enable|disable} <allowlisted-unit>
          ├── atomic read/write Hysteria2 YAML config
          ├── official warp-cli allowlisted subcommands & APT lifecycle
          ├── usque GitHub Release download (SHA256 verified) & systemd unit
          └── journalctl (allowlisted units, redacted in server)
```

## Dedicated Localhost Ports

| Service | Default Bind | Protocol |
| --- | --- | --- |
| WARP Manager Panel | `127.0.0.1:18080` | HTTP |
| Official WARP (`warp-cli` proxy mode) | `127.0.0.1:40000` | SOCKS5 (TCP-focused) |
| `usque socks` | `127.0.0.1:40001` | SOCKS5 (TCP + UDP) |
| `usque l4-socks` | `127.0.0.1:40002` | SOCKS5 (L4 TCP-only) |

## Safe Hysteria2 Configuration Pipeline

1. Acquire write mutex to prevent concurrent config corruption.
2. Read existing YAML and write a timestamped backup (plus permanent `initial-pre-warp.yaml` on first touch).
3. Parse via `gopkg.in/yaml.v3` AST (`yaml.Node`). Reject automatically if `acl.file`, `acl.rules`, or `acl.rulesFile` is present.
4. Upsert only the managed outbound (`warp_manager_warp`) and managed `acl.inline` entries (`# warp-manager:managed`), preserving all unrelated fields and custom user inline rules.
5. Validate resulting YAML structure.
6. Atomically write config via helper (`temp -> fsync -> rename`).
7. Restart Hysteria2 systemd service and verify it remains `active` across 3 consecutive checks.
8. On any restart or health failure, immediately restore the pre-edit backup and restart Hysteria2.
