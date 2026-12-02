# Security Policy

## Security Architecture

WARP Manager is designed with least privilege and defense-in-depth for internet-facing Linux VPSes:

1. **Loopback-Only Binding**: The web server binds to `127.0.0.1:18080` by default and never opens public firewall ports automatically. Remote access should use SSH port forwarding or an HTTPS reverse proxy (1Panel / OpenResty / Nginx).
2. **Privilege Separation**:
   - `warp-manager-server` runs as a dedicated unprivileged system user (`warp-manager`) with systemd sandboxing (`ProtectHome=true`, `ProtectSystem=full`, `PrivateTmp=true`).
   - Privileged actions (systemd control, reading/writing the Hysteria2 YAML file, installing/updating WARP or usque) are executed through `/usr/local/libexec/warp-manager-helper` via a narrow `/etc/sudoers.d/warp-manager` rule (`NOPASSWD: /usr/local/libexec/warp-manager-helper`).
   - `warp-manager-helper` **never invokes a shell** (`sh -c`), validates every systemd unit name, file path, port, download URL, and SHA256 checksum against strict allowlists.
3. **Authentication & Web Security**:
   - First boot generates a 20-character cryptographic random password hashed with **Argon2id**.
   - Sessions use 256-bit random tokens in `HttpOnly`, `SameSite=Strict` cookies (`Secure` enabled automatically under HTTPS).
   - All state-changing API requests require a session-bound `X-CSRF-Token` header and `Sec-Fetch-Site` validation.
   - Login endpoints enforce per-IP sliding-window rate limiting (5 failures → 15 minute lockout).
   - Strict CSP, `X-Frame-Options: DENY`, and `X-Content-Type-Options: nosniff` headers are set on all responses.
4. **SSRF Prevention**:
   - Network diagnostic probes (`internal/network`) reject non-HTTP(S) schemes, credentials in URLs, `.local`/`.internal`/`localhost`, and any resolved IP in loopback, RFC1918, CGNAT, link-local, cloud metadata (`169.254.169.254`, `fd00:ec2::254`), multicast, or unspecified ranges—including across redirects.
5. **Secrets & Privacy**:
   - All runtime state (`state.json`, `auth.json`) and config backups use `0600` permissions.
   - Log output passes through `logging.Redact()` to scrub passwords, tokens, JWTs, private keys, and proxy credentials.
   - Zero telemetry, zero analytics, and zero remote control backdoors.

## Reporting a Vulnerability

If you discover a security vulnerability, please **do not** open a public GitHub issue. Use GitHub Security Advisories (Private Vulnerability Reporting) in this repository or contact the maintainer privately with reproduction steps.
