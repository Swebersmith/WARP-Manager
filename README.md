# WARP Manager

轻量级开源 Web 管理面板，用于在 Linux VPS 上安装、配置、管理 **Cloudflare WARP**（官方客户端 `warp-cli` 与 [usque](https://github.com/Diniboy1123/usque) MASQUE），并将其安全接入已有 [Hysteria2](https://github.com/apernet/hysteria) 作为可选网络出口。

> **重要声明**：Cloudflare WARP 是数据中心/边缘出口 IP，**并非住宅 IP**。本面板仅提供工程化的部署与分流管理能力，**不保证**流媒体解锁、风控规避或 Telegram API（`my.telegram.org`）申请一定成功。

---

## 核心特性

- **轻量零依赖**：单文件 Go 二进制内嵌极简前端（不依赖 Node.js、Docker 或外部 CDN），适配 1 核 1GB 内存 VPS。
- **双 WARP 实现 & 无冲突切换**：
  - 官方 Cloudflare WARP（`warp-cli` 本地代理模式，默认 `127.0.0.1:40000`）
  - `usque` 完整 SOCKS5（MASQUE，支持 TCP+UDP，默认 `127.0.0.1:40001`）
  - `usque` L4-SOCKS（MASQUE，仅 TCP、更低开销，默认 `127.0.0.1:40002`）
  - 始终运行在本地代理模式，**绝不修改系统默认路由或破坏 SSH**；切换前先校验新端口连通性，验证通过再切换。
- **安全无损接入 Hysteria2**：
  - 自动检测 Hysteria2 二进制、systemd 服务名、配置文件路径、监听端口及现有 ACL/outbounds（支持手动指定，不强制重装）。
  - 使用 YAML AST 增量修改，**完整保留** TLS、认证、混淆、带宽、伪装配置及原有自定义 `acl.inline` 规则；如检测到 `acl.file` / `acl.rules` 冲突则主动拒绝覆盖。
  - 修改前自动备份（并永久保留首次接入前的 `initial-pre-warp.yaml`）、原子写入、语法校验、重启健康检查，**失败自动回滚**。
- **三种出口模式 & 可视化分流规则**：
  - **原生直连**：全部走 VPS 原有出口。
  - **智能分流**：支持域名、域名后缀、IPv4/IPv6、CIDR、TCP/UDP 规则，支持优先级调整、冲突检测、JSON 导入导出及实时预览 Hysteria2 ACL。
  - **全局 WARP**：支持的流量走 WARP；当所选实现不支持 UDP 时，由用户明确选择 **UDP 直连** 或 **拒绝 UDP（防止原生 IP 泄漏）**，绝不静默泄漏。
  - 默认预置规则组仅推荐 `my.telegram.org`，其余直连。
- **双出口网络检测（含严格 SSRF 防护）**：对比原生与 WARP 出口的 IPv4/IPv6、地区、ASN/运营商、WARP 状态、Cloudflare Colo 机房、延迟、DNS 及常用网站连通性，支持按需触发的限流下载测速（上限 10MB）。禁止探测内网、回环、本地管理端口及云元数据地址。
- **故障检测与自动回退**：默认关闭，开启后支持失败次数阈值、冷却期防抖，可选择**回退原生直连**或**阻断防原生 IP 暴露**，支持恢复后自动切回。
- **最小权限安全架构**：面板进程以非 root 用户 `warp-manager` 运行，默认仅监听 `127.0.0.1:18080`；高权限操作全部经由受限本地辅助程序 `warp-manager-helper` 白名单执行，无任意 Shell 接口。

---

## 界面总览

极简现代纯白 / 深色双主题，支持中英文切换，适配桌面、平板与手机触屏：

| 页面 | 功能说明 |
| --- | --- |
| **总览** | Hysteria2 状态、WARP 状态与实现、双出口 IP、CPU/内存、一键切换原生直连 / 智能分流 / 全局 WARP |
| **WARP 管理** | 三种实现无冲突切换、独立端口设置、官方 WARP 与 usque 一键安装/注册/启停/更新/卸载 |
| **分流规则** | 可选预置规则组、自定义域名/后缀/IP/CIDR 规则、冲突检测、导入导出、ACL 实时预览与应用 |
| **网络检测** | 双出口 IP/ASN/Colo 检测、快捷网站测试、自定义 URL 测试（SSRF 防护）、限流下载测速 |
| **系统监控** | CPU/内存/Swap/磁盘/负载/运行时间、核心进程 RSS 占用、主机网卡速率（如实标注不支持无外挂分出口流量拆分） |
| **运行日志** | 面板日志、配置变更审计、故障回退记录及 Hysteria2 / WARP / usque 的 journalctl 日志（凭据自动脱敏） |
| **系统设置** | Hysteria2 路径与备份回滚、故障回退策略、密码修改、版本检查 |

---

## 系统要求

- **操作系统**：Ubuntu 22.04 / 24.04，Debian 12 / 13
- **架构**：AMD64 (`x86_64`) / ARM64 (`aarch64`)
- **最低配置**：1 核 CPU、1GB 内存、150MB 以上可用磁盘空间
- **兼容性**：适配已安装 Hysteria2、1Panel、OpenResty、Nginx、Docker 的 VPS，不强制使用 Docker，不自动开放防火墙端口

---

## 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/Swebersmith/WARP-Manager/main/install.sh -o /tmp/warp-manager-install.sh && sudo bash /tmp/warp-manager-install.sh
```

非交互模式安装（可自定义端口）：

```bash
sudo bash /tmp/warp-manager-install.sh --non-interactive --port 18080
```

安装完成后，脚本会输出初始随机生成的管理员密码（`username: admin`）。**默认仅安装面板，不会自动修改 Hysteria2 配置或接入 WARP**。

---

## 访问面板

面板默认仅监听本机 `127.0.0.1:18080`，**不会**自动开放公网防火墙端口。

### 方式一：SSH 本地端口转发（最安全推荐）

在你的本地电脑执行：

```bash
ssh -L 18080:127.0.0.1:18080 root@你的VPS_IP
```

保持 SSH 连接后，在本地浏览器访问：`http://127.0.0.1:18080`

### 方式二：1Panel / OpenResty / Nginx HTTPS 反向代理

详见 [docs/REVERSE_PROXY.md](docs/REVERSE_PROXY.md)，包含 1Panel 反向代理配置步骤与标准 Nginx HTTPS 示例。

---

## 官方 WARP 与 usque 对比

| 对比维度 | 官方 WARP (`warp-cli`) | `usque` 完整 SOCKS5 (`socks`) | `usque` L4-SOCKS (`l4-socks`) |
| --- | --- | --- | --- |
| 协议 | 官方 WireGuard / MASQUE | 开源 MASQUE (Connect-IP) | 开源 MASQUE (HTTP/3 CONNECT) |
| 安装方式 | Cloudflare 官方 APT 源 | GitHub Release 独立二进制（SHA256 校验） | 同左 |
| 本地默认端口 | `127.0.0.1:40000` | `127.0.0.1:40001` | `127.0.0.1:40002` |
| UDP 支持 | 代理模式以 TCP 为主 | **完整支持 TCP + UDP** | **仅支持 TCP** |
| 内存/CPU 开销 | 中等（常驻 `warp-svc`） | 中等（用户态协议栈） | **极低（推荐 TCP 分流场景）** |
| 适用场景 | 希望使用官方软件包管理 | 全局 WARP 且需要 UDP 转发 | 1GB 小内存 VPS、仅需 Web/API 分流 |

---

## Hysteria2 接入与分流规则示例

WARP Manager 会在 Hysteria2 配置文件中增量添加受管出站（默认名称 `warp_manager_warp`）及带 `# warp-manager:managed` 标记的 `acl.inline` 规则，保留原有配置不变：

```yaml
outbounds:
  - name: direct
    type: direct
  - name: warp_manager_warp
    type: socks5
    socks5:
      addr: 127.0.0.1:40001

acl:
  inline:
    - reject(suffix:ads.example.com)        # 完整保留用户原有规则
    - warp_manager_warp(my.telegram.org)    # warp-manager:managed
    - direct(all)                           # warp-manager:managed
```

> **关于 Telegram 分流的重要提示**：Telegram 桌面端与移动端常直接连接官方 DC IP 地址而非域名，因此**仅添加 `telegram.org` / `t.me` 域名规则无法覆盖完整 Telegram 流量**。面板中的 `Telegram` 可选预置组已包含官方 IPv4/IPv6 CIDR 段，并对此做了明确提示。

---

## 命令行管理

即使 Web 面板无法访问，也可直接通过 SSH 运行 `warp-manager` 进行恢复与运维：

```bash
sudo warp-manager                 # 打开中文交互菜单
warp-manager status               # 查看服务与健康状态
sudo warp-manager start           # 启动面板
sudo warp-manager stop            # 停止面板
sudo warp-manager restart         # 重启面板
sudo warp-manager reset-password  # 重置随机管理员密码
sudo warp-manager backup          # 备份面板状态与 HY2 备份
sudo warp-manager restore         # 从备份恢复
sudo warp-manager update          # 检查并更新到最新稳定版（失败自动回滚）
sudo warp-manager uninstall       # 安全卸载向导
warp-manager version              # 查看版本
```

---

## 更新与卸载

- **更新**：可在 Web「系统设置」检查新版本，并通过 `sudo warp-manager update` 执行更新。更新前自动备份旧二进制与状态，SHA256 校验后重启并进行健康检查，失败自动回滚。
- **卸载**：运行 `sudo warp-manager uninstall`，可自由选择：
  - 仅卸载面板，保留 WARP/usque 与数据；
  - 恢复接入 WARP 前的原始 Hysteria2 配置文件；
  - 是否同时卸载官方 WARP 或 usque；
  - **绝不删除原有 Hysteria2 本体或影响其他服务**。

---

## 常见问题 (FAQ)

1. **接入 WARP 后会不会导致 SSH 失联？**  
   不会。无论是官方 WARP 还是 usque，本面板始终使用本地 SOCKS5 代理模式（仅绑定 `127.0.0.1`），不修改系统路由表。
2. **我的 Hysteria2 已经使用了 `acl.file` 或新版 `acl.rules` 怎么办？**  
   为避免破坏你的现有高级 ACL 规则，面板会自动检测并阻止自动覆盖。你可以备份后改用 `acl.inline`，或手工在原有 ACL 中引用 `warp_manager_warp` 出站。
3. **修改配置后 Hysteria2 启动失败怎么办？**  
   面板会在重启后自动检查服务状态，若未处于 `active` 会立即回滚到修改前的备份配置并重启 Hysteria2。你也可以在「系统设置 → 配置备份」手动恢复任意历史备份。
4. **为什么系统监控里不显示 WARP 独立流量统计？**  
   Hysteria2 默认不对外暴露按 outbound 拆分的字节计数。为杜绝伪造数据，面板仅展示真实的宿主机网卡速率与累计流量，并如实标注独立出口拆分不可用。

---

## 安全说明与已知限制

- 详细安全设计请阅读 [SECURITY.md](SECURITY.md) 与 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。
- **已知限制**：
  - WARP 出口并非住宅 IP，不保证特定站点解锁或 Telegram API 申请成功。
  - 官方 WARP APT 源在极新发行版（如 Debian 13 `trixie`）尚未发布对应仓库时，辅助程序会自动回退到 `bookworm` 源尝试安装。
  - 当前未内置对 Hysteria2 `acl.file` / `acl.rules` 表达式语法的自动合并（会安全拒绝覆盖）。
  - 空闲内存目标（30MB 以内）需在目标 Linux VPS 上实测验证（Go 编译静态二进制与轻量标准库架构已为此优化，但本开发环境为 Windows，尚未在真实 Linux 1GB VPS 上实测 RSS）。

---

## 许可证

本项目采用 [MIT License](LICENSE) 开源。集成调用的第三方项目（Cloudflare WARP、usque、Hysteria2）各自保留其原有许可证。
