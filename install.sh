#!/usr/bin/env bash
set -euo pipefail

# WARP Manager One-Click Installer
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/Swebersmith/WARP-Manager/main/install.sh -o /tmp/warp-manager-install.sh && sudo bash /tmp/warp-manager-install.sh

REPO_OWNER="${WARP_MANAGER_OWNER:-Swebersmith}"
REPO_NAME="${WARP_MANAGER_REPO:-WARP-Manager}"
TARGET_VERSION="${WARP_MANAGER_VERSION:-latest}"
LISTEN_PORT="${WARP_MANAGER_PORT:-18080}"
NON_INTERACTIVE=0

INSTALL_USER="warp-manager"
BIN_DIR="/usr/local/bin"
LIBEXEC_DIR="/usr/local/libexec"
SHARE_DIR="/usr/local/share/warp-manager"
DATA_DIR="/var/lib/warp-manager"
CONF_DIR="/etc/warp-manager"
SERVICE_FILE="/etc/systemd/system/warp-manager.service"
SUDOERS_FILE="/etc/sudoers.d/warp-manager"

TMP_DIR=""
INSTALL_STARTED=0

log_info()  { printf '\033[0;32m[INFO]\033[0m %s\n' "$*"; }
log_warn()  { printf '\033[0;33m[WARN]\033[0m %s\n' "$*"; }
log_error() { printf '\033[0;31m[ERR ]\033[0m %s\n' "$*" >&2; }

cleanup_on_exit() {
  local rc=$?
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
  if [[ ${rc} -ne 0 && ${INSTALL_STARTED} -eq 1 ]]; then
    log_error "安装过程中出现错误（退出码 ${rc}），正在清理未完成的临时文件..."
    rm -f "${BIN_DIR}/warp-manager-server.tmp" "${LIBEXEC_DIR}/warp-manager-helper.tmp"
  fi
}
trap cleanup_on_exit EXIT

usage() {
  cat <<EOF
用法: sudo bash install.sh [选项]
选项:
  -y, --non-interactive   非交互模式安装
  --version <tag>         指定安装版本（默认: latest）
  --port <port>           指定面板监听端口（仅绑定 127.0.0.1，默认: 18080）
  --repo <owner/name>     自定义 GitHub 仓库（默认: ${REPO_OWNER}/${REPO_NAME}）
  -h, --help              显示此帮助信息
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--non-interactive) NON_INTERACTIVE=1; shift ;;
    --version) TARGET_VERSION="${2:?missing version}"; shift 2 ;;
    --port) LISTEN_PORT="${2:?missing port}"; shift 2 ;;
    --repo)
      IFS='/' read -r REPO_OWNER REPO_NAME <<< "${2:?missing repo}"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) log_error "未知参数: $1"; usage; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  log_error "请使用 root 权限或 sudo 运行此安装脚本。"
  exit 1
fi

if ! [[ "${LISTEN_PORT}" =~ ^[0-9]+$ ]] || (( LISTEN_PORT < 1024 || LISTEN_PORT > 65535 )); then
  log_error "无效端口: ${LISTEN_PORT}（需在 1024-65535 之间）"
  exit 1
fi

check_system() {
  if [[ ! -r /etc/os-release ]]; then
    log_error "无法读取 /etc/os-release，暂不支持此系统。"
    exit 1
  fi
  local os_id os_ver os_pretty
  os_id="$(awk -F= '$1=="ID"{gsub(/"/,"",$2); print $2}' /etc/os-release | head -n1)"
  os_ver="$(awk -F= '$1=="VERSION_ID"{gsub(/"/,"",$2); print $2}' /etc/os-release | head -n1)"
  os_pretty="$(awk -F= '$1=="PRETTY_NAME"{gsub(/"/,"",$2); print $2}' /etc/os-release | head -n1)"
  os_id="${os_id:-unknown}"
  os_ver="${os_ver:-unknown}"
  log_info "检测到系统: ${os_pretty:-${os_id} ${os_ver}}"

  case "${os_id}" in
    ubuntu)
      if [[ "${os_ver}" != "22.04" && "${os_ver}" != "24.04" ]]; then
        log_warn "官方测试版本为 Ubuntu 22.04/24.04，当前为 ${os_ver}，将继续安装。"
      fi
      ;;
    debian)
      if [[ "${os_ver}" != "12" && "${os_ver}" != "13" ]]; then
        log_warn "官方测试版本为 Debian 12/13，当前为 ${os_ver}，将继续安装。"
      fi
      ;;
    *)
      log_error "仅支持 Ubuntu 22.04/24.04 与 Debian 12/13，当前检测到: ${os_id}"
      exit 1
      ;;
  esac

  local raw_arch
  raw_arch="$(uname -m)"
  case "${raw_arch}" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)
      log_error "不支持的 CPU 架构: ${raw_arch}（仅支持 amd64 / arm64）"
      exit 1
      ;;
  esac
  log_info "CPU 架构: ${ARCH}"

  local missing=()
  for bin in curl tar sha256sum systemctl sudo; do
    if ! command -v "${bin}" >/dev/null 2>&1; then
      missing+=("${bin}")
    fi
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    log_error "缺少必要依赖: ${missing[*]}，请先执行 apt update && apt install -y ${missing[*]}"
    exit 1
  fi

  local mem_mb disk_mb
  mem_mb="$(awk '/MemTotal:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
  disk_mb="$(df -Pm / | awk 'NR==2 {print $4}' 2>/dev/null || echo 0)"
  log_info "可用内存总量: ${mem_mb} MB，根分区可用空间: ${disk_mb} MB"
  if (( disk_mb < 150 )); then
    log_error "根分区剩余空间不足 150MB，无法安全安装。"
    exit 1
  fi
}

check_existing_env() {
  if command -v hysteria >/dev/null 2>&1; then
    log_info "检测到已安装的 Hysteria2: $(command -v hysteria)"
  else
    log_warn "未检测到 Hysteria2（可先安装面板，之后再接入 Hysteria2）。"
  fi
  if command -v warp-cli >/dev/null 2>&1; then
    log_info "检测到已安装的官方 WARP CLI。"
  fi
  if [[ -x /usr/local/bin/usque ]]; then
    log_info "检测到已安装的 usque。"
  fi

  # Check port conflict if warp-manager is not already occupying it
  if command -v ss >/dev/null 2>&1; then
    if ss -ltn | awk '{print $4}' | grep -Eq "(127\.0\.0\.1|0\.0\.0\.0|\[::\]|\[::1\]):${LISTEN_PORT}$"; then
      if ! systemctl is-active --quiet warp-manager 2>/dev/null; then
        log_error "端口 ${LISTEN_PORT} 已被其他进程占用，请通过 --port 指定其他端口。"
        exit 1
      fi
    fi
  fi
}

resolve_version() {
  if [[ "${TARGET_VERSION}" != "latest" ]]; then
    return
  fi
  log_info "正在查询 ${REPO_OWNER}/${REPO_NAME} 最新稳定 Release..."
  local api_url="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest"
  local tag
  tag="$(curl -fsSL -H 'Accept: application/vnd.github+json' "${api_url}" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  if [[ -z "${tag}" ]]; then
    log_error "无法获取最新 Release 版本号（请确认仓库 ${REPO_OWNER}/${REPO_NAME} 已发布 Release，或使用 --version 指定版本）。"
    exit 1
  fi
  TARGET_VERSION="${tag}"
  log_info "目标安装版本: ${TARGET_VERSION}"
}

download_and_verify() {
  TMP_DIR="$(mktemp -d /tmp/warp-manager-install.XXXXXX)"
  local asset="warp-manager-linux-${ARCH}.tar.gz"
  local base_url="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${TARGET_VERSION}"

  log_info "下载 ${asset} ..."
  curl -fsSL "${base_url}/${asset}" -o "${TMP_DIR}/${asset}"
  log_info "下载 checksums.txt ..."
  curl -fsSL "${base_url}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

  local expected actual
  expected="$(awk -v f="${asset}" '$2 == f || $2 == "*"f {print $1}' "${TMP_DIR}/checksums.txt" | head -n1)"
  if [[ -z "${expected}" ]]; then
    log_error "checksums.txt 中未找到 ${asset} 的校验和。"
    exit 1
  fi
  actual="$(sha256sum "${TMP_DIR}/${asset}" | awk '{print $1}')"
  if [[ "${expected,,}" != "${actual,,}" ]]; then
    log_error "SHA256 校验失败！期望: ${expected}，实际: ${actual}"
    exit 1
  fi
  log_info "SHA256 校验通过 (${actual:0:16}...)"

  tar -xzf "${TMP_DIR}/${asset}" -C "${TMP_DIR}"
}

install_files() {
  INSTALL_STARTED=1

  if ! id -u "${INSTALL_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "${INSTALL_USER}"
    log_info "已创建专用运行用户: ${INSTALL_USER}"
  fi

  install -d -m 0750 -o "${INSTALL_USER}" -g "${INSTALL_USER}" "${DATA_DIR}" "${CONF_DIR}" "${CONF_DIR}/usque"
  install -d -m 0755 "${LIBEXEC_DIR}" "${SHARE_DIR}"

  systemctl stop warp-manager 2>/dev/null || true

  install -m 0755 -o root -g root "${TMP_DIR}/warp-manager-server" "${BIN_DIR}/warp-manager-server.tmp"
  mv -f "${BIN_DIR}/warp-manager-server.tmp" "${BIN_DIR}/warp-manager-server"

  install -m 0755 -o root -g root "${TMP_DIR}/warp-manager-helper" "${LIBEXEC_DIR}/warp-manager-helper.tmp"
  mv -f "${LIBEXEC_DIR}/warp-manager-helper.tmp" "${LIBEXEC_DIR}/warp-manager-helper"

  install -m 0755 -o root -g root "${TMP_DIR}/warp-manager" "${BIN_DIR}/warp-manager"
  install -m 0755 -o root -g root "${TMP_DIR}/update.sh" "${SHARE_DIR}/update.sh"
  install -m 0755 -o root -g root "${TMP_DIR}/uninstall.sh" "${SHARE_DIR}/uninstall.sh"

  # Install tightly scoped sudoers file and validate with visudo
  cat > "${TMP_DIR}/warp-manager.sudoers" <<EOF
Defaults:${INSTALL_USER} !requiretty
${INSTALL_USER} ALL=(root) NOPASSWD: ${LIBEXEC_DIR}/warp-manager-helper
EOF
  chmod 0440 "${TMP_DIR}/warp-manager.sudoers"
  if command -v visudo >/dev/null 2>&1; then
    visudo -cf "${TMP_DIR}/warp-manager.sudoers" >/dev/null
  fi
  mv -f "${TMP_DIR}/warp-manager.sudoers" "${SUDOERS_FILE}"
  chown root:root "${SUDOERS_FILE}"
  chmod 0440 "${SUDOERS_FILE}"

  # Install systemd unit
  cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=WARP Manager Web Panel
Documentation=https://github.com/${REPO_OWNER}/${REPO_NAME}
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${INSTALL_USER}
Group=${INSTALL_USER}
ExecStart=${BIN_DIR}/warp-manager-server --listen 127.0.0.1:${LISTEN_PORT} --data-dir ${DATA_DIR} --helper ${LIBEXEC_DIR}/warp-manager-helper
Restart=on-failure
RestartSec=3
MemoryMax=128M
TasksMax=64
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "${SERVICE_FILE}"
  systemctl daemon-reload
}

init_credentials_and_start() {
  local init_pass_line=""
  if [[ ! -f "${DATA_DIR}/auth.json" ]]; then
    init_pass_line="$("${BIN_DIR}/warp-manager-server" --data-dir "${DATA_DIR}" --reset-password)"
    chown -R "${INSTALL_USER}:${INSTALL_USER}" "${DATA_DIR}"
    chmod 0600 "${DATA_DIR}/auth.json"
  else
    log_info "检测到已有配置文件，保留原有管理员凭据与分流规则。"
    chown -R "${INSTALL_USER}:${INSTALL_USER}" "${DATA_DIR}"
  fi

  systemctl enable --now warp-manager

  local healthy=0
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if curl -fsS "http://127.0.0.1:${LISTEN_PORT}/api/health" >/dev/null 2>&1; then
      healthy=1
      break
    fi
    sleep 0.5
  done

  if [[ ${healthy} -ne 1 ]]; then
    log_error "WARP Manager 启动后健康检查未通过，请查看日志: journalctl -u warp-manager -n 50"
    exit 1
  fi

  echo ""
  echo "============================================================"
  echo "  WARP Manager 安装成功！"
  echo "============================================================"
  echo "  本地监听地址 : http://127.0.0.1:${LISTEN_PORT}（不对外开放防火墙）"
  if [[ -n "${init_pass_line}" ]]; then
    echo "  初始管理员信息:"
    printf '    %s\n' "${init_pass_line}"
  else
    echo "  管理员凭据   : 沿用已有配置（可使用 sudo warp-manager reset-password 重置）"
  fi
  echo ""
  echo "  推荐通过 SSH 隧道安全访问："
  echo "    ssh -L ${LISTEN_PORT}:127.0.0.1:${LISTEN_PORT} root@你的VPS_IP"
  echo "    然后在本地浏览器打开 http://127.0.0.1:${LISTEN_PORT}"
  echo ""
  echo "  常用命令："
  echo "    sudo warp-manager            # 中文交互菜单"
  echo "    sudo warp-manager status     # 查看状态"
  echo "    sudo warp-manager update     # 检查并更新"
  echo "    sudo warp-manager uninstall  # 卸载"
  echo ""
  echo "  注意：默认仅安装面板，不会自动修改 Hysteria2 或默认路由。"
  echo "  请登录 Web 面板确认后再安装并接入 WARP。"
  echo "============================================================"
}

main() {
  check_system
  check_existing_env
  resolve_version
  if [[ ${NON_INTERACTIVE} -eq 0 ]]; then
    read -r -p "即将安装 WARP Manager ${TARGET_VERSION}（仅监听 127.0.0.1:${LISTEN_PORT}），是否继续? [Y/n] " ans
    if [[ "${ans:-Y}" =~ ^[Nn]$ ]]; then
      echo "已取消安装。"
      exit 0
    fi
  fi
  download_and_verify
  install_files
  init_credentials_and_start
}

main
