#!/usr/bin/env bash
set -euo pipefail

# WARP Manager Safe Updater with Automatic Rollback

REPO_OWNER="${WARP_MANAGER_OWNER:-Swebersmith}"
REPO_NAME="${WARP_MANAGER_REPO:-WARP-Manager}"
TARGET_VERSION="${WARP_MANAGER_VERSION:-latest}"
AUTO_YES=0

BIN_DIR="/usr/local/bin"
LIBEXEC_DIR="/usr/local/libexec"
SHARE_DIR="/usr/local/share/warp-manager"
DATA_DIR="/var/lib/warp-manager"
SERVICE="warp-manager"

TMP_DIR=""
BACKUP_DIR=""

log_info()  { printf '\033[0;32m[INFO]\033[0m %s\n' "$*"; }
log_warn()  { printf '\033[0;33m[WARN]\033[0m %s\n' "$*"; }
log_error() { printf '\033[0;31m[ERR ]\033[0m %s\n' "$*" >&2; }

cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes) AUTO_YES=1; shift ;;
    --version) TARGET_VERSION="${2:?missing version}"; shift 2 ;;
    --repo)
      IFS='/' read -r REPO_OWNER REPO_NAME <<< "${2:?missing repo}"
      shift 2
      ;;
    *) log_error "未知参数: $1"; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  log_error "请使用 root 权限运行: sudo warp-manager update"
  exit 1
fi

raw_arch="$(uname -m)"
case "${raw_arch}" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) log_error "不支持的架构: ${raw_arch}"; exit 1 ;;
esac

CURRENT_VER="$("${BIN_DIR}/warp-manager-server" --version 2>/dev/null | awk '{print $2}' || echo "unknown")"

if [[ "${TARGET_VERSION}" == "latest" ]]; then
  api_url="https://api.github.com/repos/${REPO_OWNER}/${REPO_NAME}/releases/latest"
  TARGET_VERSION="$(curl -fsSL -H 'Accept: application/vnd.github+json' "${api_url}" | sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n1)"
  if [[ -z "${TARGET_VERSION}" ]]; then
    log_error "无法查询最新版本。"
    exit 1
  fi
fi

log_info "当前版本: ${CURRENT_VER}，目标稳定版本: ${TARGET_VERSION}"
if [[ "${CURRENT_VER#v}" == "${TARGET_VERSION#v}" ]]; then
  log_info "当前已是最新版本，无需更新。"
  exit 0
fi

if [[ ${AUTO_YES} -eq 0 ]]; then
  read -r -p "确认更新 WARP Manager 至 ${TARGET_VERSION}？（将自动备份并在失败时回滚）[y/N] " ans
  if [[ ! "${ans:-N}" =~ ^[Yy]$ ]]; then
    echo "已取消更新。"
    exit 0
  fi
fi

TMP_DIR="$(mktemp -d /tmp/warp-manager-update.XXXXXX)"
asset="warp-manager-linux-${ARCH}.tar.gz"
base_url="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${TARGET_VERSION}"

log_info "下载 ${asset} 与 checksums.txt ..."
curl -fsSL "${base_url}/${asset}" -o "${TMP_DIR}/${asset}"
curl -fsSL "${base_url}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

expected="$(awk -v f="${asset}" '$2 == f || $2 == "*"f {print $1}' "${TMP_DIR}/checksums.txt" | head -n1)"
actual="$(sha256sum "${TMP_DIR}/${asset}" | awk '{print $1}')"
if [[ -z "${expected}" || "${expected,,}" != "${actual,,}" ]]; then
  log_error "SHA256 校验失败，终止更新！"
  exit 1
fi
log_info "校验通过。"
tar -xzf "${TMP_DIR}/${asset}" -C "${TMP_DIR}"

# Backup current binaries & state
BACKUP_DIR="${DATA_DIR}/backups/upgrade-$(date -u +%Y%m%d-%H%M%S)"
mkdir -p "${BACKUP_DIR}"
cp -a "${BIN_DIR}/warp-manager-server" "${BACKUP_DIR}/"
cp -a "${LIBEXEC_DIR}/warp-manager-helper" "${BACKUP_DIR}/"
cp -a "${BIN_DIR}/warp-manager" "${BACKUP_DIR}/"
[[ -f "${DATA_DIR}/state.json" ]] && cp -a "${DATA_DIR}/state.json" "${BACKUP_DIR}/"
chmod 0750 "${DATA_DIR}/backups" "${BACKUP_DIR}"
chown -R warp-manager:warp-manager "${DATA_DIR}/backups"
log_info "已备份至 ${BACKUP_DIR}"

rollback() {
  log_error "新版本健康检查失败，正在自动回滚至 ${CURRENT_VER}..."
  systemctl stop "${SERVICE}" || true
  install -m 0755 -o root -g root "${BACKUP_DIR}/warp-manager-server" "${BIN_DIR}/warp-manager-server"
  install -m 0755 -o root -g root "${BACKUP_DIR}/warp-manager-helper" "${LIBEXEC_DIR}/warp-manager-helper"
  install -m 0755 -o root -g root "${BACKUP_DIR}/warp-manager" "${BIN_DIR}/warp-manager"
  systemctl start "${SERVICE}" || true
  log_warn "已回滚旧版本，请检查 journalctl -u warp-manager -n 50"
  exit 1
}

systemctl stop "${SERVICE}"
install -m 0755 -o root -g root "${TMP_DIR}/warp-manager-server" "${BIN_DIR}/warp-manager-server"
install -m 0755 -o root -g root "${TMP_DIR}/warp-manager-helper" "${LIBEXEC_DIR}/warp-manager-helper"
install -m 0755 -o root -g root "${TMP_DIR}/warp-manager" "${BIN_DIR}/warp-manager"
[[ -f "${TMP_DIR}/update.sh" ]] && install -m 0755 -o root -g root "${TMP_DIR}/update.sh" "${SHARE_DIR}/update.sh"
[[ -f "${TMP_DIR}/uninstall.sh" ]] && install -m 0755 -o root -g root "${TMP_DIR}/uninstall.sh" "${SHARE_DIR}/uninstall.sh"

# Ensure systemd unit does not block privileged helper from writing /etc or /usr via ProtectSystem
if [[ -f /etc/systemd/system/warp-manager.service ]] && grep -q '^ProtectSystem=' /etc/systemd/system/warp-manager.service; then
  sed -i '/^ProtectSystem=/d; /^ReadWritePaths=/d' /etc/systemd/system/warp-manager.service
  systemctl daemon-reload
fi

systemctl start "${SERVICE}"

LISTEN_PORT="$(sed -n 's/.*--listen[[:space:]]\+127\.0\.0\.1:\([0-9]\+\).*/\1/p' /etc/systemd/system/warp-manager.service 2>/dev/null | head -n1)"
LISTEN_PORT="${LISTEN_PORT:-18080}"

ok=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS "http://127.0.0.1:${LISTEN_PORT}/api/health" >/dev/null 2>&1; then
    ok=1
    break
  fi
  sleep 0.5
done

if [[ ${ok} -ne 1 ]]; then
  rollback
fi

log_info "WARP Manager 已成功更新至 ${TARGET_VERSION}，原有账号、密码和分流规则均已保留。"
