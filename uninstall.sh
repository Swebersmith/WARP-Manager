#!/usr/bin/env bash
set -euo pipefail

# WARP Manager Safe Uninstaller
# Never removes Hysteria2 itself or affects unrelated services.

REMOVE_WARP=0
REMOVE_USQUE=0
RESTORE_HY2=0
PURGE_DATA=0
NON_INTERACTIVE=0

DATA_DIR="/var/lib/warp-manager"
CONF_DIR="/etc/warp-manager"

log_info() { printf '\033[0;32m[INFO]\033[0m %s\n' "$*"; }
log_warn() { printf '\033[0;33m[WARN]\033[0m %s\n' "$*"; }
log_error(){ printf '\033[0;31m[ERR ]\033[0m %s\n' "$*" >&2; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --remove-warp) REMOVE_WARP=1; shift ;;
    --remove-usque) REMOVE_USQUE=1; shift ;;
    --restore-hy2) RESTORE_HY2=1; shift ;;
    --purge-data) PURGE_DATA=1; shift ;;
    -y|--yes) NON_INTERACTIVE=1; shift ;;
    *) log_error "未知参数: $1"; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  log_error "请使用 root 权限运行: sudo warp-manager uninstall"
  exit 1
fi

if [[ ${NON_INTERACTIVE} -eq 0 ]]; then
  echo "=== WARP Manager 卸载向导 ==="
  echo "注意：本脚本绝不会删除 Hysteria2 本体、证书或其他无关服务。"
  read -r -p "是否恢复接入 WARP 前的 Hysteria2 原始配置备份? [y/N] " a1
  [[ "${a1:-N}" =~ ^[Yy]$ ]] && RESTORE_HY2=1

  read -r -p "是否同时卸载官方 Cloudflare WARP (cloudflare-warp)? [y/N] " a2
  [[ "${a2:-N}" =~ ^[Yy]$ ]] && REMOVE_WARP=1

  read -r -p "是否同时卸载 usque 及其 systemd 服务? [y/N] " a3
  [[ "${a3:-N}" =~ ^[Yy]$ ]] && REMOVE_USQUE=1

  read -r -p "是否删除面板数据与备份目录 (${DATA_DIR}, ${CONF_DIR})? [y/N] " a4
  [[ "${a4:-N}" =~ ^[Yy]$ ]] && PURGE_DATA=1

  read -r -p "确认开始卸载 WARP Manager 面板? [y/N] " confirm
  if [[ ! "${confirm:-N}" =~ ^[Yy]$ ]]; then
    echo "已取消卸载。"
    exit 0
  fi
fi

# 1. Restore pre-WARP Hysteria2 config if requested and backup exists
if [[ ${RESTORE_HY2} -eq 1 ]]; then
  init_backup="${DATA_DIR}/backups/hy2/initial-pre-warp.yaml"
  hy2_cfg=""
  hy2_svc="hysteria-server"
  if [[ -f "${DATA_DIR}/state.json" ]]; then
    hy2_cfg="$(sed -n 's/.*"config_path"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${DATA_DIR}/state.json" | head -n1)"
    hy2_svc_found="$(sed -n 's/.*"service_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "${DATA_DIR}/state.json" | head -n1)"
    [[ -n "${hy2_svc_found}" ]] && hy2_svc="${hy2_svc_found}"
  fi
  hy2_cfg="${hy2_cfg:-/etc/hysteria/config.yaml}"
  if [[ -f "${init_backup}" && -n "${hy2_cfg}" ]]; then
    cp -a "${init_backup}" "${hy2_cfg}"
    systemctl restart "${hy2_svc}" || log_warn "Hysteria2 重启失败，请手动检查 ${hy2_cfg}"
    log_info "已恢复接入前 Hysteria2 配置: ${hy2_cfg}"
  else
    log_warn "未找到初始备份 ${init_backup}，跳过 Hysteria2 配置恢复。"
  fi
fi

# 2. Stop & remove WARP Manager service and binaries
systemctl disable --now warp-manager 2>/dev/null || true
rm -f /etc/systemd/system/warp-manager.service
rm -f /etc/sudoers.d/warp-manager
rm -f /usr/local/bin/warp-manager-server
rm -f /usr/local/libexec/warp-manager-helper
rm -f /usr/local/bin/warp-manager
rm -rf /usr/local/share/warp-manager

# 3. Optional usque removal
if [[ ${REMOVE_USQUE} -eq 1 ]]; then
  systemctl disable --now warp-manager-usque 2>/dev/null || true
  rm -f /etc/systemd/system/warp-manager-usque.service
  rm -f /usr/local/bin/usque
  rm -rf "${CONF_DIR}/usque"
  log_info "已卸载 usque。"
fi

# 4. Optional official WARP removal
if [[ ${REMOVE_WARP} -eq 1 ]]; then
  warp-cli --accept-tos disconnect 2>/dev/null || true
  systemctl disable --now warp-svc 2>/dev/null || true
  DEBIAN_FRONTEND=noninteractive apt-get remove -y cloudflare-warp || true
  log_info "已卸载官方 Cloudflare WARP。"
fi

systemctl daemon-reload

# 5. Optional data purge
if [[ ${PURGE_DATA} -eq 1 ]]; then
  rm -rf "${DATA_DIR}" "${CONF_DIR}"
  if id -u warp-manager >/dev/null 2>&1; then
    userdel warp-manager 2>/dev/null || true
  fi
  log_info "已删除面板数据与专用用户。"
else
  log_info "已保留配置与备份数据: ${DATA_DIR}"
fi

log_info "WARP Manager 卸载完成。"
