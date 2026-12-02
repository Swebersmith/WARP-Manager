#!/usr/bin/env bash
set -euo pipefail

SERVICE="warp-manager"
SERVER_BIN="/usr/local/bin/warp-manager-server"
DATA_DIR="/var/lib/warp-manager"
SCRIPTS_DIR="/usr/local/share/warp-manager"

require_root() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "错误：此操作需要 root 权限，请使用 sudo warp-manager $*" >&2
    exit 1
  fi
}

cmd_status() {
  echo "=== WARP Manager 服务状态 ==="
  systemctl status "${SERVICE}" --no-pager || true
  echo ""
  echo "=== 端口与健康检查 ==="
  if curl -fsS http://127.0.0.1:18080/api/health 2>/dev/null; then
    echo ""
  else
    echo "健康检查未响应（如果修改过监听端口，请检查 ${DATA_DIR}/state.json）"
  fi
}

cmd_start() {
  require_root start
  systemctl start "${SERVICE}"
  echo "WARP Manager 已启动。"
}

cmd_stop() {
  require_root stop
  systemctl stop "${SERVICE}"
  echo "WARP Manager 已停止。"
}

cmd_restart() {
  require_root restart
  systemctl restart "${SERVICE}"
  echo "WARP Manager 已重启。"
}

cmd_reset_password() {
  require_root reset-password
  local output
  output="$("${SERVER_BIN}" --data-dir "${DATA_DIR}" --reset-password)"
  chown -R warp-manager:warp-manager "${DATA_DIR}"
  systemctl restart "${SERVICE}" || true
  echo "========================================="
  echo "${output}"
  echo "========================================="
  echo "请妥善保存新密码，所有旧会话已失效。"
}

cmd_backup() {
  require_root backup
  local ts archive
  ts="$(date -u +%Y%m%d-%H%M%S)"
  mkdir -p "${DATA_DIR}/exports"
  archive="${DATA_DIR}/exports/warp-manager-backup-${ts}.tar.gz"
  tar -czf "${archive}" -C / "var/lib/warp-manager/state.json" "var/lib/warp-manager/backups" 2>/dev/null || \
    tar -czf "${archive}" -C "${DATA_DIR}" state.json
  chmod 600 "${archive}"
  chown -R warp-manager:warp-manager "${DATA_DIR}"
  echo "备份已创建：${archive}"
}

cmd_restore() {
  require_root restore
  local target="${1:-}"
  if [[ -z "${target}" ]]; then
    echo "可用备份文件："
    ls -lh "${DATA_DIR}/exports/"*.tar.gz 2>/dev/null || echo "（暂无备份）"
    read -r -p "请输入要恢复的备份文件完整路径: " target
  fi
  if [[ ! -f "${target}" ]]; then
    echo "错误：找不到备份文件 ${target}" >&2
    exit 1
  fi
  systemctl stop "${SERVICE}" || true
  tar -xzf "${target}" -C /
  chown -R warp-manager:warp-manager "${DATA_DIR}"
  systemctl start "${SERVICE}"
  echo "恢复完成并已重启 WARP Manager。"
}

cmd_update() {
  require_root update
  if [[ -x "${SCRIPTS_DIR}/update.sh" ]]; then
    exec bash "${SCRIPTS_DIR}/update.sh" "$@"
  fi
  echo "错误：未找到更新脚本 ${SCRIPTS_DIR}/update.sh" >&2
  exit 1
}

cmd_uninstall() {
  require_root uninstall
  if [[ -x "${SCRIPTS_DIR}/uninstall.sh" ]]; then
    exec bash "${SCRIPTS_DIR}/uninstall.sh" "$@"
  fi
  echo "错误：未找到卸载脚本 ${SCRIPTS_DIR}/uninstall.sh" >&2
  exit 1
}

cmd_version() {
  "${SERVER_BIN}" --version
}

show_menu() {
  while true; do
    echo ""
    echo "======================================="
    echo "        WARP Manager 命令行管理"
    echo "======================================="
    echo "  1) 查看运行状态 (status)"
    echo "  2) 启动面板     (start)"
    echo "  3) 停止面板     (stop)"
    echo "  4) 重启面板     (restart)"
    echo "  5) 重置管理员密码 (reset-password)"
    echo "  6) 备份面板数据 (backup)"
    echo "  7) 恢复面板数据 (restore)"
    echo "  8) 检查并更新   (update)"
    echo "  9) 卸载面板     (uninstall)"
    echo " 10) 查看版本     (version)"
    echo "  0) 退出"
    echo "======================================="
    read -r -p "请选择操作 [0-10]: " choice
    case "${choice}" in
      1) cmd_status ;;
      2) cmd_start ;;
      3) cmd_stop ;;
      4) cmd_restart ;;
      5) cmd_reset_password ;;
      6) cmd_backup ;;
      7) cmd_restore ;;
      8) cmd_update ;;
      9) cmd_uninstall; exit 0 ;;
      10) cmd_version ;;
      0) exit 0 ;;
      *) echo "无效选项，请重新输入。" ;;
    esac
  done
}

case "${1:-}" in
  "") show_menu ;;
  status) cmd_status ;;
  start) cmd_start ;;
  stop) cmd_stop ;;
  restart) cmd_restart ;;
  update) shift; cmd_update "$@" ;;
  reset-password) cmd_reset_password ;;
  backup) cmd_backup ;;
  restore) shift; cmd_restore "$@" ;;
  uninstall) shift; cmd_uninstall "$@" ;;
  version|-v|--version) cmd_version ;;
  *)
    echo "用法: warp-manager [status|start|stop|restart|update|reset-password|backup|restore|uninstall|version]"
    exit 1
    ;;
esac
