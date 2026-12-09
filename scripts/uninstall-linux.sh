#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
UNIT_DIR="${HOME}/.config/systemd/user"
DATA_DIR="${HOME}/.mymesh"
PURGE=0

if [ "${1:-}" = "--purge" ]; then
  PURGE=1
fi

pkill -x MyMesh >/dev/null 2>&1 || true
pkill -x meshagent >/dev/null 2>&1 || true
pkill -x meshhub >/dev/null 2>&1 || true
pkill -x meshctl >/dev/null 2>&1 || true

if command -v systemctl >/dev/null 2>&1; then
  systemctl --user disable --now meshagent.service >/dev/null 2>&1 || true
  rm -f "${UNIT_DIR}/meshagent.service"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
fi

rm -f "${BIN_DIR}/meshhub" "${BIN_DIR}/meshagent" "${BIN_DIR}/meshctl" "${BIN_DIR}/MyMesh" "${BIN_DIR}/uninstall-mymesh"
rm -f "${APP_DIR}/mymesh.desktop"

if [ "${PURGE}" -eq 1 ]; then
  rm -rf "${DATA_DIR}"
  echo "Permanently removed all MyMesh binaries, services, and data (${DATA_DIR})."
else
  echo "MyMesh binaries uninstalled (config/keys in ${DATA_DIR} kept; run with --purge to remove permanently)."
fi
