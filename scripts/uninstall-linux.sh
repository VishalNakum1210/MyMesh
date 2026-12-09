#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
UNIT_DIR="${HOME}/.config/systemd/user"

if command -v systemctl >/dev/null 2>&1; then
  systemctl --user disable --now meshagent.service >/dev/null 2>&1 || true
  rm -f "${UNIT_DIR}/meshagent.service"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
fi

rm -f "${BIN_DIR}/meshhub" "${BIN_DIR}/meshagent" "${BIN_DIR}/meshctl" "${BIN_DIR}/uninstall-mymesh"
rm -f "${APP_DIR}/mymesh.desktop"

echo "MyMesh uninstalled (your config/keys in ~/.mymesh were kept; delete ~/.mymesh manually if desired)."
