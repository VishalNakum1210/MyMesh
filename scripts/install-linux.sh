#!/usr/bin/env bash
set -euo pipefail

BIN_DIR="${HOME}/.local/bin"
APP_DIR="${HOME}/.local/share/applications"
DATA_DIR="${HOME}/.mymesh"
UNIT_DIR="${HOME}/.config/systemd/user"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "Installing MyMesh for user $(whoami) (no root required, S9)..."

# 1. Check Tailscale prerequisite
if ! command -v tailscale >/dev/null 2>&1; then
  echo "Tailscale not found."
  if command -v curl >/dev/null 2>&1; then
    echo "Installing Tailscale via official installer (may prompt for sudo)..."
    curl -fsSL https://tailscale.com/install.sh | sh || echo "Warning: Tailscale auto-install skipped. Install from https://tailscale.com/download"
  else
    echo "Warning: curl not found. Please install Tailscale from https://tailscale.com/download"
  fi
else
  echo "Tailscale found."
fi

# 2. Stop running processes if upgrading
pkill -x meshagent >/dev/null 2>&1 || true
pkill -x meshhub >/dev/null 2>&1 || true
pkill -x meshctl >/dev/null 2>&1 || true
pkill -x MyMesh >/dev/null 2>&1 || true

mkdir -p "${BIN_DIR}" "${APP_DIR}" "${DATA_DIR}" "${UNIT_DIR}"
chmod 700 "${DATA_DIR}"

install -m 0755 "${SCRIPT_DIR}/meshhub-linux" "${BIN_DIR}/meshhub"
install -m 0755 "${SCRIPT_DIR}/meshagent-linux" "${BIN_DIR}/meshagent"
install -m 0755 "${SCRIPT_DIR}/meshctl-linux" "${BIN_DIR}/meshctl"
install -m 0755 "${SCRIPT_DIR}/uninstall-linux.sh" "${BIN_DIR}/uninstall-mymesh"

EXEC_CMD="${BIN_DIR}/meshctl ui --data ${DATA_DIR}"
if [ -f "${SCRIPT_DIR}/MyMesh-linux" ]; then
  install -m 0755 "${SCRIPT_DIR}/MyMesh-linux" "${BIN_DIR}/MyMesh"
  EXEC_CMD="${BIN_DIR}/MyMesh"
fi

cat > "${APP_DIR}/mymesh.desktop" <<EOF
[Desktop Entry]
Name=MyMesh
Comment=Encrypted Device Mesh
Exec=${EXEC_CMD}
Terminal=false
Type=Application
Categories=Network;Utility;
EOF

cat > "${UNIT_DIR}/meshagent.service" <<EOF
[Unit]
Description=MyMesh Encrypted Device Agent
After=network-online.target

[Service]
ExecStart=${BIN_DIR}/meshagent run --listen :9443 --data ${DATA_DIR}
Restart=on-failure
RestartSec=5

[Install]
WantedBy=default.target
EOF

if command -v systemctl >/dev/null 2>&1; then
  systemctl --user daemon-reload || true
  systemctl --user enable meshagent.service || true
  if [ -f "${DATA_DIR}/manifest.json" ]; then
    systemctl --user restart meshagent.service || true
  fi
fi

echo ""
echo "MyMesh installed!"
echo "  Binaries : ${BIN_DIR}/meshhub, meshagent, meshctl"
echo "  App menu : MyMesh (${APP_DIR}/mymesh.desktop)"
echo "  Uninstall: ${BIN_DIR}/uninstall-mymesh --purge"
echo ""
echo "Launching MyMesh..."
nohup ${EXEC_CMD} >/dev/null 2>&1 &
