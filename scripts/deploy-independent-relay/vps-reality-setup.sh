#!/usr/bin/env bash
# RoadShield v1.4.0 — 1-command VLESS Reality (TCP Vision) setup for any Ubuntu/Debian VPS.
# Completely independent from Cloudflare. Generates fresh keys on the server and prints a vless:// URI.
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash vps-reality-setup.sh [SNI_HOST] [PORT]"
  exit 1
fi

SNI_HOST="${1:-www.microsoft.com}"
LISTEN_PORT="${2:-443}"
NODE_NAME="${3:-RoadShield-VPS}"

echo "[1/5] Installing sing-box..."
curl -fsSL https://sing-box.app/install.sh | sh

SINGBOX_BIN="$(command -v sing-box)"
echo "[2/5] Generating UUID, X25519 Reality keypair, and short_id..."
USER_UUID="$("${SINGBOX_BIN}" generate uuid)"
KEYPAIR="$("${SINGBOX_BIN}" generate reality-keypair)"
PRIVATE_KEY="$(printf '%s\n' "${KEYPAIR}" | awk '/PrivateKey:/ {print $2}')"
PUBLIC_KEY="$(printf '%s\n' "${KEYPAIR}" | awk '/PublicKey:/ {print $2}')"
SHORT_ID="$("${SINGBOX_BIN}" generate rand --hex 8)"
PUBLIC_IP="$(curl -4 -fsSL https://api.ipify.org || hostname -I | awk '{print $1}')"

echo "[3/5] Writing /etc/sing-box/config.json..."
mkdir -p /etc/sing-box
cat > /etc/sing-box/config.json <<EOF
{
  "log": { "level": "warn", "timestamp": true },
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-reality-in",
      "listen": "::",
      "listen_port": ${LISTEN_PORT},
      "users": [
        { "uuid": "${USER_UUID}", "flow": "xtls-rprx-vision" }
      ],
      "tls": {
        "enabled": true,
        "server_name": "${SNI_HOST}",
        "reality": {
          "enabled": true,
          "handshake": { "server": "${SNI_HOST}", "server_port": 443 },
          "private_key": "${PRIVATE_KEY}",
          "short_id": ["${SHORT_ID}"]
        }
      }
    }
  ],
  "outbounds": [
    { "type": "direct", "tag": "direct" }
  ]
}
EOF
chmod 600 /etc/sing-box/config.json

echo "[4/5] Validating configuration and enabling systemd service..."
"${SINGBOX_BIN}" check -c /etc/sing-box/config.json
systemctl enable --now sing-box
systemctl restart sing-box

echo "[5/5] Done! Import this URI into RoadShield (Android or Desktop -> Серверы):"
echo ""
echo "vless://${USER_UUID}@${PUBLIC_IP}:${LISTEN_PORT}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${SNI_HOST}&fp=chrome&pbk=${PUBLIC_KEY}&sid=${SHORT_ID}&type=tcp#${NODE_NAME}"
echo ""
echo "Note: make sure TCP/${LISTEN_PORT} is allowed in your VPS firewall (ufw allow ${LISTEN_PORT}/tcp)."
