#!/usr/bin/env bash
# Run this on a fresh Ubuntu/Debian VPS as root.
# It installs Python, Caddy, clones the repo, and starts VED-ID as a service.
set -euo pipefail

APP_DIR=/opt/ved-id
DB_DIR=/var/lib/ved-id
SERVICE_USER=vedid

apt-get update
apt-get install -y python3 git curl debian-keyring debian-archive-keyring apt-transport-https

# Install Caddy
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | tee /etc/apt/sources.list.d/caddy-stable.list
apt-get update
apt-get install -y caddy

# Create user and dirs
useradd --system --home "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null || true
mkdir -p "$APP_DIR" "$DB_DIR"
chown "$SERVICE_USER":"$SERVICE_USER" "$DB_DIR"

# Clone repo
if [ ! -d "$APP_DIR/.git" ]; then
  git clone https://github.com/OLAg-shs/ved-id.git "$APP_DIR"
fi
chown -R "$SERVICE_USER":"$SERVICE_USER" "$APP_DIR"

# Env file
cat > /etc/ved-id.env <<'EOF'
VEDID_HOST=127.0.0.1
VEDID_PORT=8766
VEDID_DB_PATH=/var/lib/ved-id/vedid.sqlite3
VEDID_COOKIE_SECURE=1
VEDID_PUBLIC_ORIGIN=https://YOUR_DOMAIN_HERE
FREELLMAPI_BASE_URL=http://127.0.0.1:3001/v1
FREELLMAPI_API_KEY=REPLACE_WITH_YOUR_KEY
FREELLMAPI_MODEL=auto
EOF
chmod 600 /etc/ved-id.env
chown root:root /etc/ved-id.env

# Systemd service
cat > /etc/systemd/system/ved-id.service <<'EOF'
[Unit]
Description=VED-ID application
After=network.target

[Service]
Type=simple
User=vedid
Group=vedid
EnvironmentFile=/etc/ved-id.env
WorkingDirectory=/opt/ved-id/VED-ID
ExecStart=/usr/bin/python3 server.py
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now ved-id

echo "VED-ID started. Edit /etc/ved-id.env to set your domain and key, then: systemctl restart ved-id"