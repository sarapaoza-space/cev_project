#!/usr/bin/env bash
# Auto-installer for Security CVE Portal on Ubuntu 22.04 / 24.04 Cloud Server
# Usage: sudo bash deploy/install-ubuntu.sh
set -euo pipefail

APP_DIR="/opt/cve-portal"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $EUID -ne 0 ]]; then
  echo "[ERROR] Please run as root: sudo bash deploy/install-ubuntu.sh"
  exit 1
fi

echo "==> 1. Installing base packages (nginx, git, python3, curl, wget)..."
apt-get update -y
apt-get install -y nginx git python3 curl wget apt-transport-https software-properties-common apache2-utils

echo "==> 2. Installing PowerShell 7 (pwsh) so the UI Update button works on Ubuntu..."
if ! command -v pwsh >/dev/null 2>&1; then
  source /etc/os-release
  wget -q "https://packages.microsoft.com/config/ubuntu/${VERSION_ID}/packages-microsoft-prod.deb" -O /tmp/packages-microsoft-prod.deb
  dpkg -i /tmp/packages-microsoft-prod.deb
  rm -f /tmp/packages-microsoft-prod.deb
  apt-get update -y
  apt-get install -y powershell
else
  echo "    pwsh is already installed: $(pwsh --version)"
fi

echo "==> 3. Preparing application directory at ${APP_DIR}..."
if [[ "${SCRIPT_DIR}" != "${APP_DIR}" ]]; then
  mkdir -p "${APP_DIR}"
  cp -a "${SCRIPT_DIR}/." "${APP_DIR}/"
fi
chown -R www-data:www-data "${APP_DIR}"

echo "==> 4. Installing systemd service (cve-portal.service)..."
cp "${APP_DIR}/deploy/cve-portal.service" /etc/systemd/system/cve-portal.service
systemctl daemon-reload
systemctl enable --now cve-portal.service

echo "==> 5. Configuring Nginx reverse proxy..."
cp "${APP_DIR}/deploy/nginx-cve-portal.conf" /etc/nginx/sites-available/cve-portal
ln -sf /etc/nginx/sites-available/cve-portal /etc/nginx/sites-enabled/cve-portal
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable --now nginx
systemctl reload nginx

echo "==> 6. Opening firewall ports (if UFW is active)..."
if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then
  ufw allow 'Nginx Full'
fi

echo ""
echo "================================================================"
echo " Installation complete!"
echo " Service status : sudo systemctl status cve-portal"
echo " Logs           : sudo journalctl -u cve-portal -f"
echo " Health check   : curl http://127.0.0.1:8080/health"
echo " Web Portal URL : http://$(curl -s --max-time 3 ifconfig.me || echo '<YOUR-SERVER-IP>')/"
echo "================================================================"
echo " TIP: แนะนำตั้งรหัสผ่านเข้าเว็บ (Basic Auth) ใน /etc/nginx/sites-available/cve-portal"
echo "      และติดตั้ง SSL ฟรีด้วย: sudo apt install -y certbot python3-certbot-nginx && sudo certbot --nginx"
