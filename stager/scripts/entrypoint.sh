#!/usr/bin/env bash
set -euo pipefail

DATA_DIR="${STAGER_DATA_DIR:-/data}"
HTTP_PORT="${STAGER_HTTP_PORT:-8080}"

if [ -z "${STAGER_ADMIN_PASSWORD:-}" ]; then
  echo "[FEHLER] STAGER_ADMIN_PASSWORD ist nicht gesetzt!" >&2
  echo "         Bitte ein starkes Admin-Passwort in .env konfigurieren (STAGER_ADMIN_PASSWORD=...)." >&2
  exit 1
fi

mkdir -p \
  "${DATA_DIR}/db" \
  "${DATA_DIR}/config" \
  "${DATA_DIR}/isos" \
  "${DATA_DIR}/tftp/efi/boot" \
  "${DATA_DIR}/tftp/efi/microsoft/boot" \
  "${DATA_DIR}/tftp/boot" \
  "${DATA_DIR}/tftp/sources" \
  "${DATA_DIR}/smb/isos" \
  "${DATA_DIR}/smb/drivers/winpe" \
  "${DATA_DIR}/smb/drivers/win11" \
  "${DATA_DIR}/smb/drivers/srv2022" \
  "${DATA_DIR}/logs" \
  /run/samba \
  /var/log/samba

# dnsmasq and Samba run as other users and must reach their folders below the data directory
chmod 755 "${DATA_DIR}"
chmod 700 "${DATA_DIR}/db" "${DATA_DIR}/config"

# 1. Authentifizierter Read-Only Samba-Account fuer Windows 11 24H2 / Server 2022 WinPE
#    (Win11 24H2 blockiert unauthentifizierte SMB-Guest-Logons standardmaessig mit Fehler 384/1272!
#     Hinweis: Das Passwort wird in stager-boot.cmd innerhalb von boot.wim abgelegt und ist daher
#     ein technisches Read-Only-Zugangsmerkmal, kein echtes Geheimnis.)
SMB_CREDS_FILE="${DATA_DIR}/config/smb_credentials.json"
if [ ! -f "${SMB_CREDS_FILE}" ]; then
  SMB_PASS="$(python3 -c "import secrets, string; a = string.ascii_letters + string.digits; print(''.join(secrets.choice(a) for _ in range(20)))")"
  printf '{\n  "username": "stager",\n  "password": "%s"\n}\n' "${SMB_PASS}" > "${SMB_CREDS_FILE}"
  chmod 600 "${SMB_CREDS_FILE}"
else
  SMB_PASS="$(python3 -c "import json, sys; print(json.load(open(sys.argv[1], encoding='utf-8'))['password'])" "${SMB_CREDS_FILE}")"
fi

if ! id -u stager >/dev/null 2>&1; then
  useradd -M -s /usr/sbin/nologin stager
fi
smbpasswd -s -a stager >/dev/null <<EOF
${SMB_PASS}
${SMB_PASS}
EOF
smbpasswd -e stager >/dev/null

cat >/etc/samba/smb.conf <<EOF
[global]
   workgroup = WORKGROUP
   server string = C'RMM WindowsStager SMB
   server role = standalone server
   security = user
   map to guest = Never
   server min protocol = SMB2_10
   server max protocol = SMB3
   smb encrypt = desired
   reset on zero vc = yes
   deadtime = 5
   keepalive = 15
   socket options = TCP_NODELAY SO_KEEPALIVE TCP_KEEPIDLE=15 TCP_KEEPINTVL=5 TCP_KEEPCNT=3
   load printers = no
   printing = bsd
   printcap name = /dev/null
   disable spoolss = yes
   log file = /var/log/samba/log.%m
   max log size = 1000

[stager]
   comment = C'RMM WindowsStager ISO & Driver Share
   path = ${DATA_DIR}/smb
   browseable = yes
   read only = yes
   guest ok = no
   valid users = stager
   force user = stager
   acl allow execute always = yes
EOF

chmod -R a+rX "${DATA_DIR}/smb" "${DATA_DIR}/tftp"

echo "[WindowsStager] Starte Samba SMB3-Daemon (Share: \\\\<SERVER_IP>\\stager, User: stager)..."
smbd --daemon --no-process-group

echo "[WindowsStager] Starte FastAPI Backend & ProxyDHCP-Controller auf Port ${HTTP_PORT}..."
exec uvicorn app.main:app --host 0.0.0.0 --port "${HTTP_PORT}" --proxy-headers
