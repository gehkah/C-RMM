#!/usr/bin/env bash
# C'RMM WindowsStager - installer for a separate small Debian/Ubuntu VM inside the LAN.
# Safe to run again: existing settings and data are kept.
set -euo pipefail
cd "$(dirname "$0")"

usage() { cat <<'USAGE'
Usage: ./install.sh [options]        (without options the script asks)
  --rmm-url URL       address of the RMM, e.g. https://rmm.example.com
  --server-ip IP      IPv4 address of this VM in the LAN (default: detected)
  --interface NAME    network interface for PXE, e.g. ens18 (default: detected)
  --domain NAME       optional DNS name of the admin interface, e.g. stage.example.lan
  --rmm-ca FILE       CA certificate of the RMM, only if it was installed with --tls internal
USAGE
}
URL="" IP="" IFACE="" DOMAIN="" CA=""
while [ $# -gt 0 ]; do
    case "$1" in
        --rmm-url) URL=${2:?}; shift 2;;
        --server-ip) IP=${2:?}; shift 2;;
        --interface) IFACE=${2:?}; shift 2;;
        --domain) DOMAIN=${2:?}; shift 2;;
        --rmm-ca) CA=${2:?}; shift 2;;
        -h|--help) usage; exit 0;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2;;
    esac
done
die() { echo "ERROR: $*" >&2; exit 1; }
ask() { # variable, question, default
    local value=${!1}
    if [ -z "$value" ] && [ -t 0 ]; then read -rp "$2${3:+ [$3]}: " value; fi
    printf -v "$1" '%s' "${value:-$3}"
}

if ! docker compose version >/dev/null 2>&1; then
    [ "$(id -u)" = 0 ] || die "Docker is missing. Run this script as root once to install it."
    . /etc/os-release
    case "$ID" in debian|ubuntu) ;; *) die "Please install Docker with the compose plugin first (automatic setup supports Debian and Ubuntu).";; esac
    echo "==> Installing Docker from download.docker.com"
    apt-get update -qq && apt-get install -y -qq ca-certificates curl
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL "https://download.docker.com/linux/$ID/gpg" -o /etc/apt/keyrings/docker.asc
    chmod a+r /etc/apt/keyrings/docker.asc
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/$ID $VERSION_CODENAME stable" > /etc/apt/sources.list.d/docker.list
    apt-get update -qq && apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi

umask 077
PASSWORD=""
if [ -f .env ]; then
    echo "==> Using existing .env (edit .env to change settings)"
else
    route=$(ip -4 route get 192.0.2.1 2>/dev/null || true)
    ask URL "Address of the RMM" ""
    URL=${URL%/}
    [[ "$URL" =~ ^https://[a-z0-9.-]+(:[0-9]+)?$ ]] || die "--rmm-url must look like https://rmm.example.com"
    ask IP "IPv4 address of this VM" "$(sed -n 's/.* src \([0-9.]*\).*/\1/p' <<<"$route")"
    [[ "$IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || die "--server-ip is not an IPv4 address"
    ip -4 -o addr show | grep -qF " $IP/" || die "$IP is not an address of this machine"
    ask IFACE "Network interface" "$(ip -4 -o addr show | awk -v ip="$IP/" 'index($4, ip) == 1 {print $2; exit}')"
    [[ "$IFACE" =~ ^[A-Za-z0-9._-]{1,15}$ ]] || die "--interface is not valid"
    [[ -z "$DOMAIN" || "$DOMAIN" =~ ^[a-z0-9.-]+$ ]] || die "--domain is not valid"
    for port in 443 445 8080; do
        if ss -H -ltn "sport = :$port" | grep -q .; then die "TCP port $port is in use. The stager needs its own VM."; fi
    done
    for port in 67 69 4011; do
        if ss -H -lun "sport = :$port" | grep -q .; then die "UDP port $port is in use. The stager needs its own VM."; fi
    done
    PASSWORD=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
    cat > .env <<ENV
# Created by install.sh. Contains secrets: do not commit or share.
RMM_BASE_URL=$URL
STAGER_SERVER_IP=$IP
STAGER_INTERFACE=$IFACE
STAGER_DOMAIN=$DOMAIN
STAGER_HTTP_PORT=8080
STAGER_ADMIN_USER=admin
STAGER_ADMIN_PASSWORD=$PASSWORD
STAGER_LANG=en
TZ=$(cat /etc/timezone 2>/dev/null || echo UTC)
ENV
fi
mkdir -p data/config
if [ -n "$CA" ]; then
    grep -q 'BEGIN CERTIFICATE' "$CA" || die "$CA is not a PEM certificate"
    cp "$CA" data/config/rmm-ca.crt
fi

echo "==> Building and starting (the first run takes several minutes)"
docker compose up -d --build --remove-orphans --wait
. <(grep '^STAGER_SERVER_IP=' .env)
echo
echo "Admin interface: https://$STAGER_SERVER_IP  (own certificate, the browser asks once)"
if [ -n "$PASSWORD" ]; then
    echo "Login:           admin"
    echo "Password:        $PASSWORD      (also in .env)"
fi
echo "Next: copy a Windows ISO to $(pwd)/data/isos and press 'scan' in the admin interface."
