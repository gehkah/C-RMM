#!/usr/bin/env bash
# C'RMM - installer for a fresh Debian 12/13 or Ubuntu 22.04/24.04 VM.
# Safe to run again: existing settings, secrets and data are kept.
set -euo pipefail
cd "$(dirname "$0")"

usage() { cat <<'USAGE'
Usage: ./install.sh [options]        (without options the script asks)
  --rmm-domain NAME     e.g. rmm.example.com
  --auth-domain NAME    e.g. auth.example.com (must share the parent domain)
  --email ADDRESS       administrator e-mail, also used for Let's Encrypt
  --edge caddy|npmplus|external   who answers on port 443 (default: caddy), see docs/INSTALL.md
                        caddy    = built in, certificates over port 443, nothing else needed
                        npmplus  = NPMplus with web interface, certificates through the Cloudflare DNS
                        external = an existing reverse proxy on another machine
  --cloudflare-token-file FILE    npmplus: file with the Cloudflare API token (or variable CLOUDFLARE_API_TOKEN, or asked)
  --trusted-proxy IP    external: address of the existing reverse proxy
  --listen IP:PORT      external: where this VM accepts plain HTTP from it (default: 0.0.0.0:8080)
  --tls acme|internal   caddy: acme = Let's Encrypt (default), internal = own CA for test networks
  --no-community        CrowdSec without shared blocklist and without reports to the CrowdSec community
  --admin NAME          first login name (default: admin)
  --brand NAME          name shown in dashboard and agents
  --timezone ZONE       e.g. Europe/Zurich (default: timezone of this machine)
  --remote-domain NAME  remote control: RustDesk server and browser client (default: remote.<parent domain>)
  --no-remote           install without remote control
  --rustdesk-direct     also open 21115-21117 TCP and 21116 UDP for faster direct connections
  --offline-packages    put vendor installers into the imported packages, so clients need no internet
  --top-packages N      import the N most downloaded community packages and keep them up to date (default: 0 = off)
  --keyboard LAYOUT     keyboard of the browser client, e.g. us, de, ch or ch:fr (default: from this machine)
  --no-start            only create the configuration
USAGE
}

RMM_DOMAIN="" AUTH_DOMAIN="" EMAIL="" TLS="" ADMIN="" BRAND="" TZONE="" REMOTE="" KEYBOARD="" START=1
EDGE="" CF_FILE="" TRUSTED="" LISTEN="" CS_OFFLINE=false RD_BIND=127.0.0.1 RD_WS=Y OFFLINE=false TOP=0
while [ $# -gt 0 ]; do
    case "$1" in
        --rmm-domain) RMM_DOMAIN=${2:?}; shift 2;;
        --auth-domain) AUTH_DOMAIN=${2:?}; shift 2;;
        --email) EMAIL=${2:?}; shift 2;;
        --tls) TLS=${2:?}; shift 2;;
        --edge) EDGE=${2:?}; shift 2;;
        --cloudflare-token-file) CF_FILE=${2:?}; shift 2;;
        --trusted-proxy) TRUSTED=${2:?}; shift 2;;
        --listen) LISTEN=${2:?}; shift 2;;
        --no-community) CS_OFFLINE=true; shift;;
        --rustdesk-direct) RD_BIND=0.0.0.0; RD_WS=N; shift;;
        --offline-packages) OFFLINE=true; shift;;
        --top-packages) TOP=${2:?}; shift 2;;
        --admin) ADMIN=${2:?}; shift 2;;
        --brand) BRAND=${2:?}; shift 2;;
        --timezone) TZONE=${2:?}; shift 2;;
        --remote-domain) REMOTE=${2:?}; shift 2;;
        --no-remote) REMOTE=none; shift;;
        --keyboard) KEYBOARD=${2:?}; shift 2;;
        --no-start) START=0; shift;;
        -h|--help) usage; exit 0;;
        *) echo "Unknown option: $1" >&2; usage >&2; exit 2;;
    esac
done
die() { echo "ERROR: $*" >&2; exit 1; }
[[ "$TOP" =~ ^[0-9]{1,5}$ ]] || die "--top-packages must be a number"
ask() { # variable, question, default
    local value=${!1}
    if [ -z "$value" ] && [ -t 0 ]; then read -rp "$2${3:+ [$3]}: " value; fi
    printf -v "$1" '%s' "${value:-$3}"
}
random_hex() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

install_docker() {
    if docker compose version >/dev/null 2>&1; then return; fi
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
}
install_docker

umask 077
IPV4='([0-9]{1,3}\.){3}[0-9]{1,3}'
if [ -f .env ]; then
    echo "==> Using existing .env (options for domains, brand etc. are ignored; edit .env to change them)"
    # Settings that older versions did not have yet
    [ -z "$(tail -c1 .env)" ] || echo >> .env
    while IFS= read -r line; do grep -q "^${line%%=*}=" .env || echo "$line" >> .env; done <<ENV
ADMIN_EMAIL=$(sed -n 's/^ACME_EMAIL="\{0,1\}email \([^"]*\)"\{0,1\}$/\1/p' .env)
EDGE=caddy
PROXY_PUBLISH=0.0.0.0:443:443
SITE_SCHEME=
TRUSTED_PROXY=
CROWDSEC_API_KEY=$(random_hex 32)
CROWDSEC_OFFLINE=$CS_OFFLINE
NPMPLUS_ADMIN_PASSWORD=$(random_hex 12)
OFFLINE_PACKAGES=$OFFLINE
PACKAGE_REFRESH_HOUR=3
PACKAGE_HARDENING=true
TOP_PACKAGES=$TOP
KEEP_VERSIONS=2
CHOCO_API_DELAY_MS=600
CHOCO_BATCH_DELAY_MS=1200
CHOCO_NUPKG_DELAY_SEC=6
CHOCO_INSTALLER_DELAY_SEC=3
CHOCO_BLOCK_PAUSE_MIN=60
RMM_RUSTDESK_WEBSOCKET=$RD_WS
RUSTDESK_BIND=$RD_BIND
ENV
else
    ask RMM_DOMAIN "Domain of the dashboard" ""
    [[ "$RMM_DOMAIN" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.){2,}[a-z0-9-]{2,}$ ]] || die "--rmm-domain must look like rmm.example.com (lower case, at least three parts)"
    COOKIE_DOMAIN=${RMM_DOMAIN#*.}
    ask AUTH_DOMAIN "Domain of the login page" "auth.$COOKIE_DOMAIN"
    [[ "$AUTH_DOMAIN" =~ ^[a-z0-9.-]+$ && "$AUTH_DOMAIN" == *".$COOKIE_DOMAIN" && "$AUTH_DOMAIN" != "$RMM_DOMAIN" ]] || die "--auth-domain must be a different name below $COOKIE_DOMAIN"
    ask REMOTE "Domain for remote control (none = without)" "remote.$COOKIE_DOMAIN"
    [ "$REMOTE" != none ] || REMOTE=""
    [[ -z "$REMOTE" || ( "$REMOTE" =~ ^[a-z0-9.-]+$ && "$REMOTE" == *".$COOKIE_DOMAIN" && "$REMOTE" != "$RMM_DOMAIN" && "$REMOTE" != "$AUTH_DOMAIN" ) ]] || die "--remote-domain must be a further name below $COOKIE_DOMAIN"
    KEYBOARD=${KEYBOARD:-$(sed -n 's/^XKBLAYOUT="\{0,1\}\([a-z]*\).*/\1/p' /etc/default/keyboard 2>/dev/null || true)}
    KEYBOARD=${KEYBOARD:-us}
    [[ "$KEYBOARD" =~ ^[a-z]{2,8}(:[a-z0-9_-]{1,30})?$ ]] || die "--keyboard must look like us, de or ch:fr"
    ask EMAIL "Administrator e-mail" ""
    [[ "$EMAIL" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$ ]] || die "--email is not a valid address"
    ask EDGE "Edge proxy: caddy (built in), npmplus (with Cloudflare DNS) or external (existing proxy)" caddy
    CADDY_TLS="" SCHEME="http://" PUBLISH=127.0.0.1:8080:80 PROFILES=${REMOTE:+rustdesk}
    case "$EDGE" in
    caddy)
        ask TLS "Certificates: acme (Let's Encrypt) or internal (own CA)" acme
        case "$TLS" in acme) ;; internal) CADDY_TLS="tls internal";; *) die "--tls must be acme or internal";; esac
        SCHEME="" PUBLISH=0.0.0.0:443:443;;
    npmplus)
        [ -z "$TLS" ] || die "--tls belongs to --edge caddy"
        if [ -n "$CF_FILE" ]; then [ -r "$CF_FILE" ] || die "cannot read $CF_FILE"; CLOUDFLARE_API_TOKEN=$(tr -d '[:space:]' < "$CF_FILE"); fi
        if [ -z "${CLOUDFLARE_API_TOKEN:-}" ] && [ -t 0 ]; then
            read -rsp "Cloudflare API token (permission Zone / DNS / Edit; empty = set the certificate in NPMplus later): " CLOUDFLARE_API_TOKEN; echo
        fi
        [[ "${CLOUDFLARE_API_TOKEN:-}" =~ ^[A-Za-z0-9_-]*$ ]] || die "this does not look like a Cloudflare API token"
        TRUSTED=172.30.250.3/32 PROFILES=npmplus${PROFILES:+,$PROFILES};;
    external)
        [ -z "$TLS" ] || die "--tls belongs to --edge caddy"
        ask TRUSTED "Address of the existing reverse proxy" ""
        [[ "$TRUSTED" =~ ^$IPV4(/[0-9]{1,2})?$ ]] || die "--trusted-proxy must be an IPv4 address or network"
        LISTEN=${LISTEN:-0.0.0.0:8080}
        [[ "$LISTEN" =~ ^$IPV4:[0-9]{1,5}$ ]] || die "--listen must look like 0.0.0.0:8080"
        PUBLISH=$LISTEN:80;;
    *) die "--edge must be caddy, npmplus or external";;
    esac
    ask BRAND "Name shown in dashboard and agents" "C'RMM"
    [[ "$BRAND" =~ ^[A-Za-z0-9\ ._\'-]{1,40}$ ]] || die "--brand: letters, digits, space, dot, underscore, apostrophe and hyphen only (max. 40)"
    TZONE=${TZONE:-$(cat /etc/timezone 2>/dev/null || echo UTC)}
    cat > .env <<ENV
# Created by install.sh. Contains secrets: do not commit or share.
RMM_DOMAIN=$RMM_DOMAIN
AUTH_DOMAIN=$AUTH_DOMAIN
COOKIE_DOMAIN=$COOKIE_DOMAIN
RMM_BRAND_NAME="$BRAND"
TZ=$TZONE
ACME_EMAIL="email $EMAIL"
CADDY_TLS="$CADDY_TLS"
ADMIN_EMAIL=$EMAIL
EDGE=$EDGE
PROXY_PUBLISH=$PUBLISH
SITE_SCHEME=$SCHEME
TRUSTED_PROXY=$TRUSTED
CROWDSEC_API_KEY=$(random_hex 32)
CROWDSEC_OFFLINE=$CS_OFFLINE
NPMPLUS_ADMIN_PASSWORD=$(random_hex 12)
OFFLINE_PACKAGES=$OFFLINE
PACKAGE_REFRESH_HOUR=3
PACKAGE_HARDENING=true
TOP_PACKAGES=$TOP
KEEP_VERSIONS=2
CHOCO_API_DELAY_MS=600
CHOCO_BATCH_DELAY_MS=1200
CHOCO_NUPKG_DELAY_SEC=6
CHOCO_INSTALLER_DELAY_SEC=3
CHOCO_BLOCK_PAUSE_MIN=60
DOCKER_NET_PREFIX=172.30.250
FEED_API_KEY=$(random_hex 32)
CVE_API_TOKEN=$(random_hex 32)
CVE_ADMIN_PASSWORD=$(random_hex 12)
ZABBIX_TOKEN=$(random_hex 24)
NVD_API_KEY=
COMPOSE_PROFILES=$PROFILES
REMOTE_DOMAIN=$REMOTE
REMOTE_TICKET_KEY=$(random_hex 32)
REMOTE_KEYBOARD=$KEYBOARD
RMM_RUSTDESK_HOST=$REMOTE
RMM_RUSTDESK_KEY=
RMM_RUSTDESK_WEB_URL=${REMOTE:+https://$REMOTE}
RMM_RUSTDESK_WEBSOCKET=$RD_WS
RUSTDESK_BIND=$RD_BIND
RMM_SOURCE_URL=
ENV
fi
mkdir -p secrets/authelia data/authelia data/npmplus/nginx/logs data/npmplus/crowdsec
# Lists of the daily package cycle, read by the worker (user rmm)
mkdir -p data/package-lists && chmod 755 data/package-lists
for f in blacklist include; do
    [ -f "data/package-lists/$f.txt" ] || cp "config/package-lists/$f.txt" "data/package-lists/$f.txt"
    chmod 644 "data/package-lists/$f.txt"
done
. <(grep -E '^(EDGE|CROWDSEC_API_KEY)=' .env)
if [ "$EDGE" = npmplus ] && [ ! -s data/npmplus/crowdsec/crowdsec.conf ]; then
    # Like in the proxy: a stopped CrowdSec must not cut off the clients
    cat > data/npmplus/crowdsec/crowdsec.conf <<CONF
ENABLED=true
API_URL=http://crowdsec:8080
API_KEY=$CROWDSEC_API_KEY
MODE=stream
UPDATE_FREQUENCY=10
REQUEST_TIMEOUT=3000
BOUNCING_ON_TYPE=all
FALLBACK_REMEDIATION=ban
BAN_TEMPLATE_PATH=/data/crowdsec/ban.html
APPSEC_URL=http://crowdsec:7422
APPSEC_FAILURE_ACTION=passthrough
APPSEC_DROP_UNREADABLE_BODY=false
CONF
fi
for s in session storage jwt; do [ -s "secrets/authelia/$s" ] || random_hex 48 > "secrets/authelia/$s"; done

FIRST_PASSWORD=""
if [ ! -s data/authelia/users.yml ]; then
    ADMIN=${ADMIN:-admin}
    EMAIL=${EMAIL:-$(sed -n 's/^ADMIN_EMAIL=//p' .env)}
    echo "users: {}" > data/authelia/users.yml
    FIRST_PASSWORD=$(./rmmctl user add "$ADMIN" "$EMAIL" | sed -n 's/^Password: //p') || true
    [ -n "$FIRST_PASSWORD" ] || { rm -f data/authelia/users.yml; die "could not create the first login"; }
fi
[ "$START" = 1 ] || { echo "==> Configuration created. Start with: docker compose up -d --build"; exit 0; }

if grep -q '^COMPOSE_PROFILES=.*rustdesk' .env && grep -q '^RMM_RUSTDESK_KEY=$' .env; then
    echo "==> Creating the RustDesk server key"
    docker compose up -d rustdesk-id
    for _ in $(seq 30); do
        key=$(docker compose cp rustdesk-id:/root/id_ed25519.pub - 2>/dev/null | tar -xO 2>/dev/null || true)
        [ -n "$key" ] && break; sleep 1
    done
    [[ "${key:-}" =~ ^[A-Za-z0-9+/=]+$ ]] || die "RustDesk key not found, see: docker compose logs rustdesk-id"
    sed -i "s|^RMM_RUSTDESK_KEY=\$|RMM_RUSTDESK_KEY=$key|" .env
fi

echo "==> Building and starting (the first run takes several minutes)"
# After a change of EDGE the previous NPMplus would keep port 443
[ "$EDGE" = npmplus ] || docker compose --profile npmplus rm -sf npmplus >/dev/null 2>&1 || true
# The proxy is compiled first and alone, both at once would need more than 4 GB of memory
{ docker compose build proxy && docker compose up -d --build --remove-orphans; } || {
    [ -z "$FIRST_PASSWORD" ] || echo "Login: $ADMIN   Password: $FIRST_PASSWORD   (shown only once)" >&2
    die "The start failed. Fix the message above and run ./install.sh again."
}
if [ "$EDGE" = npmplus ]; then
    echo "==> Setting up NPMplus"
    printf '%s' "${CLOUDFLARE_API_TOKEN:-}" | ./rmmctl npmplus-setup || NPM_FAILED=1
fi
. <(grep -E '^(RMM_DOMAIN|AUTH_DOMAIN|REMOTE_DOMAIN|CADDY_TLS|PROXY_PUBLISH|TRUSTED_PROXY)=' .env)
echo
echo "Dashboard:  https://$RMM_DOMAIN"
if [ -n "$FIRST_PASSWORD" ]; then
    echo "Login:      ${ADMIN}"
    echo "Password:   $FIRST_PASSWORD      (shown only once)"
fi
echo "The first login asks for a second factor. The one-time code for it: ./rmmctl otp"
case "$EDGE" in
npmplus) echo "NPMplus interface and login: ./rmmctl npmplus"
    [ -z "${NPM_FAILED:-}" ] || echo "ATTENTION: NPMplus is not completely set up, see the message above. Try again with: ./rmmctl npmplus-setup";;
external) echo "Existing proxy ($TRUSTED_PROXY): forward $RMM_DOMAIN, $AUTH_DOMAIN${REMOTE_DOMAIN:+, $REMOTE_DOMAIN} to http://<this VM>:$(echo "$PROXY_PUBLISH" | cut -d: -f2), see docs/INSTALL.md";;
esac
[ -z "$CADDY_TLS" ] || echo "Own CA: clients must trust the certificate printed by ./rmmctl ca"
echo "Commands to connect clients: ./rmmctl enroll"
