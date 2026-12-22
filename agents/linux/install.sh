#!/usr/bin/env bash
# ==============================================================================
# C'RMM Linux / Proxmox VE / LXC Rollout-Installer
# Unterstuetzt: Ubuntu 20.04+, Debian 11+, Proxmox VE 7/8/9 & LXC-Container
# ==============================================================================
set -euo pipefail

SERVER_BASE_URL="__RMM_BASE_URL__"
TENANT_NAME="__RMM_BRAND_NAME__"
SERVICE_NAME="crmm-agent"
CONFIG_DIR="/etc/crmm"
CONFIG_FILE="${CONFIG_DIR}/config.json"
AGENT_BIN="/usr/local/sbin/crmm-agent"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

DEFAULT_SITE_KEY="__DEFAULT_SITE_KEY__"
DEFAULT_BOOTSTRAP_TOKEN="__DEFAULT_BOOTSTRAP_TOKEN__"
SITE_KEY=""
BOOTSTRAP_TOKEN=""
PARENT_HOST=""
HOST_OVERRIDE=""
DEPLOY_LXC=0
LXC_ONLY=0
UNINSTALL=0
RUSTDESK_MODE="auto"   # auto = automatisch bei erkannter GUI (XFCE/GNOME/KDE/LightDM/GDM), force = immer, skip = nie

case "${DEFAULT_SITE_KEY}" in
    ""|__DEFAULT_*) ;;
    *) SITE_KEY="${DEFAULT_SITE_KEY}" ;;
esac
case "${DEFAULT_BOOTSTRAP_TOKEN}" in
    ""|__DEFAULT_*) ;;
    *) BOOTSTRAP_TOKEN="${DEFAULT_BOOTSTRAP_TOKEN}" ;;
esac

while [[ $# -gt 0 ]]; do
    case "$1" in
        --site-key|-s)
            SITE_KEY="${2:-}"
            shift 2
            ;;
        --token|-t)
            BOOTSTRAP_TOKEN="${2:-}"
            shift 2
            ;;
        --parent-host)
            PARENT_HOST="${2:-}"
            shift 2
            ;;
        --host-name|-n)
            HOST_OVERRIDE="${2:-}"
            shift 2
            ;;
        --deploy-lxc)
            DEPLOY_LXC=1
            shift
            ;;
        --lxc-only)
            DEPLOY_LXC=1
            LXC_ONLY=1
            shift
            ;;
        --with-rustdesk)
            RUSTDESK_MODE="force"
            shift
            ;;
        --no-rustdesk)
            RUSTDESK_MODE="skip"
            shift
            ;;
        --uninstall)
            UNINSTALL=1
            shift
            ;;
        *)
            shift
            ;;
    esac
done

if [[ "$(id -u)" -ne 0 ]]; then
    echo "[FEHLER] Bitte als root (oder mit sudo) ausfuehren." >&2
    exit 1
fi

uninstall_local() {
    echo "[INFO] Entferne ${TENANT_NAME} RMM-Agent..."
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
    rm -f "${UNIT_FILE}" "${AGENT_BIN}"
    systemctl daemon-reload 2>/dev/null || true
    echo "[OK] Dienst ${SERVICE_NAME} wurde entfernt (Secret unter ${CONFIG_DIR} bleibt als Backup erhalten)."
}

if [[ "${UNINSTALL}" -eq 1 ]]; then
    uninstall_local
    exit 0
fi

install_local_host() {
    if [[ -f /etc.defaults/VERSION && -d /usr/syno ]]; then
        echo "[INFO] Synology DSM erkannt – wechsle automatisch auf den dedizierten Synology-NAS-Installer..."
        local syno_args=()
        [[ -n "${SITE_KEY}" ]] && syno_args+=("--site-key" "${SITE_KEY}")
        [[ -n "${HOST_OVERRIDE}" ]] && syno_args+=("--host-name" "${HOST_OVERRIDE}")
        [[ -n "${BOOTSTRAP_TOKEN}" ]] && syno_args+=("--token" "${BOOTSTRAP_TOKEN}")
        local tmp_syno_cfg
        tmp_syno_cfg="$(umask 077 && mktemp)"
        [[ -n "${BOOTSTRAP_TOKEN}" ]] && printf 'header = "X-Bootstrap-Token: %s"\n' "${BOOTSTRAP_TOKEN}" > "${tmp_syno_cfg}"
        curl -fsSL -K "${tmp_syno_cfg}" "${SERVER_BASE_URL}/register.aspx?syno_install=1" | sh -s -- "${syno_args[@]}"
        local syno_rc=$?
        rm -f "${tmp_syno_cfg}"
        return ${syno_rc}
    fi
    if [[ ! -f /etc/debian_version ]]; then
        echo "[WARN] System basiert nicht auf Debian/Ubuntu/Proxmox (/etc/debian_version fehlt) – ueberspringe."
        return 1
    fi

    export DEBIAN_FRONTEND=noninteractive
    local missing_pkgs=()
    command -v python3 >/dev/null 2>&1 || missing_pkgs+=("python3")
    command -v curl >/dev/null 2>&1 || missing_pkgs+=("curl")
    [[ -d /etc/ssl/certs ]] || missing_pkgs+=("ca-certificates")

    if [[ ${#missing_pkgs[@]} -gt 0 ]]; then
        echo "[INFO] Installiere fehlende Basis-Pakete (${missing_pkgs[*]})..."
        apt-get update -qq -o DPkg::Lock::Timeout=120
        apt-get install -y -qq -o DPkg::Lock::Timeout=120 python3 curl ca-certificates
    fi

    mkdir -p "${CONFIG_DIR}"
    chmod 700 "${CONFIG_DIR}"

    python3 - "${CONFIG_FILE}" "${SITE_KEY}" "${PARENT_HOST}" "${HOST_OVERRIDE}" <<'PYCFG'
import json, os, sys
cfg_path, site_key, parent_host, host_override = sys.argv[1], sys.argv[2].strip(), sys.argv[3].strip(), sys.argv[4].strip()
data = {}
if os.path.isfile(cfg_path):
    try:
        with open(cfg_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict):
                data = loaded
    except Exception:
        data = {}
if site_key:
    data["siteKey"] = site_key
elif "siteKey" not in data:
    data["siteKey"] = ""
if parent_host:
    data["parentHost"] = parent_host
if host_override:
    data["hostOverride"] = host_override
with open(cfg_path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
os.chmod(cfg_path, 0o600)
PYCFG

    echo "[INFO] Lade aktuellen ${TENANT_NAME} Linux-Agent von ${SERVER_BASE_URL}..."
    local tmp_hdr tmp_py tmp_cfg
    tmp_hdr="$(mktemp)"
    tmp_py="$(mktemp)"
    tmp_cfg="$(umask 077 && mktemp)"
    trap 'rm -f "${tmp_hdr}" "${tmp_py}" "${tmp_cfg}"' RETURN

    [[ -n "${BOOTSTRAP_TOKEN}" ]] && printf 'header = "X-Bootstrap-Token: %s"\n' "${BOOTSTRAP_TOKEN}" > "${tmp_cfg}"
    curl -fsSL -K "${tmp_cfg}" -D "${tmp_hdr}" "${SERVER_BASE_URL}/register.aspx?linux_agent=1" -o "${tmp_py}"
    tr -d '\r' < "${tmp_py}" > "${tmp_py}.lf" && mv "${tmp_py}.lf" "${tmp_py}"

    local expected_sha actual_sha
    expected_sha="$(grep -i '^x-agent-sha256:' "${tmp_hdr}" | awk '{print $2}' | tr -d '\r\n' | tr '[:upper:]' '[:lower:]' || true)"
    actual_sha="$(sha256sum "${tmp_py}" | awk '{print $1}' | tr '[:upper:]' '[:lower:]')"

    if [[ -n "${expected_sha}" && "${expected_sha}" != "${actual_sha}" ]]; then
        echo "[FEHLER] SHA-256 Integritaetspruefung fehlgeschlagen (${actual_sha} != ${expected_sha})!" >&2
        return 1
    fi

    python3 -m py_compile "${tmp_py}"
    install -m 0700 -o root -g root "${tmp_py}" "${AGENT_BIN}"

    local should_install_rd=0
    if [[ "${RUSTDESK_MODE}" == "force" ]]; then
        should_install_rd=1
    elif [[ "${RUSTDESK_MODE}" == "auto" ]]; then
        if [[ "$(python3 "${AGENT_BIN}" --detect-gui 2>/dev/null || echo 0)" == "1" ]]; then
            should_install_rd=1
        fi
    fi

    if [[ "${should_install_rd}" -eq 1 ]]; then
        echo "[INFO] Desktop-Umgebung (GUI) erkannt bzw. --with-rustdesk aktiv -> richte RustDesk (eigener Server, Unattended) ein..."
        if ! python3 "${AGENT_BIN}" --setup-rustdesk; then
            echo "[WARN] RustDesk-Einrichtung meldete einen Hinweis – RMM-Agent & Web-Terminal bleiben voll aktiv." >&2
        fi
    else
        echo "[INFO] Reines CLI-/Headless-System erkannt -> kein schweres RustDesk-GUI-Paket noetig (RMM Web-Terminal aktiv)."
    fi

    cat > "${UNIT_FILE}" <<EOF
[Unit]
Description=${TENANT_NAME} RMM Linux/PVE/LXC Agent (${SERVER_BASE_URL})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=/usr/bin/python3 ${AGENT_BIN}
Restart=always
RestartSec=20
Nice=10
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

    chmod 644 "${UNIT_FILE}"
    systemctl daemon-reload
    echo "[INFO] Fuehre initiale Registrierung & APT-Bestandsaufnahme durch..."
    if python3 "${AGENT_BIN}" --once; then
        systemctl enable --now "${SERVICE_NAME}"
        systemctl restart "${SERVICE_NAME}"
        local eff_host
        eff_host="$(python3 "${AGENT_BIN}" --print-host 2>/dev/null || hostname)"
        echo "[ERFOLG] ${eff_host} (lokal: $(hostname)) ist jetzt aktiv mit ${SERVER_BASE_URL} verbunden!"
    else
        systemctl enable --now "${SERVICE_NAME}" || true
        systemctl restart "${SERVICE_NAME}" || true
        echo "[WARN] Dienst ${SERVICE_NAME} installiert, aber initialer Heartbeat fuer $(hostname) meldete einen Fehler." >&2
        return 1
    fi
}

deploy_to_proxmox_lxcs() {
    if ! command -v pct >/dev/null 2>&1; then
        echo "[WARN] Kein Proxmox 'pct'-Befehl gefunden – LXC-Sammelrollout uebersprungen."
        return 0
    fi

    local pve_rmm_host
    if [[ -x "${AGENT_BIN}" ]]; then
        pve_rmm_host="$(python3 "${AGENT_BIN}" --print-host 2>/dev/null || hostname -s)"
    else
        pve_rmm_host="$(hostname -s)"
    fi

    echo ""
    echo "=================================================================="
    echo " Starte Proxmox LXC Sammel-Rollout auf Node '${pve_rmm_host}'"
    echo "=================================================================="

    local ct_ids
    ct_ids="$(pct list | awk 'NR>1 && tolower($2)=="running" {print $1}')"
    if [[ -z "${ct_ids}" ]]; then
        echo "[INFO] Keine laufenden LXC-Container auf diesem Proxmox-Node gefunden."
        return 0
    fi

    local ok_cnt=0 skip_cnt=0 fail_cnt=0
    for ctid in ${ct_ids}; do
        local ct_name
        ct_name="$(pct config "${ctid}" | awk -F': ' '/^hostname:/ {print $2}' || echo "CT-${ctid}")"
        echo "------------------------------------------------------------------"
        echo "[LXC ${ctid}] Pruefe Container '${ct_name}'..."
        if ! pct exec "${ctid}" -- test -f /etc/debian_version 2>/dev/null; then
            echo "[SKIP] LXC ${ctid} (${ct_name}) ist kein Debian/Ubuntu-Container."
            skip_cnt=$((skip_cnt + 1))
            continue
        fi
        if ! pct exec "${ctid}" -- test -d /run/systemd/system 2>/dev/null; then
            echo "[SKIP] LXC ${ctid} (${ct_name}) nutzt kein systemd."
            skip_cnt=$((skip_cnt + 1))
            continue
        fi

        pct exec "${ctid}" -- env DEBIAN_FRONTEND=noninteractive sh -c '
            if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
                apt-get update -qq && apt-get install -y -qq curl python3 ca-certificates
            fi
        '

        local install_url="${SERVER_BASE_URL}/register.aspx?linux_install=1"
        if [[ -n "${SITE_KEY}" ]]; then
            install_url="${install_url}&siteKey=$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1]))" "${SITE_KEY}")"
        fi
        local bt_hdr_arg=""
        if [[ -n "${BOOTSTRAP_TOKEN}" ]]; then
            bt_hdr_arg="-H 'X-Bootstrap-Token: ${BOOTSTRAP_TOKEN}' "
        fi

        if pct exec "${ctid}" -- bash -c "curl -fsSL ${bt_hdr_arg}'${install_url}' | bash -s -- --parent-host '${pve_rmm_host}' --no-rustdesk"; then
            ok_cnt=$((ok_cnt + 1))
        else
            echo "[WARN] Rollout in LXC ${ctid} (${ct_name}) fehlgeschlagen."
            fail_cnt=$((fail_cnt + 1))
        fi
    done

    echo "=================================================================="
    echo "[LXC-SUMMARY] Erfolgreich: ${ok_cnt} | Uebersprungen: ${skip_cnt} | Fehler: ${fail_cnt}"
    echo "=================================================================="
}

if [[ "${LXC_ONLY}" -eq 0 ]]; then
    install_local_host
fi

if [[ "${DEPLOY_LXC}" -eq 1 ]]; then
    deploy_to_proxmox_lxcs
fi
