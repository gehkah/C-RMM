#!/bin/sh
# ==============================================================================
# C'RMM Synology NAS Rollout-Installer (DSM 5.2 / DSM 6.2 / DSM 7.0–7.3+)
# Funktioniert per DSM-Aufgabenplaner (Benutzer: root) oder per SSH (sudo sh).
# Update-fest verankert unter /usr/local/etc/crmm & /usr/local/etc/rc.d/
# ==============================================================================
set -eu

SERVER_BASE_URL="__RMM_BASE_URL__"
TENANT_NAME="__RMM_BRAND_NAME__"
TENANT_SLUG="crmm"
PKG_NAME="crmm"
SERVICE_NAME="crmm-syno-rmm"
CONFIG_DIR="/usr/local/etc/${TENANT_SLUG}"
CONFIG_FILE="${CONFIG_DIR}/config.json"
AGENT_BIN="/usr/local/sbin/${TENANT_SLUG}-syno-rmm-agent"
RCD_SCRIPT="/usr/local/etc/rc.d/S99${TENANT_SLUG}.sh"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

DEFAULT_SITE_KEY="__DEFAULT_SITE_KEY__"
DEFAULT_BOOTSTRAP_TOKEN="__DEFAULT_BOOTSTRAP_TOKEN__"
SITE_KEY=""
BOOTSTRAP_TOKEN=""
HOST_OVERRIDE=""
UNINSTALL=0

case "${DEFAULT_SITE_KEY}" in
    ""|__DEFAULT_*) ;;
    *) SITE_KEY="${DEFAULT_SITE_KEY}" ;;
esac
case "${DEFAULT_BOOTSTRAP_TOKEN}" in
    ""|__DEFAULT_*) ;;
    *) BOOTSTRAP_TOKEN="${DEFAULT_BOOTSTRAP_TOKEN}" ;;
esac

while [ $# -gt 0 ]; do
    case "$1" in
        --site-key|-s)
            SITE_KEY="${2:-}"
            shift 2
            ;;
        --token|-t)
            BOOTSTRAP_TOKEN="${2:-}"
            shift 2
            ;;
        --host-name|-n)
            HOST_OVERRIDE="${2:-}"
            shift 2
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

if [ "$(id -u)" -ne 0 ]; then
    echo "[FEHLER] Bitte als root ausfuehren (sudo sh oder im DSM-Aufgabenplaner als Benutzer 'root')." >&2
    exit 1
fi

if [ ! -f /etc.defaults/VERSION ] && [ ! -d /usr/syno ]; then
    echo "[FEHLER] Kein Synology DSM-System erkannt (/etc.defaults/VERSION fehlt)." >&2
    exit 1
fi

find_python() {
    for cand in /usr/bin/python3 /usr/local/bin/python3 /var/packages/Python3k/target/usr/local/bin/python3 /var/packages/py3k/target/usr/local/bin/python3 /usr/bin/python /usr/local/bin/python; do
        if [ -x "$cand" ]; then
            echo "$cand"
            return 0
        fi
    done
    if command -v python3 >/dev/null 2>&1; then
        command -v python3
        return 0
    fi
    if command -v python >/dev/null 2>&1; then
        command -v python
        return 0
    fi
    return 1
}

if [ "${UNINSTALL}" -eq 1 ]; then
    echo "[INFO] Entferne ${TENANT_NAME} Synology RMM-Agent..."
    if command -v systemctl >/dev/null 2>&1; then
        systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
        systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
    fi
    [ -x "${RCD_SCRIPT}" ] && "${RCD_SCRIPT}" stop 2>/dev/null || true
    rm -f "${UNIT_FILE}" "${RCD_SCRIPT}" "${AGENT_BIN}" "${CONFIG_DIR}/root-daemon.heartbeat" "${CONFIG_DIR}/public/root-daemon.heartbeat" "/tmp/${TENANT_SLUG}-root.heartbeat"
    command -v systemctl >/dev/null 2>&1 && systemctl daemon-reload 2>/dev/null || true
    echo "[OK] ${SERVICE_NAME} entfernt (Secret unter ${CONFIG_DIR} bleibt als Backup erhalten)."
    exit 0
fi

PY_BIN="$(find_python || true)"
if [ -z "${PY_BIN}" ]; then
    echo "[FEHLER] Weder python3 noch python auf diesem DSM gefunden. Bitte im Paket-Zentrum 'Python3' installieren." >&2
    exit 1
fi

CURL_BIN="/usr/syno/bin/curl"
[ -x "${CURL_BIN}" ] || CURL_BIN="$(command -v curl || true)"
if [ -z "${CURL_BIN}" ]; then
    echo "[FEHLER] curl nicht gefunden." >&2
    exit 1
fi

mkdir -p "${CONFIG_DIR}/public" /usr/local/sbin /usr/local/etc/rc.d
chown 0:0 "${CONFIG_DIR}" "${CONFIG_DIR}/public"
chmod 711 "${CONFIG_DIR}"
chmod 755 "${CONFIG_DIR}/public"

# Falls zuvor das DSM-7 .spk installiert wurde: Secret & Wizard-Konfiguration symlink-sicher (O_NOFOLLOW) uebernehmen
PKG_VAR="/var/packages/${PKG_NAME}/var"
"${PY_BIN}" - "${CONFIG_DIR}" "${CONFIG_FILE}" "${PKG_VAR}" "${SITE_KEY}" "${HOST_OVERRIDE}" <<'PYCFG'
import errno, io, json, os, stat, sys

cfg_dir, cfg_path, pkg_var, site_key, host_ovr = (
    sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4].strip(), sys.argv[5].strip()
)

def safe_read_nofollow(path, max_bytes=32768):
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            return None
        fd = os.open(path, flags)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None
            return os.read(fd, max_bytes)
        finally:
            os.close(fd)
    except Exception:
        return None

def safe_write_root_file(dest_path, raw_bytes, mode=0o600):
    tmp_path = dest_path + ".tmp." + str(os.getpid())
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        os.unlink(tmp_path)
    except Exception:
        pass
    fd = os.open(tmp_path, flags, mode)
    try:
        os.write(fd, raw_bytes)
        try:
            os.fchmod(fd, mode)
        except Exception:
            pass
    finally:
        os.close(fd)
    os.rename(tmp_path, dest_path)

def resolve_pkg_var(pv):
    pkg_parent = os.path.dirname(pv)
    try:
        vp_st = os.lstat("/var/packages")
        pp_st = os.lstat(pkg_parent)
        if (stat.S_ISDIR(vp_st.st_mode) and vp_st.st_uid == 0 and (vp_st.st_mode & 0o022) == 0 and
                stat.S_ISDIR(pp_st.st_mode) and pp_st.st_uid == 0 and (pp_st.st_mode & 0o022) == 0):
            pv_st = os.lstat(pv)
            if stat.S_ISDIR(pv_st.st_mode):
                return pv
            if stat.S_ISLNK(pv_st.st_mode):
                cand_var = os.path.realpath(pv)
                if stat.S_ISDIR(os.lstat(cand_var).st_mode):
                    return cand_var
    except Exception:
        pass
    pkg_nm = os.path.basename(pkg_parent)
    for vol_idx in range(1, 10):
        app_root = "/volume{0}/@appdata".format(vol_idx)
        cand_d = os.path.join(app_root, pkg_nm)
        try:
            ar_st = os.lstat(app_root)
            cd_st = os.lstat(cand_d)
            if stat.S_ISDIR(ar_st.st_mode) and ar_st.st_uid == 0 and stat.S_ISDIR(cd_st.st_mode):
                return cand_d
        except Exception:
            pass
    return ""

real_pkg_var = resolve_pkg_var(pkg_var)
dst_sec = os.path.join(cfg_dir, "secret")
pkg_cfg_data = {}
pkg_sec_clean = b""

if real_pkg_var:
    sec_raw = safe_read_nofollow(os.path.join(real_pkg_var, "secret"), 512)
    if sec_raw and len(sec_raw.strip()) >= 32:
        pkg_sec_clean = sec_raw.strip()
    cfg_raw = safe_read_nofollow(os.path.join(real_pkg_var, "config.json"), 16384)
    if cfg_raw:
        try:
            parsed_pc = json.loads(cfg_raw.decode("utf-8", errors="ignore"))
            if isinstance(parsed_pc, dict):
                pkg_cfg_data = parsed_pc
        except Exception:
            pkg_cfg_data = {}
        if not os.path.exists(cfg_path):
            safe_write_root_file(cfg_path, cfg_raw, 0o600)

data = {}
existing_raw = safe_read_nofollow(cfg_path, 16384)
if existing_raw:
    try:
        data = json.loads(existing_raw.decode("utf-8", errors="ignore"))
        if not isinstance(data, dict):
            data = {}
    except Exception:
        data = {}

cur_sec_raw = safe_read_nofollow(dst_sec, 512)
cur_sec_clean = cur_sec_raw.strip() if cur_sec_raw else b""

if pkg_sec_clean:
    if not cur_sec_clean:
        safe_write_root_file(dst_sec, pkg_sec_clean + b"\n", 0o600)
    elif cur_sec_clean != pkg_sec_clean and not host_ovr:
        # Selbstheilung falls ein frueherer Lauf (v1.0.8) wegen DSM-7-Symlink-UID ein Zweit-Secret + Kollisionsnamen angelegt hatte:
        pkg_ovr = str(pkg_cfg_data.get("hostOverride") or "").strip().upper()
        cur_ovr = str(data.get("hostOverride") or "").strip().upper()
        if data.get("autoCollisionHost") or (cur_ovr and cur_ovr != pkg_ovr):
            safe_write_root_file(dst_sec, pkg_sec_clean + b"\n", 0o600)
            if pkg_ovr:
                data["hostOverride"] = pkg_ovr
            else:
                data.pop("hostOverride", None)
            data.pop("autoCollisionHost", None)

if site_key:
    data["siteKey"] = site_key
elif not data.get("siteKey") and pkg_cfg_data.get("siteKey"):
    data["siteKey"] = pkg_cfg_data.get("siteKey")
if host_ovr:
    data["hostOverride"] = host_ovr.upper()
    data.pop("autoCollisionHost", None)
raw = json.dumps(data, ensure_ascii=False, indent=2)
if not isinstance(raw, bytes):
    raw = raw.encode("utf-8")
safe_write_root_file(cfg_path, raw, 0o600)
PYCFG

TMP_AGENT=""
TMP_CURL_CFG=""
cleanup_tmp() {
    [ -n "${TMP_CURL_CFG}" ] && rm -f "${TMP_CURL_CFG}" 2>/dev/null || true
    [ -n "${TMP_AGENT}" ] && rm -f "${TMP_AGENT}" 2>/dev/null || true
}
trap cleanup_tmp EXIT
trap 'cleanup_tmp; exit 130' INT TERM HUP

umask 077
TMP_AGENT="$(mktemp "${CONFIG_DIR}/.agent.XXXXXX")"
TMP_CURL_CFG="$(mktemp "${CONFIG_DIR}/.curl.XXXXXX")"
if [ -n "${BOOTSTRAP_TOKEN}" ]; then
    printf 'header = "X-Bootstrap-Token: %s"\n' "${BOOTSTRAP_TOKEN}" > "${TMP_CURL_CFG}"
elif [ -s "${CONFIG_DIR}/secret" ]; then
    printf 'header = "X-Host-Secret: %s"\n' "$(tr -d '\r\n ' < "${CONFIG_DIR}/secret")" > "${TMP_CURL_CFG}"
fi
echo "[INFO] Lade ${TENANT_NAME} Synology RMM-Agent von ${SERVER_BASE_URL}..."
"${CURL_BIN}" -fsSL --max-time 45 -K "${TMP_CURL_CFG}" "${SERVER_BASE_URL}/register.aspx?syno_agent=1" -o "${TMP_AGENT}"
rm -f "${TMP_CURL_CFG}"
TMP_CURL_CFG=""
"${PY_BIN}" -m py_compile "${TMP_AGENT}"
rm -rf "${CONFIG_DIR}/__pycache__" "${TMP_AGENT}c" 2>/dev/null || true
chown 0:0 "${TMP_AGENT}"
chmod 755 "${TMP_AGENT}"
mv "${TMP_AGENT}" "${AGENT_BIN}"
TMP_AGENT=""

# Sofort frischen Root-Heartbeat setzen, damit ein parallel laufender DSM-7-Paketprozess augenblicklich in Standby wechselt!
HB_TMP="$(mktemp "${CONFIG_DIR}/public/.hb.XXXXXX")"
date +%s > "${HB_TMP}"
chown 0:0 "${HB_TMP}"
chmod 644 "${HB_TMP}"
mv "${HB_TMP}" "${CONFIG_DIR}/public/root-daemon.heartbeat"

# Falls das DSM-7 .spk installiert ist: @appstore/<pkg>/bin auf root:root (0755) haerten und Paket-Kopie auf dieselbe Version bringen!
REAL_PKG_TGT="$("${PY_BIN}" - "/var/packages/${PKG_NAME}" <<'PYPKGTGT'
import os, stat, sys
pkg_dir = sys.argv[1]
tgt = os.path.join(pkg_dir, "target")
try:
    vp_st = os.lstat("/var/packages")
    d_st = os.lstat(pkg_dir)
    if (not stat.S_ISDIR(vp_st.st_mode) or vp_st.st_uid != 0 or (vp_st.st_mode & 0o022) != 0 or
            not stat.S_ISDIR(d_st.st_mode) or d_st.st_uid != 0 or (d_st.st_mode & 0o022) != 0):
        sys.exit(0)
    t_st = os.lstat(tgt)
    if not (stat.S_ISDIR(t_st.st_mode) or stat.S_ISLNK(t_st.st_mode)):
        sys.exit(0)
    real_t = os.path.realpath(tgt)
    if stat.S_ISDIR(os.lstat(real_t).st_mode):
        sys.stdout.write(real_t)
except Exception:
    pass
PYPKGTGT
)"
if [ -n "${REAL_PKG_TGT}" ] && [ ! -L "${REAL_PKG_TGT}" ] && [ -d "${REAL_PKG_TGT}/bin" ] && [ ! -L "${REAL_PKG_TGT}/bin" ]; then
    chown 0:0 "${REAL_PKG_TGT}" "${REAL_PKG_TGT}/bin" 2>/dev/null || true
    chmod 755 "${REAL_PKG_TGT}" "${REAL_PKG_TGT}/bin" 2>/dev/null || true
    if [ ! -L "${REAL_PKG_TGT}/bin/syno-rmm-agent.py" ]; then
        TMP_SPK_PY="$(mktemp "${REAL_PKG_TGT}/bin/.agent.XXXXXX")"
        cp "${AGENT_BIN}" "${TMP_SPK_PY}"
        chown 0:0 "${TMP_SPK_PY}"
        chmod 755 "${TMP_SPK_PY}"
        mv "${TMP_SPK_PY}" "${REAL_PKG_TGT}/bin/syno-rmm-agent.py"
    fi
    if [ -f "${REAL_PKG_TGT}/bin/enable-root.sh" ] && [ ! -L "${REAL_PKG_TGT}/bin/enable-root.sh" ]; then
        chown 0:0 "${REAL_PKG_TGT}/bin/enable-root.sh" 2>/dev/null || true
        chmod 755 "${REAL_PKG_TGT}/bin/enable-root.sh" 2>/dev/null || true
        cp "${REAL_PKG_TGT}/bin/enable-root.sh" "/usr/local/sbin/${TENANT_SLUG}-enable-root.sh" 2>/dev/null || true
        chown 0:0 "/usr/local/sbin/${TENANT_SLUG}-enable-root.sh" 2>/dev/null || true
        chmod 755 "/usr/local/sbin/${TENANT_SLUG}-enable-root.sh" 2>/dev/null || true
    fi
    if [ -x /usr/syno/bin/synopkg ]; then
        /usr/syno/bin/synopkg restart "${PKG_NAME}" >/dev/null 2>&1 || true
    fi
fi

# Update-fester Boot-Hook unter /usr/local/etc/rc.d/ (ueberlebt ALLE DSM-Upgrades auf DSM 5.2, 6.2 & 7.x!)
cat > "${RCD_SCRIPT}" <<EOF
#!/bin/sh
# ${TENANT_NAME} Synology RMM Boot- & Upgrade-Self-Heal Hook
SERVICE_NAME="${SERVICE_NAME}"
AGENT_BIN="${AGENT_BIN}"
UNIT_FILE="${UNIT_FILE}"
PID_FILE="/var/run/\${SERVICE_NAME}.pid"
LOG_FILE="/var/log/\${SERVICE_NAME}.log"

find_py() {
    for c in /usr/bin/python3 /usr/local/bin/python3 /var/packages/Python3k/target/usr/local/bin/python3 /var/packages/py3k/target/usr/local/bin/python3 /usr/bin/python; do
        [ -x "\$c" ] && { echo "\$c"; return 0; }
    done
    command -v python3 2>/dev/null || command -v python 2>/dev/null
}

ensure_systemd_unit() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
        PY_EXE="\$(find_py)"
        if [ ! -f "\${UNIT_FILE}" ] && [ -n "\${PY_EXE}" ]; then
            cat > "\${UNIT_FILE}" <<UNIT
[Unit]
Description=${TENANT_NAME} Synology RMM Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=\${PY_EXE} \${AGENT_BIN}
Restart=always
RestartSec=15

[Install]
WantedBy=multi-user.target
UNIT
            systemctl daemon-reload 2>/dev/null || true
            systemctl enable "\${SERVICE_NAME}" 2>/dev/null || true
        fi
        systemctl start "\${SERVICE_NAME}" 2>/dev/null && return 0
    fi
    return 1
}

case "\${1:-start}" in
    start)
        ensure_systemd_unit && exit 0
        if [ -f "\${PID_FILE}" ]; then
            OLD_PID="\$(cat "\${PID_FILE}" 2>/dev/null || true)"
            if [ -n "\${OLD_PID}" ] && [ -d "/proc/\${OLD_PID}" ]; then
                exit 0
            fi
        fi
        PY_EXE="\$(find_py)"
        nohup "\${PY_EXE}" "\${AGENT_BIN}" >> "\${LOG_FILE}" 2>&1 &
        echo \$! > "\${PID_FILE}"
        ;;
    stop)
        if command -v systemctl >/dev/null 2>&1; then
            systemctl stop "\${SERVICE_NAME}" 2>/dev/null || true
        fi
        if [ -f "\${PID_FILE}" ]; then
            OLD_PID="\$(cat "\${PID_FILE}" 2>/dev/null || true)"
            [ -n "\${OLD_PID}" ] && kill "\${OLD_PID}" 2>/dev/null || true
            rm -f "\${PID_FILE}"
        fi
        ;;
    restart)
        if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
            PY_EXE="\$(find_py)"
            if [ ! -f "\${UNIT_FILE}" ] && [ -n "\${PY_EXE}" ]; then
                ensure_systemd_unit && exit 0
            fi
            if [ -f "\${PID_FILE}" ]; then
                OLD_PID="\$(cat "\${PID_FILE}" 2>/dev/null || true)"
                [ -n "\${OLD_PID}" ] && kill "\${OLD_PID}" 2>/dev/null || true
                rm -f "\${PID_FILE}"
            fi
            # --no-block uebergibt Stop+Start atomar an PID 1 (systemd), selbst wenn der Aufruf aus dem eigenen RMM Live-Terminal (gleiche cgroup!) kommt!
            systemctl --no-block restart "\${SERVICE_NAME}" 2>/dev/null && exit 0
        fi
        "\$0" stop
        sleep 1
        "\$0" start
        ;;
    status)
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "\${SERVICE_NAME}" 2>/dev/null; then
            echo "running (systemd)"
            exit 0
        fi
        if [ -f "\${PID_FILE}" ] && [ -d "/proc/\$(cat "\${PID_FILE}" 2>/dev/null)" ]; then
            echo "running (rc.d)"
            exit 0
        fi
        echo "stopped"
        exit 1
        ;;
esac
EOF
chmod 755 "${RCD_SCRIPT}"

echo "[INFO] Sende initialen Synology-Heartbeat an ${SERVER_BASE_URL}..."
if ! "${PY_BIN}" "${AGENT_BIN}" --once; then
    echo "[WARNUNG] Initialer --once Heartbeat meldete einen Fehler; Hintergrunddienst uebernimmt Retry." >&2
fi

"${RCD_SCRIPT}" restart
EFF_HOST="$("${PY_BIN}" "${AGENT_BIN}" --print-host 2>/dev/null || hostname)"
echo "[ERFOLG] ${TENANT_NAME} Synology RMM-Agent laeuft als '${EFF_HOST}' (Update-fest unter /usr/local verankert)!"
