#!/bin/sh
# ==============================================================================
# __RMM_BRAND_NAME__ Synology — Root-Updater Aktivierung (DSM 5.2 / 6.2 / 7.x)
# ==============================================================================
set -eu

PKG_NAME="crmm"
SERVICE_NAME="crmm-syno-rmm"
TENANT_SLUG="crmm"
PKG_DIR="/var/packages/${PKG_NAME}"
PKG_BIN="${PKG_DIR}/target/bin/syno-rmm-agent.py"
PKG_VAR="${PKG_DIR}/var"
ROOT_CFG_DIR="/usr/local/etc/${TENANT_SLUG}"
ROOT_BIN="/usr/local/sbin/${TENANT_SLUG}-syno-rmm-agent"
RCD_SCRIPT="/usr/local/etc/rc.d/S99${TENANT_SLUG}.sh"
UNIT_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

if [ "$(id -u)" -ne 0 ]; then
    echo "[FEHLER] Bitte als Benutzer 'root' ausfuehren (z. B. im DSM unter Systemsteuerung -> Aufgabenplaner)." >&2
    exit 1
fi

find_py() {
    for c in /usr/bin/python3 /usr/local/bin/python3 /var/packages/Python3k/target/usr/local/bin/python3 /var/packages/py3k/target/usr/local/bin/python3 /usr/bin/python; do
        [ -x "$c" ] && { echo "$c"; return 0; }
    done
    command -v python3 2>/dev/null || command -v python 2>/dev/null
}

PY_EXE="$(find_py || true)"
if [ -z "${PY_EXE}" ]; then
    echo "[FEHLER] Kein Python-Interpreter gefunden." >&2
    exit 1
fi

mkdir -p "${ROOT_CFG_DIR}/public" /usr/local/sbin /usr/local/etc/rc.d
chown 0:0 "${ROOT_CFG_DIR}" "${ROOT_CFG_DIR}/public"
chmod 711 "${ROOT_CFG_DIR}"
chmod 755 "${ROOT_CFG_DIR}/public"

FORCE_COPY=0
if [ "${1:-}" = "--force-copy" ]; then
    FORCE_COPY=1
fi

# Einmalige symlink-sichere Migration (O_NOFOLLOW) von Secret & Wizard-Konfiguration aus PKG_VAR -> ROOT_CFG_DIR
"${PY_EXE}" - "${ROOT_CFG_DIR}" "${PKG_VAR}" <<'PYMIG'
import json, os, stat, sys

root_cfg, pkg_var = sys.argv[1], sys.argv[2]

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
if real_pkg_var:
    dst_sec = os.path.join(root_cfg, "secret")
    dst_cfg = os.path.join(root_cfg, "config.json")
    raw_sec = safe_read_nofollow(os.path.join(real_pkg_var, "secret"), 512)
    pkg_sec = raw_sec.strip() if (raw_sec and len(raw_sec.strip()) >= 32) else b""
    raw_cfg = safe_read_nofollow(os.path.join(real_pkg_var, "config.json"), 16384)
    pkg_cfg = {}
    if raw_cfg:
        try:
            pkg_cfg = json.loads(raw_cfg.decode("utf-8", errors="ignore")) or {}
        except Exception:
            pkg_cfg = {}
        if not os.path.exists(dst_cfg):
            safe_write_root_file(dst_cfg, raw_cfg, 0o600)
    cur_sec_raw = safe_read_nofollow(dst_sec, 512)
    cur_sec = cur_sec_raw.strip() if cur_sec_raw else b""
    if pkg_sec:
        if not cur_sec:
            safe_write_root_file(dst_sec, pkg_sec + b"\n", 0o600)
        elif cur_sec != pkg_sec:
            cur_cfg_raw = safe_read_nofollow(dst_cfg, 16384)
            cur_cfg = {}
            if cur_cfg_raw:
                try:
                    cur_cfg = json.loads(cur_cfg_raw.decode("utf-8", errors="ignore")) or {}
                except Exception:
                    cur_cfg = {}
            pkg_ovr = str(pkg_cfg.get("hostOverride") or "").strip().upper()
            cur_ovr = str(cur_cfg.get("hostOverride") or "").strip().upper()
            if cur_cfg.get("autoCollisionHost") or (cur_ovr and cur_ovr != pkg_ovr):
                safe_write_root_file(dst_sec, pkg_sec + b"\n", 0o600)
                if pkg_ovr:
                    cur_cfg["hostOverride"] = pkg_ovr
                else:
                    cur_cfg.pop("hostOverride", None)
                cur_cfg.pop("autoCollisionHost", None)
                fixed_raw = json.dumps(cur_cfg, ensure_ascii=False, indent=2)
                if not isinstance(fixed_raw, bytes):
                    fixed_raw = fixed_raw.encode("utf-8")
                safe_write_root_file(dst_cfg, fixed_raw, 0o600)
PYMIG

# Auf Synology DSM 6/7 ist /var/packages/<pkg> root:root (0755) und /var/packages/<pkg>/target ein durch
# synopkg angelegter Symlink auf /volumeX/@appstore/<pkg>. Wir pruefen strikt, dass /var/packages und PKG_DIR
# root:root ohne Fremdschreibrechte sind, und loesen den echten @appstore-Pfad ohne Unterordner-Symlinks auf:
REAL_TARGET="$("${PY_EXE}" - "${PKG_DIR}" <<'PYTGT'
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
    rt_st = os.lstat(real_t)
    if stat.S_ISDIR(rt_st.st_mode):
        sys.stdout.write(real_t)
except Exception:
    pass
PYTGT
)"
REAL_BIN_DIR="${REAL_TARGET}/bin"
REAL_PKG_BIN="${REAL_BIN_DIR}/syno-rmm-agent.py"

# Schutz gegen Privilege-Escalation aus dem unprivilegierten DSM-7-Paketverzeichnis (Audit #4):
# Wenn /usr/local/sbin/<tenant>-syno-rmm-agent bereits als root-eigene Datei existiert, wird sie bei
# erneutem Aufruf (z. B. durch vergessenen Boot-Task im Aufgabenplaner) NICHT aus REAL_PKG_BIN ueberschrieben!
if [ "${FORCE_COPY}" -eq 1 ] || [ ! -f "${ROOT_BIN}" ] || [ -L "${ROOT_BIN}" ]; then
    if [ -z "${REAL_TARGET}" ] || [ -L "${REAL_TARGET}" ] || [ -L "${REAL_BIN_DIR}" ] || [ -L "${REAL_PKG_BIN}" ] || [ ! -f "${REAL_PKG_BIN}" ]; then
        echo "[FEHLER] Ungueltige oder manipulierte Paket-Quelle unter ${PKG_BIN} (Symlink verweigert)." >&2
        exit 1
    fi
    rm -f "${ROOT_BIN}" 2>/dev/null || true
    umask 077
    TMP_ROOT_BIN="$(mktemp "${ROOT_CFG_DIR}/.rootbin.XXXXXX")"
    cp "${REAL_PKG_BIN}" "${TMP_ROOT_BIN}"
    if ! "${PY_EXE}" -m py_compile "${TMP_ROOT_BIN}"; then
        rm -f "${TMP_ROOT_BIN}"
        echo "[FEHLER] Python-Syntaxpruefung fuer ${REAL_PKG_BIN} fehlgeschlagen." >&2
        exit 1
    fi
    chown 0:0 "${TMP_ROOT_BIN}"
    chmod 755 "${TMP_ROOT_BIN}"
    mv "${TMP_ROOT_BIN}" "${ROOT_BIN}"
else
    chown 0:0 "${ROOT_BIN}"
    chmod 755 "${ROOT_BIN}"
fi

# Haertung #4: Paket-Binaries & enable-root.sh nach einmaliger Root-Aktivierung auf root:root (0755) sperren
# und eine root-eigene Kopie unter /usr/local/sbin/<tenant>-enable-root.sh hinterlegen, damit der unprivilegierte
# DSM-7-Paketuser enable-root.sh selbst bei einem vergessenen Boot-Task niemals manipulieren kann!
if [ -n "${REAL_TARGET}" ] && [ ! -L "${REAL_TARGET}" ] && [ -d "${REAL_BIN_DIR}" ] && [ ! -L "${REAL_BIN_DIR}" ]; then
    chown 0:0 "${REAL_TARGET}" "${REAL_BIN_DIR}" 2>/dev/null || true
    chmod 755 "${REAL_TARGET}" "${REAL_BIN_DIR}" 2>/dev/null || true
    for bf in "${REAL_BIN_DIR}/enable-root.sh" "${REAL_BIN_DIR}/syno-rmm-agent.py"; do
        if [ -f "$bf" ] && [ ! -L "$bf" ]; then
            chown 0:0 "$bf" 2>/dev/null || true
            chmod 755 "$bf" 2>/dev/null || true
        fi
    done
    if [ -f "${REAL_BIN_DIR}/enable-root.sh" ] && [ ! -L "${REAL_BIN_DIR}/enable-root.sh" ]; then
        cp "${REAL_BIN_DIR}/enable-root.sh" "/usr/local/sbin/${TENANT_SLUG}-enable-root.sh" 2>/dev/null || true
        chown 0:0 "/usr/local/sbin/${TENANT_SLUG}-enable-root.sh" 2>/dev/null || true
        chmod 755 "/usr/local/sbin/${TENANT_SLUG}-enable-root.sh" 2>/dev/null || true
    fi
fi

cat > "${RCD_SCRIPT}" <<'RCD_EOF'
#!/bin/sh
SERVICE_NAME="crmm-syno-rmm"
AGENT_BIN="/usr/local/sbin/crmm-syno-rmm-agent"
UNIT_FILE="/etc/systemd/system/crmm-syno-rmm.service"
PID_FILE="/var/run/${SERVICE_NAME}.pid"
LOG_FILE="/var/log/${SERVICE_NAME}.log"

find_py() {
    for c in /usr/bin/python3 /usr/local/bin/python3 /var/packages/Python3k/target/usr/local/bin/python3 /var/packages/py3k/target/usr/local/bin/python3 /usr/bin/python; do
        [ -x "$c" ] && { echo "$c"; return 0; }
    done
    command -v python3 2>/dev/null || command -v python 2>/dev/null
}

ensure_systemd_unit() {
    if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
        PY_EXE="$(find_py)"
        if [ ! -f "${UNIT_FILE}" ] && [ -n "${PY_EXE}" ]; then
            cat > "${UNIT_FILE}" <<UNIT
[Unit]
Description=__RMM_BRAND_NAME__ Synology Root Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=${PY_EXE} ${AGENT_BIN}
Restart=always
RestartSec=15

[Install]
WantedBy=multi-user.target
UNIT
            systemctl daemon-reload 2>/dev/null || true
            systemctl enable "${SERVICE_NAME}" 2>/dev/null || true
        fi
        systemctl start "${SERVICE_NAME}" 2>/dev/null && return 0
    fi
    return 1
}

case "${1:-start}" in
    start)
        ensure_systemd_unit && exit 0
        if [ -f "${PID_FILE}" ]; then
            OLD_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
            if [ -n "${OLD_PID}" ] && [ -d "/proc/${OLD_PID}" ]; then
                exit 0
            fi
        fi
        PY_EXE="$(find_py)"
        nohup "${PY_EXE}" "${AGENT_BIN}" >> "${LOG_FILE}" 2>&1 &
        echo $! > "${PID_FILE}"
        ;;
    stop)
        if command -v systemctl >/dev/null 2>&1; then
            systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
        fi
        if [ -f "${PID_FILE}" ]; then
            OLD_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
            [ -n "${OLD_PID}" ] && kill "${OLD_PID}" 2>/dev/null || true
            rm -f "${PID_FILE}"
        fi
        ;;
    restart)
        if command -v systemctl >/dev/null 2>&1 && [ -d /etc/systemd/system ]; then
            PY_EXE="$(find_py)"
            if [ ! -f "${UNIT_FILE}" ] && [ -n "${PY_EXE}" ]; then
                ensure_systemd_unit && exit 0
            fi
            if [ -f "${PID_FILE}" ]; then
                OLD_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
                [ -n "${OLD_PID}" ] && kill "${OLD_PID}" 2>/dev/null || true
                rm -f "${PID_FILE}"
            fi
            systemctl --no-block restart "${SERVICE_NAME}" 2>/dev/null && exit 0
        fi
        "$0" stop
        sleep 1
        "$0" start
        ;;
    status)
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
            exit 0
        fi
        if [ -f "${PID_FILE}" ]; then
            OLD_PID="$(cat "${PID_FILE}" 2>/dev/null || true)"
            if [ -n "${OLD_PID}" ] && [ -d "/proc/${OLD_PID}" ]; then
                exit 0
            fi
        fi
        exit 1
        ;;
esac
RCD_EOF
chmod 755 "${RCD_SCRIPT}"

# Kein Schreiben nach /tmp oder in Paket-User-Verzeichnisse als root (Audit #3)!
rm -f "/tmp/crmm-root.heartbeat" "${ROOT_CFG_DIR}/root-daemon.heartbeat" 2>/dev/null || true
HB_TMP="$(mktemp "${ROOT_CFG_DIR}/public/.hb.XXXXXX")"
date +%s > "${HB_TMP}"
chown 0:0 "${HB_TMP}"
chmod 644 "${HB_TMP}"
mv "${HB_TMP}" "${ROOT_CFG_DIR}/public/root-daemon.heartbeat"

"${PY_EXE}" "${ROOT_BIN}" --once || true
"${RCD_SCRIPT}" restart
echo "[ERFOLG] __RMM_BRAND_NAME__ Root-Updater ist aktiv und update-fest unter /usr/local verankert!"
