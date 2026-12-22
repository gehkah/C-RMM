#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
C'RMM Synology NAS Agent (DSM 5.2 / DSM 6.0-6.2.4 / DSM 7.0-7.3+)
Endpoint : __RMM_BASE_URL__
Zero external dependencies — Dual-compatible with Python 2.7 (DSM 5/6) & Python 3.x (DSM 7+),
including automatic curl HTTPS fallback for legacy 2013/2014 OpenSSL builds.
"""
from __future__ import print_function, unicode_literals

import base64
import errno
import hashlib
import io
import json
import os
import py_compile
import re
import select
import shutil
import signal
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime

PY2 = (sys.version_info[0] == 2)
if PY2:
    import urllib as _urllib_parse
    import urllib2 as _urllib_req
    from urllib2 import HTTPError as _HTTPError
    text_type = unicode  # noqa: F821
else:
    import urllib.parse as _urllib_parse
    import urllib.request as _urllib_req
    from urllib.error import HTTPError as _HTTPError
    text_type = str

try:
    import fcntl
    import pty
    import termios
    HAS_POSIX_PTY = True
except ImportError:
    HAS_POSIX_PTY = False

AGENT_VERSION = "1.0.13"
TENANT_NAME = "__RMM_BRAND_NAME__"
TENANT_SLUG = "crmm"
SERVER_BASE_URL = "__RMM_BASE_URL__"
PKG_NAME = "crmm"
SERVICE_NAME = "crmm-syno-rmm"

ROOT_CONFIG_DIR = "/usr/local/etc/{0}".format(TENANT_SLUG)
ROOT_PUBLIC_DIR = os.path.join(ROOT_CONFIG_DIR, "public")
ROOT_HEARTBEAT_FILE = os.path.join(ROOT_PUBLIC_DIR, "root-daemon.heartbeat")
ROOT_PATCH_CACHE_DIR = os.path.join(ROOT_CONFIG_DIR, "patch_cache")
ROOT_AGENT_BIN = "/usr/local/sbin/{0}-syno-rmm-agent".format(TENANT_SLUG)
PKG_VAR_DIR = "/var/packages/{0}/var".format(PKG_NAME)
PKG_TARGET_BIN = "/var/packages/{0}/target/bin/syno-rmm-agent.py".format(PKG_NAME)
ENABLE_ROOT_SCRIPT = "/var/packages/{0}/target/bin/enable-root.sh".format(PKG_NAME)

POLL_INTERVAL_SEC = 15
HEARTBEAT_INTERVAL_SEC = 900       # Alle 15 Min. voller Heartbeat
UPDATE_CHECK_INTERVAL_SEC = 14400  # Alle 4 Std. stiller Paket-/DSM-Update-Check

_console_lock = threading.Lock()
_active_consoles = {}


def is_root_user():
    try:
        return os.geteuid() == 0
    except Exception:
        return False


def resolve_trusted_pkg_var_dir():
    """
    Auf Synology DSM 6/7 legt synopkg /var/packages/<pkg> als root:root (0755) an und erstellt
    darin /var/packages/<pkg>/var als Symlink auf /volumeX/@appdata/<pkg> (wobei synopkg unter
    DSM 7 den Symlink selbst per lchown auf den Paket-User setzen kann). Da /var/packages und
    /var/packages/<pkg> root:root ohne Schreibrechte fuer Dritte sind, kann ausschliesslich root
    diesen Eintrag angelegt haben. Alle Dateizugriffe im Zielordner erfolgen strikt mit O_NOFOLLOW.
    """
    pkg_parent = "/var/packages/{0}".format(PKG_NAME)
    try:
        vp_st = os.lstat("/var/packages")
        pp_st = os.lstat(pkg_parent)
        if (stat.S_ISDIR(vp_st.st_mode) and vp_st.st_uid == 0 and (vp_st.st_mode & 0o022) == 0 and
                stat.S_ISDIR(pp_st.st_mode) and pp_st.st_uid == 0 and (pp_st.st_mode & 0o022) == 0):
            lst = os.lstat(PKG_VAR_DIR)
            if stat.S_ISDIR(lst.st_mode):
                return PKG_VAR_DIR
            if stat.S_ISLNK(lst.st_mode):
                real_d = os.path.realpath(PKG_VAR_DIR)
                rst = os.lstat(real_d)
                if stat.S_ISDIR(rst.st_mode):
                    return real_d
    except Exception:
        pass
    for vol_idx in range(1, 10):
        app_root = "/volume{0}/@appdata".format(vol_idx)
        cand_d = os.path.join(app_root, PKG_NAME)
        try:
            ar_st = os.lstat(app_root)
            cd_st = os.lstat(cand_d)
            if stat.S_ISDIR(ar_st.st_mode) and ar_st.st_uid == 0 and stat.S_ISDIR(cd_st.st_mode):
                return cand_d
        except Exception:
            pass
    return ""


def get_active_config_dir():
    env_dir = os.environ.get("RMM_CONFIG_DIR", "").strip()
    if env_dir:
        if os.path.islink(env_dir):
            if env_dir.rstrip("/") == PKG_VAR_DIR.rstrip("/"):
                resolved = resolve_trusted_pkg_var_dir()
                if resolved:
                    return resolved
            real_env = os.path.realpath(env_dir)
            if os.path.isdir(real_env) and not os.path.islink(real_env):
                return real_env
        return env_dir
    if is_root_user():
        return ROOT_CONFIG_DIR
    real_pkg_var = resolve_trusted_pkg_var_dir()
    if real_pkg_var and (os.path.isdir(real_pkg_var) or os.access(os.path.dirname(real_pkg_var), os.W_OK)):
        return real_pkg_var
    return os.path.join(tempfile.gettempdir(), "{0}".format(TENANT_SLUG))


def get_safe_temp_dir():
    d = os.path.join(get_active_config_dir(), ".tmp")
    ensure_dir(d, 0o700)
    return d


def is_root_daemon_running():
    """
    Prueft aus dem unprivilegierten DSM-7-Paketdienst heraus, ob der privilegierte Root-Daemon AKTIV laeuft.
    Prueft ausschliesslich root-eigene Pfade (st_uid == 0) und echtes Heartbeat-Alter (< 180s),
    damit ein gestoppter Root-Daemon sofort erkannt wird.
    """
    for marker in (ROOT_HEARTBEAT_FILE, os.path.join(ROOT_CONFIG_DIR, "root-daemon.heartbeat")):
        try:
            st = os.lstat(marker)
            if stat.S_ISREG(st.st_mode) and st.st_uid == 0:
                age = time.time() - st.st_mtime
                if -60 <= age < 180:
                    return True
        except Exception:
            pass
    pid_file = "/var/run/{0}.pid".format(SERVICE_NAME)
    try:
        st_p = os.lstat(pid_file)
        if stat.S_ISREG(st_p.st_mode) and st_p.st_uid == 0:
            with io.open(pid_file, "r", encoding="utf-8", errors="ignore") as f:
                pid_s = f.read().strip()
            if pid_s.isdigit():
                st_proc = os.stat("/proc/{0}".format(pid_s))
                if st_proc.st_uid == 0:
                    return True
    except Exception:
        pass
    return False


def is_root_agent_installed():
    """True, wenn enable-root.sh oder install-synology.sh den root-eigenen Agenten unter /usr/local/sbin verankert hat."""
    try:
        st = os.lstat(ROOT_AGENT_BIN)
        return stat.S_ISREG(st.st_mode) and st.st_uid == 0
    except Exception:
        return False


def resolve_locked_pkg_target_bin():
    """
    Gibt den echten Pfad zu @appstore/<pkg>/bin/syno-rmm-agent.py NUR dann zurueck, wenn /var/packages,
    /var/packages/<pkg>, das aufgeloeste @appstore-Verzeichnis und dessen bin/-Ordner echte Verzeichnisse
    in root-Besitz (st_uid == 0, keine Fremdschreibrechte 0o022) sind (kein TOCTOU durch Paket-User moeglich!).
    """
    pkg_parent = "/var/packages/{0}".format(PKG_NAME)
    tgt_ptr = os.path.join(pkg_parent, "target")
    try:
        vp_st = os.lstat("/var/packages")
        pp_st = os.lstat(pkg_parent)
        if (not stat.S_ISDIR(vp_st.st_mode) or vp_st.st_uid != 0 or (vp_st.st_mode & 0o022) != 0 or
                not stat.S_ISDIR(pp_st.st_mode) or pp_st.st_uid != 0 or (pp_st.st_mode & 0o022) != 0):
            return ""
        tp_st = os.lstat(tgt_ptr)
        if not (stat.S_ISDIR(tp_st.st_mode) or stat.S_ISLNK(tp_st.st_mode)):
            return ""
        real_t = os.path.realpath(tgt_ptr)
        rt_st = os.lstat(real_t)
        bin_d = os.path.join(real_t, "bin")
        bd_st = os.lstat(bin_d)
        if (stat.S_ISDIR(rt_st.st_mode) and rt_st.st_uid == 0 and (rt_st.st_mode & 0o022) == 0 and
                stat.S_ISDIR(bd_st.st_mode) and bd_st.st_uid == 0 and (bd_st.st_mode & 0o022) == 0):
            dst_py = os.path.join(bin_d, "syno-rmm-agent.py")
            if not os.path.islink(dst_py):
                return dst_py
    except Exception:
        pass
    return ""


def _root_heartbeat_keeper():
    while True:
        touch_root_heartbeat_marker()
        time.sleep(30)


def start_root_heartbeat_thread():
    """
    Haelt den Root-Heartbeat unabhaengig von der Job-Ausfuehrung alle 30s frisch. Ohne diesen Hintergrund-Thread
    veraltet die Markierung waehrend langer Jobs (synopkg upgradeall bis 40 Min., DSM-Download), woraufhin der
    DSM-7-Paketprozess den Root-Daemon fuer tot haelt, synoPrivMode ueberschreibt und Jobs stoert.
    """
    if not is_root_user():
        return
    t = threading.Thread(target=_root_heartbeat_keeper)
    t.daemon = True
    t.start()


def touch_root_heartbeat_marker():
    """Schreibt den Root-Heartbeat ausschliesslich symlink-sicher in das root:root-eigene Verzeichnis (niemals nach /tmp oder PKG_VAR!)."""
    if not is_root_user():
        return
    now_bytes = to_bytes(text_type(int(time.time())) + "\n")
    try:
        # ROOT_CONFIG_DIR braucht 0711 (Traverse-Recht ohne Listing; secret & config.json bleiben strikt 0600 root:root!)
        ensure_dir(ROOT_CONFIG_DIR, 0o711)
        if not os.path.islink(ROOT_CONFIG_DIR):
            os.chmod(ROOT_CONFIG_DIR, 0o711)
        ensure_dir(ROOT_PUBLIC_DIR, 0o755)
        if not os.path.islink(ROOT_PUBLIC_DIR):
            os.chmod(ROOT_PUBLIC_DIR, 0o755)
        write_bytes_atomic_nofollow(ROOT_HEARTBEAT_FILE, now_bytes, mode=0o644, dir_mode=0o755)
    except Exception:
        pass


def to_text(val):
    if val is None:
        return ""
    if isinstance(val, text_type):
        return val
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return text_type(val)


def to_bytes(val):
    if isinstance(val, bytes):
        return val
    return to_text(val).encode("utf-8")


def log_msg(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = "[{0}] {1}\n".format(ts, to_text(msg))
    try:
        if PY2:
            sys.stdout.write(line.encode("utf-8", errors="replace"))
        else:
            sys.stdout.write(line)
        sys.stdout.flush()
    except Exception:
        pass


def ensure_dir(path, mode=0o700):
    if os.path.islink(path):
        raise RuntimeError("Sicherheitsabbruch: Verzeichnispfad darf kein Symlink sein: {0}".format(path))
    if not os.path.isdir(path):
        try:
            os.makedirs(path, mode)
        except OSError as e:
            if e.errno != errno.EEXIST:
                raise
        try:
            os.chmod(path, mode)
        except Exception:
            pass


def read_regular_file_nofollow(path, max_bytes=262144):
    """Liest eine Datei garantiert ohne Symlink-Verfolgung (O_NOFOLLOW + S_ISREG)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = -1
    try:
        if os.path.islink(path):
            return ""
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ""
        chunks = []
        rem = int(max_bytes)
        while rem > 0:
            buf = os.read(fd, min(16384, rem))
            if not buf:
                break
            chunks.append(buf)
            rem -= len(buf)
        return b"".join(chunks).decode("utf-8", errors="ignore")
    except Exception:
        return ""
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except Exception:
                pass


def write_bytes_atomic_nofollow(path, data_bytes, mode=0o600, dir_mode=0o700):
    """Schreibt atomar mit O_CREAT|O_EXCL|O_NOFOLLOW und verweigert Symlinks am Zielpfad."""
    parent = os.path.dirname(path)
    ensure_dir(parent, dir_mode)
    if os.path.islink(parent) or os.path.islink(path):
        raise RuntimeError("Sicherheitsabbruch: Symlink am Schreibziel verweigert: {0}".format(path))
    rand_hex = hashlib.sha256(os.urandom(16)).hexdigest()[:12]
    tmp_path = "{0}.tmp.{1}.{2}".format(path, os.getpid(), rand_hex)
    o_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, o_flags, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data_bytes)
            f.flush()
            try:
                os.fchmod(f.fileno(), mode)
            except Exception:
                pass
            try:
                os.fsync(f.fileno())
            except Exception:
                pass
        if os.path.islink(path) or os.path.islink(tmp_path):
            raise RuntimeError("Sicherheitsabbruch: Ziel wurde zu Symlink: {0}".format(path))
        if os.path.exists(path) and PY2 and os.name == "nt":
            os.remove(path)
        os.rename(tmp_path, path)
    except Exception:
        try:
            if os.path.lexists(tmp_path):
                os.remove(tmp_path)
        except Exception:
            pass
        raise


def which_bin(name):
    search_paths = [
        "/usr/syno/sbin", "/usr/syno/bin",
        "/usr/local/sbin", "/usr/local/bin",
        "/usr/sbin", "/usr/bin", "/sbin", "/bin"
    ]
    if "/" in name:
        return name if (os.path.isfile(name) and os.access(name, os.X_OK)) else None
    for d in search_paths:
        cand = os.path.join(d, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def read_text_file(path, max_bytes=262144):
    try:
        if os.path.isfile(path):
            with io.open(path, "rb") as f:
                raw = f.read(max_bytes)
            return raw.decode("utf-8", errors="ignore")
    except Exception:
        pass
    return ""


def read_first_line(path):
    txt = read_text_file(path, 4096)
    if txt:
        lines = txt.splitlines()
        if lines:
            return lines[0].strip()
    return ""


def load_json_file(path, default_val):
    try:
        if os.path.isfile(path):
            txt = read_text_file(path, 524288)
            if txt:
                return json.loads(txt)
    except Exception:
        pass
    return default_val


def save_json_file_atomic(path, data, mode=0o600):
    raw_json = json.dumps(data, ensure_ascii=False, indent=2)
    dir_m = 0o711 if (is_root_user() and os.path.dirname(path) == ROOT_CONFIG_DIR) else 0o700
    write_bytes_atomic_nofollow(path, to_bytes(raw_json), mode=mode, dir_mode=dir_m)


def get_config_file():
    return os.path.join(get_active_config_dir(), "config.json")


def get_secret_file():
    return os.path.join(get_active_config_dir(), "secret")


def get_pending_upgrade_file():
    return os.path.join(get_active_config_dir(), "pending_dsm_upgrade.json")


def get_staged_upgrade_file():
    return os.path.join(get_active_config_dir(), "staged_dsm_upgrade.json")


def get_upgrade_error_file():
    return os.path.join(get_active_config_dir(), "dsm_upgrade_error.json")


def get_update_cache_file():
    return os.path.join(get_active_config_dir(), "update_cache.json")


def read_valid_pkg_secret():
    real_pkg_var = resolve_trusted_pkg_var_dir()
    if not real_pkg_var:
        return ""
    pkg_sec = os.path.join(real_pkg_var, "secret")
    raw_old = read_regular_file_nofollow(pkg_sec, 256).strip()
    if re.match(r"^[A-Fa-f0-9]{32,128}$", raw_old):
        return raw_old
    return ""


def get_or_create_secret():
    sec_file = get_secret_file()
    cfg_dir = os.path.dirname(sec_file)
    dir_m = 0o711 if (is_root_user() and cfg_dir == ROOT_CONFIG_DIR) else 0o700
    ensure_dir(cfg_dir, dir_m)

    # Falls Root gerade frisch aktiviert wurde und im SPK-Ordner (@appdata/<pkg>) schon ein Secret liegt, dieses symlink-sicher uebernehmen!
    pkg_old_sec = read_valid_pkg_secret() if is_root_user() else ""
    if is_root_user() and not os.path.lexists(sec_file) and pkg_old_sec:
        write_bytes_atomic_nofollow(sec_file, to_bytes(pkg_old_sec + "\n"), mode=0o600, dir_mode=dir_m)
        return pkg_old_sec

    if os.path.lexists(sec_file):
        if os.path.islink(sec_file):
            raise RuntimeError("Sicherheitsabbruch: Secret darf kein Symlink sein: {0}".format(sec_file))
        sec = read_regular_file_nofollow(sec_file, 256).strip()
        if len(sec) >= 16:
            return sec
        raise RuntimeError("Bestehende Secret-Datei ist leer/ungueltig: {0}".format(sec_file))

    new_sec = hashlib.sha256(os.urandom(48)).hexdigest()
    write_bytes_atomic_nofollow(sec_file, to_bytes(new_sec + "\n"), mode=0o600, dir_mode=dir_m)
    return new_sec


def load_config():
    cfg_path = get_config_file()
    real_pkg_var = resolve_trusted_pkg_var_dir()
    if is_root_user() and not os.path.lexists(cfg_path) and real_pkg_var:
        pkg_cfg = os.path.join(real_pkg_var, "config.json")
        raw_pkg_cfg = read_regular_file_nofollow(pkg_cfg, 65536)
        if raw_pkg_cfg:
            try:
                loaded = json.loads(raw_pkg_cfg)
                if isinstance(loaded, dict) and loaded:
                    save_json_file_atomic(cfg_path, loaded)
                    return loaded
            except Exception:
                pass
    cfg = load_json_file(cfg_path, {})
    return cfg if isinstance(cfg, dict) else {}


def sanitize_rmm_host(val, max_len=63):
    raw = to_text(val or "").strip()
    if "." in raw:
        raw = raw.split(".")[0].strip()
    clean = re.sub(r"[^A-Za-z0-9\-_]", "-", raw)
    clean = re.sub(r"-{2,}", "-", clean).strip("-_").upper()
    return clean[:max_len].strip("-_")


def get_natural_hostname(cfg):
    base = sanitize_rmm_host(socket.gethostname()) or "SYNOLOGY-NAS"
    site_k = sanitize_rmm_host(cfg.get("siteKey") or "", max_len=20)
    # Schutz vor generischen Werkshostnamen ('DISKSTATION', 'SYNOLOGY', 'NAS')
    if base in ("DISKSTATION", "SYNOLOGY", "SYNOLOGYNAS", "RACKSTATION", "NAS") and site_k:
        combined = sanitize_rmm_host("{0}-{1}".format(site_k, base))
        if combined:
            return combined
    return base


def get_clean_hostname(cfg):
    override = sanitize_rmm_host(cfg.get("hostOverride") or "")
    if override and re.match(r"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$", override):
        return override
    auto_col = sanitize_rmm_host(cfg.get("autoCollisionHost") or "")
    if auto_col and re.match(r"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$", auto_col):
        return auto_col
    return get_natural_hostname(cfg)


def run_cmd(cmd, timeout=60, extra_env=None, input_text=None):
    """Python 2.7 & Python 3.x kompatibler Prozess-Runner mit hartem Timeout ohne Shell."""
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PATH"] = "/usr/syno/sbin:/usr/syno/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    if extra_env:
        for k, v in extra_env.items():
            env[str(k)] = str(v)

    cmd_list = [str(c) for c in cmd]
    try:
        proc = subprocess.Popen(
            cmd_list,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            stdin=subprocess.PIPE,
            env=env,
            close_fds=True
        )
        try:
            if input_text is not None:
                proc.stdin.write(to_bytes(input_text))
                proc.stdin.flush()
            proc.stdin.close()
        except Exception:
            pass

        out_box = [b""]

        def _reader():
            try:
                out_box[0] = proc.stdout.read()
            except Exception:
                pass

        t = threading.Thread(target=_reader)
        t.daemon = True
        t.start()
        t.join(float(timeout))
        if t.is_alive():
            try:
                proc.terminate()
                time.sleep(0.3)
                if proc.poll() is None:
                    proc.kill()
            except Exception:
                pass
            return 124, "Timeout nach {0}s".format(timeout)

        rc = proc.wait()
        return rc, to_text(out_box[0]).strip()
    except Exception as ex:
        return 1, to_text(ex)


# ==============================================================================
# Synology DSM Hardware, RAID (/proc/mdstat), Volume, SMART & DSM Telemetry
# ==============================================================================

def parse_kv_file(path):
    res = {}
    txt = read_text_file(path, 65536)
    if not txt:
        return res
    for ln in txt.splitlines():
        ln = ln.strip()
        if not ln or ln.startswith("#") or "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        res[k.strip()] = v.strip().strip('"').strip("'")
    return res


def detect_dsm_version_and_model():
    ver_map = parse_kv_file("/etc.defaults/VERSION")
    ver_ovr = parse_kv_file("/etc/VERSION")
    ver_map.update(ver_ovr)

    syno_info = parse_kv_file("/etc.defaults/synoinfo.conf")
    syno_info.update(parse_kv_file("/etc/synoinfo.conf"))

    prod_ver = ver_map.get("productversion") or "{0}.{1}".format(
        ver_map.get("majorversion", "7"), ver_map.get("minorversion", "0")
    )
    build_num = ver_map.get("buildnumber") or "0"
    smallfix = ver_map.get("smallfixnumber") or "0"
    build_date = ver_map.get("builddate") or ""
    major_int = 7
    try:
        major_int = int(ver_map.get("majorversion") or prod_ver.split(".")[0])
    except Exception:
        pass

    model = read_first_line("/proc/sys/kernel/syno_hw_version").strip()
    if not model:
        model = syno_info.get("upnpmodelname") or syno_info.get("unique") or "DiskStation"
    if model.startswith("synology_"):
        parts = model.split("_")
        if len(parts) >= 3:
            model = parts[-1].upper()

    serial = read_first_line("/proc/sys/kernel/syno_serial").strip()
    if not serial and is_root_user():
        # Manche DSM-Modelle halten die Seriennummer in /etc/synoinfo.conf oder mtd/vpd
        serial = syno_info.get("pushservice_dsserial") or ""

    if smallfix and smallfix != "0":
        badge_os = "DSM {0} U{1}".format(prod_ver, smallfix)
        full_os = "Synology DSM {0}-{1} Update {2} ({3})".format(prod_ver, build_num, smallfix, model)
    else:
        badge_os = "DSM {0}".format(prod_ver)
        full_os = "Synology DSM {0}-{1} ({2})".format(prod_ver, build_num, model)

    is_virtual = ("virtualdsm" in model.lower() or "vdsm" in model.lower())

    return {
        "major": major_int,
        "productVersion": prod_ver,
        "buildNumber": build_num,
        "smallfix": smallfix,
        "buildDate": build_date,
        "badgeOs": badge_os,
        "fullOs": full_os,
        "model": model,
        "serial": serial,
        "isVirtual": is_virtual,
    }


def detect_raid_and_mdstat():
    """Liest /proc/mdstat (ohne Root lesbar!) und erkennt Degraded- oder Resync-Zustaende zuverlaessig."""
    txt = read_text_file("/proc/mdstat", 65536)
    if not txt:
        return {"healthy": True, "degraded": False, "rebuilding": False, "summary": "Kein Software-RAID"}

    arrays = []
    degraded = []
    rebuilding = []
    lines = txt.splitlines()
    cur_md = ""
    for ln in lines:
        m_hdr = re.match(r"^(md\d+)\s*:\s*active\s+(\S+)\s+(.*)$", ln.strip())
        if m_hdr:
            cur_md = m_hdr.group(1)
            raid_lvl = m_hdr.group(2)
            # md0 = Systempartition, md1 = Swap, md2+ = Daten-Pools
            arrays.append((cur_md, raid_lvl))
            if "(F)" in m_hdr.group(3) and cur_md not in ("md0", "md1"):
                degraded.append("{0} (Faulty Disk)".format(cur_md))
            continue
        if cur_md:
            m_uu = re.search(r"\[([U_]{2,})\]", ln)
            if m_uu:
                states = m_uu.group(1)
                if "_" in states and cur_md not in ("md0", "md1"):
                    degraded.append("{0} [{1}]".format(cur_md, states))
            m_rec = re.search(r"(recovery|resync|reshape)\s*=\s*([0-9.]+%)", ln)
            if m_rec:
                rebuilding.append("{0} ({1} {2})".format(cur_md, m_rec.group(1), m_rec.group(2)))

    data_arrays = [a for a in arrays if a[0] not in ("md0", "md1")]
    pool_cnt = len(data_arrays) if data_arrays else len(arrays)

    if degraded:
        return {
            "healthy": False,
            "degraded": True,
            "rebuilding": bool(rebuilding),
            "summary": "DEGRADED ({0})".format(", ".join(degraded[:3])),
        }
    if rebuilding:
        return {
            "healthy": False,
            "degraded": False,
            "rebuilding": True,
            "summary": "Rebuild aktiv ({0})".format(", ".join(rebuilding[:2])),
        }
    return {
        "healthy": True,
        "degraded": False,
        "rebuilding": False,
        "summary": "Healthy ({0} Pool{1} OK)".format(pool_cnt, "" if pool_cnt == 1 else "s"),
    }


def detect_volumes_and_md0():
    """Prueft sowohl die 2.3-GB-Systempartition / (/dev/md0) als auch alle Daten-Volumes (/volume1..N)."""
    md0_pct = 0
    md0_free_mb = 9999
    md0_summary = "-"
    vol1_free_mb = 99999
    try:
        st_root = os.statvfs("/")
        tot_b = st_root.f_frsize * st_root.f_blocks
        # Als root stehen f_bfree Bloecke zur Verfuegung (f_bavail zieht auf der 2.3-GB-md0-Partition ~120 MB ext4-Reserve ab!)
        free_blocks = st_root.f_bfree if is_root_user() else st_root.f_bavail
        avail_b = st_root.f_frsize * free_blocks
        used_b = max(0, tot_b - (st_root.f_frsize * st_root.f_bfree))
        if tot_b > 0:
            md0_pct = int(round((float(used_b) / float(tot_b)) * 100.0))
            md0_free_mb = int(avail_b // (1024 * 1024))
            md0_summary = "{0}% ({1:.1f}/{2:.1f} GB, {3} MB frei)".format(
                md0_pct, used_b / 1073741824.0, tot_b / 1073741824.0, md0_free_mb
            )
    except Exception:
        pass

    vol_parts = []
    primary_pct_str = "{0}%".format(md0_pct) if md0_pct else "-"
    total_tb_parts = []
    try:
        candidates = sorted([
            os.path.join("/", d) for d in os.listdir("/")
            if re.match(r"^volume\d+$", d) and os.path.isdir(os.path.join("/", d))
        ])
        for idx, vp in enumerate(candidates):
            try:
                stv = os.statvfs(vp)
                tot = stv.f_frsize * stv.f_blocks
                if tot <= 0:
                    continue
                if idx == 0:
                    vol1_free_mb = int((stv.f_frsize * stv.f_bfree) // (1024 * 1024))
                used = max(0, tot - (stv.f_frsize * stv.f_bfree))
                pct = int(round((float(used) / float(tot)) * 100.0))
                short_n = os.path.basename(vp).replace("volume", "vol")
                if tot >= 1099511627776:
                    sz_lbl = "{0:.1f}/{1:.1f} TB".format(used / 1099511627776.0, tot / 1099511627776.0)
                    hw_lbl = "{0}: {1:.2f} TB".format(os.path.basename(vp), tot / 1099511627776.0)
                else:
                    sz_lbl = "{0:.0f}/{1:.0f} GB".format(used / 1073741824.0, tot / 1073741824.0)
                    hw_lbl = "{0}: {1:.0f} GB".format(os.path.basename(vp), tot / 1073741824.0)
                vol_parts.append("{0}: {1}% ({2})".format(short_n, pct, sz_lbl))
                total_tb_parts.append(hw_lbl)
                if idx == 0:
                    primary_pct_str = "{0}%".format(pct)
            except Exception:
                continue
    except Exception:
        pass

    return {
        "primaryDiskPct": primary_pct_str,
        "volumesSummary": " • ".join(vol_parts) if vol_parts else ("System (/): " + md0_summary),
        "hwDiskSummary": ", ".join(total_tb_parts) if total_tb_parts else md0_summary,
        "md0Pct": md0_pct,
        "md0FreeMb": md0_free_mb,
        "md0Summary": md0_summary,
        "vol1FreeMb": vol1_free_mb,
    }


def detect_physical_disks_and_smart():
    disks = []
    try:
        if os.path.isdir("/sys/block"):
            for b in sorted(os.listdir("/sys/block")):
                if not re.match(r"^(sd[a-z]+|sata\d+|nvme\d+n\d+)$", b):
                    continue
                # USB-Sticks / virtuelle Loop-Drives ueberspringen
                rem = read_first_line("/sys/block/{0}/removable".format(b))
                if rem == "1":
                    continue
                mdl = read_first_line("/sys/block/{0}/device/model".format(b)).strip()
                vnd = read_first_line("/sys/block/{0}/device/vendor".format(b)).strip()
                if vnd and vnd.lower() not in ("ata", "synology") and not mdl.lower().startswith(vnd.lower()):
                    lbl = "{0} {1}".format(vnd, mdl).strip()
                else:
                    lbl = mdl or b
                disks.append((b, lbl))
    except Exception:
        pass

    if not disks:
        return "Keine physischen Disks erkannt"

    smart_bin = which_bin("smartctl")
    bad_disks = []
    max_temp = None
    if is_root_user() and smart_bin:
        for dev_name, _lbl in disks[:12]:
            dev_path = "/dev/{0}".format(dev_name)
            rc, out = run_cmd([smart_bin, "-H", "-A", "-d", "sat", dev_path], timeout=6)
            if rc != 0 and ("Unknown USB bridge" in out or "specify device type" in out):
                rc, out = run_cmd([smart_bin, "-H", "-A", dev_path], timeout=6)
            if out:
                if re.search(r"FAILED|BAD_STATUS", out, re.IGNORECASE):
                    bad_disks.append(dev_name)
                for ln in out.splitlines():
                    if "Temperature_Celsius" in ln or "Airflow_Temperature" in ln or ln.strip().startswith("Temperature:"):
                        nums = re.findall(r"\b(\d{2})\b", ln)
                        for n_s in reversed(nums):
                            val_t = int(n_s)
                            if 15 <= val_t <= 85:
                                if max_temp is None or val_t > max_temp:
                                    max_temp = val_t
                                break

    temp_suffix = " (max. {0} C)".format(max_temp) if max_temp is not None else ""
    if bad_disks:
        return "WARNUNG SMART-Fehler auf {0}{1}".format(", ".join(bad_disks), temp_suffix)
    return "{0} Disk(s) erkannt{1}".format(len(disks), temp_suffix)


def sample_cpu_and_ram():
    cpu_model = ""
    cores = 0
    for ln in read_text_file("/proc/cpuinfo", 65536).splitlines():
        if ":" not in ln:
            continue
        k, v = [x.strip() for x in ln.split(":", 1)]
        kl = k.lower()
        if kl == "processor":
            cores += 1
        elif kl in ("model name", "Processor", "cpu model", "machine") and not cpu_model:
            cpu_model = v
    if not cpu_model:
        try:
            cpu_model = os.uname()[4]
        except Exception:
            cpu_model = "Synology SoC"
    hw_cpu = "{0} ({1} Kerne)".format(cpu_model, cores) if cores > 0 else cpu_model

    def _read_stat():
        first = read_first_line("/proc/stat")
        if not first.startswith("cpu "):
            return 0, 0
        nums = [int(x) for x in first.split()[1:] if x.isdigit()]
        if len(nums) < 4:
            return 0, 0
        idle = nums[3] + (nums[4] if len(nums) > 4 else 0)
        return idle, sum(nums)

    i1, t1 = _read_stat()
    time.sleep(0.25)
    i2, t2 = _read_stat()
    cpu_pct = "0%"
    if t2 > t1:
        busy = max(0.0, 1.0 - (float(i2 - i1) / float(t2 - t1)))
        cpu_pct = "{0}%".format(int(round(busy * 100.0)))

    mem = {}
    for ln in read_text_file("/proc/meminfo", 16384).splitlines():
        if ":" in ln:
            k, v = ln.split(":", 1)
            m_n = re.search(r"(\d+)", v)
            if m_n:
                mem[k.strip()] = int(m_n.group(1))
    tot_kb = mem.get("MemTotal", 0)
    avail_kb = mem.get("MemAvailable", mem.get("MemFree", 0) + mem.get("Buffers", 0) + mem.get("Cached", 0))
    ram_pct = "-"
    hw_ram = "-"
    if tot_kb > 0:
        used_kb = max(0, tot_kb - avail_kb)
        ram_pct = "{0}%".format(int(round((float(used_kb) / float(tot_kb)) * 100.0)))
        hw_ram = "{0:.1f} GB".format(tot_kb / 1048576.0)

    return cpu_pct, hw_cpu, ram_pct, hw_ram


def get_uptime_formatted():
    first = read_first_line("/proc/uptime")
    if first:
        try:
            sec = int(float(first.split()[0]))
            days = sec // 86400
            hrs = (sec % 86400) // 3600
            return "{0} Tg. {1} Std.".format(days, hrs)
        except Exception:
            pass
    return "-"


def detect_syno_firewall_and_ssh():
    fw_state = "DSM Standard"
    if os.path.isfile("/etc/firewall/profile.json") or os.path.isdir("/usr/syno/etc/firewall.d"):
        ipt = which_bin("iptables")
        if is_root_user() and ipt:
            rc, out = run_cmd([ipt, "-S"], timeout=5)
            if rc == 0 and ("DOS_PROTECT" in out or "FIREWALL" in out or "DROP" in out):
                fw_state = "An (DSM)"
        else:
            fw_state = "An (DSM)"

    ssh_state = "Deaktiviert"
    sshd_cfg = read_text_file("/etc/ssh/sshd_config", 32768)
    if sshd_cfg:
        # Pruefen ob sshd Prozess aktiv laeuft
        sshd_running = False
        try:
            for p in os.listdir("/proc"):
                if p.isdigit():
                    comm = read_first_line("/proc/{0}/comm".format(p))
                    if comm == "sshd":
                        sshd_running = True
                        break
        except Exception:
            pass
        ssh_state = "Aktiv" if sshd_running else "Aus (nur GUI/RMM)"
    return fw_state, ssh_state


# ==============================================================================
# Synology Package Center (.spk) & DSM OS Update Discovery / Installation
# ==============================================================================

def list_installed_syno_packages():
    """Liest alle installierten Synology-Pakete direkt aus /var/packages/*/INFO (funktioniert auf DSM 5.2, 6.2 & 7.x ohne Root!)."""
    pkgs = []
    pkg_root = "/var/packages"
    if not os.path.isdir(pkg_root):
        return pkgs
    for name in sorted(os.listdir(pkg_root)):
        info_path = os.path.join(pkg_root, name, "INFO")
        if not os.path.isfile(info_path):
            continue
        kv = parse_kv_file(info_path)
        pkg_id = kv.get("package") or name
        ver = kv.get("version") or "installiert"
        disp = kv.get("displayname_ger") or kv.get("displayname") or pkg_id
        enabled = os.path.exists(os.path.join(pkg_root, name, "enabled"))
        pkgs.append({
            "id": pkg_id,
            "version": ver,
            "displayName": disp,
            "enabled": enabled,
        })
    return pkgs


def check_syno_updates(installed_pkgs, dsm_info, force_remote=False):
    """
    Prueft ausstehende Synology-Paket-Updates (synopkg / synowebapi) SOWIE DSM-OS-Updates (synoupgrade --check).
    Cached Ergebnisse fuer 4 Stunden in update_cache.json, damit der 15-Minuten-Heartbeat Synology-Server nicht flutet.
    """
    cache_path = get_update_cache_file()
    now_ts = time.time()
    if not force_remote:
        cached = load_json_file(cache_path, None)
        if isinstance(cached, dict) and (now_ts - float(cached.get("ts") or 0)) < UPDATE_CHECK_INTERVAL_SEC:
            return cached.get("pendingObj") or {
                "osFamily": "linux",
                "rebootRequired": "Nein",
                "rebootReason": "",
                "securityCount": 0,
                "scannedAt": datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
                "pendingUpdates": [],
                "dsmUpdateSummary": cached.get("dsmUpdateSummary") or "Aktuell",
            }

    pending_items = []
    sec_count = 0
    dsm_upd_summary = "Aktuell"
    inst_map = dict((p["id"], p) for p in installed_pkgs)

    if not is_root_user():
        dsm_upd_summary = "Root-Freigabe ausstehend (enable-root.sh im DSM-Aufgabenplaner ausfuehren)"
    else:
        # 1. Paket-Updates via synowebapi (bevorzugt, liefert exakte Zielversionen) oder synopkg checkupdateall
        synowebapi = which_bin("synowebapi")
        synopkg = which_bin("synopkg")
        found_via_webapi = False

        if synowebapi:
            rc_w, out_w = run_cmd(
                [synowebapi, "--exec", "api=SYNO.Core.Package.Server", "method=list", "version=2", "blforcereload=true"],
                timeout=60
            )
            if rc_w != 0 or '"success"' not in out_w:
                rc_w, out_w = run_cmd(
                    [synowebapi, "--exec", "api=SYNO.Core.Package.Server", "method=list", "version=1"],
                    timeout=60
                )
            idx_json = out_w.find("{")
            if idx_json >= 0:
                try:
                    w_obj = json.loads(out_w[idx_json:])
                    server_pkgs = ((w_obj.get("data") or {}).get("packages")) or []
                    if isinstance(server_pkgs, list) and server_pkgs:
                        found_via_webapi = True
                        for sp in server_pkgs:
                            pid = to_text(sp.get("id") or sp.get("package") or "").strip()
                            sver = to_text(sp.get("version") or "").strip()
                            if not pid or pid not in inst_map or not sver:
                                continue
                            cur_ver = inst_map[pid]["version"]
                            if sver != cur_ver and _is_syno_ver_newer(sver, cur_ver):
                                pending_items.append({
                                    "id": pid,
                                    "version": "{0} -> {1}".format(cur_ver, sver)[:90],
                                    "title": "Synology Paket ({0})".format(inst_map[pid]["displayName"])[:110],
                                })
                except Exception:
                    pass

        if not found_via_webapi and synopkg:
            # Fallback fuer DSM 5.2 / 6.2 / 7.x CLI: synopkg checkupdate <pkg>
            run_cmd([synopkg, "checkupdateall"], timeout=60)
            for p in installed_pkgs:
                pid = p["id"]
                if pid == PKG_NAME:
                    continue
                rc_cu, out_cu = run_cmd([synopkg, "checkupdate", pid], timeout=15)
                # Auf Synology DSM gibt 'synopkg checkupdate <pkg>' rc == 0 zurueck, WENN ein Update verfuegbar ist (oder JSON/Version im Output)!
                if rc_cu == 0 and ("available" in out_cu.lower() or re.search(r"\d+\.\d+", out_cu)):
                    pending_items.append({
                        "id": pid,
                        "version": "{0} -> Update verfuegbar".format(p["version"])[:90],
                        "title": "Synology Paket ({0})".format(p["displayName"])[:110],
                    })

        # 2. DSM-Betriebssystem-Update pruefen via synoupgrade --check / SYNO.Core.Upgrade.Server
        synoupgrade = which_bin("synoupgrade")
        dsm_new_ver = ""
        if synowebapi:
            rc_u, out_u = run_cmd(
                [synowebapi, "--exec", "api=SYNO.Core.Upgrade.Server", "method=check", "version=2"],
                timeout=45
            )
            idx_uj = out_u.find("{")
            if idx_uj >= 0:
                try:
                    u_obj = json.loads(out_u[idx_uj:])
                    u_data = u_obj.get("data") or {}
                    upd_info = u_data.get("update") or u_data
                    if isinstance(upd_info, dict) and upd_info.get("available"):
                        v_str = to_text(upd_info.get("version_details", {}).get("version") or upd_info.get("version") or "").strip()
                        b_str = to_text(upd_info.get("build") or "").strip()
                        dsm_new_ver = ("{0}-{1}".format(v_str, b_str)).strip("-") or "Neues DSM-Update"
                except Exception:
                    pass

        if not dsm_new_ver and synoupgrade:
            rc_su, out_su = run_cmd([synoupgrade, "--check"], timeout=60)
            if out_su:
                low_su = out_su.lower()
                if ("available" in low_su or "new version" in low_su) and "up-to-date" not in low_su and "latest" not in low_su:
                    m_v = re.search(r"(\d+\.\d+(?:\.\d+)?[- ]\d+(?:\s*Update\s*\d+)?)", out_su, re.IGNORECASE)
                    dsm_new_ver = m_v.group(1).strip() if m_v else "Neues DSM-Release"

        if dsm_new_ver:
            sec_count += 1
            dsm_upd_summary = "DSM {0} verfuegbar".format(dsm_new_ver)
            pending_items.insert(0, {
                "id": "DSM-OS-Update",
                "version": "{0} -> {1} [SECURITY]".format(dsm_info["badgeOs"], dsm_new_ver)[:90],
                "title": "Synology DSM Betriebssystem-Update (synoupgrade)",
            })
        else:
            # Kein DSM-Update mehr offen -> evtl. alten Staging-Marker nach erfolgreichem Upgrade bereinigen
            try:
                st_f = get_staged_upgrade_file()
                if os.path.isfile(st_f):
                    os.remove(st_f)
            except Exception:
                pass
            if dsm_info["major"] <= 6:
                dsm_upd_summary = "Aktuell ({0} / Max-Zweig geprueft)".format(dsm_info["badgeOs"])
            else:
                dsm_upd_summary = "Aktuell ({0})".format(dsm_info["badgeOs"])

    staged_info = load_json_file(get_staged_upgrade_file(), None) if is_root_user() else None
    has_staged_dsm = isinstance(staged_info, dict) and bool(staged_info.get("targetVersion"))
    reboot_req = has_staged_dsm or os.path.isfile("/var/run/reboot-required")
    if has_staged_dsm:
        reb_reason = "DSM-Update ({0}) heruntergeladen – 'Neustart' oder 'DSM OS-Upgrade' installiert & startet neu".format(
            to_text(staged_info.get("targetVersion"))
        )
        dsm_upd_summary = "DSM {0} bereit (Neustart installiert Update)".format(to_text(staged_info.get("targetVersion")))
    elif reboot_req:
        reb_reason = "DSM-Systemupdate wartet auf Neustart"
    else:
        reb_reason = ""
    pend_obj = {
        "osFamily": "linux",
        "rebootRequired": "Ja" if reboot_req else "Nein",
        "rebootReason": reb_reason,
        "securityCount": sec_count,
        "scannedAt": datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
        "pendingUpdates": pending_items[:200],
        "dsmUpdateSummary": dsm_upd_summary,
    }
    try:
        save_json_file_atomic(cache_path, {
            "ts": now_ts,
            "dsmUpdateSummary": dsm_upd_summary,
            "pendingObj": pend_obj,
        })
    except Exception:
        pass
    return pend_obj


def _split_ver_tokens(v):
    parts = re.findall(r"\d+|[A-Za-z]+", to_text(v))
    out = []
    for p in parts:
        if p.isdigit():
            out.append((1, int(p)))
        else:
            out.append((0, p.lower()))
    return out


def _is_syno_ver_newer(candidate_ver, current_ver):
    if candidate_ver == current_ver:
        return False
    return _split_ver_tokens(candidate_ver) > _split_ver_tokens(current_ver)


def verify_dsm_upgrade_preflight():
    """Harte Sicherheitspruefungen vor jedem DSM-OS-Upgrade (RAID-Gesundheit & /dev/md0 freier Speicher)."""
    if not is_root_user():
        return False, (
            "FEHLER: Agent laeuft noch im unprivilegierten DSM-7-Paketmodus.\n"
            "Bitte einmalig im DSM unter 'Systemsteuerung -> Aufgabenplaner -> Erstellen -> Ausgeloeste Aufgabe (Benutzer: root)' ausfuehren:\n"
            "  {0}"
        ).format(ENABLE_ROOT_SCRIPT)

    raid = detect_raid_and_mdstat()
    if raid["degraded"] or raid["rebuilding"]:
        return False, (
            "SICHERHEITS-ABBRUCH: RAID/Storage-Pool ist NICHT im Zustand Healthy ({0})!\n"
            "Zum Schutz vor Datenverlust wird kein DSM-OS-Upgrade/Reboot ausgefuehrt, solange ein RAID degraded ist oder synchronisiert."
        ).format(raid["summary"])

    vols = detect_volumes_and_md0()
    # Auf DSM 7 belegt das Basissystem auf der 2.3-GB-Systempartition (/dev/md0) regulär ~78-89%,
    # waehrend synoupgrade die .pat-Archive unter /volume1/@autoupdate ablegt.
    if vols["md0Pct"] >= 95 or vols["md0FreeMb"] < 140:
        return False, (
            "SICHERHEITS-ABBRUCH: Systempartition / (/dev/md0) ist kritisch voll ({0})!\n"
            "Mindestens 140 MB frei (< 95% Belegung) erforderlich, damit das DSM-Upgrade nicht fehlschlaegt."
        ).format(vols["md0Summary"])

    if vols.get("vol1FreeMb", 99999) < 800:
        return False, (
            "SICHERHEITS-ABBRUCH: Primäres Daten-Volume (/volume1) hat weniger als 800 MB freien Speicher ({0} MB frei) fuer @autoupdate!"
        ).format(vols.get("vol1FreeMb"))

    return True, "Pre-Flight OK (RAID: {0} | Systempartition /: {1})".format(raid["summary"], vols["md0Summary"])


def upgrade_all_syno_packages(installed_pkgs):
    if not is_root_user():
        return False, (
            "Root-Berechtigung fuer synopkg erforderlich. Bitte einmalig im DSM-Aufgabenplaner als 'root' starten:\n  {0}"
        ).format(ENABLE_ROOT_SCRIPT)

    synopkg = which_bin("synopkg")
    if not synopkg:
        return False, "/usr/syno/bin/synopkg wurde auf diesem System nicht gefunden."

    logs = []
    # Vorab pruefen, welche Pakete ueberhaupt ein Update haben (verhindert Fehlstatus auf DSM 7.x, wenn 0 SPKs offen sind!)
    dsm_cur = detect_dsm_version_and_model()
    pend_before = check_syno_updates(installed_pkgs, dsm_cur, force_remote=True)
    spks_due = [
        to_text(it.get("id")).strip()
        for it in (pend_before.get("pendingUpdates") or [])
        if to_text(it.get("id")).strip() and to_text(it.get("id")).strip().lower() != "dsm-os-update"
    ]
    if not spks_due:
        logs.append("[synopkg] Alle {0} installierten Synology-Pakete sind bereits auf dem aktuellsten Stand.".format(len(installed_pkgs)))
        return True, "\n".join(logs)

    logs.append("[synopkg] Aktualisiere {0} Paket(e): {1}".format(len(spks_due), ", ".join(spks_due)))
    rc_all, out_all = run_cmd([synopkg, "upgradeall"], timeout=2400)
    logs.append("[synopkg upgradeall] (rc={0})\n{1}".format(rc_all, out_all or "(keine Ausgabe)"))
    if rc_all == 0 and '"success":false' not in (out_all or "").replace(" ", "").lower():
        return True, "\n".join(logs)

    # Gezielter Einzel-Fallback fuer alle faelligen Pakete (kompatibel mit DSM 5.2, 6.2 & 7.0-7.4+)
    logs.append("[Fallback: Gezielte Einzel-Aktualisierung via synopkg install_from_server]")
    ok_any = True
    for pid in spks_due:
        if pid == PKG_NAME:
            continue
        rc_i, out_i = run_cmd([synopkg, "install_from_server", pid], timeout=1200)
        logs.append("  -> {0}: rc={1} {2}".format(pid, rc_i, out_i or ""))
        if rc_i == 0:
            run_cmd([synopkg, "start", pid], timeout=120)
        else:
            ok_any = False
    return ok_any, "\n".join(logs)


# ==============================================================================
# HTTPS Transport (urllib + curl Fallback fuer Legacy-DSM 2013–2016)
# ==============================================================================

def http_request(path_and_query, method="GET", form_data=None, secret="", timeout=40, extra_headers=None):
    url = SERVER_BASE_URL.rstrip("/") + path_and_query
    headers = {
        "User-Agent": "CRMM-SynoAgent/{0}".format(AGENT_VERSION),
    }
    if secret:
        headers["X-Host-Secret"] = secret
    if extra_headers:
        headers.update(extra_headers)

    body_bytes = None
    if form_data is not None:
        clean_pairs = {}
        for k, v in form_data.items():
            clean_pairs[to_bytes(k)] = to_bytes(v)
        encoded = _urllib_parse.urlencode(clean_pairs)
        body_bytes = to_bytes(encoded)
        headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"

    try:
        if not hasattr(ssl, "create_default_context"):
            # Python < 2.7.9 (alte DSM 5.2 Builds) prueft in urllib2 keine TLS-Zertifikate -> sofort zertifikatspruefenden curl-Pfad nutzen!
            raise RuntimeError("LEGACY_PY2_NO_TLS_CONTEXT")
        req = _urllib_req.Request(url, data=body_bytes, headers=headers)
        if not PY2:
            req.method = method
        ctx = ssl.create_default_context()
        resp = _urllib_req.urlopen(req, timeout=timeout, context=ctx)
        try:
            raw = resp.read().decode("utf-8", errors="replace")
            code = resp.getcode()
            resp_hdrs = {}
            for hk in resp.headers.keys():
                resp_hdrs[hk.lower()] = resp.headers.get(hk)
            return code, raw, resp_hdrs
        finally:
            resp.close()
    except _HTTPError as he:
        err_body = ""
        try:
            err_body = he.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        raise RuntimeError("HTTP_{0}:{1}".format(he.code, err_body[:240]))
    except Exception as urllib_ex:
        # TLS/SNI Fallback via /usr/syno/bin/curl oder /bin/curl fuer alte DSM 5.2 / 6.x Python-2.7 Builds
        # Uebergibt Header (inkl. X-Host-Secret) ueber eine 0600-Konfigurationsdatei (-K), niemals sichtbar in ps / /proc/*/cmdline!
        curl_bin = which_bin("curl")
        if not curl_bin:
            raise urllib_ex
        safe_tmp_dir = get_safe_temp_dir()
        hdr_fd, hdr_name = tempfile.mkstemp(prefix="rmm_hdr_", dir=safe_tmp_dir)
        os.close(hdr_fd)
        cfg_fd, cfg_name = tempfile.mkstemp(prefix="rmm_cfg_", dir=safe_tmp_dir)
        body_name = None
        try:
            os.chmod(cfg_name, 0o600)
            cfg_lines = []
            for hk, hv in headers.items():
                safe_hv = text_type(hv).replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")
                cfg_lines.append('header = "{0}: {1}"'.format(hk, safe_hv))
            cfg_bytes = to_bytes("\n".join(cfg_lines) + "\n")
            os.write(cfg_fd, cfg_bytes)
            os.close(cfg_fd)
            cfg_fd = -1

            cmd = [curl_bin, "-sS", "-X", method, "--max-time", str(int(timeout)), "-K", cfg_name, "-D", hdr_name, "-w", "\n__HTTP_CODE__:%{http_code}"]
            if body_bytes is not None:
                body_fd, body_name = tempfile.mkstemp(prefix="rmm_bdy_", dir=safe_tmp_dir)
                os.chmod(body_name, 0o600)
                os.write(body_fd, body_bytes)
                os.close(body_fd)
                cmd.extend(["--data-binary", "@" + body_name])
            cmd.append(url)
            rc_c, out_c = run_cmd(cmd, timeout=timeout + 10)
            if rc_c != 0 or "__HTTP_CODE__:" not in out_c:
                raise urllib_ex
            raw_body, code_part = out_c.rsplit("__HTTP_CODE__:", 1)
            http_code = int(code_part.strip() or "0")
            raw_body = raw_body.rstrip("\n")
            resp_hdrs = {}
            for hln in read_text_file(hdr_name, 16384).splitlines():
                if ":" in hln:
                    k, v = hln.split(":", 1)
                    resp_hdrs[k.strip().lower()] = v.strip()
            if http_code >= 400:
                raise RuntimeError("HTTP_{0}:{1}".format(http_code, raw_body[:240]))
            return http_code, raw_body, resp_hdrs
        finally:
            if cfg_fd >= 0:
                try:
                    os.close(cfg_fd)
                except Exception:
                    pass
            for tmp_p in (cfg_name, hdr_name, body_name):
                if tmp_p:
                    try:
                        os.remove(tmp_p)
                    except Exception:
                        pass


# ==============================================================================
# Interactive Web-Terminal Session (POSIX PTY -> jobs.aspx?term_agent=1)
# ==============================================================================

def apply_pty_winsize(fd, rows, cols):
    if not HAS_POSIX_PTY:
        return
    try:
        r = max(10, min(200, int(rows or 30)))
        c = max(30, min(400, int(cols or 110)))
        winsize = struct.pack(str("HHHH"), r, c, 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except Exception:
        pass


def run_console_session_worker(host_name, secret, session_info):
    session_id = to_text(session_info.get("sessionId") or "").strip()
    if not session_id or not HAS_POSIX_PTY:
        return

    init_cols = int(session_info.get("cols") or 110)
    init_rows = int(session_info.get("rows") or 30)
    master_fd = None
    slave_fd = None
    proc = None
    agent_token = ""

    try:
        code, raw_att, _ = http_request(
            "/jobs.aspx?term_agent=1",
            method="POST",
            form_data={"op": "attach", "host": host_name, "sessionId": session_id},
            secret=secret,
            timeout=15
        )
        if code != 200 or not raw_att:
            return
        att = json.loads(raw_att)
        if att.get("status") != "ok" or not att.get("agentToken"):
            return
        agent_token = to_text(att["agentToken"])
        if att.get("cols"):
            init_cols = int(att["cols"])
        if att.get("rows"):
            init_rows = int(att["rows"])

        master_fd, slave_fd = pty.openpty()
        apply_pty_winsize(slave_fd, init_rows, init_cols)

        shell_bin = "/bin/bash" if os.path.isfile("/bin/bash") else ("/bin/ash" if os.path.isfile("/bin/ash") else "/bin/sh")
        shell_args = [shell_bin, "-l"] if shell_bin.endswith("bash") else [shell_bin]

        home_dir = "/root" if (is_root_user() and os.path.isdir("/root")) else "/"
        term_env = {
            str("TERM"): str("xterm-256color"),
            str("HOME"): str(home_dir),
            str("USER"): str("root" if is_root_user() else os.environ.get("USER", "synopkg")),
            str("PATH"): str("/usr/syno/sbin:/usr/syno/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
            str("LANG"): str("en_US.UTF-8"),
        }

        def child_preexec():
            os.setsid()
            try:
                fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
            except Exception:
                pass

        proc = subprocess.Popen(
            [str(a) for a in shell_args],
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd=str(home_dir),
            env=term_env,
            preexec_fn=child_preexec,
            close_fds=True
        )
        os.close(slave_fd)
        slave_fd = None

        fl = fcntl.fcntl(master_fd, fcntl.F_GETFL)
        fcntl.fcntl(master_fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)

        cur_cols = init_cols
        cur_rows = init_rows
        consecutive_errors = 0
        last_net_sync = 0.0
        log_msg("Synology Web-Terminal verbunden ({0})".format(session_id))

        while True:
            out_chunks = []
            out_len = 0
            try:
                rlist, _, _ = select.select([master_fd], [], [], 0.14)
                if rlist:
                    while out_len < 49152:
                        try:
                            chunk = os.read(master_fd, 16384)
                            if not chunk:
                                break
                            out_chunks.append(chunk)
                            out_len += len(chunk)
                        except OSError as ose:
                            if ose.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                                break
                            raise
            except OSError:
                break

            proc_exited = (proc.poll() is not None)
            now_m = time.time()
            if not out_chunks and not proc_exited and (now_m - last_net_sync) < 0.16:
                continue

            out_b64 = base64.b64encode(b"".join(out_chunks)).decode("ascii") if out_chunks else ""
            op_mode = "closed" if proc_exited else "io"

            try:
                c_io, r_io, _ = http_request(
                    "/jobs.aspx?term_agent=1",
                    method="POST",
                    form_data={"op": op_mode, "sessionId": session_id, "outB64": out_b64},
                    timeout=12,
                    extra_headers={"X-Term-Agent-Token": agent_token}
                )
                last_net_sync = time.time()
                consecutive_errors = 0
                if proc_exited or c_io != 200 or not r_io:
                    break
                io_resp = json.loads(r_io)
                if io_resp.get("status") != "ok":
                    break

                new_cols = int(io_resp.get("cols") or cur_cols)
                new_rows = int(io_resp.get("rows") or cur_rows)
                if (new_cols != cur_cols or new_rows != cur_rows) and new_cols > 15 and new_rows > 4:
                    cur_cols = new_cols
                    cur_rows = new_rows
                    apply_pty_winsize(master_fd, cur_rows, cur_cols)
                    try:
                        os.killpg(os.getpgid(proc.pid), signal.SIGWINCH)
                    except Exception:
                        pass

                in_b64 = to_text(io_resp.get("inB64") or "")
                if in_b64:
                    in_bytes = base64.b64decode(in_b64.encode("ascii"))
                    written = 0
                    while written < len(in_bytes):
                        try:
                            n_w = os.write(master_fd, in_bytes[written:])
                            written += n_w
                        except OSError as w_err:
                            if w_err.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                                time.sleep(0.01)
                                continue
                            break
            except Exception:
                consecutive_errors += 1
                if proc_exited or consecutive_errors >= 12:
                    break
                time.sleep(0.4)
    except Exception as ex:
        log_msg("Web-Terminal Hinweis ({0}): {1}".format(session_id, ex))
    finally:
        if agent_token:
            try:
                http_request(
                    "/jobs.aspx?term_agent=1",
                    method="POST",
                    form_data={"op": "closed", "sessionId": session_id, "outB64": ""},
                    timeout=6,
                    extra_headers={"X-Term-Agent-Token": agent_token}
                )
            except Exception:
                pass
        for fd_c in (slave_fd, master_fd):
            if fd_c is not None:
                try:
                    os.close(fd_c)
                except Exception:
                    pass
        if proc is not None:
            try:
                if proc.poll() is None:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                    time.sleep(0.2)
                    if proc.poll() is None:
                        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                pass
        with _console_lock:
            _active_consoles.pop(session_id, None)


def start_console_worker_if_needed(host_name, secret, term_obj):
    if not isinstance(term_obj, dict) or not HAS_POSIX_PTY:
        return
    session_id = to_text(term_obj.get("sessionId") or "").strip()
    if not session_id:
        return
    with _console_lock:
        if session_id in _active_consoles or len(_active_consoles) >= 3:
            return
        t = threading.Thread(target=run_console_session_worker, args=(host_name, secret, term_obj))
        t.daemon = True
        _active_consoles[session_id] = t
        t.start()


# ==============================================================================
# Full Telemetry, Heartbeat & Remote Job Execution
# ==============================================================================

def collect_full_telemetry(force_update_check=False):
    dsm = detect_dsm_version_and_model()
    raid = detect_raid_and_mdstat()
    vols = detect_volumes_and_md0()
    smart_str = detect_physical_disks_and_smart()
    cpu_pct, hw_cpu, ram_pct, hw_ram = sample_cpu_and_ram()
    uptime_str = get_uptime_formatted()
    fw_str, ssh_str = detect_syno_firewall_and_ssh()
    inst_pkgs = list_installed_syno_packages()
    pending_obj = check_syno_updates(inst_pkgs, dsm, force_remote=force_update_check)

    kernel_ver = ""
    try:
        kernel_ver = to_text(os.uname()[2])
    except Exception:
        pass

    priv_mode = "root" if is_root_user() else "package"
    dsm_upd_lbl = pending_obj.get("dsmUpdateSummary") or "Aktuell"
    pend_cnt = len(pending_obj.get("pendingUpdates") or [])

    if dsm["buildDate"]:
        last_upd_summary = "{0} (Build {1} • {2})".format(dsm["badgeOs"], dsm["buildNumber"], dsm["buildDate"])
    else:
        last_upd_summary = "{0} (Build {1})".format(dsm["badgeOs"], dsm["buildNumber"])
    if not raid["healthy"]:
        last_upd_summary = "RAID: {0} | {1}".format(raid["summary"], last_upd_summary)

    sysinfo = {
        "os": dsm["badgeOs"],
        "osFull": dsm["fullOs"],
        "osFamily": "linux",
        "distro": "synology",
        "linuxKind": "synology",
        "virtType": "kvm" if dsm["isVirtual"] else "none",
        "guiEnv": "Synology DSM Web-UI",
        "hasGui": True,
        "agentVersion": AGENT_VERSION,
        "kernel": kernel_ver,
        "cpu": cpu_pct,
        "ram": ram_pct,
        "disk": vols["primaryDiskPct"],
        "uptime": uptime_str,
        "firewall": fw_str,
        "user": "",
        "lastUpdate": last_upd_summary,
        "sshRootLogin": ssh_str,
        "unattendedUpgrades": "{0} Paket(e) installiert".format(len(inst_pkgs)),
        "fail2ban": "DSM Auto-Block",
        "staleServices": "Keine",
        "rebootReason": pending_obj.get("rebootReason", ""),
        "synoModel": dsm["model"],
        "synoSerial": dsm["serial"],
        "synoDsmVersion": dsm["productVersion"],
        "synoDsmBuild": dsm["buildNumber"],
        "synoDsmSmallfix": dsm["smallfix"],
        "synoDsmMajor": dsm["major"],
        "synoRaidStatus": raid["summary"],
        "synoRaidHealthy": raid["healthy"],
        "synoVolumes": vols["volumesSummary"],
        "synoMd0Summary": vols["md0Summary"],
        "synoSmartSummary": smart_str,
        "synoPrivMode": priv_mode,
        "synoEnableRootCmd": ENABLE_ROOT_SCRIPT,
        "synoDsmUpdate": dsm_upd_lbl,
        "synoPendingCount": pend_cnt,
        "synoPackagesCount": len(inst_pkgs),
        "hwVendor": "Synology Inc.",
        "hwModel": "Synology {0}".format(dsm["model"]),
        "hwSerial": dsm["serial"],
        "hwSku": dsm["model"],
        "hwBiosDate": "",
        "hwFormFactor": "VirtualDSM" if dsm["isVirtual"] else "Synology NAS Appliance",
        "hwVirtual": bool(dsm["isVirtual"]),
        "hwCpu": hw_cpu,
        "hwRamGb": hw_ram,
        "hwDisk": "{0} | RAID: {1}".format(vols["hwDiskSummary"], raid["summary"]),
        "localHostname": to_text(socket.gethostname()).strip(),
    }

    # Synology-Pakete als uebersichtliche Historie/Update-Eintraege fuer das Host-Modal mitgeben
    pkg_updates_view = []
    for p in inst_pkgs[:80]:
        st_lbl = "Aktiv" if p["enabled"] else "Gestoppt"
        pkg_updates_view.append({
            "id": p["id"],
            "version": "{0} ({1} • {2})".format(p["version"], p["displayName"], st_lbl)[:110],
        })

    return sysinfo, pending_obj, pkg_updates_view, inst_pkgs


def build_collision_candidates(current_host, cfg):
    raw_local = sanitize_rmm_host(socket.gethostname()) or "SYNOLOGY"
    site_key = sanitize_rmm_host(cfg.get("siteKey") or "", max_len=24)
    dsm = detect_dsm_version_and_model()
    model_tag = sanitize_rmm_host(dsm.get("model") or "NAS", max_len=16)
    # Niemals Zeichen aus dem Host-Secret im Hostnamen ableiten (verhindert Secret-Prefix-Leak im Dashboard)!
    hw_seed = "syno-host-tag:{0}:{1}".format(dsm.get("serial") or "noserial", raw_local)
    hw4 = hashlib.sha256(to_bytes(hw_seed)).hexdigest()[:4].upper()
    hw6 = hashlib.sha256(to_bytes(hw_seed)).hexdigest()[:6].upper()

    candidates = []
    if site_key:
        candidates.append(sanitize_rmm_host("{0}-{1}".format(site_key, model_tag)))
        candidates.append(sanitize_rmm_host("{0}-{1}".format(site_key, current_host)))
        candidates.append(sanitize_rmm_host("{0}-{1}-{2}".format(site_key, model_tag, hw4)))
    candidates.append(sanitize_rmm_host("{0}-{1}".format(model_tag, hw4)))
    candidates.append(sanitize_rmm_host("{0}-{1}".format(raw_local[:55], hw6)))

    uniq = []
    for c in candidates:
        if c and c != current_host and c not in uniq and re.match(r"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$", c):
            uniq.append(c)
    return uniq


def send_heartbeat(host_name, secret, cfg, action_text="Quellverwaltung aktiv / Heartbeat", force_update_check=False):
    touch_root_heartbeat_marker()
    sysinfo, pending_obj, pkg_view, _inst = collect_full_telemetry(force_update_check=force_update_check)
    form = {
        "host": host_name,
        "action": action_text,
        "sysinfo": json.dumps(sysinfo, ensure_ascii=False),
        "pendingUpdates": json.dumps(pending_obj, ensure_ascii=False),
        "updates": json.dumps(pkg_view, ensure_ascii=False),
        "packages": "[]",
    }
    site_key = to_text(cfg.get("siteKey") or "").strip()
    if site_key:
        form["siteKey"] = site_key

    # Selbstheilung fuer DSM-7-SPK -> Root-Uebergabe: Falls Root versehentlich ein zweites Secret + Kollisionsnamen
    # erzeugt hatte (weil /var/packages/<pkg>/var unter DSM 7 dem Paket-User gehoert), pruefen wir das SPK-Secret gegen
    # den echten NAS-Hostnamen und uebernehmen den bereits freigegebenen Host nahtlos!
    if is_root_user():
        pkg_sec = read_valid_pkg_secret()
        nat_host = get_natural_hostname(cfg)
        if pkg_sec and pkg_sec != secret:
            real_pv = resolve_trusted_pkg_var_dir()
            pkg_cfg = {}
            if real_pv:
                raw_pc = read_regular_file_nofollow(os.path.join(real_pv, "config.json"), 65536)
                if raw_pc:
                    try:
                        pkg_cfg = json.loads(raw_pc) or {}
                    except Exception:
                        pkg_cfg = {}
            pkg_ovr = sanitize_rmm_host(pkg_cfg.get("hostOverride") or "")
            target_pkg_host = pkg_ovr if pkg_ovr else nat_host
            if host_name != target_pkg_host:
                test_form = dict(form)
                test_form["host"] = target_pkg_host
                try:
                    code_p, raw_p, _ = http_request("/register.aspx", method="POST", form_data=test_form, secret=pkg_sec, timeout=45)
                    write_bytes_atomic_nofollow(get_secret_file(), to_bytes(pkg_sec + "\n"), mode=0o600, dir_mode=0o711)
                    if pkg_ovr:
                        cfg["hostOverride"] = pkg_ovr
                    else:
                        cfg.pop("hostOverride", None)
                    cfg.pop("autoCollisionHost", None)
                    cfg["registeredOk"] = True
                    save_json_file_atomic(get_config_file(), cfg)
                    log_msg("[AUTO-HEAL] Bestehendes SPK-Secret fuer '{0}' uebernommen (Root-Modus aktiv).".format(target_pkg_host))
                    return code_p, raw_p, pending_obj
                except Exception:
                    pass

    try:
        code, raw, _ = http_request("/register.aspx", method="POST", form_data=form, secret=secret, timeout=45)
        if not cfg.get("registeredOk"):
            cfg["registeredOk"] = True
            save_json_file_atomic(get_config_file(), cfg)
        return code, raw, pending_obj
    except Exception as ex:
        err_s = to_text(ex)
        if err_s.startswith("HTTP_401:"):
            if is_root_user():
                pkg_sec = read_valid_pkg_secret()
                if pkg_sec and pkg_sec != secret:
                    try:
                        code_p, raw_p, _ = http_request("/register.aspx", method="POST", form_data=form, secret=pkg_sec, timeout=45)
                        write_bytes_atomic_nofollow(get_secret_file(), to_bytes(pkg_sec + "\n"), mode=0o600, dir_mode=0o711)
                        cfg.pop("autoCollisionHost", None)
                        cfg["registeredOk"] = True
                        save_json_file_atomic(get_config_file(), cfg)
                        log_msg("[AUTO-HEAL] HTTP 401 auf '{0}' durch Uebernahme des SPK-Secrets aufgeloest.".format(host_name))
                        return code_p, raw_p, pending_obj
                    except Exception:
                        pass
            for cand in build_collision_candidates(host_name, cfg):
                form["host"] = cand
                try:
                    code2, raw2, _ = http_request("/register.aspx", method="POST", form_data=form, secret=secret, timeout=45)
                    cfg["autoCollisionHost"] = cand
                    cfg["registeredOk"] = True
                    save_json_file_atomic(get_config_file(), cfg)
                    log_msg("[HINWEIS] Hostname '{0}' bereits belegt (HTTP 401) -> automatisch auf '{1}' umgestellt.".format(host_name, cand))
                    return code2, raw2, pending_obj
                except Exception as retry_ex:
                    if to_text(retry_ex).startswith("HTTP_401:"):
                        continue
                    raise
        raise


def report_job_complete(host_name, secret, job, ok, output_log, reboot_req_str=None):
    form = {
        "host": host_name,
        "jobId": to_text(job.get("id") or ""),
        "packageId": to_text(job.get("packageId") or ""),
        "action": to_text(job.get("action") or "install"),
        "version": to_text(job.get("version") or ""),
        "status": "completed" if ok else "failed",
        "log": to_text(output_log or "")[-16000:],
    }
    if reboot_req_str in ("Ja", "Nein"):
        form["rebootRequired"] = reboot_req_str
    for attempt in range(3):
        try:
            http_request("/jobs.aspx?complete=1", method="POST", form_data=form, secret=secret, timeout=35)
            return
        except Exception as ex:
            if attempt < 2:
                time.sleep(2 * (attempt + 1))
            else:
                log_msg("Warnung: Konnte Job-Abschluss nicht melden: {0}".format(ex))


def perform_self_update(host_name, secret):
    log_msg("Pruefe auf neue Synology-Agent-Version vom RMM-Server...")
    try:
        q_upd = "/register.aspx?syno_agent=1&host=" + _urllib_parse.quote(to_bytes(host_name))
        code, raw_script, hdrs = http_request(q_upd, method="GET", secret=secret, timeout=30)
    except Exception as ex:
        return False, "Download fehlgeschlagen: {0}".format(ex), False
    if code != 200 or not raw_script or "AGENT_VERSION" not in raw_script:
        return False, "Download fehlgeschlagen (HTTP {0})".format(code), False

    expected_sha = to_text(hdrs.get("x-agent-sha256") or "").strip().lower()
    if not re.match(r"^[0-9a-f]{64}$", expected_sha):
        return False, "Sicherheitsabbruch: Gueltiger X-Agent-Sha256 Header fehlt in der Server-Antwort.", False
    script_norm = raw_script.replace("\r\n", "\n").replace("\r", "\n")
    expected_url_decl = 'SERVER_BASE_URL = "{0}"'.format(SERVER_BASE_URL)
    if expected_url_decl not in script_norm and "# ALLOW_TENANT_MIGRATION=1" not in script_norm:
        return (
            False,
            "Sicherheitsabbruch: Mandanten-Konflikt im Agent-Update erkannt (erwartet {0}).".format(SERVER_BASE_URL),
            False,
        )
    script_bytes = to_bytes(script_norm)
    actual_sha = hashlib.sha256(script_bytes).hexdigest().lower()
    if expected_sha != actual_sha:
        return False, "SHA-256 Pruefsumme stimmt nicht ({0} != {1})".format(actual_sha, expected_sha), False

    safe_tmp_dir = get_safe_temp_dir()
    fd, tmp_py = tempfile.mkstemp(prefix="syno-rmm-upd-", suffix=".py", dir=safe_tmp_dir)
    os.close(fd)
    try:
        with io.open(tmp_py, "wb") as f:
            f.write(script_bytes)
        py_compile.compile(tmp_py, doraise=True)
        os.chmod(tmp_py, 0o755)

        updated_targets = []
        locked_pkg_bin = ""
        if is_root_user():
            cand_targets = [ROOT_AGENT_BIN]
            self_abs = os.path.abspath(__file__)
            if self_abs != PKG_TARGET_BIN:
                try:
                    p_st = os.lstat(os.path.dirname(self_abs))
                    if stat.S_ISDIR(p_st.st_mode) and p_st.st_uid == 0:
                        cand_targets.append(self_abs)
                except Exception:
                    pass
            # Falls @appstore/<pkg>/bin bereits auf root:root (0755, ohne 0o022) gesperrt ist, Paket-Kopie sicher mitaktualisieren!
            locked_pkg_bin = resolve_locked_pkg_target_bin()
            if locked_pkg_bin and locked_pkg_bin not in cand_targets:
                cand_targets.append(locked_pkg_bin)
        else:
            cand_targets = [PKG_TARGET_BIN, os.path.abspath(__file__)]

        for dst in cand_targets:
            parent_d = os.path.dirname(dst)
            if os.path.isdir(parent_d) and not os.path.islink(parent_d) and not os.path.islink(dst) and os.access(parent_d, os.W_OK):
                write_bytes_atomic_nofollow(dst, script_bytes, mode=0o755, dir_mode=0o755)
                if dst not in updated_targets:
                    updated_targets.append(dst)
        os.remove(tmp_py)
        if not updated_targets:
            return False, "Kein beschreibbares Agent-Zielverzeichnis gefunden.", False
    except Exception as ex:
        try:
            if os.path.exists(tmp_py):
                os.remove(tmp_py)
        except Exception:
            pass
        return False, "Fehler beim Self-Update: {0}".format(ex), False

    new_ver = hdrs.get("x-agent-version") or "aktuell"
    if is_root_user():
        touch_root_heartbeat_marker()
        # DSM-7-Paketprozess sauber neu starten, sobald seine root-gesperrte Kopie mitaktualisiert wurde!
        synopkg = which_bin("synopkg")
        if synopkg and ((PKG_TARGET_BIN in updated_targets) or (locked_pkg_bin and locked_pkg_bin in updated_targets)):
            try:
                subprocess.Popen(["/bin/sh", "-c", "{0} restart {1} >/dev/null 2>&1 || true".format(synopkg, PKG_NAME)], close_fds=True)
            except Exception:
                pass
        else:
            # Fallback: verwaiste unprivilegierte syno-rmm-agent.py Prozesse beenden, damit nur der Root-Daemon Jobs abholt
            try:
                for p_id in os.listdir("/proc"):
                    if not p_id.isdigit() or int(p_id) == os.getpid():
                        continue
                    st_p = os.stat("/proc/{0}".format(p_id))
                    if st_p.st_uid != 0:
                        cmd_line = read_text_file("/proc/{0}/cmdline".format(p_id), 4096).replace("\x00", " ")
                        if "syno-rmm-agent.py" in cmd_line:
                            os.kill(int(p_id), signal.SIGTERM)
            except Exception:
                pass
    return True, "Synology RMM-Agent erfolgreich auf v{0} aktualisiert ({1}).".format(new_ver, ", ".join(updated_targets)), True


def perform_cve_scan(host_name, secret):
    dsm = detect_dsm_version_and_model()
    inst_pkgs = list_installed_syno_packages()
    kernel_ver = ""
    arch_str = "x64"
    try:
        u = os.uname()
        kernel_ver = to_text(u[2])
        arch_str = to_text(u[4])
    except Exception:
        pass

    sbom_obj = {
        "host": host_name,
        "platform": "linux",
        "osName": "Synology DSM {0}-{1}".format(dsm["productVersion"], dsm["buildNumber"]),
        "osVersion": dsm["productVersion"],
        "arch": arch_str,
        "kernel": kernel_ver,
        "pveVersion": "",
        "hardwareModel": "Synology {0}".format(dsm["model"]),
        "osRelease": {
            "ID": "synology-dsm",
            "VERSION_ID": dsm["productVersion"],
            "PRETTY_NAME": dsm["fullOs"],
        },
        "dpkgPackages": [],
    }
    try:
        code, raw_resp, _ = http_request(
            "/register.aspx?cve_report=1",
            method="POST",
            form_data={"host": host_name, "sbom": json.dumps(sbom_obj, ensure_ascii=False)},
            secret=secret,
            timeout=180,
        )
        if code == 200 and raw_resp:
            resp_obj = json.loads(raw_resp)
            s = resp_obj.get("summary") or {}
            msg = "[CVE-SCAN OK] Synology {0} ({1}, {2} SPK-Pakete) | Gesamt-CVEs: {3} | KEV: {4} | Kritisch: {5} | Hoch: {6}".format(
                dsm["model"], dsm["badgeOs"], len(inst_pkgs),
                s.get("total", 0), s.get("kevCount", 0), s.get("critical", 0), s.get("high", 0)
            )
            return True, msg
        return False, "HTTP {0}: {1}".format(code, to_text(raw_resp)[:300])
    except Exception as ex:
        return False, "CVE-Scan Fehler: {0}".format(ex)


def _extract_candidate_dsm_target_from_pending(pend_obj):
    items = (pend_obj or {}).get("pendingUpdates") or []
    for it in items:
        if to_text(it.get("id")).strip().lower() == "dsm-os-update":
            v = to_text(it.get("version")).replace("[SECURITY]", "").strip()
            if "->" in v:
                return v.split("->", 1)[1].strip()
            return v or "DSM-Update"
    return ""


def _is_same_major_dsm_target(dsm_info, target_ver_str):
    if not target_ver_str:
        return False
    m = re.match(r"^\s*(?:DSM\s*)?(\d+)\.", to_text(target_ver_str), re.IGNORECASE)
    if not m:
        return True
    try:
        cand_major = int(m.group(1))
        return cand_major == int(dsm_info.get("major") or 0)
    except Exception:
        return False


def detect_synoupgrade_caps(synoupgrade=None):
    """
    Erkennt dynamisch die exakten CLI-Optionen der installierten synoupgrade-Version:
      - Legacy DSM (5.2 / 6.x / 7.0-7.2): --start, --auto, --auto-smallupdate, --download, --download-smallupdate, --patch
      - Modern DSM (7.3 / 7.4+): --start-force, --autoupdate[=1], --patch, --check-pat, --get-smallupdate-info, --upload-patch
        (auf DSM 7.4 sind '--start' und '--auto' mehrdeutig -> rc=255, und '--auto-smallupdate'/'--download' existieren nicht mehr!)
    """
    su = synoupgrade or which_bin("synoupgrade")
    caps = {
        "has_start_force": False,
        "has_start": True,
        "has_autoupdate": False,
        "has_auto": True,
        "has_auto_small": True,
        "has_download": True,
        "has_download_small": True,
        "has_check_pat": False,
        "has_get_small_info": False,
        "has_upload_patch": False,
    }
    if not su:
        return caps
    _, help_out = run_cmd([su, "--help"], timeout=15)
    txt = to_text(help_out or "")
    if "--start-force" in txt or "--autoupdate" in txt:
        caps["has_start_force"] = ("--start-force" in txt)
        caps["has_start"] = bool(re.search(r"(^|\s)--start(\s|$)", txt))
        caps["has_autoupdate"] = ("--autoupdate" in txt)
        caps["has_auto"] = bool(re.search(r"(^|\s)--auto(\s|$)", txt))
        caps["has_auto_small"] = ("--auto-smallupdate" in txt)
        caps["has_download"] = bool(re.search(r"(^|\s)--download(\s|$)", txt))
        caps["has_download_small"] = ("--download-smallupdate" in txt)
        caps["has_check_pat"] = ("--check-pat" in txt)
        caps["has_get_small_info"] = ("--get-smallupdate-info" in txt)
        caps["has_upload_patch"] = ("--upload-patch" in txt)
    return caps


def _get_safe_patch_cache_dir():
    """Waehlt /volume1/@<tenant>_rmm_patch (falls /volume1 existiert, schont /dev/md0!), sonst ROOT_PATCH_CACHE_DIR."""
    if is_root_user():
        try:
            v1_st = os.lstat("/volume1")
            if stat.S_ISDIR(v1_st.st_mode):
                v1_dir = "/volume1/@{0}_rmm_patch".format(TENANT_SLUG)
                if os.path.lexists(v1_dir):
                    st_d = os.lstat(v1_dir)
                    if not stat.S_ISDIR(st_d.st_mode) or st_d.st_uid != 0:
                        return ROOT_PATCH_CACHE_DIR
                ensure_dir(v1_dir, 0o700)
                return v1_dir
        except Exception:
            pass
    return ROOT_PATCH_CACHE_DIR


def _validate_pat_with_synoupgrade(synoupgrade, su_caps, pat_path):
    """
    Prueft via 'synoupgrade --check-pat <PAT>' (falls auf DSM verfuegbar), ob die .pat-Datei wirklich
    installierbar und neuer als der laufende Stand ist (verhindert Fehler 5206 'Can not downgrade' durch alte Reste!).
    """
    if not pat_path or not os.path.isfile(pat_path) or os.path.islink(pat_path):
        return False, "Datei fehlt oder Symlink"
    if not synoupgrade or not su_caps.get("has_check_pat"):
        return True, "OK (ohne --check-pat)"
    rc_cp, out_cp = run_cmd([synoupgrade, "--check-pat", pat_path], timeout=90)
    clean_cp = (out_cp or "").replace(" ", "").lower()
    if rc_cp != 0 or '"has_fail":true' in clean_cp or '"success":false' in clean_cp or "downgrade" in clean_cp or "5206" in clean_cp:
        return False, (out_cp or "rc={0}".format(rc_cp)).strip()[:220]
    return True, (out_cp or "OK").strip()[:160]


def _find_cached_pat_files(synoupgrade=None, su_caps=None):
    """
    Sucht ausschliesslich frische, verifizierte .pat-Dateien.
    WICHTIG: Alte Reste in /volume1/@autoupdate (z. B. Basis-Build 90080.pat vom Vormonat, waehrend 90080 Update 1 schon laeuft)
    werden per --check-pat bzw. Altersgrenze (< 6h) ausgefiltert, damit niemals '5206: Can not downgrade' ausgeloest wird!
    """
    su = synoupgrade or which_bin("synoupgrade")
    caps = su_caps or detect_synoupgrade_caps(su)
    found = []
    now_ts = time.time()
    vol_cache = "/volume1/@{0}_rmm_patch".format(TENANT_SLUG)
    own_dirs = (vol_cache, ROOT_PATCH_CACHE_DIR)
    dsm_dirs = ("/volume1/@autoupdate", "/var/update", "/var/cache/synoupgrade", "/upd@te")
    for d in own_dirs + dsm_dirs:
        try:
            if os.path.isdir(d) and not os.path.islink(d):
                is_own = (d in own_dirs)
                for fn in os.listdir(d):
                    if fn.lower().endswith(".pat"):
                        fp = os.path.join(d, fn)
                        if os.path.isfile(fp) and not os.path.islink(fp) and os.path.getsize(fp) > 131072:
                            mtime = os.path.getmtime(fp)
                            # Fremde DSM-Cache-Ordner: Alte Reste (> 6h) ohne explizites --check-pat niemals anfassen!
                            if not is_own and not caps.get("has_check_pat") and (now_ts - mtime) > 21600:
                                continue
                            if not is_own and (now_ts - mtime) > 86400:
                                continue
                            ok_pat, _ = _validate_pat_with_synoupgrade(su, caps, fp)
                            if ok_pat:
                                found.append((1 if is_own else 0, mtime, fp))
                            elif is_own:
                                try:
                                    os.remove(fp)
                                except Exception:
                                    pass
        except Exception:
            pass
    found.sort(reverse=True)
    return [x[2] for x in found]


def _extract_official_pat_candidates(raw_text):
    """
    Extrahiert ALLE offiziellen HTTPS .pat-URLs (inkl. JSON-'\\/'-Unescape & optionalem MD5) aus DSM-Check-Ausgaben
    und priorisiert Smallupdate-/Criticalupdate-/Nano-Pakete vor Basis-Release-Images.
    """
    if not raw_text:
        return []
    norm = to_text(raw_text).replace("\\/", "/")
    urls = re.findall(r"(https?://[A-Za-z0-9.\-]*synology(?:download)?\.com/[^\s\"'<>\\]+\.pat)", norm, re.IGNORECASE)
    if not urls:
        return []
    m_md5 = re.search(r'"?(?:md5|checksum)"?\s*[:=]\s*"?([A-Fa-f0-9]{32})"?', norm, re.IGNORECASE)
    default_md5 = m_md5.group(1).lower() if m_md5 else ""
    seen = set()
    scored = []
    for idx, u in enumerate(urls):
        cu = u.strip()
        if cu.lower().startswith("http://"):
            cu = "https://" + cu[7:]
        if cu in seen:
            continue
        seen.add(cu)
        low_u = cu.lower()
        prio = 10 if ("criticalupdate" in low_u or "update_pack" in low_u or "small" in low_u or "nano" in low_u) else 1
        # Versuche MD5 direkt in der Naehe der URL zu finden
        pos = norm.find(u)
        near_md5 = ""
        if pos >= 0:
            window = norm[max(0, pos - 260):pos + len(u) + 260]
            m_near = re.search(r'"?(?:md5|checksum)"?\s*[:=]\s*"?([A-Fa-f0-9]{32})"?', window, re.IGNORECASE)
            if m_near:
                near_md5 = m_near.group(1).lower()
        scored.append((prio, -idx, cu, near_md5 or (default_md5 if len(urls) == 1 else "")))
    scored.sort(reverse=True)
    return [(x[2], x[3]) for x in scored]


def _discover_pat_candidates_from_local_check_files():
    """Durchsucht /var/update/check_result/* nach offiziellen Synology .pat-Download-URLs."""
    chk_dir = "/var/update/check_result"
    all_cands = []
    seen = set()
    try:
        if os.path.isdir(chk_dir) and not os.path.islink(chk_dir):
            for fn in sorted(os.listdir(chk_dir)):
                fp = os.path.join(chk_dir, fn)
                if os.path.isfile(fp) and not os.path.islink(fp):
                    for u, m in _extract_official_pat_candidates(read_text_file(fp, 65536)):
                        if u not in seen:
                            seen.add(u)
                            all_cands.append((u, m))
    except Exception:
        pass
    return all_cands


def _is_dsm_smallupdate_prepared(synoupgrade, su_caps):
    if not synoupgrade or not su_caps.get("has_get_small_info"):
        return False, ""
    rc_p, out_p = run_cmd([synoupgrade, "--get-smallupdate-install-files-path"], timeout=15)
    p = to_text(out_p or "").strip().splitlines()[0].strip() if out_p else ""
    if rc_p == 0 and p and os.path.isdir(p):
        try:
            files = [x for x in os.listdir(p) if not x.startswith(".")]
            if files:
                return True, p
        except Exception:
            pass
    return False, ""


def _is_dsm_webapi_upgrade_ready(synowebapi, synoupgrade=None, su_caps=None):
    if synowebapi:
        rc_st, out_st = run_cmd([synowebapi, "--exec", "api=SYNO.Core.Upgrade", "method=status", "version=1"], timeout=30)
        clean_st = (out_st or "").replace(" ", "").lower()
        if rc_st == 0 and ('"ready":true' in clean_st or '"status":"ready"' in clean_st or '"status":"ready_upgrade"' in clean_st or '"downloaded":true' in clean_st):
            return True, (out_st or "")
    if synoupgrade and su_caps:
        ok_sm, sm_p = _is_dsm_smallupdate_prepared(synoupgrade, su_caps)
        if ok_sm:
            return True, "SmallUpdate bereit unter {0}".format(sm_p)
    return False, ""


def download_dsm_update_image():
    """
    Bereitet das DSM-Update / Smallfix als --check-pat-verifizierte lokale .pat-Datei oder DSM-Ready-Image vor:
      1. Bereits in /volume1/@<tenant>_rmm_patch liegende, via --check-pat verifizierte .pat-Datei
      2. DSM 7.3/7.4+ Smallupdate-Metadaten via 'synoupgrade --get-smallupdate-info' + SYNO.Core.Upgrade.Server
      3. Legacy DSM 5.2-7.2: synoupgrade --download-smallupdate / --download (nur wenn Flag laut --help existiert!)
      4. Direkt-Download der offiziellen Synology .pat-URL nach /volume1/@<tenant>_rmm_patch inkl. MD5- & --check-pat-Pruefung
    """
    synoupgrade = which_bin("synoupgrade")
    synowebapi = which_bin("synowebapi")
    curl_bin = which_bin("curl")
    su_caps = detect_synoupgrade_caps(synoupgrade)
    logs = []
    pat_candidates = []

    def add_cands_from_text(txt):
        existing_urls = set(x[0] for x in pat_candidates)
        for u, m in _extract_official_pat_candidates(txt):
            if u not in existing_urls:
                pat_candidates.append((u, m))
                existing_urls.add(u)

    existing_pats = _find_cached_pat_files(synoupgrade, su_caps)
    if existing_pats:
        logs.append("[Verifizierter Patch-Cache] Gueltige .pat-Datei bereit: {0}".format(existing_pats[0]))
        return True, "\n".join(logs)

    # Auf DSM 7.3 / 7.4+ liefert '--get-smallupdate-info' direkt die Metadaten & URL eines anstehenden Smallupdates (z. B. Update 2)!
    if synoupgrade and su_caps.get("has_get_small_info"):
        rc_smi, out_smi = run_cmd([synoupgrade, "--get-smallupdate-info"], timeout=30)
        if out_smi:
            logs.append("[synoupgrade --get-smallupdate-info] (rc={0})\n{1}".format(rc_smi, out_smi.strip()[:400]))
            add_cands_from_text(out_smi)

    for u0, m0 in _discover_pat_candidates_from_local_check_files():
        if u0 not in set(x[0] for x in pat_candidates):
            pat_candidates.append((u0, m0))

    if synowebapi:
        is_rdy, out_st = _is_dsm_webapi_upgrade_ready(synowebapi, synoupgrade, su_caps)
        if is_rdy:
            logs.append("[DSM Upgrade-Status: READY]\n{0}".format(out_st))
            return True, "\n".join(logs)

        for chk_args in (
            [synowebapi, "--exec", "api=SYNO.Core.Upgrade.Server", "method=check", "version=2", "need_auto_smallupdate=true", "need_nano=true"],
            [synowebapi, "--exec", "api=SYNO.Core.Upgrade.Server", "method=check", "version=2", "need_auto_smallupdate=true"],
            [synowebapi, "--exec", "api=SYNO.Core.Upgrade.Server", "method=check", "version=1"],
        ):
            _, out_chk_w = run_cmd(chk_args, timeout=45)
            if out_chk_w:
                add_cands_from_text(out_chk_w)

        for dl_args in (
            [synowebapi, "--exec", "api=SYNO.Core.Upgrade.Server.Download", "method=start", "version=2", "need_auto_smallupdate=true"],
            [synowebapi, "--exec", "api=SYNO.Core.Upgrade.Server.Download", "method=start", "version=2"],
            [synowebapi, "--exec", "api=SYNO.Core.Upgrade.Server.Download", "method=start", "version=1"],
        ):
            rc_w, out_w = run_cmd(dl_args, timeout=60)
            clean_w = (out_w or "").replace(" ", "").lower()
            logs.append("[synowebapi Download start] (rc={0})\n{1}".format(rc_w, out_w or ""))
            if '"success":true' in clean_w:
                for _ in range(180):
                    time.sleep(5)
                    _, out_p = run_cmd([synowebapi, "--exec", "api=SYNO.Core.Upgrade.Server.Download", "method=progress", "version=2"], timeout=30)
                    clean_p = (out_p or "").replace(" ", "").lower()
                    if '"progress":100' in clean_p or '"status":"finished"' in clean_p or '"downloading":false' in clean_p:
                        logs.append("[synowebapi Download Status]\n" + (out_p or ""))
                        break
                pats_now = _find_cached_pat_files(synoupgrade, su_caps)
                rdy_now, rdy_msg = _is_dsm_webapi_upgrade_ready(synowebapi, synoupgrade, su_caps)
                if pats_now or rdy_now:
                    if rdy_msg:
                        logs.append("[DSM Ready] " + rdy_msg)
                    return True, "\n".join(logs)
                break

    if synoupgrade:
        _, out_su_chk = run_cmd([synoupgrade, "--check"], timeout=90, input_text="y\n")
        if out_su_chk:
            add_cands_from_text(out_su_chk)
        for u1, m1 in _discover_pat_candidates_from_local_check_files():
            if u1 not in set(x[0] for x in pat_candidates):
                pat_candidates.append((u1, m1))

        # Nur auf DSM-Versionen ausfuehren, die --download-smallupdate / --download tatsaechlich unterstuetzen (DSM 5.2 - 7.2)
        dl_flags = []
        if su_caps.get("has_download_small"):
            dl_flags.append("--download-smallupdate")
        if su_caps.get("has_download"):
            dl_flags.append("--download")
        for flag in dl_flags:
            rc_dl, out_dl = run_cmd([synoupgrade, flag], timeout=2400, input_text="y\ny\n")
            logs.append("[synoupgrade {0}] (rc={1})\n{2}".format(flag, rc_dl, out_dl or "(keine Ausgabe)"))
            pats_after_flag = _find_cached_pat_files(synoupgrade, su_caps)
            rdy_after_flag, _ = _is_dsm_webapi_upgrade_ready(synowebapi, synoupgrade, su_caps)
            if pats_after_flag or rdy_after_flag:
                return True, "\n".join(logs)

    # Direkt-Download & --check-pat-Validierung der offiziellen Synology .pat-Kandidaten (fuer DSM 7.4 Smallfixes & Staged-Rollouts!)
    if is_root_user() and pat_candidates and curl_bin:
        target_cache_dir = _get_safe_patch_cache_dir()
        ensure_dir(target_cache_dir, 0o700)
        for old_fn in os.listdir(target_cache_dir):
            old_fp = os.path.join(target_cache_dir, old_fn)
            if os.path.isfile(old_fp) and not os.path.islink(old_fp):
                try:
                    os.remove(old_fp)
                except Exception:
                    pass

        for cand_url, cand_md5 in pat_candidates:
            try:
                raw_bn = _urllib_parse.unquote(os.path.basename(cand_url))
                base_fn = re.sub(r"[^A-Za-z0-9._+\-]", "_", raw_bn) or "dsm_update.pat"
                dest_pat = os.path.join(target_cache_dir, base_fn)
                logs.append("[Direkt-Download offizielles Synology-PAT] {0} -> {1}".format(cand_url, dest_pat))
                rc_cdl, out_cdl = run_cmd([curl_bin, "-fsSL", "--max-time", "1800", "-o", dest_pat, cand_url], timeout=1830)
                if rc_cdl == 0 and os.path.isfile(dest_pat) and os.path.getsize(dest_pat) > 131072:
                    os.chmod(dest_pat, 0o600)
                    if cand_md5:
                        h_md5 = hashlib.md5()
                        with io.open(dest_pat, "rb") as fp_m:
                            while True:
                                blk = fp_m.read(65536)
                                if not blk:
                                    break
                                h_md5.update(blk)
                        got_md5 = h_md5.hexdigest().lower()
                        if got_md5 != cand_md5:
                            os.remove(dest_pat)
                            logs.append("[WARNUNG] MD5 stimmt nicht ({0} != {1}) -> verwerfe Kandidat.".format(got_md5, cand_md5))
                            continue
                    ok_cp, msg_cp = _validate_pat_with_synoupgrade(synoupgrade, su_caps, dest_pat)
                    if not ok_cp:
                        os.remove(dest_pat)
                        logs.append("[--check-pat abgelehnt] {0}: {1}".format(base_fn, msg_cp))
                        continue
                    logs.append("[Direkt-Download & --check-pat OK] {0} ({1:0.1f} MB bereit fuer synoupgrade --patch)".format(
                        dest_pat, float(os.path.getsize(dest_pat)) / 1048576.0
                    ))
                    return True, "\n".join(logs)
                logs.append("[Direkt-Download Hinweis] rc={0} {1}".format(rc_cdl, out_cdl or ""))
            except Exception as dl_ex:
                logs.append("[Direkt-Download Ausnahme] {0}".format(dl_ex))

    auto_lbl = "--autoupdate=1" if su_caps.get("has_autoupdate") else "--auto"
    return False, "\n".join(logs) or "Kein separater .pat-Vorab-Download (wird direkt via synoupgrade {0} ausgefuehrt).".format(auto_lbl)


def launch_detached_dsm_upgrade_install(j_id, old_os, target_ver=""):
    """
    Schreibt den Post-Reboot-Marker, bereinigt Staging-Flags und startet eine shell-injection-freie Upgrade-Kaskade,
    die sowohl moderne DSM 7.3/7.4+ Systeme (--patch mit verifiziertem Cache, --autoupdate=1, --autoupdate, --start-force)
    als auch klassische DSM 5.2-7.2 Systeme (--patch, --start, --auto-smallupdate, --auto) nativ bedient.
    """
    safe_tver = re.sub(r"[^A-Za-z0-9._\- ]", "", to_text(target_ver or "DSM-Update")).strip()[:64] or "DSM-Update"
    save_json_file_atomic(get_pending_upgrade_file(), {
        "jobId": j_id,
        "oldOs": old_os,
        "targetVersion": safe_tver,
        "startedAt": datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
    })
    for f_cln in (get_staged_upgrade_file(), get_upgrade_error_file()):
        try:
            if os.path.isfile(f_cln):
                os.remove(f_cln)
        except Exception:
            pass

    synoupgrade = which_bin("synoupgrade") or "/usr/syno/sbin/synoupgrade"
    synowebapi = which_bin("synowebapi") or "/usr/syno/bin/synowebapi"
    su_caps = detect_synoupgrade_caps(synoupgrade)
    upg_log = "/var/log/{0}-dsm-upgrade.log".format(SERVICE_NAME)
    err_json = get_upgrade_error_file()
    pend_json = get_pending_upgrade_file()
    old_ver_sig = ""
    try:
        d_old = detect_dsm_version_and_model()
        old_ver_sig = "{0}-{1}-{2}".format(d_old["productVersion"], d_old["buildNumber"], d_old["smallfix"])
    except Exception:
        pass

    start_flag = "--start-force" if su_caps.get("has_start_force") else "--start"
    has_auto_small = "1" if su_caps.get("has_auto_small") else "0"
    has_auto_legacy = "1" if su_caps.get("has_auto") else "0"
    has_upload_patch = "1" if su_caps.get("has_upload_patch") else "0"

    vol_cache = "/volume1/@{0}_rmm_patch".format(TENANT_SLUG)
    runner_sh = os.path.join(get_active_config_dir(), "run-dsm-upgrade.sh")
    script_body = """#!/bin/sh
LOG="{log}"
SU="{su}"
SW="{sw}"
VOL_CACHE="{vol_cache}"
PATCH_CACHE="{patch_cache}"
ERR_JSON="{err_json}"
PEND_JSON="{pend_json}"
OLD_SIG="{old_sig}"
START_FLAG="{start_flag}"
HAS_AUTO_SMALL="{has_auto_small}"
HAS_AUTO_LEGACY="{has_auto_legacy}"
HAS_UPLOAD_PATCH="{has_upload_patch}"
SUMMARY=""

read_cur_sig() {{
    CP="$(grep '^productversion=' /etc.defaults/VERSION 2>/dev/null | cut -d'"' -f2)"
    CB="$(grep '^buildnumber=' /etc.defaults/VERSION 2>/dev/null | cut -d'"' -f2)"
    CS="$(grep '^smallfixnumber=' /etc.defaults/VERSION 2>/dev/null | cut -d'"' -f2)"
    [ -z "$CS" ] && CS="0"
    printf '%s-%s-%s' "$CP" "$CB" "$CS"
}}

read_webapi_status() {{
    if [ -x "$SW" ]; then
        "$SW" --exec api=SYNO.Core.Upgrade method=status version=1 2>/dev/null | tr -d ' \\t\\r\\n'
    fi
}}

is_still_ready_unstarted() {{
    ST_CMP="$(read_webapi_status)"
    printf '%s' "$ST_CMP" | grep -qi '"status":"ready_upgrade"' && return 0
    printf '%s' "$ST_CMP" | grep -qi '"status":"ready"' && return 0
    return 1
}}

sleep 3
: > "$LOG" 2>/dev/null || true
INIT_ST="$(read_webapi_status)"
NEED_REBOOT_HINT=0
printf '%s' "$INIT_ST" | grep -qi '"reboot":"now"' && NEED_REBOOT_HINT=1
echo "[$(date)] Starte Synology DSM-Upgrade Kaskade v1.0.12 (Ziel: {tver}, Ist: $OLD_SIG)..." >> "$LOG" 2>&1

record_step() {{
    STEP_LBL="$1"
    shift
    echo "[$(date)] >>> $STEP_LBL" >> "$LOG" 2>&1
    OUT="$(printf 'y\\ny\\n' | "$@" 2>&1)"
    RC=$?
    printf '%s\\n' "$OUT" >> "$LOG"
    echo "[$(date)] <<< $STEP_LBL (rc=$RC)" >> "$LOG" 2>&1
    ONE_LINE="$(printf '%s' "$OUT" | tr '\\"\\r\\n' '   ' | sed 's/  */ /g' | cut -c1-85)"
    SUMMARY="${{SUMMARY}}[${{STEP_LBL}} rc=${{RC}}: ${{ONE_LINE}}] "
    if printf '%s' "$OUT" | tr -d ' ' | grep -qi '"has_fail":true'; then
        return 1
    fi
    if printf '%s' "$OUT" | tr -d ' ' | grep -qi '"success":false'; then
        return 1
    fi
    return $RC
}}

DONE_OK=0

# 1. Ausschliesslich frisch verifizierte .pat-Datei aus RMM-Patch-Cache einspielen
for PAT in "$VOL_CACHE"/*.pat "$PATCH_CACHE"/*.pat; do
    if [ -f "$PAT" ] && [ ! -L "$PAT" ]; then
        if record_step "patch" "$SU" --patch "$PAT"; then
            DONE_OK=1
            if [ "$(read_cur_sig)" = "$OLD_SIG" ] && is_still_ready_unstarted; then
                record_step "start-after-patch" "$SU" "$START_FLAG" || true
            fi
            break
        elif [ "$HAS_UPLOAD_PATCH" = "1" ] && record_step "upload-patch" "$SU" --upload-patch "$PAT"; then
            if record_step "start-uploaded" "$SU" "$START_FLAG"; then
                DONE_OK=1
                break
            fi
        fi
    fi
done

# 2. Bereits heruntergeladenes DSM-Update / SmallUpdate starten (--start-force bzw. --start + SYNO.Core.Upgrade method=start)
#    WICHTIG: NIEMALS 'synoupgrade --autoupdate=1' aufrufen — dieses Flag setzt nur UPGRADE_AUTOUPDATE in synoinfo.conf (rc=0) ohne Installation!
if [ "$DONE_OK" -eq 0 ]; then
    if record_step "$START_FLAG" "$SU" "$START_FLAG"; then
        DONE_OK=1
    fi
    sleep 4
    if [ "$DONE_OK" -eq 0 ] || is_still_ready_unstarted; then
        if [ -x "$SW" ] && record_step "webapi-start-v1" "$SW" --exec api=SYNO.Core.Upgrade method=start version=1; then
            DONE_OK=1
        fi
        sleep 4
    fi
    if is_still_ready_unstarted && [ -x "$SW" ]; then
        if record_step "webapi-start-force" "$SW" --exec api=SYNO.Core.Upgrade method=start version=1 force=true; then
            DONE_OK=1
        fi
        sleep 4
    fi
fi

# 3. Klassischer Legacy-OTA-Pfad fuer DSM 5.2 - 7.1 (--auto-smallupdate / --auto)
if [ "$DONE_OK" -eq 0 ]; then
    if [ "$HAS_AUTO_SMALL" = "1" ] && record_step "auto-small" "$SU" --auto-smallupdate; then
        DONE_OK=1
    elif [ "$HAS_AUTO_LEGACY" = "1" ] && record_step "auto" "$SU" --auto; then
        DONE_OK=1
    fi
fi

# 4. Geduldig bis zu 180s auf DSMs eigenen Entpack- & Reboot-Vorgang warten (niemals vorzeitig in laufendes Upgrading hineinbooten!)
LAST_ST=""
SAW_UPGRADING=0
for IDX in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18; do
    sleep 10
    CUR_SIG="$(read_cur_sig)"
    ST_NOW="$(read_webapi_status)"
    if [ "$ST_NOW" != "$LAST_ST" ] && [ -n "$ST_NOW" ]; then
        echo "[$(date)] Upgrade-Status ($IDX): $(printf '%s' "$ST_NOW" | cut -c1-220)" >> "$LOG" 2>&1
        LAST_ST="$ST_NOW"
    fi
    if printf '%s' "$ST_NOW" | grep -qiE '"status":"(upgrading|preparing|extracting|checking)"'; then
        SAW_UPGRADING=1
        continue
    fi
    if printf '%s' "$ST_NOW" | grep -qiE '"status":"(reboot|rebooting)"'; then
        echo "[$(date)] DSM meldet Status 'rebooting' -> warte 8s und loese falls noetig Reboot aus..." >> "$LOG" 2>&1
        sleep 8
        rm -rf "$VOL_CACHE"/*.pat "$PATCH_CACHE"/*.pat 2>/dev/null || true
        /sbin/reboot >/dev/null 2>&1 || /sbin/shutdown -r now >/dev/null 2>&1 || true
        sleep 15
        break
    fi
    if [ "$CUR_SIG" != "$OLD_SIG" ]; then
        echo "[$(date)] Neue DSM-Signatur erkannt: $OLD_SIG -> $CUR_SIG" >> "$LOG" 2>&1
        rm -rf "$VOL_CACHE"/*.pat "$PATCH_CACHE"/*.pat 2>/dev/null || true
        if [ "$NEED_REBOOT_HINT" -eq 1 ] || [ -f /var/run/reboot-required ] || grep -qi 'reboot' "$LOG" 2>/dev/null; then
            /sbin/reboot >/dev/null 2>&1 || /sbin/shutdown -r now >/dev/null 2>&1 || true
            sleep 15
        fi
        break
    fi
    # Falls DSM 'upgrading' durchlaufen hat (oder ready_upgrade konsumiert wurde und HDA1-Patch auf /dev/md0 liegt) und nach >= 30s auf Reboot wartet:
    if [ "$DONE_OK" -eq 1 ] && [ "$IDX" -ge 3 ] && ! is_still_ready_unstarted; then
        if [ "$SAW_UPGRADING" -eq 1 ] || [ -d /.syno/patch ] || ls /usr/syno/selfcheck/dsm.*.list.asc >/dev/null 2>&1; then
            echo "[$(date)] HDA1/Bootup-Upgrade fertig vorbereitet -> starte NAS neu!" >> "$LOG" 2>&1
            rm -rf "$VOL_CACHE"/*.pat "$PATCH_CACHE"/*.pat 2>/dev/null || true
            /sbin/reboot >/dev/null 2>&1 || /sbin/shutdown -r now >/dev/null 2>&1 || true
            sleep 15
            break
        fi
    fi
    if [ "$IDX" -ge 3 ] && ( [ "$DONE_OK" -eq 0 ] || is_still_ready_unstarted ); then
        break
    fi
done

rm -rf "$VOL_CACHE"/*.pat "$PATCH_CACHE"/*.pat 2>/dev/null || true
CUR_SIG="$(read_cur_sig)"
if [ "$CUR_SIG" = "$OLD_SIG" ]; then
    CLEAN_SUM="$(printf '%s' "$SUMMARY" | tr '\\"\\r\\n' '   ' | cut -c1-440)"
    [ -z "$CLEAN_SUM" ] && CLEAN_SUM="synoupgrade hat das bereitliegende Update nicht gestartet."
    rm -f "$PEND_JSON" 2>/dev/null || true
    printf '{{"failedAt":"%s","detail":"%s"}}\\n' "$(date '+%d.%m.%Y %H:%M:%S')" "$CLEAN_SUM" > "$ERR_JSON"
    chmod 600 "$ERR_JSON" 2>/dev/null || true
fi
""".format(
        log=upg_log,
        su=synoupgrade,
        sw=synowebapi,
        vol_cache=vol_cache,
        patch_cache=ROOT_PATCH_CACHE_DIR,
        err_json=err_json,
        pend_json=pend_json,
        old_sig=old_ver_sig,
        start_flag=start_flag,
        has_auto_small=has_auto_small,
        has_auto_legacy=has_auto_legacy,
        has_upload_patch=has_upload_patch,
        tver=safe_tver,
    )
    dir_m = 0o711 if (is_root_user() and os.path.dirname(runner_sh) == ROOT_CONFIG_DIR) else 0o700
    write_bytes_atomic_nofollow(runner_sh, to_bytes(script_body), mode=0o700, dir_mode=dir_m)
    subprocess.Popen(["/bin/sh", runner_sh], close_fds=True)


def execute_job(host_name, secret, cfg, job):
    j_id = to_text(job.get("id") or "").strip()
    pkg_id = to_text(job.get("packageId") or "").strip()
    pkg_lower = pkg_id.lower()
    action = to_text(job.get("action") or "install").strip().lower()

    log_msg("Starte Synology-Job #{0}: action={1} packageId={2}".format(j_id, action, pkg_id))

    # 1. CVE-Scan
    if action == "cvescan" or pkg_lower == "cve_scan":
        ok_c, msg_c = perform_cve_scan(host_name, secret)
        report_job_complete(host_name, secret, job, ok_c, msg_c)
        return

    # 2. Agent Self-Update
    if pkg_lower in ("crmm-agent", "syno-rmm-agent", "syno_agent_update", "linux_agent_update", PKG_NAME, SERVICE_NAME):
        ok_u, msg_u, restart_needed = perform_self_update(host_name, secret)
        report_job_complete(host_name, secret, job, ok_u, msg_u)
        try:
            send_heartbeat(host_name, secret, cfg, action_text=("Paket crmm-agent aktualisiert erfolgreich" if ok_u else "Paket crmm-agent aktualisiert fehlgeschlagen"))
        except Exception:
            pass
        if restart_needed:
            log_msg("Starte Synology-Agent nach Self-Update neu...")
            time.sleep(1.5)
            os.execv(sys.executable, [sys.executable, os.path.abspath(__file__)])
        return

    # 3. Windows-spezifisches Hilfspaket freundlich quittieren
    if pkg_lower in ("pswindowsupdate", "winupdate_install_module"):
        report_job_complete(host_name, secret, job, True, "Synology DSM nutzt synopkg / synoupgrade nativ.")
        return

    # 4. Update-Suche (Pakete + DSM OS)
    if pkg_lower in ("winupdate_search", "winupdate_scan"):
        _, _, pend_obj = send_heartbeat(
            host_name, secret, cfg,
            action_text="Paket winupdate_search installiert erfolgreich",
            force_update_check=True
        )
        items = pend_obj.get("pendingUpdates") or []
        summary = "Synology Update-Pruefung abgeschlossen ({0}): {1} Update(s) verfuegbar.\n{2}".format(
            pend_obj.get("dsmUpdateSummary") or "OK",
            len(items),
            "\n".join(["  - {0}: {1}".format(x.get("id"), x.get("version")) for x in items]) or "Alle Pakete & DSM aktuell."
        )
        report_job_complete(host_name, secret, job, True, summary, reboot_req_str=pend_obj.get("rebootRequired"))
        return

    # 5. Nur Synology-Pakete aktualisieren (synopkg upgradeall)
    if pkg_lower == "syno_pkg_upgrade_all" or (action == "upgrade" and pkg_lower == "all"):
        inst_pkgs = list_installed_syno_packages()
        ok_p, log_p = upgrade_all_syno_packages(inst_pkgs)
        _, _, pend_after = send_heartbeat(
            host_name, secret, cfg,
            action_text=("Paket all aktualisiert erfolgreich" if ok_p else "Paket all aktualisiert fehlgeschlagen"),
            force_update_check=True
        )
        report_job_complete(host_name, secret, job, ok_p, log_p, reboot_req_str=pend_after.get("rebootRequired"))
        return

    # 6. Sicheres Kombipaket: Alle Synology-Pakete + Live-Smallfix + Vorab-Bereitstellung gleicher DSM-Major-Patches (winupdate_install / syno_update_safe)
    if pkg_lower in ("winupdate_install", "syno_update_safe"):
        if not is_root_user():
            report_job_complete(
                host_name, secret, job, False,
                "FEHLER: Agent laeuft noch im unprivilegierten DSM-7-Paketmodus. Bitte als root starten: {0}".format(ENABLE_ROOT_SCRIPT)
            )
            return

        inst_pkgs = list_installed_syno_packages()
        ok_pkg, log_pkg = upgrade_all_syno_packages(inst_pkgs)
        logs = [log_pkg]

        ok_pre, msg_pre = verify_dsm_upgrade_preflight()
        logs.append("\n[DSM Security/Smallfix Pre-Flight]\n" + msg_pre)
        if ok_pre:
            synoupgrade = which_bin("synoupgrade")
            if synoupgrade:
                su_caps_safe = detect_synoupgrade_caps(synoupgrade)
                if su_caps_safe.get("has_auto_small"):
                    rc_sm, out_sm = run_cmd([synoupgrade, "--auto-smallupdate"], timeout=1800, input_text="y\ny\n")
                    logs.append("[synoupgrade --auto-smallupdate] (rc={0})\n{1}".format(rc_sm, out_sm or "(abgeschlossen)"))
                else:
                    logs.append("[DSM 7.3/7.4+ CLI erkannt] '--auto-smallupdate' entfaellt; pruefe Smallupdate-Vorbereitung fuer kontrollierten Neustart...")

        # Pruefen, ob nach Paket- & Live-Smallfix-Lauf weiterhin ein DSM-OS-Update innerhalb derselben DSM-Hauptversion
        # (z.B. DSM 7.4.1 U1 -> 7.4.1-90080 Update 2) ansteht, das einen System-Neustart erfordert:
        dsm_cur = detect_dsm_version_and_model()
        pend_mid = check_syno_updates(list_installed_syno_packages(), dsm_cur, force_remote=True)
        rem_dsm_target = _extract_candidate_dsm_target_from_pending(pend_mid)
        if rem_dsm_target and _is_same_major_dsm_target(dsm_cur, rem_dsm_target):
            if not ok_pre:
                report_job_complete(host_name, secret, job, False, "\n".join(logs))
                return
            logs.append("\n[DSM-OS-Patch '{0}' erfordert NAS-Neustart -> bereite Update fuer Neustart vor]".format(rem_dsm_target))
            ok_dl_stage, out_dl_stage = download_dsm_update_image()
            logs.append(out_dl_stage)
            # Auch wenn DSM 7 den Download erst direkt beim synoupgrade --auto Lauf ausfuehrt oder schon intern gecacht hat:
            # Staging-Marker & RebootRequired='Ja' setzen, damit der Techniker kontrolliert per 'Neustart' (oder 'DSM OS-Upgrade') finalisieren kann!
            save_json_file_atomic(get_staged_upgrade_file(), {
                "targetVersion": rem_dsm_target,
                "oldOs": dsm_cur["fullOs"],
                "preDownloaded": bool(ok_dl_stage),
                "stagedAt": datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
            })
            logs.append(
                "\n[BEREIT ZUM NEUSTART] DSM-Update '{0}' ist fuer die Installation beim Neustart vorgemerkt.\n"
                "-> Klicke im Dashboard auf 'Neustart' (oder 'DSM OS-Upgrade'), um das Update jetzt inkl. NAS-Reboot einzuspielen!".format(rem_dsm_target)
            )

        overall_ok = bool(ok_pkg)
        _, _, pend_after = send_heartbeat(
            host_name, secret, cfg,
            action_text=("Paket winupdate_install installiert erfolgreich" if overall_ok else "Paket winupdate_install installiert fehlgeschlagen"),
            force_update_check=True
        )
        report_job_complete(host_name, secret, job, overall_ok, "\n".join(logs), reboot_req_str=pend_after.get("rebootRequired"))
        return

    # 7. Vollstaendiges DSM-Betriebssystem-Upgrade inkl. sofortigem Reboot (syno_dsm_upgrade / DSM-OS-Update)
    if pkg_lower in ("syno_dsm_upgrade", "dsm-os-update"):
        ok_pre, msg_pre = verify_dsm_upgrade_preflight()
        if not ok_pre:
            report_job_complete(host_name, secret, job, False, msg_pre)
            return

        synoupgrade = which_bin("synoupgrade")
        if not synoupgrade:
            report_job_complete(host_name, secret, job, False, "/usr/syno/sbin/synoupgrade nicht gefunden.")
            return

        dsm_before = detect_dsm_version_and_model()
        pend_now = check_syno_updates(list_installed_syno_packages(), dsm_before, force_remote=True)
        cand_target = _extract_candidate_dsm_target_from_pending(pend_now)
        rc_chk, out_chk = run_cmd([synoupgrade, "--check"], timeout=90, input_text="y\n")
        low_chk = (out_chk or "").lower()
        if not cand_target and ("up-to-date" in low_chk or "up to date" in low_chk or "no update" in low_chk) and "available" not in low_chk:
            msg_up = "{0}\n[synoupgrade --check]\n{1}\nSystem ist bereits auf dem aktuellen OTA-Stand ({2}).".format(
                msg_pre, out_chk, dsm_before["fullOs"]
            )
            report_job_complete(host_name, secret, job, True, msg_up, reboot_req_str="Nein")
            return

        # Schritt 1: Best-Effort Vorab-Download (bricht NICHT ab, falls DSM das Smallfix/Update direkt in synoupgrade --auto verarbeitet!)
        ok_dl, out_dl = download_dsm_update_image()

        # Schritt 2: Upgrade-Marker speichern & Job sauber vor dem NAS-Reboot quittieren (verhindert 60-Min. Haenger!)
        done_msg = (
            "{0}\n[synoupgrade --check]\n{1}\n\n[Vorbereitung / Cache ({2})]\n{3}\n\n"
            "Starte jetzt DSM-Upgrade ({4}) via synoupgrade Kaskade (--start / --auto-smallupdate / --auto) inkl. automatischem NAS-Neustart..."
        ).format(msg_pre, out_chk, "bereit" if ok_dl else "direkt", out_dl, cand_target or "neues Release")
        report_job_complete(host_name, secret, job, True, done_msg, reboot_req_str="Ja")
        try:
            send_heartbeat(host_name, secret, cfg, action_text="DSM-Betriebssystem-Upgrade ({0}) gestartet (Neustart folgt)".format(cand_target or "DSM"))
        except Exception:
            pass
        launch_detached_dsm_upgrade_install(j_id, dsm_before["fullOs"], cand_target)
        return

    # 8. System-Neustart (installiert automatisch bereitgestelltes DSM-Update via synoupgrade --start, sonst regulärer Reboot mit RAID-Schutz!)
    if pkg_lower == "winupdate_reboot" or action == "reboot":
        if not is_root_user():
            report_job_complete(host_name, secret, job, False, "Root-Berechtigung fuer Neustart erforderlich ({0}).".format(ENABLE_ROOT_SCRIPT))
            return
        raid = detect_raid_and_mdstat()
        if raid["rebuilding"]:
            report_job_complete(
                host_name, secret, job, False,
                "SICHERHEITS-ABBRUCH: RAID-Rebuild/Resync laeuft gerade ({0})! Neustart zum Schutz des Storage-Pools blockiert.".format(raid["summary"])
            )
            return

        staged_reb = load_json_file(get_staged_upgrade_file(), None)
        if isinstance(staged_reb, dict) and staged_reb.get("targetVersion"):
            ok_pre_r, msg_pre_r = verify_dsm_upgrade_preflight()
            if not ok_pre_r:
                report_job_complete(host_name, secret, job, False, msg_pre_r)
                return
            dsm_cur_r = detect_dsm_version_and_model()
            t_ver = to_text(staged_reb.get("targetVersion"))
            ok_dl_r, out_dl_r = download_dsm_update_image()
            report_job_complete(
                host_name, secret, job, True,
                "{0}\n[Update-Paket ({1})]\n{2}\nBereitgestelltes DSM-Update ({3}) erkannt -> fuehre DSM-Upgrade inkl. NAS-Neustart aus!".format(
                    msg_pre_r, "bereit" if ok_dl_r else "OTA", out_dl_r, t_ver
                )
            )
            try:
                send_heartbeat(host_name, secret, cfg, action_text="DSM-Betriebssystem-Upgrade ({0}) & Neustart eingeleitet".format(t_ver))
            except Exception:
                pass
            launch_detached_dsm_upgrade_install(j_id, dsm_cur_r["fullOs"], t_ver)
            return

        reb_bin = which_bin("reboot") or "/sbin/reboot"
        report_job_complete(host_name, secret, job, True, "Synology-Neustart eingeleitet (RAID: {0}).".format(raid["summary"]))
        try:
            send_heartbeat(host_name, secret, cfg, action_text="Paket winupdate_reboot installiert erfolgreich")
        except Exception:
            pass
        subprocess.Popen(["/bin/sh", "-c", "sleep 3 && {0}".format(reb_bin)], close_fds=True)
        return

    # 9. Einzelnes Synology-Paket (.spk) installieren / aktualisieren / deinstallieren
    if not is_root_user():
        report_job_complete(
            host_name, secret, job, False,
            "Root-Berechtigung fuer synopkg erforderlich. Bitte einmalig im DSM-Aufgabenplaner als 'root' starten:\n  {0}".format(ENABLE_ROOT_SCRIPT)
        )
        return

    synopkg = which_bin("synopkg")
    if not synopkg:
        report_job_complete(host_name, secret, job, False, "/usr/syno/bin/synopkg nicht gefunden.")
        return

    clean_pkg = pkg_id.strip()
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,99}$", clean_pkg):
        report_job_complete(host_name, secret, job, False, "Ungueltiger Synology-Paketname: {0}".format(pkg_id))
        return

    if clean_pkg.lower() in (PKG_NAME.lower(), SERVICE_NAME.lower()) and action == "uninstall":
        report_job_complete(host_name, secret, job, False, "Selbst-Deinstallation des RMM-Agenten ueber Paket-Job ist gesperrt.")
        return

    if action == "uninstall":
        run_cmd([synopkg, "stop", clean_pkg], timeout=120)
        rc_s, out_s = run_cmd([synopkg, "uninstall", clean_pkg], timeout=600)
        verb = "deinstalliert"
    else:
        rc_s, out_s = run_cmd([synopkg, "install_from_server", clean_pkg], timeout=1800)
        if rc_s == 0:
            run_cmd([synopkg, "start", clean_pkg], timeout=120)
        verb = "aktualisiert" if action == "upgrade" else "installiert"

    ok_s = (rc_s == 0)
    _, _, pend_s = send_heartbeat(
        host_name, secret, cfg,
        action_text="Paket {0} {1} {2}".format(clean_pkg, verb, "erfolgreich" if ok_s else "fehlgeschlagen"),
        force_update_check=True
    )
    report_job_complete(host_name, secret, job, ok_s, out_s, reboot_req_str=pend_s.get("rebootRequired"))


def check_post_dsm_upgrade_marker(host_name, secret, cfg):
    err_file = get_upgrade_error_file()
    if os.path.isfile(err_file):
        err_info = load_json_file(err_file, {})
        try:
            os.remove(err_file)
        except Exception:
            pass
        detail = to_text((err_info or {}).get("detail") or "synoupgrade hat keinen Neustart ausgelöst").strip()
        err_msg = "WARNUNG DSM-Upgrade Rückmeldung: {0}".format(detail[:260])
        log_msg(err_msg)
        try:
            send_heartbeat(host_name, secret, cfg, action_text=err_msg, force_update_check=True)
        except Exception:
            pass

    marker_file = get_pending_upgrade_file()
    if not os.path.isfile(marker_file):
        return
    info = load_json_file(marker_file, {})
    dsm_now = detect_dsm_version_and_model()
    old_os = to_text((info or {}).get("oldOs") or "")
    # Falls wir noch im selben Lauf ohne Reboot sind und die Version sich noch nicht geaendert hat, Marker noch kurz stehen lassen
    if old_os and old_os == dsm_now["fullOs"]:
        return
    try:
        os.remove(marker_file)
    except Exception:
        pass
    msg = "DSM-Upgrade abgeschlossen: {0} -> {1}".format(old_os or "Vorversion", dsm_now["fullOs"])
    log_msg(msg)
    try:
        send_heartbeat(host_name, secret, cfg, action_text=msg, force_update_check=True)
    except Exception:
        pass


def run_once_mode():
    cfg = load_config()
    secret = get_or_create_secret()
    host_name = get_clean_hostname(cfg)
    try:
        code, raw, pend = send_heartbeat(
            host_name, secret, cfg,
            action_text="Synology RMM-Agent v{0} verbunden ({1})".format(
                AGENT_VERSION, "root" if is_root_user() else "DSM7-Paketmodus"
            ),
            force_update_check=True
        )
        eff_host = get_clean_hostname(load_config())
        log_msg("Initialer Heartbeat fuer {0} gesendet (HTTP {1}, {2} Updates offen): {3}".format(
            eff_host, code, len(pend.get("pendingUpdates") or []), to_text(raw)[:200]
        ))
    except Exception as ex:
        log_msg("[FEHLER] Initialer Heartbeat fehlgeschlagen: {0}".format(ex))
        sys.exit(1)


def reconcile_tenant_runtime_on_boot():
    """
    Stellt beim Start als root sicher, dass /usr/local/sbin/<tenant>-syno-rmm-agent und eine ggf. installierte
    DSM-7-SPK-Kopie (@appstore/<pkg>/bin/syno-rmm-agent.py) auf dem aktuellen Mandanten-Skript stehen.
    """
    if not is_root_user():
        return
    self_abs = os.path.abspath(__file__)
    raw_self = read_regular_file_nofollow(self_abs, 1048576)
    if not raw_self or "AGENT_VERSION" not in raw_self:
        return
    clean_norm = raw_self.replace("\r\n", "\n").replace("\r", "\n").replace("# ALLOW_TENANT_MIGRATION=1\n", "")
    clean_bytes = to_bytes(clean_norm)

    # 1. Eigenes Zielbinary unter /usr/local/sbin/<tenant>-syno-rmm-agent sicherstellen
    try:
        cur_root_bin = read_regular_file_nofollow(ROOT_AGENT_BIN, 1048576) if os.path.isfile(ROOT_AGENT_BIN) else ""
        if cur_root_bin != clean_norm and not os.path.islink(ROOT_AGENT_BIN):
            write_bytes_atomic_nofollow(ROOT_AGENT_BIN, clean_bytes, mode=0o755, dir_mode=0o755)
    except Exception:
        pass

    # 2. Falls @appstore/<pkg>/bin root-gesperrt vorhanden ist, DSM-7-SPK-Kopie synchronisieren
    try:
        locked_pkg_bin = resolve_locked_pkg_target_bin()
        if locked_pkg_bin:
            cur_pkg_bin = read_regular_file_nofollow(locked_pkg_bin, 1048576) if os.path.isfile(locked_pkg_bin) else ""
            if cur_pkg_bin != clean_norm:
                write_bytes_atomic_nofollow(locked_pkg_bin, clean_bytes, mode=0o755, dir_mode=0o755)
                touch_root_heartbeat_marker()
                synopkg = which_bin("synopkg")
                if synopkg:
                    subprocess.Popen(
                        ["/bin/sh", "-c", "{0} restart {1} >/dev/null 2>&1 || true".format(synopkg, PKG_NAME)],
                        close_fds=True
                    )
    except Exception:
        pass



def main_loop():
    if is_root_user():
        reconcile_tenant_runtime_on_boot()
    # Falls dies der unprivilegierte DSM-7-Paketprozess ist UND der privilegierte Root-Daemon bereits aktiv laeuft:
    # sofort vor get_or_create_secret() im Standby warten, damit kein ungenutztes Zweit-Secret erzeugt wird!
    while not is_root_user() and is_root_daemon_running():
        time.sleep(30)

    cfg = load_config()
    secret = get_or_create_secret()
    host_name = get_clean_hostname(cfg)
    log_msg("{0} Synology RMM-Agent v{1} gestartet fuer '{2}' (Modus: {3}) -> {4}".format(
        TENANT_NAME, AGENT_VERSION, host_name,
        "root" if is_root_user() else "package",
        SERVER_BASE_URL
    ))

    if is_root_user():
        start_root_heartbeat_thread()
        check_post_dsm_upgrade_marker(host_name, secret, cfg)

    last_heartbeat = 0.0
    first_boot = True

    while True:
        # Falls dies der unprivilegierte DSM-7-Paketprozess ist UND der privilegierte Root-Daemon aktiv laeuft:
        # ruhig im Standby bleiben (damit DSM Paket-Zentrum gruen 'Laeuft' zeigt, ohne doppelte Heartbeats zu senden!)
        if not is_root_user() and is_root_daemon_running():
            time.sleep(30)
            continue

        touch_root_heartbeat_marker()
        now = time.time()
        cfg = load_config()
        secret = get_or_create_secret()
        host_name = get_clean_hostname(cfg)

        if first_boot or (now - last_heartbeat) >= HEARTBEAT_INTERVAL_SEC:
            act_txt = (
                "Synology RMM-Agent v{0} aktiv ({1})".format(AGENT_VERSION, "root" if is_root_user() else "DSM7-Paketmodus")
                if first_boot else "Quellverwaltung aktiv / Heartbeat"
            )
            try:
                send_heartbeat(host_name, secret, cfg, action_text=act_txt, force_update_check=first_boot)
                cfg = load_config()
                secret = get_or_create_secret()
                host_name = get_clean_hostname(cfg)
                last_heartbeat = time.time()
                first_boot = False
            except Exception as ex:
                log_msg("Heartbeat Verbindungsfehler: {0}".format(ex))

        if is_root_user():
            check_post_dsm_upgrade_marker(host_name, secret, cfg)

        priv_tag = "root" if is_root_user() else "package"
        if not is_root_user():
            # Server bricht Jobs nur ab, wenn Root nachweislich NIE aktiviert wurde (rootinst=0)
            priv_tag += "&rootinst=" + ("1" if is_root_agent_installed() else "0")
        for _ in range(5):
            try:
                q = "/jobs.aspx?host=" + _urllib_parse.quote(to_bytes(host_name)) + "&priv=" + priv_tag
                code, raw, _ = http_request(q, method="GET", secret=secret, timeout=25)
                if code != 200 or not raw:
                    break
                job = json.loads(raw)
                if not isinstance(job, dict):
                    break
                if job.get("terminal"):
                    start_console_worker_if_needed(host_name, secret, job.get("terminal"))
                if job.get("status") == "idle" or not job.get("id"):
                    break
                execute_job(host_name, secret, cfg, job)
                last_heartbeat = time.time()
            except Exception as ex:
                log_msg("Job-Poll Hinweis: {0}".format(ex))
                break

        time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    if "--print-host" in sys.argv:
        sys.stdout.write(get_clean_hostname(load_config()) + "\n")
        sys.exit(0)
    if "--once" in sys.argv:
        run_once_mode()
    else:
        main_loop()
