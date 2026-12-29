#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
C'RMM Linux / Proxmox VE / LXC Agent
Endpoint : __RMM_BASE_URL__
Zero external dependencies (Python 3.6+ stdlib only).
"""

import base64
import errno
import hashlib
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
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime

try:
    import fcntl
    import pty
    import pwd
    import termios
    HAS_POSIX_PTY = True
except ImportError:
    HAS_POSIX_PTY = False

AGENT_VERSION = "1.8.1"
TENANT_NAME = "__RMM_BRAND_NAME__"
SERVER_BASE_URL = "__RMM_BASE_URL__"
SERVICE_NAME = "crmm-agent"
CONFIG_DIR = "/etc/crmm"
CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
SECRET_FILE = os.path.join(CONFIG_DIR, "secret")
STATE_FILE = os.path.join(CONFIG_DIR, "state.json")
JOB_OUTBOX_FILE = os.path.join(CONFIG_DIR, "job_outbox.json")
IN_FLIGHT_JOBS_FILE = os.path.join(CONFIG_DIR, "in_flight_jobs.json")
DOCKER_LOCK_FILE = os.path.join(CONFIG_DIR, "docker_op.lock")
AGENT_BIN_PATH = "/usr/local/sbin/crmm-agent"

DOCKER_CHECK_INTERVAL_SEC = 12 * 3600
DOCKER_CHECK_JITTER_SEC = 1800
CT_INVENTORY_CACHE_TTL_SEC = 1800
DOCKER_STACK_ID_RE = re.compile(r"^[0-9a-f]{16}$")
COMMUNITY_SCRIPT_SLUG_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
PVE_STORAGE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_\-]{0,47}$")
COMMUNITY_WEBSITE_LINE_RE = re.compile(r"""^(?:export\s+)?COMMUNITY_SCRIPTS_WEBSITE_URL=(["']?)https://(?:www\.)?community-scripts\.org/?\1$""")
COMMUNITY_REPAIR_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
# Same content as write_update_entrypoint() in community-scripts/core (core/core.func), bound to the official sources
COMMUNITY_UPDATE_ENTRYPOINT = r'''#!/usr/bin/env bash
# Community-Scripts update entrypoint (generated - do not edit by hand).
# Regenerated on install and on every successful update.
export SCRIPT_SLUG="@SLUG@"
export UPDATE_SCRIPT_NAME="@SLUG@"
export COMMUNITY_SCRIPTS_URL="https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main"
export COMMUNITY_SCRIPTS_CORE_URL="https://raw.githubusercontent.com/community-scripts/core/main"
export COMMUNITY_SCRIPTS_WEBSITE_URL="https://community-scripts.org"
# Pull the shared helper; it decides whether this app can still be updated. If it
# cannot be fetched, fall back to the legacy direct pull so `update` still works.
_cs_helper="$(curl -fsSL --connect-timeout 10 "${COMMUNITY_SCRIPTS_CORE_URL}/misc/update.sh" 2>/dev/null)"
if [[ -n "$_cs_helper" ]]; then
  bash -c "$_cs_helper"
else
  echo "Update helper unavailable - falling back to direct update."
  bash -c "$(curl -fsSL "${COMMUNITY_SCRIPTS_URL}/ct/${UPDATE_SCRIPT_NAME}.sh")"
fi
'''
COMMUNITY_SCRIPT_TAGS = ("community-script", "proxmox-helper-scripts")
# Gepflegte Liste von Community-Scripts, deren /usr/bin/update ihre Container selbst aktualisiert:
SELF_MANAGED_COMPOSE_SLUGS = (
    "npmplus",
    "dokploy",
    "dockge",
    "komodo",
    "alpine-komodo",
    "homeassistant",
)
DOCKGE_SELF_MANAGED_DIRS = ("/opt/dockge",)
CT_APPUPDATE_TIMEOUT_SEC = 2700

# Version and checksums come from the RMM server (./rmmctl rustdesk-client); these values are the fallback.
RUSTDESK_VERSION = "1.5.5"
RUSTDESK_DEB_SHA256 = {
    "rustdesk-1.5.5-x86_64.deb": "351ad84e10042e061170287ef5332c9fd8d2c8a41596441ea1fefbc452f4f26f",
    "rustdesk-1.5.5-aarch64.deb": "3d9e5f106b7844a306f6b7041075c47510693b62b3aff3b37d69edb99e5d2520",
    "rustdesk-1.5.5-armv7-sciter.deb": "8f82bbce15b82e7c3280a1acf076a213f33b16b52fc2c1983094ae57d16bcb80",
}
RUSTDESK_ID_SERVER = "__RMM_RUSTDESK_HOST__"
RUSTDESK_RELAY_SERVER = "__RMM_RUSTDESK_HOST__"
RUSTDESK_WEBSOCKET = "__RMM_RUSTDESK_WEBSOCKET__" == "Y"  # connections over port 443 only
# The open source server has no API. With WebSocket this address makes the client use wss:// instead of ws://.
RUSTDESK_API_SERVER = "https://" + RUSTDESK_ID_SERVER if RUSTDESK_WEBSOCKET else ""
RUSTDESK_PUBLIC_KEY = "__RMM_RUSTDESK_KEY__"
RUSTDESK_ROTATE_DAYS = 7

POLL_INTERVAL_SEC = 12
HEARTBEAT_INTERVAL_SEC = 900       # Alle 15 Min. voller Heartbeat
APT_REFRESH_INTERVAL_SEC = 10800   # Alle 3 Std. stiller apt-get update Cache-Refresh

_console_lock = threading.Lock()
_active_consoles = {}


def log_msg(msg):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sys.stdout.write("[{0}] {1}\n".format(ts, msg))
    sys.stdout.flush()


def ensure_secure_dir():
    if not os.path.isdir(CONFIG_DIR):
        os.makedirs(CONFIG_DIR, mode=0o700)
    try:
        os.chmod(CONFIG_DIR, 0o700)
    except Exception:
        pass


def load_json_file(path, default_val):
    try:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return default_val


def save_json_file_atomic(path, data, mode=0o600):
    ensure_secure_dir()
    rand_hex = hashlib.sha256(os.urandom(16)).hexdigest()[:10]
    tmp_path = "{0}.tmp.{1}.{2}.{3}".format(path, os.getpid(), threading.get_ident(), rand_hex)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, mode)
    try:
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, mode)
            except Exception:
                pass
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.flush()
            try:
                os.fsync(f.fileno())
            except Exception:
                pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except Exception:
            pass
        raise


def get_or_create_secret():
    ensure_secure_dir()
    if os.path.lexists(SECRET_FILE):
        if os.path.islink(SECRET_FILE):
            raise RuntimeError("Sicherheitsabbruch: Secret-Datei darf kein Symlink sein ({0})".format(SECRET_FILE))
        with open(SECRET_FILE, "r", encoding="utf-8") as f:
            sec = f.read().strip()
        if len(sec) >= 16:
            return sec
        raise RuntimeError("Bestehende Secret-Datei ist leer/ungueltig und wird zum Schutz vor 401-Aussperrung nicht ueberschrieben: {0}".format(SECRET_FILE))
    new_sec = hashlib.sha256(os.urandom(48)).hexdigest()
    tmp_sec = SECRET_FILE + ".tmp." + str(os.getpid())
    fd = os.open(tmp_sec, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(new_sec + "\n")
    os.replace(tmp_sec, SECRET_FILE)
    return new_sec


def load_config():
    cfg = load_json_file(CONFIG_FILE, {})
    if not isinstance(cfg, dict):
        cfg = {}
    return cfg


_state_file_lock = threading.RLock()


def load_state(state_path=None):
    st = load_json_file(state_path or STATE_FILE, {})
    if not isinstance(st, dict):
        st = {}
    return st


def update_state_keys_atomic(mutator_fn, state_path=None):
    """Liest, modifiziert und speichert state.json atomar unter Thread- und Datei-Lock,
    damit parallele oder verschachtelte Aufrufe niemals Nachbarschluessel ueberschreiben."""
    st_file = state_path or STATE_FILE
    st_dir = os.path.dirname(os.path.abspath(st_file))
    if st_dir and not os.path.isdir(st_dir):
        os.makedirs(st_dir, mode=0o700)
    lck_file = st_file + ".lock"
    with _state_file_lock:
        lck_fd = None
        try:
            if HAS_POSIX_PTY:
                lck_fd = os.open(lck_file, os.O_CREAT | os.O_RDWR, 0o600)
                fcntl.flock(lck_fd, fcntl.LOCK_EX)
            cur_state = load_json_file(st_file, {})
            if not isinstance(cur_state, dict):
                cur_state = {}
            mutator_fn(cur_state)
            save_json_file_atomic(st_file, cur_state, mode=0o600)
            return cur_state
        finally:
            if lck_fd is not None:
                try:
                    fcntl.flock(lck_fd, fcntl.LOCK_UN)
                except Exception:
                    pass
                try:
                    os.close(lck_fd)
                except Exception:
                    pass


def update_state_section_atomic(section_key, updater_fn, state_path=None):
    """Aktualisiert ausschliesslich state[section_key] per Read-Modify-Write unter Lock."""
    def _mut(cur_state):
        old_sec = cur_state.get(section_key)
        new_sec = updater_fn(dict(old_sec) if isinstance(old_sec, dict) else {})
        if isinstance(new_sec, dict):
            cur_state[section_key] = new_sec
    res = update_state_keys_atomic(_mut, state_path=state_path)
    return res.get(section_key)


def sanitize_rmm_host(val, max_len=63):
    raw = str(val or "").strip()
    if "." in raw:
        raw = raw.split(".")[0].strip()
    clean = re.sub(r"[^A-Za-z0-9\-_]", "-", raw)
    clean = re.sub(r"-{2,}", "-", clean).strip("-_").upper()
    return clean[:max_len].strip("-_")


def get_clean_hostname(cfg):
    override = sanitize_rmm_host(cfg.get("hostOverride") or "")
    if override and re.match(r"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$", override):
        return override

    base = sanitize_rmm_host(socket.gethostname()) or "LINUX-HOST"
    parent = sanitize_rmm_host(cfg.get("parentHost") or "")
    if parent and parent != base and not base.startswith(parent + "-"):
        keep_as_is = False
        if "-" in parent:
            first_seg = parent.split("-", 1)[0]
            if len(first_seg) >= 3 and not re.match(r"^(PVE|PROXMOX|NODE|SRV|HOST|HV|VM)\d*$", first_seg):
                if base.startswith(first_seg + "-"):
                    keep_as_is = True
        if not keep_as_is:
            combined = sanitize_rmm_host(parent + "-" + base)
            if combined:
                return combined
    return base


def run_cmd(cmd, timeout=60, extra_env=None):
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    if extra_env:
        env.update(extra_env)
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            universal_newlines=True
        )
        out, _ = proc.communicate(timeout=timeout)
        return proc.returncode, (out or "").strip()
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
        except Exception:
            pass
        return 124, "Timeout nach {0}s".format(timeout)
    except Exception as ex:
        return 1, str(ex)


def read_first_line(path):
    try:
        if os.path.isfile(path):
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                val = f.readline().strip()
                return val
    except Exception:
        pass
    return ""


def detect_virtualization_and_pve(include_guest_counts=False):
    is_pve = os.path.isfile("/usr/bin/pveversion") or os.path.isdir("/etc/pve")
    pve_ver_short = ""
    pve_ver_full = ""
    pve_guests = ""

    if is_pve and shutil.which("pveversion"):
        rc, out = run_cmd(["pveversion"], timeout=8)
        if rc == 0 and out:
            pve_ver_full = out.splitlines()[0].strip()
            m = re.search(r"pve-manager/(\d+\.\d+(?:\.\d+)?)", pve_ver_full)
            if m:
                pve_ver_short = m.group(1)
        if include_guest_counts:
            qm_running = 0
            qm_total = 0
            pct_running = 0
            pct_total = 0
            if shutil.which("qm"):
                rc_q, out_q = run_cmd(["qm", "list"], timeout=10)
                if rc_q == 0 and out_q:
                    for ln in out_q.splitlines()[1:]:
                        if ln.strip():
                            qm_total += 1
                            if "running" in ln.lower():
                                qm_running += 1
            if shutil.which("pct"):
                rc_p, out_p = run_cmd(["pct", "list"], timeout=10)
                if rc_p == 0 and out_p:
                    for ln in out_p.splitlines()[1:]:
                        if ln.strip():
                            pct_total += 1
                            if "running" in ln.lower():
                                pct_running += 1
            pve_guests = "{0}/{1} VMs aktiv, {2}/{3} LXCs aktiv".format(qm_running, qm_total, pct_running, pct_total)

    virt_raw = "none"
    if shutil.which("systemd-detect-virt"):
        rc_v, out_v = run_cmd(["systemd-detect-virt"], timeout=5)
        if out_v:
            virt_raw = out_v.splitlines()[0].strip().lower()
    else:
        try:
            with open("/proc/1/environ", "rb") as f:
                env_bytes = f.read()
            if b"container=lxc" in env_bytes:
                virt_raw = "lxc"
            elif b"container=docker" in env_bytes:
                virt_raw = "docker"
        except Exception:
            pass

    if is_pve:
        linux_kind = "pve"
        is_virtual = virt_raw not in ("none", "", "physical")
    elif virt_raw in ("lxc", "lxc-libvirt", "openvz", "systemd-nspawn", "docker", "podman"):
        linux_kind = "lxc"
        is_virtual = True
    elif virt_raw not in ("none", "", "physical"):
        linux_kind = "vm"
        is_virtual = True
    else:
        linux_kind = "physical"
        is_virtual = False

    return {
        "linuxKind": linux_kind,
        "virtRaw": virt_raw,
        "isVirtual": is_virtual,
        "isPve": is_pve,
        "pveVerShort": pve_ver_short,
        "pveVerFull": pve_ver_full,
        "pveGuests": pve_guests,
    }


def format_duration_short(seconds_val):
    try:
        sec = int(float(seconds_val or 0))
    except Exception:
        return "-"
    if sec <= 0:
        return "-"
    days, rem = divmod(sec, 86400)
    hours, rem = divmod(rem, 3600)
    mins, _ = divmod(rem, 60)
    if days > 0:
        return "{0}d {1}h".format(days, hours)
    if hours > 0:
        return "{0}h {1}m".format(hours, mins)
    return "{0}m".format(max(1, mins))


def _resolve_local_pve_node():
    raw_short = socket.gethostname().split(".")[0].strip()
    nodes_dir = "/etc/pve/nodes"
    if os.path.isdir(nodes_dir):
        try:
            entries = os.listdir(nodes_dir)
            for e in entries:
                if e == raw_short:
                    return e
            for e in entries:
                if e.lower() == raw_short.lower():
                    return e
        except Exception:
            pass
    return raw_short


def _parse_pve_guest_conf(local_node, gtype, vmid):
    """Liest Boot-Order, Autostart, Storage-Abhaengigkeit & Hardware-Pinning in < 1 ms direkt aus /etc/pve."""
    sub = "qemu-server" if gtype == "qemu" else "lxc"
    conf_path = "/etc/pve/nodes/{0}/{1}/{2}.conf".format(local_node, sub, vmid)
    info = {
        "onboot": False,
        "bootOrder": 9999,
        "bootOrderLabel": "-",
        "storage": "",
        "pinnedReason": "",
        "ostype": "",
        "protection": False,
        "lock": "",
        "tags": "",
        "cores": 0,
        "memory": 0,
        "template": False,
        "vmUuid": "",
        "macs": [],
        "qgaEnabled": False,
    }
    if not os.path.isfile(conf_path):
        return info
    try:
        in_snapshot = False
        disk_keys = (
            "rootfs", "scsi0", "virtio0", "sata0", "ide0", "efidisk0",
            "scsi1", "virtio1", "mp0"
        )
        pinned = []
        with open(conf_path, "r", encoding="utf-8", errors="ignore") as f:
            for raw_ln in f:
                ln = raw_ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                if ln.startswith("[") and ln.endswith("]"):
                    in_snapshot = True
                    continue
                if in_snapshot or ":" not in ln:
                    continue
                k, val = ln.split(":", 1)
                k = k.strip().lower()
                val = val.strip()
                if k == "onboot":
                    info["onboot"] = val in ("1", "true", "yes")
                elif k == "protection":
                    info["protection"] = val in ("1", "true", "yes")
                elif k == "template":
                    info["template"] = val in ("1", "true", "yes")
                elif k == "ostype":
                    info["ostype"] = val[:24]
                elif k == "lock":
                    info["lock"] = val[:32]
                elif k == "tags":
                    info["tags"] = val[:120]
                elif k == "cores" and val.isdigit():
                    info["cores"] = int(val)
                elif k == "memory" and val.isdigit():
                    info["memory"] = int(val)
                elif k == "agent":
                    low_ag = val.lower()
                    info["qgaEnabled"] = (low_ag.startswith("1") or "enabled=1" in low_ag or low_ag.startswith("true"))
                elif k == "smbios1":
                    m_uu = re.search(r"uuid=([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})", val)
                    if m_uu:
                        info["vmUuid"] = m_uu.group(1).lower()
                elif re.match(r"^net\d+$", k):
                    for m_mac in re.findall(r"\b([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})\b", val):
                        mac_lc = m_mac.lower()
                        if mac_lc != "00:00:00:00:00:00" and mac_lc not in info["macs"] and len(info["macs"]) < 8:
                            info["macs"].append(mac_lc)
                elif k == "startup":
                    m_ord = re.search(r"order=(\d+)", val)
                    if m_ord:
                        info["bootOrder"] = int(m_ord.group(1))
                        info["bootOrderLabel"] = m_ord.group(1)
                elif k.startswith("hostpci"):
                    if "mapping=" in val:
                        pinned.append("PCIe-Map ({0})".format(k))
                    else:
                        pinned.append("PCIe-Local ({0})".format(k))
                elif k.startswith("usb") and ("host=" in val or "mapping=" in val):
                    pinned.append("USB ({0})".format(k))
                elif "media=cdrom" in val and ":" in val and not val.startswith("none"):
                    cd_store = val.split(":", 1)[0].strip()
                    if cd_store in ("local",):
                        pinned.append("Lokales ISO ({0})".format(k))
                elif k in disk_keys and not info["storage"] and ":" in val:
                    st_cand = val.split(":", 1)[0].strip()
                    if st_cand and st_cand != "none":
                        info["storage"] = st_cand
        if pinned:
            info["pinnedReason"] = ", ".join(pinned[:2])
    except Exception:
        pass
    return info


def _parse_pve_ha_and_replication():
    """Parst /etc/pve/ha/resources.cfg und /etc/pve/replication.cfg fuer Cluster-Abhaengigkeiten."""
    ha_map = {}
    repl_map = {}

    ha_cfg = "/etc/pve/ha/resources.cfg"
    if os.path.isfile(ha_cfg):
        try:
            cur_sid = ""
            cur_state = "started"
            cur_group = ""
            with open(ha_cfg, "r", encoding="utf-8", errors="ignore") as f:
                for raw_ln in f:
                    ln = raw_ln.rstrip()
                    if not ln.strip() or ln.strip().startswith("#"):
                        continue
                    m_hdr = re.match(r"^(vm|ct):\s*(\d+)", ln)
                    if m_hdr:
                        if cur_sid:
                            ha_map[cur_sid] = {"state": cur_state, "group": cur_group}
                        cur_sid = int(m_hdr.group(2))
                        cur_state = "started"
                        cur_group = ""
                    elif cur_sid:
                        s_ln = ln.strip()
                        if s_ln.startswith("state "):
                            cur_state = s_ln.split(None, 1)[1].strip()
                        elif s_ln.startswith("group "):
                            cur_group = s_ln.split(None, 1)[1].strip()
                if cur_sid:
                    ha_map[cur_sid] = {"state": cur_state, "group": cur_group}
        except Exception:
            pass

    repl_cfg = "/etc/pve/replication.cfg"
    if os.path.isfile(repl_cfg):
        try:
            cur_vmid = 0
            cur_target = ""
            with open(repl_cfg, "r", encoding="utf-8", errors="ignore") as f:
                for raw_ln in f:
                    ln = raw_ln.rstrip()
                    if not ln.strip() or ln.strip().startswith("#"):
                        continue
                    m_r = re.match(r"^local:\s*(\d+)-\d+", ln)
                    if m_r:
                        if cur_vmid and cur_target:
                            repl_map.setdefault(cur_vmid, [])
                            if cur_target not in repl_map[cur_vmid]:
                                repl_map[cur_vmid].append(cur_target)
                        cur_vmid = int(m_r.group(1))
                        cur_target = ""
                    elif cur_vmid:
                        s_ln = ln.strip()
                        if s_ln.startswith("target "):
                            cur_target = s_ln.split(None, 1)[1].strip()
                if cur_vmid and cur_target:
                    repl_map.setdefault(cur_vmid, [])
                    if cur_target not in repl_map[cur_vmid]:
                        repl_map[cur_vmid].append(cur_target)
        except Exception:
            pass

    return ha_map, repl_map


def collect_pve_cockpit_data(include_all_internal=False):
    """
    Sammelt das komplette Proxmox VE & Datacenter/Corosync-Inventar:
    - Corosync-Cluster-Topologie, echte Votes/Quorum (pvecm), Ring-Status & Peer-Nodes (fuer Live-Migration)
    - Lokale VMs & LXC-Container inkl. Boot-Order, Storage-Typ (Shared vs. Local), HA, Replikation & Hardware-Pinning
    - Peer-VMs im Cluster zur Abhaengigkeits-Uebersicht
    - Proxmox-Storages + ZFS-Pool-Gesundheit
    - Letzte vzdump / PBS Backup-Laeufe inkl. Alters-Pruefung (>36h Warnung)
    """
    local_node = _resolve_local_pve_node()
    ha_map, repl_map = _parse_pve_ha_and_replication()

    is_cluster = os.path.isfile("/etc/pve/corosync.conf")
    cluster_name = ""
    quorate = True
    has_qdevice = False
    corosync_rings = ""
    cluster_nodes_by_name = {}

    if is_cluster:
        try:
            with open("/etc/pve/corosync.conf", "r", encoding="utf-8", errors="ignore") as cf:
                c_txt = cf.read()
            m_cn = re.search(r"cluster_name:\s*(\S+)", c_txt)
            if m_cn:
                cluster_name = m_cn.group(1).strip()
            if "quorum_device" in c_txt or "device {" in c_txt:
                has_qdevice = True
        except Exception:
            pass

    if shutil.which("pvesh"):
        rc_cs, out_cs = run_cmd(["pvesh", "get", "/cluster/status", "--output-format", "json"], timeout=8)
        if rc_cs == 0 and out_cs:
            try:
                cs_arr = json.loads(out_cs)
                if isinstance(cs_arr, list):
                    for item in cs_arr:
                        if not isinstance(item, dict):
                            continue
                        it_type = str(item.get("type") or "").lower()
                        if it_type == "cluster":
                            is_cluster = True
                            if item.get("name"):
                                cluster_name = str(item.get("name")).strip()
                            quorate = bool(int(item.get("quorate", 1)))
                        elif it_type == "node":
                            n_name = str(item.get("name") or "").strip()
                            if n_name:
                                is_loc = bool(int(item.get("local", 0))) or (n_name.lower() == local_node.lower())
                                if is_loc:
                                    local_node = n_name
                                cluster_nodes_by_name[n_name.lower()] = {
                                    "name": n_name,
                                    "ip": str(item.get("ip") or "").strip(),
                                    "online": bool(int(item.get("online", 1))),
                                    "local": is_loc,
                                    "nodeid": int(item.get("nodeid") or 0),
                                    "cpuPct": 0.0,
                                    "ramPct": 0.0,
                                    "ramUsedGb": 0.0,
                                    "ramMaxGb": 0.0,
                                    "guestCount": 0,
                                    "runningCount": 0,
                                    "uptime": "-",
                                }
            except Exception:
                pass

    if is_cluster and shutil.which("corosync-cfgtool"):
        rc_ring, out_ring = run_cmd(["corosync-cfgtool", "-s"], timeout=4)
        if rc_ring == 0 and out_ring:
            ring_parts = []
            cur_link = ""
            for ln in out_ring.splitlines():
                s = ln.strip()
                m_l = re.match(r"^(?:RING|LINK)\s+ID\s+(\d+)", s, re.IGNORECASE)
                if m_l:
                    cur_link = "Link " + m_l.group(1)
                elif s.lower().startswith("addr") and "=" in s and cur_link:
                    addr_v = s.split("=", 1)[1].strip()
                    ring_parts.append("{0}: {1}".format(cur_link, addr_v))
                elif s.lower().startswith("status") and ":" in s and ring_parts:
                    st_v = s.split(":", 1)[1].strip()
                    if "faulty" in st_v.lower():
                        ring_parts[-1] += " [FAULTY]"
            if ring_parts:
                corosync_rings = " • ".join(ring_parts[:3])

    if not cluster_nodes_by_name:
        cluster_nodes_by_name[local_node.lower()] = {
            "name": local_node,
            "ip": "",
            "online": True,
            "local": True,
            "nodeid": 1,
            "cpuPct": 0.0,
            "ramPct": 0.0,
            "ramUsedGb": 0.0,
            "ramMaxGb": 0.0,
            "guestCount": 0,
            "runningCount": 0,
            "uptime": "-",
        }

    local_storages = []
    shared_storage_names = set()
    raw_guests = []

    # Ein einziger pvesh-Aufruf liefert Nodes, alle VMs/LXCs im Cluster und alle Storages in ~350 ms!
    got_resources = False
    if shutil.which("pvesh"):
        rc_res, out_res = run_cmd(["pvesh", "get", "/cluster/resources", "--output-format", "json"], timeout=12)
        if rc_res == 0 and out_res:
            try:
                res_arr = json.loads(out_res)
                if isinstance(res_arr, list):
                    got_resources = True
                    for r in res_arr:
                        if not isinstance(r, dict):
                            continue
                        rtype = str(r.get("type") or "").lower()
                        rnode = str(r.get("node") or "").strip()
                        if rtype == "node" and rnode:
                            nk = rnode.lower()
                            if nk not in cluster_nodes_by_name:
                                cluster_nodes_by_name[nk] = {
                                    "name": rnode,
                                    "ip": "",
                                    "online": str(r.get("status") or "").lower() == "online",
                                    "local": (nk == local_node.lower()),
                                    "nodeid": 0,
                                    "cpuPct": 0.0,
                                    "ramPct": 0.0,
                                    "ramUsedGb": 0.0,
                                    "ramMaxGb": 0.0,
                                    "guestCount": 0,
                                    "runningCount": 0,
                                    "uptime": "-",
                                }
                            nd = cluster_nodes_by_name[nk]
                            nd["online"] = str(r.get("status") or ("online" if nd["online"] else "offline")).lower() == "online"
                            nd["cpuPct"] = round(float(r.get("cpu") or 0.0) * 100.0, 1)
                            mem_u = float(r.get("mem") or 0.0)
                            mem_m = float(r.get("maxmem") or 0.0)
                            nd["ramUsedGb"] = round(mem_u / (1024.0 ** 3), 1)
                            nd["ramMaxGb"] = round(mem_m / (1024.0 ** 3), 1)
                            nd["ramPct"] = round((mem_u / mem_m) * 100.0, 1) if mem_m > 0 else 0.0
                            nd["uptime"] = format_duration_short(r.get("uptime") or 0)
                        elif rtype == "storage":
                            st_name = str(r.get("storage") or "").strip()
                            is_sh = bool(int(r.get("shared") or 0))
                            if is_sh and st_name:
                                shared_storage_names.add(st_name)
                            if rnode.lower() == local_node.lower() and st_name:
                                d_used = float(r.get("disk") or 0.0)
                                d_max = float(r.get("maxdisk") or 0.0)
                                u_pct = round((d_used / d_max) * 100.0, 1) if d_max > 0 else 0.0
                                local_storages.append({
                                    "name": st_name,
                                    "type": str(r.get("plugintype") or "dir"),
                                    "content": str(r.get("content") or ""),
                                    "shared": is_sh,
                                    "status": str(r.get("status") or "available"),
                                    "usedGb": round(d_used / (1024.0 ** 3), 1),
                                    "totalGb": round(d_max / (1024.0 ** 3), 1),
                                    "usedPct": u_pct,
                                })
                        elif rtype in ("qemu", "lxc"):
                            raw_guests.append(r)
            except Exception:
                pass

    # Fallback falls pvesh /cluster/resources nicht antwortete (z. B. pvedaemon Restart)
    if not got_resources:
        if shutil.which("qm"):
            rc_q, out_q = run_cmd(["qm", "list"], timeout=8)
            if rc_q == 0 and out_q:
                for ln in out_q.splitlines()[1:]:
                    pts = ln.split()
                    if len(pts) >= 3 and pts[0].isdigit():
                        raw_guests.append({
                            "vmid": int(pts[0]),
                            "name": pts[1],
                            "status": pts[2].lower(),
                            "type": "qemu",
                            "node": local_node,
                            "maxmem": int(float(pts[3]) * 1024 * 1024) if len(pts) >= 4 and pts[3].isdigit() else 0,
                        })
        if shutil.which("pct"):
            rc_p, out_p = run_cmd(["pct", "list"], timeout=8)
            if rc_p == 0 and out_p:
                for ln in out_p.splitlines()[1:]:
                    pts = ln.split()
                    if len(pts) >= 2 and pts[0].isdigit():
                        st_v = pts[1].lower()
                        nm_v = pts[-1] if len(pts) >= 3 else ("ct-" + pts[0])
                        raw_guests.append({
                            "vmid": int(pts[0]),
                            "name": nm_v,
                            "status": st_v,
                            "type": "lxc",
                            "node": local_node,
                        })
        if shutil.which("pvesm"):
            rc_s, out_s = run_cmd(["pvesm", "status"], timeout=8)
            if rc_s == 0 and out_s:
                for ln in out_s.splitlines()[1:]:
                    pts = ln.split()
                    if len(pts) >= 6:
                        tot_kb = float(pts[3]) if pts[3].isdigit() else 0.0
                        usd_kb = float(pts[4]) if pts[4].isdigit() else 0.0
                        local_storages.append({
                            "name": pts[0],
                            "type": pts[1],
                            "content": "",
                            "shared": pts[1] in ("nfs", "cifs", "pbs", "rbd", "cephfs", "iscsi"),
                            "status": pts[2],
                            "usedGb": round(usd_kb / (1024.0 ** 2), 1),
                            "totalGb": round(tot_kb / (1024.0 ** 2), 1),
                            "usedPct": round((usd_kb / tot_kb) * 100.0, 1) if tot_kb > 0 else 0.0,
                        })

    local_vms = []
    peer_vms = []

    for g in raw_guests:
        try:
            vmid = int(g.get("vmid") or 0)
        except Exception:
            continue
        if vmid <= 0:
            continue
        gnode = str(g.get("node") or local_node).strip()
        gtype = str(g.get("type") or "qemu").lower()
        gstat = str(g.get("status") or "stopped").lower()
        is_tmpl = bool(int(g.get("template") or 0))
        gname = str(g.get("name") or "{0}-{1}".format(gtype, vmid)).strip()

        nk = gnode.lower()
        if nk in cluster_nodes_by_name and not is_tmpl:
            cluster_nodes_by_name[nk]["guestCount"] += 1
            if gstat == "running":
                cluster_nodes_by_name[nk]["runningCount"] += 1

        ha_info = ha_map.get(vmid)
        ha_state = str(g.get("hastate") or (ha_info.get("state") if ha_info else "") or "").strip()
        if ha_state.lower() in ("none", "ignored"):
            ha_state = ""

        if nk == local_node.lower():
            c_meta = _parse_pve_guest_conf(local_node, gtype, vmid)
            is_tmpl = is_tmpl or bool(c_meta.get("template"))
            mem_u = float(g.get("mem") or 0.0)
            mem_m = float(g.get("maxmem") or 0.0)
            d_max = float(g.get("maxdisk") or 0.0)
            st_id = c_meta["storage"]
            is_shared_disk = (st_id in shared_storage_names) if st_id else False
            eff_cores = int(c_meta.get("cores") or g.get("maxcpu") or 1)
            eff_mem_mb = int(c_meta.get("memory") or (round(mem_m / (1024.0 * 1024.0)) if mem_m > 0 else 0))
            local_vms.append({
                "vmid": vmid,
                "name": gname[:64],
                "type": gtype,
                "status": gstat,
                "template": is_tmpl,
                "cpuPct": round(float(g.get("cpu") or 0.0) * 100.0, 1),
                "vcpus": eff_cores,
                "memoryMb": eff_mem_mb,
                "ramUsedGb": round(mem_u / (1024.0 ** 3), 2),
                "ramMaxGb": round(mem_m / (1024.0 ** 3), 2) if mem_m > 0 else round(eff_mem_mb / 1024.0, 2),
                "ramPct": round((mem_u / mem_m) * 100.0, 1) if mem_m > 0 else 0.0,
                "diskGb": round(d_max / (1024.0 ** 3), 1),
                "uptime": format_duration_short(g.get("uptime") or 0) if gstat == "running" else "-",
                "onboot": c_meta["onboot"],
                "bootOrder": c_meta["bootOrder"],
                "bootOrderLabel": c_meta["bootOrderLabel"],
                "storage": st_id or "-",
                "shared": is_shared_disk,
                "haState": ha_state,
                "replTargets": repl_map.get(vmid, []),
                "pinnedReason": c_meta["pinnedReason"],
                "lock": str(g.get("lock") or c_meta["lock"] or "").strip(),
                "tags": str(g.get("tags") or c_meta.get("tags") or "").strip()[:120],
                "ostype": c_meta["ostype"],
                "vmUuid": c_meta.get("vmUuid") or "",
                "macs": list(c_meta.get("macs") or []),
                "qgaEnabled": bool(c_meta.get("qgaEnabled")),
            })
        else:
            if not is_tmpl:
                peer_vms.append({
                    "vmid": vmid,
                    "name": gname[:48],
                    "type": gtype,
                    "node": gnode,
                    "status": gstat,
                    "haState": ha_state,
                })

    local_vms.sort(key=lambda x: (1 if x["template"] else 0, 0 if x["status"] == "running" else 1, x["bootOrder"], x["vmid"]))
    peer_vms.sort(key=lambda x: (x["node"].lower(), 0 if x["status"] == "running" else 1, x["vmid"]))
    local_storages.sort(key=lambda x: (0 if x["shared"] else 1, x["name"].lower()))

    # ZFS-Pool-Gesundheit (zpool list)
    zfs_pools = []
    storage_healthy = True
    if shutil.which("zpool"):
        rc_z, out_z = run_cmd(["zpool", "list", "-H", "-o", "name,size,alloc,free,cap,health"], timeout=5)
        if rc_z == 0 and out_z:
            for ln in out_z.splitlines():
                pts = ln.strip().split("\t")
                if len(pts) < 6:
                    pts = ln.strip().split()
                if len(pts) >= 6:
                    z_health = pts[5].strip().upper()
                    if z_health != "ONLINE":
                        storage_healthy = False
                    zfs_pools.append({
                        "name": pts[0].strip(),
                        "size": pts[1].strip(),
                        "alloc": pts[2].strip(),
                        "free": pts[3].strip(),
                        "cap": pts[4].strip(),
                        "health": z_health,
                    })

    for st in local_storages:
        if st["status"] not in ("available", "active", "") or (st["totalGb"] > 0 and st["usedPct"] >= 95.0):
            storage_healthy = False

    if os.path.isfile("/proc/mdstat"):
        try:
            with open("/proc/mdstat", "r", encoding="utf-8", errors="ignore") as mf:
                md_txt = mf.read()
            if re.search(r"\[[U_]*_[U_]*\]", md_txt):
                storage_healthy = False
        except Exception:
            pass

    zfs_summary = (
        ", ".join(["{0}: {1} ({2})".format(z["name"], z["health"], z["cap"]) for z in zfs_pools])
        if zfs_pools else ("Alle Storages OK" if storage_healthy else "Storage-Warnung pruefen!")
    )

    # Backup-Historie (vzdump Tasks aus pvesh oder /var/log/pve/tasks/index)
    vm_name_by_id = {str(v["vmid"]): v["name"] for v in local_vms}
    for pv in peer_vms:
        vm_name_by_id.setdefault(str(pv["vmid"]), pv["name"])

    backups = []
    if shutil.which("pvesh"):
        rc_bk, out_bk = run_cmd([
            "pvesh", "get", "/nodes/{0}/tasks".format(local_node),
            "--typefilter", "vzdump", "--limit", "15", "--output-format", "json"
        ], timeout=8)
        if rc_bk == 0 and out_bk:
            try:
                bk_arr = json.loads(out_bk)
                if isinstance(bk_arr, list):
                    bk_arr.sort(key=lambda x: int(x.get("starttime") or 0), reverse=True)
                    for b in bk_arr[:15]:
                        st_epoch = int(b.get("starttime") or 0)
                        en_epoch = int(b.get("endtime") or 0)
                        vid_str = str(b.get("id") or "").strip()
                        raw_st = str(b.get("status") or ("RUNNING" if not en_epoch else "OK")).strip()
                        is_ok = raw_st in ("OK", "RUNNING") or raw_st.startswith("WARNINGS")
                        backups.append({
                            "vmid": vid_str or "Alle",
                            "guestName": vm_name_by_id.get(vid_str, "Sammel-Backup" if not vid_str else ("VM " + vid_str)),
                            "startTime": datetime.fromtimestamp(st_epoch).strftime("%d.%m.%Y %H:%M") if st_epoch > 0 else "-",
                            "startEpoch": st_epoch,
                            "duration": format_duration_short(en_epoch - st_epoch) if (en_epoch > st_epoch and st_epoch > 0) else ("Laeuft..." if not en_epoch else "<1m"),
                            "status": raw_st[:80],
                            "ok": is_ok,
                        })
            except Exception:
                pass

    has_pbs_storage = any(s["type"] == "pbs" for s in local_storages)
    non_tmpl_local = [v for v in local_vms if not v["template"]]
    qm_all = [v for v in non_tmpl_local if v["type"] == "qemu"]
    ct_all = [v for v in non_tmpl_local if v["type"] == "lxc"]
    pve_guests_summary = "{0}/{1} VMs aktiv, {2}/{3} LXCs aktiv".format(
        sum(1 for v in qm_all if v["status"] == "running"), len(qm_all),
        sum(1 for v in ct_all if v["status"] == "running"), len(ct_all)
    )

    now_ep = int(time.time())
    backup_max_age_sec = 36 * 3600
    backup_healthy = True
    if backups:
        latest_ep = int(backups[0].get("startEpoch") or 0)
        recent_window_failed = False
        for b in backups:
            if latest_ep > 0 and (latest_ep - int(b.get("startEpoch") or 0)) <= 86400:
                if not b["ok"]:
                    recent_window_failed = True
                    break
        ok_epochs = [int(b.get("startEpoch") or 0) for b in backups if b.get("ok") and int(b.get("startEpoch") or 0) > 0]
        latest_ok_ep = max(ok_epochs) if ok_epochs else 0
        if recent_window_failed:
            backup_healthy = False
            last_bk_summary = "{0} (FEHLER!)".format(backups[0]["startTime"])
        elif latest_ok_ep <= 0:
            backup_healthy = False
            last_bk_summary = "{0} (Kein OK-Backup!)".format(backups[0]["startTime"])
        elif (now_ep - latest_ok_ep) > backup_max_age_sec:
            backup_healthy = False
            last_bk_summary = "{0} (VERALTET: vor {1}!)".format(
                backups[0]["startTime"], format_duration_short(now_ep - latest_ok_ep)
            )
        else:
            last_bk_summary = "{0} (OK)".format(backups[0]["startTime"])
    else:
        if has_pbs_storage:
            last_bk_summary = "PBS verbunden"
        elif len(non_tmpl_local) > 0:
            backup_healthy = False
            last_bk_summary = "Kein Backup gefunden!"
        else:
            last_bk_summary = "Keine lokalen Gäste"

    sorted_nodes = sorted(cluster_nodes_by_name.values(), key=lambda n: (0 if n["local"] else 1, n["name"].lower()))
    nodes_total = len(sorted_nodes)
    nodes_online = sum(1 for n in sorted_nodes if n["online"])

    # Echte Corosync-Votes via 'pvecm status' auslesen (statt reiner Node-Zaehlung)
    local_votes = 1
    total_online_votes = 0
    quorum_needed = 0
    got_pvecm_votes = False
    if is_cluster and shutil.which("pvecm"):
        rc_cm, out_cm = run_cmd(["pvecm", "status"], timeout=5)
        if rc_cm == 0 and out_cm:
            m_nv = re.search(r"Node votes:\s*(\d+)", out_cm, re.IGNORECASE)
            m_tv = re.search(r"Total votes:\s*(\d+)", out_cm, re.IGNORECASE)
            m_qv = re.search(r"Quorum:\s*(\d+)", out_cm, re.IGNORECASE)
            if "qdevice" in out_cm.lower():
                has_qdevice = True
            if m_tv and m_qv:
                local_votes = int(m_nv.group(1)) if m_nv else 1
                total_online_votes = int(m_tv.group(1))
                quorum_needed = int(m_qv.group(1))
                got_pvecm_votes = (quorum_needed > 0)

    if not is_cluster or nodes_total <= 1:
        quorum_safe_reboot = True
        total_online_votes = 1
        quorum_needed = 1
        votes_after_reboot = 1
    elif got_pvecm_votes:
        votes_after_reboot = max(0, total_online_votes - local_votes)
        quorum_safe_reboot = bool(quorate and (votes_after_reboot >= quorum_needed))
    else:
        total_votes_est = nodes_total + (1 if has_qdevice else 0)
        quorum_needed = (total_votes_est // 2) + 1
        total_online_votes = nodes_online + (1 if has_qdevice else 0)
        votes_after_reboot = max(0, total_online_votes - 1)
        quorum_safe_reboot = bool(quorate and (votes_after_reboot >= quorum_needed))

    has_active_ha = any(
        str(hv.get("state") or "started").lower() not in ("ignored", "disabled", "stopped")
        for hv in ha_map.values()
    ) or any(
        bool(v.get("haState")) and str(v.get("haState")).lower() not in ("none", "ignored", "disabled", "stopped")
        for v in (local_vms + peer_vms)
    )
    ha_reboot_blocked = bool(is_cluster and (not quorum_safe_reboot) and has_active_ha)

    cluster_obj = {
        "isCluster": is_cluster,
        "clusterName": cluster_name or ("PVE-Cluster" if is_cluster else "Standalone"),
        "localNode": local_node,
        "quorate": quorate,
        "hasQDevice": has_qdevice,
        "quorumSafeForReboot": quorum_safe_reboot,
        "hasActiveHa": has_active_ha,
        "haRebootBlocked": ha_reboot_blocked,
        "localVotes": local_votes,
        "totalVotes": total_online_votes,
        "quorumNeeded": quorum_needed,
        "votesAfterReboot": votes_after_reboot,
        "nodesTotal": nodes_total,
        "nodesOnline": nodes_online,
        "corosyncRings": corosync_rings,
        "migrationTargets": [n["name"] for n in sorted_nodes if n["online"] and not n["local"]],
        "nodes": sorted_nodes,
    }

    res_payload = {
        "pveNode": local_node,
        "pveGuests": pve_guests_summary,
        "pveCluster": cluster_obj,
        "pveVmsTotal": len(local_vms),
        "pveVms": local_vms[:150],
        "pvePeerVmsTotal": len(peer_vms),
        "pvePeerVms": peer_vms[:160],
        "pveStorages": local_storages[:40],
        "pveZfsPools": zfs_pools[:16],
        "pveZfsSummary": zfs_summary,
        "pveStorageHealthy": storage_healthy,
        "pveBackups": backups[:15],
        "pveLastBackup": last_bk_summary,
        "pveBackupHealthy": backup_healthy,
    }
    if include_all_internal:
        res_payload["_allLocalVms"] = local_vms
    return res_payload


def detect_gui_environment(vinfo=None):
    if vinfo is None:
        vinfo = detect_virtualization_and_pve()

    de_names = []
    has_x_sessions = False
    has_wl_sessions = False

    if os.path.isdir("/usr/share/xsessions"):
        try:
            xs = [fn for fn in os.listdir("/usr/share/xsessions") if fn.endswith(".desktop")]
            if xs:
                has_x_sessions = True
                joined = " ".join(xs).lower()
                for key, label in (("xfce", "XFCE"), ("gnome", "GNOME"), ("plasma", "KDE"), ("kde", "KDE"), ("mate", "MATE"), ("cinnamon", "Cinnamon"), ("lxqt", "LXQt"), ("lxde", "LXDE")):
                    if key in joined and label not in de_names:
                        de_names.append(label)
        except Exception:
            pass

    if os.path.isdir("/usr/share/wayland-sessions"):
        try:
            ws = [fn for fn in os.listdir("/usr/share/wayland-sessions") if fn.endswith(".desktop")]
            if ws:
                has_wl_sessions = True
                joined = " ".join(ws).lower()
                for key, label in (("gnome", "GNOME"), ("plasma", "KDE"), ("xfce", "XFCE"), ("sway", "Sway")):
                    if key in joined and label not in de_names:
                        de_names.append(label)
        except Exception:
            pass

    for bin_name, label in (
        ("xfce4-session", "XFCE"),
        ("startxfce4", "XFCE"),
        ("gnome-shell", "GNOME"),
        ("plasmashell", "KDE"),
        ("mate-session", "MATE"),
        ("cinnamon-session", "Cinnamon"),
        ("lxsession", "LXDE"),
    ):
        if shutil.which(bin_name) and label not in de_names:
            de_names.append(label)

    dm_name = ""
    dm_file = read_first_line("/etc/X11/default-display-manager")
    if dm_file:
        dm_name = os.path.basename(dm_file).strip()
    else:
        for cand_dm in ("lightdm", "gdm3", "gdm", "sddm", "lxdm"):
            if shutil.which(cand_dm):
                dm_name = cand_dm
                break

    has_gui = bool(de_names or has_x_sessions or has_wl_sessions or dm_name)
    if vinfo.get("linuxKind") in ("lxc", "pve") and not (de_names or has_x_sessions or has_wl_sessions):
        has_gui = False

    if not has_gui:
        return {"hasGui": False, "guiLabel": "Headless (Nur CLI)", "displayManager": ""}

    proto = "X11" if (has_x_sessions or "XFCE" in de_names or dm_name == "lightdm") else ("Wayland/X11" if has_wl_sessions else "GUI")
    de_str = "/".join(de_names[:2]) if de_names else "Desktop"
    dm_suffix = ", {0}".format(dm_name) if dm_name else ""
    return {
        "hasGui": True,
        "guiLabel": "{0} ({1}{2})".format(de_str, proto, dm_suffix),
        "displayManager": dm_name,
    }


def detect_os_labels(vinfo):
    pretty = "Linux"
    distro_id = "linux"
    ver_id = ""
    try:
        if os.path.isfile("/etc/os-release"):
            with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if line.startswith("PRETTY_NAME="):
                        pretty = line.split("=", 1)[1].strip().strip('"').strip("'")
                    elif line.startswith("ID="):
                        distro_id = line.split("=", 1)[1].strip().strip('"').strip("'").lower()
                    elif line.startswith("VERSION_ID="):
                        ver_id = line.split("=", 1)[1].strip().strip('"').strip("'")
    except Exception:
        pass

    short_os = pretty
    if distro_id == "ubuntu":
        short_os = "Ubuntu " + (ver_id or "")
    elif distro_id == "debian":
        deb_ver = read_first_line("/etc/debian_version")
        short_os = "Debian " + (deb_ver if deb_ver and len(deb_ver) <= 8 else (ver_id or ""))
    short_os = short_os.strip()

    kind = vinfo["linuxKind"]
    if kind == "pve":
        pve_lbl = "PVE " + vinfo["pveVerShort"] if vinfo["pveVerShort"] else "Proxmox VE"
        badge_os = "{0} ({1})".format(pve_lbl, short_os)
    elif kind == "lxc":
        badge_os = "{0} (LXC)".format(short_os)
    elif kind == "vm":
        badge_os = "{0} (VM)".format(short_os)
    else:
        badge_os = short_os

    return badge_os[:42], pretty, distro_id


def sample_cpu_usage_and_model():
    cpu_model = ""
    cores = os.cpu_count() or 1
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if "model name" in line and ":" in line:
                    cpu_model = line.split(":", 1)[1].strip()
                    break
                if not cpu_model and "Hardware" in line and ":" in line:
                    cpu_model = line.split(":", 1)[1].strip()
    except Exception:
        pass
    cpu_model = re.sub(r"\s+", " ", cpu_model).strip()
    hw_cpu = "{0} ({1} Cores)".format(cpu_model, cores) if cpu_model else "{0} vCPU/Cores".format(cores)

    def read_stat():
        with open("/proc/stat", "r", encoding="utf-8") as f:
            parts = [int(x) for x in f.readline().split()[1:]]
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        total = sum(parts)
        return idle, total

    pct_str = "-"
    try:
        i1, t1 = read_stat()
        time.sleep(0.35)
        i2, t2 = read_stat()
        dt = max(1, t2 - t1)
        used = max(0, dt - (i2 - i1))
        pct = int(round((used * 100.0) / dt))
        pct_str = "{0}%".format(max(0, min(100, pct)))
    except Exception:
        pass

    return pct_str, hw_cpu


def get_ram_metrics():
    mem = {}
    try:
        with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                if ":" in line:
                    k, v = line.split(":", 1)
                    num = re.findall(r"\d+", v)
                    if num:
                        mem[k.strip()] = int(num[0])
    except Exception:
        pass
    total_kb = mem.get("MemTotal", 0)
    avail_kb = mem.get("MemAvailable", mem.get("MemFree", 0))
    if total_kb <= 0:
        return "-", "-"
    used_kb = max(0, total_kb - avail_kb)
    total_gb = total_kb / (1024.0 * 1024.0)
    used_gb = used_kb / (1024.0 * 1024.0)
    pct = int(round((used_kb * 100.0) / total_kb))
    live_ram = "{0:.1f} / {1:.1f} GB ({2}%)".format(used_gb, total_gb, pct)
    hw_ram = "{0} GB".format(int(round(total_gb)) if total_gb >= 2 else round(total_gb, 1))
    return live_ram, hw_ram


def get_disk_metrics():
    try:
        st = os.statvfs("/")
        total_b = st.f_frsize * st.f_blocks
        avail_b = st.f_frsize * st.f_bavail
        used_b = max(0, total_b - avail_b)
        if total_b > 0:
            total_gb = total_b / (1024.0 ** 3)
            free_gb = avail_b / (1024.0 ** 3)
            used_pct = int(round((used_b * 100.0) / total_b))
            live_disk = "{0:.1f} GB frei ({1}% belegt)".format(free_gb, used_pct)
            hw_disk = "{0:.0f} GB Root-FS (/)".format(total_gb)
            return live_disk, hw_disk
    except Exception:
        pass
    return "-", "-"


def get_uptime_formatted():
    try:
        with open("/proc/uptime", "r", encoding="utf-8") as f:
            sec = int(float(f.read().split()[0]))
        days = sec // 86400
        hours = (sec % 86400) // 3600
        mins = (sec % 3600) // 60
        return "{0} Tg. {1} Std. {2} Min.".format(days, hours, mins)
    except Exception:
        return "-"


def detect_firewall_status(vinfo):
    if vinfo["isPve"] and shutil.which("pve-firewall"):
        rc, out = run_cmd(["pve-firewall", "status"], timeout=5)
        if rc == 0 and "running" in out.lower() and "enabled" in out.lower():
            return "An (PVE)"
    if shutil.which("ufw"):
        rc, out = run_cmd(["ufw", "status"], timeout=5)
        if rc == 0 and "status: active" in out.lower():
            return "An (UFW)"
    if shutil.which("systemctl"):
        for fw_svc, lbl in (("firewalld", "An (firewalld)"), ("nftables", "An (nftables)"), ("netfilter-persistent", "An (iptables)")):
            rc, out = run_cmd(["systemctl", "is-active", fw_svc], timeout=4)
            if rc == 0 and out.strip() == "active":
                return lbl
    if shutil.which("nft"):
        rc, out = run_cmd(["nft", "list", "ruleset"], timeout=5)
        if rc == 0 and ("hook input" in out.lower() and ("drop" in out.lower() or "reject" in out.lower())):
            return "An (nft)"
    if vinfo["linuxKind"] == "lxc":
        return "Host/PVE"
    return "Aus"


def detect_logged_in_users():
    if not shutil.which("who"):
        return ""
    rc, out = run_cmd(["who"], timeout=5)
    if rc != 0 or not out:
        return ""
    users = []
    for line in out.splitlines():
        parts = line.split()
        if parts:
            u = parts[0].strip()
            if u and u not in users:
                users.append(u)
    return ", ".join(users[:3])


def detect_vm_identity_tokens():
    """Liest SMBIOS-UUID und physische/virtio-MAC-Adressen fuer eine eindeutige Zuordnung zwischen Proxmox-VM und RMM-Host."""
    vm_uuid = ""
    raw_u = read_first_line("/sys/class/dmi/id/product_uuid")
    if raw_u and re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", raw_u.strip()):
        vm_uuid = raw_u.strip().lower()

    macs = []
    skip_prefixes = ("lo", "docker", "br-", "veth", "virbr", "cni", "flannel", "cali", "wg", "tailscale", "tun", "tap", "fwbr", "fwpr", "fwln", "vmbr")
    if os.path.isdir("/sys/class/net"):
        try:
            for iface in sorted(os.listdir("/sys/class/net")):
                il = iface.lower()
                if il == "lo" or any(il.startswith(p) for p in skip_prefixes):
                    continue
                addr = read_first_line(os.path.join("/sys/class/net", iface, "address"))
                if addr and re.match(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$", addr.strip()):
                    m_lc = addr.strip().lower()
                    if m_lc not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff") and m_lc not in macs:
                        macs.append(m_lc)
                        if len(macs) >= 8:
                            break
        except Exception:
            pass
    return vm_uuid, macs


def detect_dmi_hardware(vinfo):
    if vinfo["linuxKind"] == "lxc":
        return {
            "hwVendor": "Proxmox / Linux Container",
            "hwModel": "LXC System-Container",
            "hwSerial": "",
            "hwSku": "",
            "hwBiosDate": "",
            "hwFormFactor": "LXC Container",
            "hwVirtual": True,
        }
    vendor = read_first_line("/sys/class/dmi/id/sys_vendor")
    model = read_first_line("/sys/class/dmi/id/product_name")
    serial = read_first_line("/sys/class/dmi/id/product_serial")
    sku = read_first_line("/sys/class/dmi/id/product_sku")
    bios_dt_raw = read_first_line("/sys/class/dmi/id/bios_date")

    bad_tokens = ("to be filled", "default string", "not specified", "none", "0123456789", "system serial number")
    if serial and any(t in serial.lower() for t in bad_tokens):
        serial = ""
    if vinfo["isVirtual"]:
        serial = ""

    bios_iso = ""
    m_us = re.match(r"^(\d{2})/(\d{2})/(\d{4})$", bios_dt_raw)
    if m_us:
        bios_iso = "{0}-{1}-{2}".format(m_us.group(3), m_us.group(1), m_us.group(2))
    elif re.match(r"^\d{4}-\d{2}-\d{2}$", bios_dt_raw):
        bios_iso = bios_dt_raw

    if vinfo["linuxKind"] == "pve":
        ff = "Proxmox VE Hypervisor"
    elif vinfo["isVirtual"]:
        ff = "Virtuelle Maschine ({0})".format(vinfo["virtRaw"].upper())
    else:
        ff = "Linux Server / Appliance"

    return {
        "hwVendor": vendor or ("QEMU/KVM" if vinfo["isVirtual"] else "Linux Hardware"),
        "hwModel": model or ff,
        "hwSerial": serial,
        "hwSku": sku,
        "hwBiosDate": bios_iso,
        "hwFormFactor": ff,
        "hwVirtual": bool(vinfo["isVirtual"]),
    }


def detect_services_needing_restart():
    affected_units = set()
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            maps_path = "/proc/{0}/maps".format(entry)
            cgroup_path = "/proc/{0}/cgroup".format(entry)
            try:
                with open(maps_path, "r", encoding="utf-8", errors="ignore") as mf:
                    maps_txt = mf.read()
                if "(deleted)" not in maps_txt or ".so" not in maps_txt:
                    continue
                has_deleted_lib = False
                for ln in maps_txt.splitlines():
                    if "(deleted)" in ln and ".so" in ln and "/dev/zero" not in ln and "/SYSV" not in ln:
                        has_deleted_lib = True
                        break
                if not has_deleted_lib:
                    continue
                with open(cgroup_path, "r", encoding="utf-8", errors="ignore") as cf:
                    cg_txt = cf.read()
                m_svc = re.search(r"/([A-Za-z0-9_.@-]+\.service)\b", cg_txt)
                if m_svc:
                    svc_name = m_svc.group(1)
                    if svc_name not in ("user@.service",) and not svc_name.startswith("user@"):
                        affected_units.add(svc_name)
            except Exception:
                continue
    except Exception:
        pass
    return sorted(list(affected_units))[:12]


def detect_linux_security_summary(vinfo):
    kernel = ""
    try:
        kernel = os.uname().release
    except Exception:
        pass

    ssh_root = "Unbekannt"
    if os.path.isfile("/etc/ssh/sshd_config"):
        ssh_root = "prohibit-password (Standard)"
        try:
            cfg_lines = []
            for p in ["/etc/ssh/sshd_config"]:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    cfg_lines.extend(f.readlines())
            inc_dir = "/etc/ssh/sshd_config.d"
            if os.path.isdir(inc_dir):
                for fn in sorted(os.listdir(inc_dir)):
                    if fn.endswith(".conf"):
                        with open(os.path.join(inc_dir, fn), "r", encoding="utf-8", errors="ignore") as f:
                            cfg_lines.extend(f.readlines())
            for ln in cfg_lines:
                clean = ln.split("#", 1)[0].strip()
                if clean.lower().startswith("permitrootlogin"):
                    parts = clean.split()
                    if len(parts) >= 2:
                        ssh_root = parts[1]
        except Exception:
            pass
    else:
        ssh_root = "Kein OpenSSH-Server"

    unattended = "Nicht installiert"
    if shutil.which("systemctl"):
        rc_u, out_u = run_cmd(["systemctl", "is-active", "unattended-upgrades"], timeout=4)
        if rc_u == 0 and out_u.strip() == "active":
            unattended = "Aktiv"
        elif os.path.isfile("/etc/apt/apt.conf.d/20auto-upgrades"):
            unattended = "Konfiguriert"

    fail2ban = "Nicht installiert"
    if shutil.which("systemctl") and (shutil.which("fail2ban-client") or os.path.isdir("/etc/fail2ban")):
        rc_f, out_f = run_cmd(["systemctl", "is-active", "fail2ban"], timeout=4)
        fail2ban = "Aktiv" if (rc_f == 0 and out_f.strip() == "active") else "Inaktiv"

    stale_svcs = detect_services_needing_restart()

    return {
        "kernel": kernel,
        "sshRootLogin": ssh_root,
        "unattendedUpgrades": unattended,
        "fail2ban": fail2ban,
        "staleServices": stale_svcs,
    }


# ==============================================================================
# RustDesk Linux Provisioning, Unattended X11/GDM Config & 7-Tage Rotation
# ==============================================================================

def detect_rustdesk_id():
    rd_bin = shutil.which("rustdesk")
    if not rd_bin:
        return ""
    rc, out = run_cmd([rd_bin, "--get-id"], timeout=8, extra_env={"HOME": "/root"})
    if rc == 0 and out:
        for ln in reversed(out.splitlines()):
            cand = ln.strip()
            if re.match(r"^\d{6,15}$", cand):
                return cand
    return ""


def is_rustdesk_session_active():
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open("/proc/{0}/cmdline".format(entry), "rb") as f:
                    raw = f.read()
                if b"rustdesk" in raw and b"--cm" in raw:
                    return True
            except Exception:
                continue
    except Exception:
        pass
    return False


def generate_rustdesk_password(length=16):
    # URL-/CLI-sicheres Format ohne Sonderzeichen wie & # % ! *
    upper = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    lower = "abcdefghijkmnopqrstuvwxyz"
    digits = "23456789"
    all_chars = upper + lower + digits
    rnd = os.urandom(length + 8)
    chars = [
        upper[rnd[0] % len(upper)],
        lower[rnd[1] % len(lower)],
        digits[rnd[2] % len(digits)],
    ]
    for i in range(3, length):
        chars.append(all_chars[rnd[i] % len(all_chars)])
    # Fisher-Yates Shuffle mit os.urandom
    shuf_bytes = os.urandom(length)
    for i in range(length - 1, 0, -1):
        j = shuf_bytes[i] % (i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def build_rustdesk2_toml():
    return (
        "rendezvous_server = '{0}:21116'\n"
        "nat_type = 1\n"
        "serial = 0\n\n"
        "[options]\n"
        "custom-rendezvous-server = '{0}'\n"
        "relay-server = '{1}'\n"
        "api-server = '{2}'\n"
        "key = '{3}'\n"
        "direct-server = 'Y'\n"
        "allow-linux-headless = 'Y'\n"
        "verification-method = 'use-both-passwords'\n"
        "approve-mode = 'password'\n"
        "{4}"
    ).format(RUSTDESK_ID_SERVER, RUSTDESK_RELAY_SERVER, RUSTDESK_API_SERVER, RUSTDESK_PUBLIC_KEY,
             "allow-websocket = 'Y'\n" if RUSTDESK_WEBSOCKET else "")


def build_rustdesk_config_cli_string():
    """Erzeugt den nativen RustDesk --config String (JSON -> URL-safe Base64 ohne '=' -> umgekehrt)."""
    payload = {
        "host": RUSTDESK_ID_SERVER,
        "relay": RUSTDESK_RELAY_SERVER,
        "api": RUSTDESK_API_SERVER,
        "key": RUSTDESK_PUBLIC_KEY,
    }
    raw_json = json.dumps(payload, separators=(",", ":"))
    b64 = base64.urlsafe_b64encode(raw_json.encode("utf-8")).decode("ascii").rstrip("=")
    return b64[::-1]


def stop_all_rustdesk_processes():
    """Stoppt rustdesk.service SOWIE alle laufenden User-Tray/GUI/Server-Prozesse, damit keine leere RAM-Config beim Beenden RustDesk2.toml ueberschreibt."""
    if shutil.which("systemctl"):
        run_cmd(["systemctl", "stop", "rustdesk"], timeout=15)

    my_pid = os.getpid()
    for sig in (signal.SIGTERM, signal.SIGKILL):
        found_any = False
        try:
            for entry in os.listdir("/proc"):
                if not entry.isdigit():
                    continue
                pid = int(entry)
                if pid <= 1 or pid == my_pid:
                    continue
                is_rd = False
                try:
                    comm = read_first_line("/proc/{0}/comm".format(pid)).lower()
                    if comm in ("rustdesk", "rustdesk-tray"):
                        is_rd = True
                    else:
                        exe_target = os.path.basename(os.readlink("/proc/{0}/exe".format(pid))).lower()
                        if exe_target == "rustdesk":
                            is_rd = True
                except Exception:
                    pass
                if is_rd:
                    try:
                        os.kill(pid, sig)
                        found_any = True
                    except Exception:
                        pass
        except Exception:
            pass
        if not found_any:
            break
        time.sleep(1.0 if sig == signal.SIGTERM else 0.3)


def discover_desktop_user_homes():
    """Findet alle lokalen & Domain-Benutzerverzeichnisse inkl. korrekter UID/GID."""
    homes = {}
    if HAS_POSIX_PTY:
        try:
            for pw_ent in pwd.getpwall():
                if pw_ent.pw_uid < 1000 or pw_ent.pw_uid == 65534:
                    continue
                hdir = (pw_ent.pw_dir or "").rstrip("/")
                if hdir and hdir != "/" and os.path.isdir(hdir):
                    homes[hdir] = (pw_ent.pw_uid, pw_ent.pw_gid)
        except Exception:
            pass

    if os.path.isdir("/home"):
        try:
            for name in os.listdir("/home"):
                if name.startswith(".") or name == "lost+found":
                    continue
                cand = os.path.join("/home", name)
                if not os.path.isdir(cand) or os.path.islink(cand):
                    continue
                st_info = os.stat(cand)
                if st_info.st_uid >= 1000 and st_info.st_uid != 65534:
                    homes.setdefault(cand, (st_info.st_uid, st_info.st_gid))
                elif st_info.st_uid == 0:
                    # Moeglicher AD/SSSD Domain-Unterordner wie /home/DOMAIN/user
                    for sub in os.listdir(cand):
                        sub_p = os.path.join(cand, sub)
                        if os.path.isdir(sub_p) and not os.path.islink(sub_p):
                            st_sub = os.stat(sub_p)
                            if st_sub.st_uid >= 1000 and st_sub.st_uid != 65534:
                                homes.setdefault(sub_p, (st_sub.st_uid, st_sub.st_gid))
        except Exception:
            pass

    return [(h, ug[0], ug[1]) for h, ug in sorted(homes.items())]


def is_rustdesk2_toml_complete(toml_path):
    if not os.path.isfile(toml_path):
        return False
    try:
        with open(toml_path, "r", encoding="utf-8", errors="ignore") as f:
            txt = f.read()
        return (
            RUSTDESK_ID_SERVER in txt
            and RUSTDESK_API_SERVER in txt
            and RUSTDESK_PUBLIC_KEY in txt
            and ("allow-websocket = 'Y'" in txt) == RUSTDESK_WEBSOCKET
        )
    except Exception:
        return False


def configure_gdm_xorg_unattended():
    """Deaktiviert Wayland am GDM-Anmeldebildschirm fuer zuverlaessigen Unattended-Zugriff nach Reboot."""
    changed_files = []
    for gdm_cfg in ("/etc/gdm3/custom.conf", "/etc/gdm3/daemon.conf", "/etc/gdm/custom.conf"):
        if not os.path.isfile(gdm_cfg):
            continue
        try:
            with open(gdm_cfg, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            if re.search(r"(?m)^\s*WaylandEnable\s*=\s*false\s*$", content):
                continue
            lines = content.splitlines()
            new_lines = []
            replaced = False
            in_daemon = False
            inserted_in_daemon = False
            for ln in lines:
                stripped = ln.strip()
                if re.match(r"^\[.*\]$", stripped):
                    if in_daemon and not replaced and not inserted_in_daemon:
                        new_lines.append("WaylandEnable=false")
                        inserted_in_daemon = True
                    in_daemon = (stripped.lower() == "[daemon]")
                    new_lines.append(ln)
                    continue
                if re.match(r"^#?\s*WaylandEnable\s*=", stripped, re.IGNORECASE):
                    new_lines.append("WaylandEnable=false")
                    replaced = True
                else:
                    new_lines.append(ln)
            if not replaced and not inserted_in_daemon:
                if in_daemon:
                    new_lines.append("WaylandEnable=false")
                else:
                    new_lines.extend(["", "[daemon]", "WaylandEnable=false"])
            tmp_gdm = gdm_cfg + ".rmm.tmp"
            with open(tmp_gdm, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(new_lines) + "\n")
            os.chmod(tmp_gdm, 0o644)
            os.replace(tmp_gdm, gdm_cfg)
            changed_files.append(gdm_cfg)
        except Exception as ex:
            log_msg("[WARN] GDM-Konfiguration ({0}) konnte nicht angepasst werden: {1}".format(gdm_cfg, ex))
    return changed_files


def write_rustdesk_files_offline(sync_root_toml1_to_users=False):
    """Schreibt RustDesk2.toml (und optional RustDesk.toml fuer identische ID/Passwort vor & nach XFCE-Login) bei gestoppten RustDesk-Prozessen."""
    toml2_text = build_rustdesk2_toml()

    # 1. Root-Dienstprofil (/root/.config/rustdesk/RustDesk2.toml)
    root_rd_dir = "/root/.config/rustdesk"
    os.makedirs(root_rd_dir, exist_ok=True)
    root_toml2 = os.path.join(root_rd_dir, "RustDesk2.toml")
    with open(root_toml2, "w", encoding="utf-8", newline="\n") as f:
        f.write(toml2_text)
    os.chmod(root_toml2, 0o600)

    root_toml1_content = ""
    root_toml1 = os.path.join(root_rd_dir, "RustDesk.toml")
    if sync_root_toml1_to_users and os.path.isfile(root_toml1):
        try:
            with open(root_toml1, "r", encoding="utf-8", errors="ignore") as f:
                root_toml1_content = f.read()
        except Exception:
            root_toml1_content = ""

    # 2. /etc/skel fuer zukuenftige Desktop-Benutzer (nur RustDesk2.toml!)
    try:
        skel_dir = "/etc/skel/.config/rustdesk"
        os.makedirs(skel_dir, exist_ok=True)
        skel_toml2 = os.path.join(skel_dir, "RustDesk2.toml")
        with open(skel_toml2, "w", encoding="utf-8", newline="\n") as f:
            f.write(toml2_text)
        os.chmod(skel_toml2, 0o644)
    except Exception:
        pass

    # 3. Alle bestehenden Desktop-Benutzer: Privilegien per fork()+setgid()+setuid() VOLLSTAENDIG auf den Zielbenutzer droppen
    #    UND O_NOFOLLOW erzwingen (verhindert zu 100% Symlink-/Hardlink-/TOCTOU-Privilege-Escalation durch lokale User!)
    if HAS_POSIX_PTY and hasattr(os, "fork"):
        for hdir, uid, gid in discover_desktop_user_homes():
            pid = os.fork()
            if pid == 0:
                try:
                    if hasattr(os, "setgroups"):
                        os.setgroups([])
                    os.setgid(gid)
                    os.setuid(uid)
                    os.umask(0o077)

                    nofollow_flag = getattr(os, "O_NOFOLLOW", 0)

                    def ensure_user_dir_safe(dpath):
                        cur = hdir
                        rel = os.path.relpath(dpath, hdir)
                        if rel.startswith(".."):
                            return False
                        for part in rel.split(os.sep):
                            if not part or part == ".":
                                continue
                            cur = os.path.join(cur, part)
                            if os.path.islink(cur):
                                return False
                            if not os.path.exists(cur):
                                os.mkdir(cur, 0o700)
                            elif not os.path.isdir(cur):
                                return False
                        return True

                    def write_user_file_safe(fpath, content_str):
                        if os.path.islink(fpath):
                            return
                        tmp_u = fpath + ".rmm." + str(os.getpid())
                        if os.path.lexists(tmp_u):
                            os.unlink(tmp_u)
                        ufd = os.open(tmp_u, os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow_flag, 0o600)
                        with os.fdopen(ufd, "wb") as uf:
                            uf.write(content_str.encode("utf-8"))
                        os.replace(tmp_u, fpath)

                    target_dirs = [os.path.join(hdir, ".config", "rustdesk")]
                    flatpak_base = os.path.join(hdir, ".var", "app", "com.rustdesk.RustDesk", "config")
                    if os.path.isdir(flatpak_base) and not os.path.islink(flatpak_base):
                        target_dirs.append(os.path.join(flatpak_base, "rustdesk"))
                    snap_base = os.path.join(hdir, "snap", "rustdesk", "current", ".config")
                    if os.path.isdir(snap_base) and not os.path.islink(snap_base):
                        target_dirs.append(os.path.join(snap_base, "rustdesk"))

                    for u_rd_dir in target_dirs:
                        if ensure_user_dir_safe(u_rd_dir):
                            write_user_file_safe(os.path.join(u_rd_dir, "RustDesk2.toml"), toml2_text)
                            if root_toml1_content:
                                write_user_file_safe(os.path.join(u_rd_dir, "RustDesk.toml"), root_toml1_content)
                except Exception:
                    os._exit(1)
                os._exit(0)
            else:
                try:
                    os.waitpid(pid, 0)
                except Exception:
                    pass

    # 4. Systemd-Override fuer zuverlaessigen Start mit Display-Manager (LightDM / XFCE / GDM / SDDM)
    if os.path.isdir("/etc/systemd/system"):
        try:
            dropin_dir = "/etc/systemd/system/rustdesk.service.d"
            os.makedirs(dropin_dir, exist_ok=True)
            override_file = os.path.join(dropin_dir, "override.conf")
            override_txt = (
                "[Unit]\n"
                "After=network-online.target systemd-user-sessions.service display-manager.service\n"
                "Wants=network-online.target\n\n"
                "[Service]\n"
                "Restart=always\n"
                "RestartSec=5\n"
            )
            with open(override_file, "w", encoding="utf-8", newline="\n") as f:
                f.write(override_txt)
            os.chmod(override_file, 0o644)
        except Exception:
            pass


ROOT_RUSTDESK_TOML1 = "/root/.config/rustdesk/RustDesk.toml"


def read_rustdesk_password_line(toml_path=ROOT_RUSTDESK_TOML1):
    """Liefert die (verschluesselte) password-Zeile einer RustDesk.toml, leer wenn nicht vorhanden."""
    try:
        with open(toml_path, "r", encoding="utf-8", errors="ignore") as f:
            for ln in f:
                if re.match(r"^\s*password\s*=", ln):
                    return ln.strip()
    except Exception:
        pass
    return ""


def set_rustdesk_password_verified(rd_bin, target_pwd, require_change, attempts=5):
    """Setzt das Passwort per IPC und prueft, dass der Dienst es wirklich uebernommen hat.

    'rustdesk --password' liefert auch dann rc=0, wenn der Dienst (IPC) noch nicht bereit war und nichts
    gespeichert wurde. Deshalb: Ausgabe auf 'Done' pruefen und bei einem neuen Passwort (require_change)
    zusaetzlich abwarten, bis sich die password-Zeile in der Root-RustDesk.toml aendert.
    """
    before_line = read_rustdesk_password_line()
    last_out = ""
    for attempt in range(1, attempts + 1):
        rc_pw, out_pw = run_cmd([rd_bin, "--password", target_pwd], timeout=15, extra_env={"HOME": "/root"})
        last_out = (out_pw or "").strip()
        if rc_pw == 0 and "done" in last_out.lower():
            if not require_change:
                return True
            for _ in range(10):
                cur_line = read_rustdesk_password_line()
                if cur_line and cur_line != before_line:
                    return True
                time.sleep(0.5)
        # Dienst noch nicht bereit oder Passwort nicht persistiert: Dienst sicherstellen und erneut versuchen
        if shutil.which("systemctl"):
            run_cmd(["systemctl", "start", "rustdesk"], timeout=25)
        time.sleep(2.0 * attempt)
    log_msg("[WARN] RustDesk-Passwort konnte nicht verifiziert gesetzt werden (letzte Ausgabe: {0})".format(last_out[:200] or "-"))
    return False


def apply_rustdesk_full_sync(rd_bin, target_pwd, require_change=True):
    """3-Phasen-Provisioning: Stop -> Offline TOML -> Service + --config + --password -> Offline Sync auf User-Profile -> Start.

    Liefert (ok, rd_id). ok ist nur True, wenn das Passwort nachweislich im Dienst gespeichert ist; erst dann
    duerfen state.json und der RMM-Server das neue Passwort erhalten.
    """
    configure_gdm_xorg_unattended()

    # Phase 1: Alle laufenden RustDesk-Instanzen beenden, damit keine leere RAM-Config beim Stoppen zurueckgeschrieben wird
    stop_all_rustdesk_processes()
    write_rustdesk_files_offline(sync_root_toml1_to_users=False)

    # Phase 2: Dienst starten, --config & --password ueber IPC setzen und Registrierung bei RustDesk-Server abwarten
    if shutil.which("systemctl"):
        run_cmd(["systemctl", "daemon-reload"], timeout=15)
        run_cmd(["systemctl", "enable", "--now", "rustdesk"], timeout=25)
        time.sleep(2.5)

    cfg_str = build_rustdesk_config_cli_string()
    run_cmd([rd_bin, "--config", cfg_str], timeout=12, extra_env={"HOME": "/root"})
    pw_ok = set_rustdesk_password_verified(rd_bin, target_pwd, require_change)
    verified_line = read_rustdesk_password_line() if pw_ok else ""

    rd_id = ""
    for i in range(6):
        rd_id = detect_rustdesk_id()
        if rd_id:
            break
        time.sleep(2.0)

    # Phase 3: Kurzer Lock-In-Sync (kopiert verifizierte RustDesk2.toml + RustDesk.toml inkl. ID & Passwort-Hash auf alle Desktop-Benutzer)
    stop_all_rustdesk_processes()
    write_rustdesk_files_offline(sync_root_toml1_to_users=True)

    if shutil.which("systemctl"):
        run_cmd(["systemctl", "start", "rustdesk"], timeout=25)
        time.sleep(2.0)

    if not rd_id:
        for _ in range(3):
            rd_id = detect_rustdesk_id()
            if rd_id:
                break
            time.sleep(1.5)

    # Nach dem Neustart darf der Dienst die verifizierte Passwortzeile nicht durch einen alten RAM-Stand ersetzt haben
    if pw_ok and verified_line and read_rustdesk_password_line() != verified_line:
        log_msg("[WARN] RustDesk hat die Passwortzeile nach dem Neustart veraendert; Passwort wird als nicht gesetzt behandelt.")
        pw_ok = False

    return pw_ok, rd_id


_last_rd_auto_upg_epoch = 0
_last_rd_release_check_epoch = 0
_last_rd_pwd_fail_epoch = 0
RUSTDESK_PWD_RETRY_BACKOFF_SEC = 1800


def refresh_rustdesk_release():
    """Uebernimmt die auf dem RMM-Server freigegebene RustDesk-Version samt Pruefsummen."""
    global RUSTDESK_VERSION, RUSTDESK_DEB_SHA256
    try:
        code, raw, _ = http_request("/rustdesk-client.json", timeout=15)
        data = json.loads(raw) if code == 200 and raw else {}
        version, sums = str(data.get("version") or ""), data.get("deb") or {}
        if re.match(r"^[0-9]+(\.[0-9]+){1,3}$", version) and sums and all(
            re.match(r"^rustdesk-[A-Za-z0-9._-]+\.deb$", str(k)) and re.match(r"^[0-9a-f]{64}$", str(v)) for k, v in sums.items()
        ):
            RUSTDESK_VERSION, RUSTDESK_DEB_SHA256 = version, sums
    except Exception as ex:
        log_msg("RustDesk-Versionsabfrage nicht moeglich: {0}".format(ex))


def get_installed_rustdesk_version():
    """Liest die exakt installierte Debian-Paketversion von RustDesk via dpkg-query (ohne GTK-Start)."""
    if shutil.which("dpkg-query"):
        rc, out = run_cmd(["dpkg-query", "-W", "-f=${Version}", "rustdesk"], timeout=5)
        if rc == 0 and out:
            return out.strip()
    return ""


def download_and_install_rustdesk_deb():
    arch_raw = ""
    try:
        arch_raw = os.uname().machine.lower()
    except Exception:
        pass
    if arch_raw in ("x86_64", "amd64"):
        deb_name = "rustdesk-{0}-x86_64.deb".format(RUSTDESK_VERSION)
    elif arch_raw in ("aarch64", "arm64"):
        deb_name = "rustdesk-{0}-aarch64.deb".format(RUSTDESK_VERSION)
    elif arch_raw.startswith("armv7") or arch_raw == "armhf":
        deb_name = "rustdesk-{0}-armv7-sciter.deb".format(RUSTDESK_VERSION)
    else:
        return False, "Nicht unterstuetzte CPU-Architektur fuer RustDesk: {0}".format(arch_raw or "unbekannt")

    dl_url = "https://github.com/rustdesk/rustdesk/releases/download/{0}/{1}".format(RUSTDESK_VERSION, deb_name)
    logs = []
    apt_env = {
        "DEBIAN_FRONTEND": "noninteractive",
        "NEEDRESTART_MODE": "a",
        "APT_LISTCHANGES_FRONTEND": "none",
    }

    fd, tmp_deb = tempfile.mkstemp(prefix="rustdesk-", suffix=".deb", dir="/tmp")
    os.close(fd)
    try:
        log_msg("Lade RustDesk {0} von {1} herunter...".format(RUSTDESK_VERSION, dl_url))
        ctx = ssl.create_default_context()
        req = urllib.request.Request(dl_url, headers={"User-Agent": "CRMM-LinuxAgent/{0}".format(AGENT_VERSION)})
        with urllib.request.urlopen(req, timeout=180, context=ctx) as resp, open(tmp_deb, "wb") as out_f:
            shutil.copyfileobj(resp, out_f)
        os.chmod(tmp_deb, 0o644)

        expected_deb_sha = RUSTDESK_DEB_SHA256.get(deb_name, "").strip().lower()
        if not expected_deb_sha:
            raise RuntimeError("Keine Pruefsumme fuer {0} bekannt".format(deb_name))
        else:
            h_deb = hashlib.sha256()
            with open(tmp_deb, "rb") as vf:
                while True:
                    chunk = vf.read(65536)
                    if not chunk:
                        break
                    h_deb.update(chunk)
            actual_deb_sha = h_deb.hexdigest().lower()
            if actual_deb_sha != expected_deb_sha:
                raise RuntimeError("SHA-256 Pruefsumme fuer {0} ungueltig ({1} != {2})!".format(deb_name, actual_deb_sha, expected_deb_sha))
            logs.append("[sha256-verify] {0} OK ({1})".format(deb_name, actual_deb_sha))

        # Vor dem Paket-Upgrade alle alten RustDesk-Prozesse (z.B. offenes 1.5.1 Fenster) schliessen & Config sichern
        stop_all_rustdesk_processes()
        try:
            write_rustdesk_files_offline(sync_root_toml1_to_users=True)
        except Exception:
            pass

        rc_u, out_u = run_cmd(["apt-get", "update", "-qq", "-o", "DPkg::Lock::Timeout=120"], timeout=240, extra_env=apt_env)
        logs.append("[apt-get update] rc={0}\n{1}".format(rc_u, out_u))

        rc_i, out_i = run_cmd(
            [
                "apt-get", "install", "-y", "--allow-downgrades",
                "-o", "DPkg::Lock::Timeout=180",
                "-o", "Dpkg::Options::=--force-confdef",
                "-o", "Dpkg::Options::=--force-confold",
                tmp_deb,
            ],
            timeout=900,
            extra_env=apt_env
        )
        logs.append("[apt-get install {0}] rc={1}\n{2}".format(deb_name, rc_i, out_i))
        new_deb_ver = get_installed_rustdesk_version()
        if rc_i != 0 and not new_deb_ver.startswith(RUSTDESK_VERSION):
            return False, "\n".join(logs)
        return True, "\n".join(logs)
    except Exception as ex:
        return False, "Fehler beim Download/Upgrade von RustDesk {0}: {1}\n{2}".format(RUSTDESK_VERSION, ex, "\n".join(logs))
    finally:
        try:
            if os.path.exists(tmp_deb):
                os.remove(tmp_deb)
        except Exception:
            pass


def ensure_rustdesk_configured_and_rotated(force_reapply=False):
    global _last_rd_auto_upg_epoch, _last_rd_release_check_epoch, _last_rd_pwd_fail_epoch
    if not RUSTDESK_ID_SERVER or not RUSTDESK_PUBLIC_KEY:
        return "", ""
    rd_bin = shutil.which("rustdesk")
    if not rd_bin:
        return "", ""

    st = load_state()
    now_ts = int(time.time())

    # Automatisches Versions-Upgrade (Version gibt der RMM-Server vor), sofern keine aktive Sitzung (--cm) laeuft:
    inst_ver = get_installed_rustdesk_version()
    if force_reapply or (now_ts - _last_rd_release_check_epoch) >= 3600:
        _last_rd_release_check_epoch = now_ts
        refresh_rustdesk_release()
    if inst_ver and not inst_ver.startswith(RUSTDESK_VERSION) and not is_rustdesk_session_active():
        if force_reapply or (now_ts - _last_rd_auto_upg_epoch) >= 3600:
            _last_rd_auto_upg_epoch = now_ts
            log_msg("Aktualisiere installiertes RustDesk-Paket automatisch von v{0} auf v{1}...".format(inst_ver, RUSTDESK_VERSION))
            ok_u, log_u = download_and_install_rustdesk_deb()
            if ok_u:
                force_reapply = True
                rd_bin = shutil.which("rustdesk") or rd_bin
                log_msg("RustDesk erfolgreich auf v{0} aktualisiert.".format(get_installed_rustdesk_version() or RUSTDESK_VERSION))
            else:
                log_msg("[WARN] Automatisches RustDesk-Upgrade fehlgeschlagen: {0}".format(log_u[:250]))

    need_cfg_sync = force_reapply or (not is_rustdesk2_toml_complete("/root/.config/rustdesk/RustDesk2.toml"))
    if not need_cfg_sync:
        for hdir, _, _ in discover_desktop_user_homes():
            u_t2 = os.path.join(hdir, ".config", "rustdesk", "RustDesk2.toml")
            u_t1 = os.path.join(hdir, ".config", "rustdesk", "RustDesk.toml")
            if not is_rustdesk2_toml_complete(u_t2) or not os.path.isfile(u_t1):
                need_cfg_sync = True
                break

    cur_pwd = str(st.get("rustdeskPwd") or "").strip()
    upd_epoch = 0
    try:
        upd_epoch = int(st.get("rustdeskPwdUpdatedEpoch") or 0)
    except Exception:
        upd_epoch = 0

    is_expired = (not cur_pwd) or (len(cur_pwd) < 12) or ((now_ts - upd_epoch) >= (RUSTDESK_ROTATE_DAYS * 86400))

    in_backoff = (not force_reapply) and (now_ts - _last_rd_pwd_fail_epoch) < RUSTDESK_PWD_RETRY_BACKOFF_SEC
    if (need_cfg_sync or is_expired) and not in_backoff and not is_rustdesk_session_active():
        target_pwd = generate_rustdesk_password(16) if is_expired else cur_pwd
        ok_pw, rd_id = apply_rustdesk_full_sync(rd_bin, target_pwd, require_change=(target_pwd != cur_pwd))
        if not ok_pw:
            _last_rd_pwd_fail_epoch = now_ts
            # Altes Passwort bleibt in state.json und auf dem Server gueltig; naechster Durchlauf versucht es erneut.
            log_msg("[WARN] RustDesk-Passwort nicht uebernommen - state.json bleibt unveraendert, neuer Versuch in 30 Minuten.")
        if ok_pw:
            cur_pwd = target_pwd
            if is_expired or upd_epoch == 0:
                upd_epoch = now_ts
            def _save_rd(cur_st):
                cur_st["rustdeskPwd"] = cur_pwd
                cur_st["rustdeskPwdUpdatedEpoch"] = upd_epoch
            update_state_keys_atomic(_save_rd)
        return rd_id, cur_pwd

    rd_id = detect_rustdesk_id()
    return rd_id, cur_pwd


def install_or_repair_rustdesk_linux():
    if not RUSTDESK_ID_SERVER or not RUSTDESK_PUBLIC_KEY:
        return False, "RustDesk ist auf dem RMM-Server nicht konfiguriert (RMM_RUSTDESK_HOST / RMM_RUSTDESK_KEY)."
    vinfo = detect_virtualization_and_pve()
    refresh_rustdesk_release()
    cur_ver = get_installed_rustdesk_version()
    need_pkg_install = (shutil.which("rustdesk") is None) or (not cur_ver.startswith(RUSTDESK_VERSION))

    logs = []
    if need_pkg_install:
        ok_dl, dl_log = download_and_install_rustdesk_deb()
        logs.append(dl_log)
        if not ok_dl:
            return False, "\n".join(logs)
    else:
        logs.append("RustDesk v{0} ist bereits installiert – aktualisiere & synchronisiere Server-/Key-Profile.".format(cur_ver))

    gdm_touched = configure_gdm_xorg_unattended()
    if gdm_touched:
        logs.append("GDM WaylandEnable=false gesetzt in: {0} (aktiv ab naechstem Reboot)".format(", ".join(gdm_touched)))

    rd_id, rd_pwd = ensure_rustdesk_configured_and_rotated(force_reapply=True)
    final_ver = get_installed_rustdesk_version() or RUSTDESK_VERSION
    gui_info = detect_gui_environment(vinfo)
    toml_ok = is_rustdesk2_toml_complete("/root/.config/rustdesk/RustDesk2.toml")
    summary = (
        "RustDesk v{0} konfiguriert fuer {1} (ID: {2}, GUI: {3}, Config verifiziert: {4}, Passwort gesetzt: {5}).\n{6}"
    ).format(
        final_ver,
        RUSTDESK_ID_SERVER,
        rd_id or "wird registriert",
        gui_info.get("guiLabel", "-"),
        "Ja" if toml_ok else "Nein",
        "Ja" if rd_pwd else "Nein",
        "\n".join(logs)
    )
    return toml_ok, summary


# ==============================================================================
# APT & System Telemetry
# ==============================================================================

def parse_dpkg_recent_updates(limit=30):
    entries = []
    seen = set()
    log_files = ["/var/log/dpkg.log", "/var/log/dpkg.log.1"]
    lines_all = []
    for lf in log_files:
        if os.path.isfile(lf):
            try:
                with open(lf, "r", encoding="utf-8", errors="ignore") as f:
                    lines_all.extend(f.readlines()[-2500:])
            except Exception:
                pass

    for ln in reversed(lines_all):
        m = re.match(r"^(\d{4}-\d{2}-\d{2})\s+\d{2}:\d{2}:\d{2}\s+(upgrade|install)\s+([^\s:]+)(?::\S+)?\s+(\S+)\s+(\S+)", ln.strip())
        if not m:
            continue
        dt_iso, act, pkg_name, old_v, new_v = m.groups()
        pkg_clean = pkg_name.strip().lower()
        if pkg_clean in seen:
            continue
        seen.add(pkg_clean)
        dt_ch = "{0}.{1}.{2}".format(dt_iso[8:10], dt_iso[5:7], dt_iso[0:4])
        entries.append({
            "id": pkg_clean,
            "version": "{0} ({1})".format(new_v, dt_ch),
            "dateIso": dt_iso,
            "dateCh": dt_ch,
        })
        if len(entries) >= limit:
            break

    last_summary = "Keine APT-Historie"
    if entries:
        newest_dt = entries[0]["dateCh"]
        same_day_cnt = sum(1 for e in entries if e["dateCh"] == newest_dt)
        last_summary = "APT ({0}) • {1}".format(newest_dt, entries[0]["id"])
        if same_day_cnt > 1:
            last_summary = "APT-Patch ({0}) • {1}+ Pakete".format(newest_dt, same_day_cnt)

    client_updates = [{"id": e["id"], "version": e["version"]} for e in entries]
    return client_updates, last_summary


def check_reboot_required(vinfo, stale_svcs):
    if os.path.isfile("/var/run/reboot-required"):
        pkgs = ""
        if os.path.isfile("/var/run/reboot-required.pkgs"):
            try:
                with open("/var/run/reboot-required.pkgs", "r", encoding="utf-8", errors="ignore") as f:
                    p_list = [x.strip() for x in f.read().splitlines() if x.strip()]
                if p_list:
                    pkgs = ", ".join(p_list[:4])
            except Exception:
                pass
        return True, ("System-Neustart angefordert" + (" ({0})".format(pkgs) if pkgs else ""))

    if vinfo["linuxKind"] != "lxc":
        try:
            running_k = os.uname().release
            if os.path.isdir("/boot"):
                vmlinuz_files = [fn[len("vmlinuz-"):] for fn in os.listdir("/boot") if fn.startswith("vmlinuz-")]
                if vmlinuz_files and running_k in vmlinuz_files:
                    def k_sort_key(ver):
                        nums = [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", ver)]
                        return nums
                    newest_k = sorted(vmlinuz_files, key=k_sort_key)[-1]
                    if newest_k != running_k:
                        flav_run = running_k.split("-")[-1]
                        flav_new = newest_k.split("-")[-1]
                        if flav_run == flav_new:
                            return True, "Neuer Kernel installiert ({0} -> {1})".format(running_k, newest_k)
        except Exception:
            pass
    else:
        critical = [s for s in stale_svcs if any(k in s for k in ("dbus", "systemd-journald", "systemd-logind", "ssh"))]
        if len(critical) >= 2:
            return True, "Container-Neustart empfohlen ({0})".format(", ".join(critical[:3]))

    return False, ""


def scan_apt_pending_updates(do_apt_update=False, vinfo=None, stale_svcs=None):
    if do_apt_update and shutil.which("apt-get"):
        run_cmd(
            ["apt-get", "update", "-q", "-o", "DPkg::Lock::Timeout=120"],
            timeout=240,
            extra_env={"DEBIAN_FRONTEND": "noninteractive"}
        )

    pending = []
    sec_count = 0
    if shutil.which("apt-get"):
        rc, out = run_cmd(
            ["apt-get", "-s", "dist-upgrade", "-o", "DPkg::Lock::Timeout=30"],
            timeout=90,
            extra_env={"DEBIAN_FRONTEND": "noninteractive"}
        )
        if rc == 0 and out:
            for ln in out.splitlines():
                if not ln.startswith("Inst "):
                    continue
                m = re.match(r"^Inst\s+(\S+)\s+(?:\[([^\]]+)\]\s+)?\(([^\s\)]+)(?:\s+([^\)]*))?\)", ln.strip())
                if not m:
                    continue
                pkg_id, old_ver, new_ver, origin_raw = m.groups()
                origin_clean = (origin_raw or "").strip()
                origin_clean = re.sub(r"\s*\[[^\]]+\]\s*$", "", origin_clean).strip()
                is_sec = bool(re.search(r"security", origin_clean, re.IGNORECASE))
                if is_sec:
                    sec_count += 1
                ver_label = "{0} -> {1}".format(old_ver, new_ver) if old_ver else new_ver
                if is_sec:
                    ver_label += " [SECURITY]"
                pending.append({
                    "id": pkg_id.strip(),
                    "version": ver_label[:90],
                    "title": (origin_clean or "APT Repository")[:110],
                })

    pending.sort(key=lambda x: (0 if "[SECURITY]" in x.get("version", "") else 1, x.get("id", "")))

    if vinfo is None:
        vinfo = detect_virtualization_and_pve()
    if stale_svcs is None:
        stale_svcs = detect_services_needing_restart()

    reboot_req, reboot_reason = check_reboot_required(vinfo, stale_svcs)

    return {
        "osFamily": "linux",
        "rebootRequired": "Ja" if reboot_req else "Nein",
        "rebootReason": reboot_reason,
        "securityCount": sec_count,
        "scannedAt": datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
        "pendingUpdates": pending[:200],
    }


def collect_full_telemetry(do_apt_update=False):
    vinfo = detect_virtualization_and_pve()
    gui_info = detect_gui_environment(vinfo)
    badge_os, pretty_os, distro_id = detect_os_labels(vinfo)
    cpu_pct, hw_cpu = sample_cpu_usage_and_model()
    live_ram, hw_ram = get_ram_metrics()
    live_disk, hw_disk = get_disk_metrics()
    uptime_str = get_uptime_formatted()
    fw_str = detect_firewall_status(vinfo)
    users_str = detect_logged_in_users()
    dmi = detect_dmi_hardware(vinfo)
    vm_uuid_tok, mac_toks = detect_vm_identity_tokens()
    sec = detect_linux_security_summary(vinfo)
    rd_id, rd_pwd = ensure_rustdesk_configured_and_rotated(force_reapply=False)
    recent_updates, last_upd_summary = parse_dpkg_recent_updates(limit=30)
    pending_obj = scan_apt_pending_updates(do_apt_update=do_apt_update, vinfo=vinfo, stale_svcs=sec["staleServices"])

    sysinfo = {
        "os": badge_os,
        "osFull": pretty_os,
        "osFamily": "linux",
        "distro": distro_id,
        "linuxKind": vinfo["linuxKind"],
        "virtType": vinfo["virtRaw"],
        "guiEnv": gui_info["guiLabel"],
        "hasGui": gui_info["hasGui"],
        "agentVersion": AGENT_VERSION,
        "kernel": sec["kernel"],
        "cpu": cpu_pct,
        "ram": live_ram,
        "disk": live_disk,
        "uptime": uptime_str,
        "firewall": fw_str,
        "user": users_str,
        "lastUpdate": last_upd_summary,
        "sshRootLogin": sec["sshRootLogin"],
        "unattendedUpgrades": sec["unattendedUpgrades"],
        "fail2ban": sec["fail2ban"],
        "staleServices": ", ".join(sec["staleServices"]) if sec["staleServices"] else "Keine",
        "rebootReason": pending_obj.get("rebootReason", ""),
        "pveVersion": vinfo["pveVerFull"],
        "pveGuests": vinfo["pveGuests"],
        "hwVendor": dmi["hwVendor"],
        "hwModel": dmi["hwModel"],
        "hwSerial": dmi["hwSerial"],
        "hwSku": dmi["hwSku"],
        "hwBiosDate": dmi["hwBiosDate"],
        "hwFormFactor": dmi["hwFormFactor"],
        "hwVirtual": dmi["hwVirtual"],
        "hwCpu": hw_cpu,
        "hwRamGb": hw_ram,
        "hwDisk": hw_disk,
        "localHostname": socket.gethostname().strip(),
        "vmUuid": vm_uuid_tok,
        "macs": mac_toks,
    }
    if vinfo["isPve"]:
        try:
            pve_data = collect_pve_cockpit_data(include_all_internal=True)
            all_local_vms = pve_data.pop("_allLocalVms", None) or pve_data.get("pveVms") or []
            sysinfo.update(pve_data)
            try:
                lxc_apps, lxc_summary = discover_pve_lxc_containers_phase2(
                    local_node=pve_data.get("pveNode") or _resolve_local_pve_node(),
                    local_vms=all_local_vms,
                    pve_storages=pve_data.get("pveStorages") or [],
                    force_refresh=False,
                )
                sysinfo["pveLxcApps"] = lxc_apps
                sysinfo["pveLxcAppsSummary"] = lxc_summary
            except Exception as lxc_ex:
                log_msg("PVE-LXC-App-Telemetrie Hinweis: {0}".format(lxc_ex))
            try:
                vm_apps, vm_summary = discover_pve_linux_vms_qga(
                    local_node=pve_data.get("pveNode") or _resolve_local_pve_node(),
                    local_vms=all_local_vms,
                    pve_storages=pve_data.get("pveStorages") or [],
                    force_refresh=False,
                )
                sysinfo["pveVmApps"] = vm_apps
                sysinfo["pveVmAppsSummary"] = vm_summary
            except Exception as vm_ex:
                log_msg("PVE-LinuxVM-Telemetrie Hinweis: {0}".format(vm_ex))
        except Exception as pve_ex:
            log_msg("PVE-Telemetrie Hinweis: {0}".format(pve_ex))

    try:
        docker_meta, docker_stacks = discover_local_docker_stacks(force_registry_check=False)
        if docker_meta is not None:
            sysinfo["docker"] = docker_meta
            sysinfo["dockerStacks"] = docker_stacks
    except Exception as dk_ex:
        log_msg("Docker-Telemetrie Hinweis: {0}".format(dk_ex))

    if rd_id:
        sysinfo["rustdeskId"] = rd_id
        rd_ver_installed = get_installed_rustdesk_version()
        if rd_ver_installed:
            sysinfo["rustdeskVersion"] = rd_ver_installed

    sysinfo = _compact_sysinfo_for_transport(sysinfo)
    return sysinfo, pending_obj, recent_updates, rd_id, rd_pwd


def _compact_sysinfo_for_transport(sysinfo, safe_limit_bytes=115000):
    """Stellt sicher, dass grosse Proxmox-Cluster & Docker-Hosts niemals am Server-Body-Limit (128 KB alt / 512 KB neu) verworfen werden."""
    try:
        raw_b = len(json.dumps(sysinfo, ensure_ascii=False).encode("utf-8"))
        if raw_b <= safe_limit_bytes:
            return sysinfo
        if "pvePeerVms" in sysinfo:
            sysinfo["pvePeerVms"] = (sysinfo.get("pvePeerVms") or [])[:40]
            sysinfo["pveTruncated"] = True
        if "pveBackups" in sysinfo:
            sysinfo["pveBackups"] = (sysinfo.get("pveBackups") or [])[:8]
        raw_b = len(json.dumps(sysinfo, ensure_ascii=False).encode("utf-8"))
        if raw_b <= safe_limit_bytes:
            return sysinfo
        if "dockerStacks" in sysinfo and isinstance(sysinfo.get("dockerStacks"), list):
            trimmed_stacks = []
            for st in sysinfo["dockerStacks"][:60]:
                cst = dict(st)
                svcs = list(cst.get("services") or [])
                if len(svcs) > 15:
                    cst["services"] = svcs[:15]
                    cst["servicesTruncated"] = True
                    sysinfo["dockerTruncated"] = True
                trimmed_stacks.append(cst)
            if len(sysinfo["dockerStacks"]) > 60:
                sysinfo["dockerTruncated"] = True
            sysinfo["dockerStacks"] = trimmed_stacks
            if isinstance(sysinfo.get("docker"), dict) and sysinfo.get("dockerTruncated"):
                sysinfo["docker"]["truncated"] = True
        raw_b = len(json.dumps(sysinfo, ensure_ascii=False).encode("utf-8"))
        if raw_b <= safe_limit_bytes:
            return sysinfo
        if "pveLxcApps" in sysinfo and isinstance(sysinfo.get("pveLxcApps"), list):
            trimmed_cts = []
            for ct_it in sysinfo["pveLxcApps"][:60]:
                cct = dict(ct_it)
                ct_stks = list(cct.get("dockerStacks") or [])
                if ct_stks:
                    new_stks = []
                    for st in ct_stks[:20]:
                        cst = dict(st)
                        svcs = list(cst.get("services") or [])
                        if len(svcs) > 12:
                            cst["services"] = svcs[:12]
                            cst["servicesTruncated"] = True
                        new_stks.append(cst)
                    cct["dockerStacks"] = new_stks
                trimmed_cts.append(cct)
            sysinfo["pveLxcApps"] = trimmed_cts
        if "pveVmApps" in sysinfo and isinstance(sysinfo.get("pveVmApps"), list):
            trimmed_vms = []
            for vm_it in sysinfo["pveVmApps"][:40]:
                cvm = dict(vm_it)
                vm_stks = list(cvm.get("dockerStacks") or [])
                if vm_stks:
                    new_vstks = []
                    for st in vm_stks[:20]:
                        cst = dict(st)
                        svcs = list(cst.get("services") or [])
                        if len(svcs) > 12:
                            cst["services"] = svcs[:12]
                            cst["servicesTruncated"] = True
                        new_vstks.append(cst)
                    cvm["dockerStacks"] = new_vstks
                trimmed_vms.append(cvm)
            sysinfo["pveVmApps"] = trimmed_vms
        raw_b = len(json.dumps(sysinfo, ensure_ascii=False).encode("utf-8"))
        if raw_b <= safe_limit_bytes:
            return sysinfo
        sysinfo["pvePeerVms"] = []
        compact_vms = []
        for v in (sysinfo.get("pveVms") or [])[:120]:
            cv = dict(v)
            cv.pop("tags", None)
            cv.pop("ostype", None)
            compact_vms.append(cv)
        if "pveVms" in sysinfo:
            sysinfo["pveVms"] = compact_vms
        raw_b = len(json.dumps(sysinfo, ensure_ascii=False).encode("utf-8"))
        if raw_b > safe_limit_bytes and "pveVms" in sysinfo:
            sysinfo["pveVms"] = compact_vms[:75]
        raw_b = len(json.dumps(sysinfo, ensure_ascii=False).encode("utf-8"))
        if raw_b > safe_limit_bytes and "dockerStacks" in sysinfo:
            sysinfo["dockerStacks"] = (sysinfo.get("dockerStacks") or [])[:30]
            sysinfo["dockerTruncated"] = True
            if isinstance(sysinfo.get("docker"), dict):
                sysinfo["docker"]["truncated"] = True
    except Exception:
        pass
    return sysinfo


def http_request(path_and_query, method="GET", form_data=None, secret="", timeout=35, extra_headers=None):
    url = SERVER_BASE_URL.rstrip("/") + path_and_query
    ctx = ssl.create_default_context()
    headers = {
        "User-Agent": "CRMM-LinuxAgent/{0}".format(AGENT_VERSION),
    }
    if secret:
        headers["X-Host-Secret"] = secret
    if extra_headers:
        headers.update(extra_headers)

    body_bytes = None
    if form_data is not None:
        encoded = urllib.parse.urlencode(form_data)
        body_bytes = encoded.encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded; charset=utf-8"

    req = urllib.request.Request(url, data=body_bytes, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.headers.items()}
        return resp.getcode(), raw, resp_headers


# ==============================================================================
# RMM Interactive Linux Terminal Session (Authenticated HTTPS + POSIX PTY)
# ==============================================================================

def detect_utf8_locale():
    for cand in ("C.UTF-8", "en_US.UTF-8", "de_CH.UTF-8", "de_DE.UTF-8"):
        if os.path.isdir("/usr/lib/locale/" + cand) or os.path.isdir("/usr/lib/locale/" + cand.lower().replace("utf-8", "utf8")):
            return cand
    return "C.UTF-8"


def apply_pty_winsize(fd, rows, cols):
    if not HAS_POSIX_PTY:
        return
    try:
        r = max(10, min(200, int(rows or 30)))
        c = max(30, min(400, int(cols or 110)))
        winsize = struct.pack("HHHH", r, c, 0, 0)
        fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)
    except Exception:
        pass


def run_console_session_worker(host_name, secret, session_info):
    session_id = str(session_info.get("sessionId") or "").strip()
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
        agent_token = str(att["agentToken"])
        if att.get("cols"):
            init_cols = int(att["cols"])
        if att.get("rows"):
            init_rows = int(att["rows"])

        master_fd, slave_fd = pty.openpty()
        apply_pty_winsize(slave_fd, init_rows, init_cols)

        shell_bin = "/bin/bash" if os.path.isfile("/bin/bash") else "/bin/sh"
        shell_args = [shell_bin, "-l"] if shell_bin.endswith("bash") else [shell_bin]

        term_env = {
            "TERM": "xterm-256color",
            "COLORTERM": "truecolor",
            "HOME": "/root",
            "USER": "root",
            "LOGNAME": "root",
            "LANG": detect_utf8_locale(),
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        }

        def child_preexec():
            os.setsid()
            try:
                fcntl.ioctl(slave_fd, termios.TIOCSCTTY, 0)
            except Exception:
                pass

        proc = subprocess.Popen(
            shell_args,
            stdin=slave_fd,
            stdout=slave_fd,
            stderr=slave_fd,
            cwd="/root" if os.path.isdir("/root") else "/",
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

        log_msg("Interaktive Web-Terminal-Sitzung verbunden ({0})".format(session_id))

        while True:
            out_chunks = []
            out_len = 0
            try:
                rlist, _, _ = select.select([master_fd], [], [], 0.12)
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
            if not out_chunks and not proc_exited and (now_m - last_net_sync) < 0.14:
                continue

            out_b64 = base64.b64encode(b"".join(out_chunks)).decode("ascii") if out_chunks else ""
            op_mode = "closed" if proc_exited else "io"

            try:
                c_io, r_io, _ = http_request(
                    "/jobs.aspx?term_agent=1",
                    method="POST",
                    form_data={
                        "op": op_mode,
                        "sessionId": session_id,
                        "outB64": out_b64,
                    },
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

                in_b64 = str(io_resp.get("inB64") or "")
                if in_b64:
                    in_bytes = base64.b64decode(in_b64)
                    if in_bytes:
                        view = memoryview(in_bytes)
                        written = 0
                        while written < len(in_bytes):
                            try:
                                n_w = os.write(master_fd, view[written:])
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
        if slave_fd is not None:
            try:
                os.close(slave_fd)
            except Exception:
                pass
        if master_fd is not None:
            try:
                os.close(master_fd)
            except Exception:
                pass
        if proc is not None:
            try:
                if proc.poll() is None:
                    pgid = os.getpgid(proc.pid)
                    os.killpg(pgid, signal.SIGHUP)
                    time.sleep(0.15)
                    if proc.poll() is None:
                        os.killpg(pgid, signal.SIGTERM)
                        time.sleep(0.2)
                    if proc.poll() is None:
                        os.killpg(pgid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        with _console_lock:
            _active_consoles.pop(session_id, None)
        log_msg("Interaktive Web-Terminal-Sitzung beendet ({0})".format(session_id))


def start_console_worker_if_needed(host_name, secret, term_obj):
    if not isinstance(term_obj, dict) or not HAS_POSIX_PTY:
        return
    session_id = str(term_obj.get("sessionId") or "").strip()
    if not session_id:
        return
    with _console_lock:
        if session_id in _active_consoles:
            return
        if len(_active_consoles) >= 4:
            return
        t = threading.Thread(
            target=run_console_session_worker,
            args=(host_name, secret, term_obj),
            daemon=True
        )
        _active_consoles[session_id] = t
        t.start()


# ==============================================================================
# Heartbeat, Collision Handling & Remote Job Execution
# ==============================================================================

def build_collision_candidates(current_host, cfg, secret):
    raw_local = sanitize_rmm_host(socket.gethostname()) or "LINUX-HOST"
    site_key = sanitize_rmm_host(cfg.get("siteKey") or "", max_len=24)
    parent = sanitize_rmm_host(cfg.get("parentHost") or "", max_len=32)
    mach_id = read_first_line("/etc/machine-id") or read_first_line("/var/lib/dbus/machine-id") or raw_local
    hw_hash = hashlib.sha256(("linux-host-tag:" + mach_id + ":" + raw_local).encode("utf-8")).hexdigest().upper()
    tag4 = hw_hash[:4]
    tag8 = hw_hash[:8]

    candidates = []
    if site_key and parent:
        candidates.append(sanitize_rmm_host("{0}-{1}-{2}".format(site_key, parent, raw_local)))
    if site_key:
        candidates.append(sanitize_rmm_host("{0}-{1}".format(site_key, current_host)))
        candidates.append(sanitize_rmm_host("{0}-{1}".format(site_key, raw_local)))
    if parent:
        candidates.append(sanitize_rmm_host("{0}-{1}".format(parent, raw_local)))
    base58 = current_host[:58].rstrip("-_")
    base54 = current_host[:54].rstrip("-_")
    candidates.append(sanitize_rmm_host("{0}-{1}".format(base58, tag4)))
    candidates.append(sanitize_rmm_host("{0}-{1}".format(base54, tag8)))

    uniq = []
    for c in candidates:
        if c and c != current_host and c not in uniq and re.match(r"^[A-Z0-9][A-Z0-9\-_\.]{0,62}$", c):
            uniq.append(c)
    return uniq


def send_heartbeat(host_name, secret, cfg, action_text="Quellverwaltung aktiv / Heartbeat", do_apt_update=False):
    sysinfo, pending_obj, recent_updates, rd_id, rd_pwd = collect_full_telemetry(do_apt_update=do_apt_update)
    form = {
        "host": host_name,
        "action": action_text,
        "sysinfo": json.dumps(sysinfo, ensure_ascii=False),
        "pendingUpdates": json.dumps(pending_obj, ensure_ascii=False),
        "updates": json.dumps(recent_updates, ensure_ascii=False),
        "packages": "[]",
    }
    if rd_id:
        form["rustdeskId"] = rd_id
    if rd_pwd:
        form["rustdeskPwd"] = rd_pwd
    site_key = str(cfg.get("siteKey") or "").strip()
    if site_key:
        form["siteKey"] = site_key

    try:
        code, raw, _ = http_request("/register.aspx", method="POST", form_data=form, secret=secret, timeout=45)
        if not cfg.get("registeredOk"):
            cfg["registeredOk"] = True
            save_json_file_atomic(CONFIG_FILE, cfg)
        return code, raw, pending_obj
    except urllib.error.HTTPError as http_err:
        err_body = ""
        try:
            err_body = http_err.read().decode("utf-8", errors="replace")
        except Exception:
            pass

        if http_err.code == 401:
            for cand in build_collision_candidates(host_name, cfg, secret):
                form["host"] = cand
                try:
                    code2, raw2, _ = http_request("/register.aspx", method="POST", form_data=form, secret=secret, timeout=45)
                    cfg["hostOverride"] = cand
                    cfg["registeredOk"] = True
                    save_json_file_atomic(CONFIG_FILE, cfg)
                    log_msg("[HINWEIS] Hostname '{0}' bereits durch ein anderes System im RMM belegt (HTTP 401) -> automatisch auf '{1}' umgestellt.".format(host_name, cand))
                    return code2, raw2, pending_obj
                except urllib.error.HTTPError as retry_err:
                    if retry_err.code == 401:
                        continue
                    raise
        raise RuntimeError("HTTP {0} ({1}) {2}".format(http_err.code, http_err.reason, err_body[:180]).strip())


_outbox_lock = threading.Lock()


def _load_outbox_list():
    items = load_json_file(JOB_OUTBOX_FILE, [])
    return items if isinstance(items, list) else []


def _load_in_flight_map():
    mp = load_json_file(IN_FLIGHT_JOBS_FILE, {})
    return mp if isinstance(mp, dict) else {}


def mark_job_in_flight(job_id, package_id, action, version=""):
    jid = str(job_id or "").strip()
    if not jid:
        return
    with _outbox_lock:
        mp = _load_in_flight_map()
        mp[jid] = {
            "packageId": str(package_id or ""),
            "action": str(action or ""),
            "version": str(version or ""),
            "startedAt": int(time.time()),
        }
        save_json_file_atomic(IN_FLIGHT_JOBS_FILE, mp, mode=0o600)


def recover_interrupted_in_flight_jobs_on_startup(host_name):
    """Legt beim Agent-Start alle Eintraege aus in_flight_jobs.json als fehlgeschlagen
    ('unterbrochen, Zustand pruefen') in die Outbox, ohne sie zu wiederholen."""
    recovered = 0
    with _outbox_lock:
        mp = _load_in_flight_map()
        if not mp:
            return 0
        queue = [x for x in _load_outbox_list() if isinstance(x, dict)]
        existing_ids = set(str(x.get("jobId") or "") for x in queue if x.get("jobId"))
        now_ts = int(time.time())
        for jid, meta in sorted(mp.items()):
            jid_s = str(jid or "").strip()
            if not jid_s:
                continue
            if jid_s in existing_ids:
                continue
            m_dict = meta if isinstance(meta, dict) else {}
            pkg_s = str(m_dict.get("packageId") or "")
            act_s = str(m_dict.get("action") or "upgrade")
            ver_s = str(m_dict.get("version") or "")
            warn_log = (
                "Sicherheits-Stopp: Auftrag #{0} ({1}) wurde durch einen Agent- oder System-Neustart "
                "unterbrochen (unterbrochen, Zustand prüfen) und nicht automatisch wiederholt."
            ).format(jid_s, pkg_s or act_s)
            queue.append({
                "host": host_name,
                "jobId": jid_s,
                "packageId": pkg_s,
                "action": act_s,
                "version": ver_s,
                "status": "failed",
                "log": warn_log,
                "queuedAt": now_ts,
                "attempts": 0,
            })
            existing_ids.add(jid_s)
            recovered += 1
        if len(queue) > 80:
            queue = queue[-80:]
        save_json_file_atomic(JOB_OUTBOX_FILE, queue, mode=0o600)
        save_json_file_atomic(IN_FLIGHT_JOBS_FILE, {}, mode=0o600)
    if recovered > 0:
        log_msg("[RECOVERY] {0} unterbrochene(r) Auftrag/Auftraege beim Agent-Start als fehlgeschlagen in Outbox uebernommen.".format(recovered))
    return recovered


def clear_job_in_flight(job_id):
    jid = str(job_id or "").strip()
    if not jid:
        return
    with _outbox_lock:
        mp = _load_in_flight_map()
        if jid in mp:
            mp.pop(jid, None)
            save_json_file_atomic(IN_FLIGHT_JOBS_FILE, mp, mode=0o600)


def check_job_already_queued_or_interrupted(job_id):
    """Returns ('outbox' | 'interrupted' | '', meta_dict)."""
    jid = str(job_id or "").strip()
    if not jid:
        return "", {}
    with _outbox_lock:
        for entry in _load_outbox_list():
            if isinstance(entry, dict) and str(entry.get("jobId") or "") == jid:
                return "outbox", entry
        mp = _load_in_flight_map()
        if jid in mp:
            meta = mp.pop(jid, {})
            save_json_file_atomic(IN_FLIGHT_JOBS_FILE, mp, mode=0o600)
            return "interrupted", (meta if isinstance(meta, dict) else {})
    return "", {}


def flush_job_outbox(host_name, secret, max_attempts_per_item=1, post_fn=None):
    """Sendet atomar gespeicherte Job-Ergebnisse nach (z. B. nach NPMplus-/Authelia-Neustart).
    Liefert Anzahl neu zugestellter Ergebnisse zurueck."""
    sender = post_fn
    if sender is None:
        def _default_sender(form_payload):
            code, raw, _ = http_request("/jobs.aspx?complete=1", method="POST", form_data=form_payload, secret=secret, timeout=35)
            return code, raw
        sender = _default_sender

    with _outbox_lock:
        queue = _load_outbox_list()
    if not queue:
        return 0

    remaining = []
    delivered = 0
    now_ts = int(time.time())

    for item in queue:
        if not isinstance(item, dict) or not item.get("jobId"):
            continue
        queued_at = int(item.get("queuedAt") or now_ts)
        if (now_ts - queued_at) > 7 * 86400:
            continue
        form = {
            "host": host_name or str(item.get("host") or ""),
            "jobId": str(item.get("jobId") or ""),
            "packageId": str(item.get("packageId") or ""),
            "action": str(item.get("action") or "install"),
            "version": str(item.get("version") or ""),
            "status": str(item.get("status") or "failed"),
            "log": str(item.get("log") or "")[-16000:],
        }
        if item.get("rebootRequired") in ("Ja", "Nein"):
            form["rebootRequired"] = item["rebootRequired"]

        sent_ok = False
        attempts = max(1, int(max_attempts_per_item))
        for att in range(attempts):
            try:
                code, _ = sender(form)
                if 200 <= int(code) < 300 or int(code) == 404:
                    sent_ok = True
                    delivered += 1
                    break
            except urllib.error.HTTPError as he:
                if he.code == 404:
                    sent_ok = True
                    break
                if att < attempts - 1:
                    time.sleep(3 * (att + 1))
            except Exception as ex:
                if att < attempts - 1:
                    time.sleep(3 * (att + 1))
                else:
                    log_msg("Outbox-Zustellung fuer Job #{0} ausstehend (wird automatisch wiederholt): {1}".format(form["jobId"], ex))
        if not sent_ok:
            item["attempts"] = int(item.get("attempts") or 0) + attempts
            remaining.append(item)

    with _outbox_lock:
        save_json_file_atomic(JOB_OUTBOX_FILE, remaining, mode=0o600)
    return delivered


def report_job_complete(host_name, secret, job, ok, output_log, reboot_req_str=None, post_fn=None):
    jid = str(job.get("id") or "").strip()
    entry = {
        "host": host_name,
        "jobId": jid,
        "packageId": str(job.get("packageId") or ""),
        "action": str(job.get("action") or "install"),
        "version": str(job.get("version") or ""),
        "status": "completed" if ok else "failed",
        "log": (output_log or "")[-16000:],
        "queuedAt": int(time.time()),
        "attempts": 0,
    }
    if reboot_req_str in ("Ja", "Nein"):
        entry["rebootRequired"] = reboot_req_str

    with _outbox_lock:
        mp = _load_in_flight_map()
        if jid and jid in mp:
            mp.pop(jid, None)
            save_json_file_atomic(IN_FLIGHT_JOBS_FILE, mp, mode=0o600)
        queue = [x for x in _load_outbox_list() if isinstance(x, dict) and str(x.get("jobId") or "") != jid]
        queue.append(entry)
        if len(queue) > 80:
            queue = queue[-80:]
        save_json_file_atomic(JOB_OUTBOX_FILE, queue, mode=0o600)

    flush_job_outbox(host_name, secret, max_attempts_per_item=3, post_fn=post_fn)


def perform_self_update(host_name, secret, job):
    log_msg("Pruefe auf neue Linux-Agent-Version vom RMM-Server...")
    try:
        code, raw_script, hdrs = http_request("/register.aspx?linux_agent=1", method="GET", secret=secret, timeout=30)
    except Exception as ex:
        return False, "Download fehlgeschlagen: {0}".format(ex), False
    if code != 200 or not raw_script or "AGENT_VERSION" not in raw_script:
        return False, "Download fehlgeschlagen (HTTP {0})".format(code), False

    expected_sha = (hdrs.get("x-agent-sha256") or "").strip().lower()
    script_norm = raw_script.replace("\r\n", "\n").replace("\r", "\n")
    expected_url_decl = 'SERVER_BASE_URL = "{0}"'.format(SERVER_BASE_URL)
    if expected_url_decl not in script_norm and "# ALLOW_TENANT_MIGRATION=1" not in script_norm:
        return False, "Sicherheitsabbruch: Mandanten-Konflikt im Linux-Agent-Update erkannt (erwartet {0}).".format(SERVER_BASE_URL), False
    actual_sha = hashlib.sha256(script_norm.encode("utf-8")).hexdigest().lower()
    if expected_sha and expected_sha != actual_sha:
        return False, "SHA-256 Pruefsumme stimmt nicht ueberein ({0} != {1})".format(actual_sha, expected_sha), False

    fd, tmp_py = tempfile.mkstemp(prefix="rmm-agent-upd-", suffix=".py", dir="/tmp")
    os.close(fd)
    try:
        with open(tmp_py, "w", encoding="utf-8", newline="\n") as f:
            f.write(script_norm)
        py_compile.compile(tmp_py, doraise=True)
        os.chmod(tmp_py, 0o700)
        shutil.move(tmp_py, AGENT_BIN_PATH)
        os.chmod(AGENT_BIN_PATH, 0o700)
    except Exception as ex:
        try:
            if os.path.exists(tmp_py):
                os.remove(tmp_py)
        except Exception:
            pass
        return False, "Syntax-/Schreibfehler beim Self-Update: {0}".format(ex), False

    new_ver = hdrs.get("x-agent-version") or "aktuell"
    return True, "Linux RMM-Agent erfolgreich auf Version {0} aktualisiert (SHA256: {1}...).".format(new_ver, actual_sha[:12]), True


# =============================================================================
# Vorgaenger-OS-Altlasten: Pakete, die nach einem Major-Upgrade (z. B. Debian 11 -> 12 -> 13,
# PVE 7 -> 8 -> 9) installiert blieben, aber in keiner aktiven APT-Quelle mehr existieren.
# Ein APT-Upgrade behebt deren CVEs nie; nur Entfernen hilft. Entfernt wird nur, was alle
# Pruefungen besteht (als Abhaengigkeit installiert oder Bibliothek, Schutzliste, kein Dienst,
# nicht von laufenden Prozessen geladen, APT-Trockenlauf zieht nichts anderes mit).
# Im Zweifel gilt ein Paket als NICHT entfernbar.
# =============================================================================
_OBSOLETE_PROTECTED_RE = re.compile(
    r"^(?:"
    r"crmm-agent|rustdesk(?:-.*)?|"
    r"systemd(?:-.*)?|libsystemd0|libsystemd-shared|udev|libudev1|"
    r"apt(?:-utils|-transport-https)?|dpkg(?:-.*)?|debconf(?:-.*)?|"
    r"libc6(?:-.*)?|libgcc-s1|libstdc\+\+6|base-files|base-passwd|"
    r"bash|dash|coreutils|util-linux|login|passwd|sudo|adduser|gpgv|"
    r"openssh-(?:server|client|sftp-server)|ssh|ca-certificates|openssl|"
    r"grub(?:-.*|2.*)|initramfs-tools(?:-.*)?|linux-image-.*|linux-headers-.*|"
    r"ifupdown2?|iproute2|netbase|nftables|iptables|ufw|tailscale.*|wireguard.*|zerotier.*|"
    r"proxmox-.*|pve-.*|libpve-.*|qemu-.*|lxc(?:-.*|fs)?|corosync.*|"
    r"zfs-.*|zfsutils-linux|libzfs.*|libnvpair.*|libuutil.*|libzpool.*|"
    r"ceph.*|lvm2.*|dmsetup|mdadm|multipath-tools|open-iscsi|nfs-.*|samba|winbind|"
    r"docker(?:-.*|\.io)?|containerd(?:\.io)?|podman.*|kube.*|"
    r"wazuh-.*|zabbix-.*|crowdsec.*|authelia.*|nginx.*|apache2.*|"
    r"mariadb-.*|mysql-.*|postgresql.*|redis.*|openjdk-.*|temurin-.*|veeam.*|pbs-.*"
    r")$"
)
# Ohne '+': die Auftragswarteschlange von C'RMM nimmt in packageId kein '+' an
_OBSOLETE_PURGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
_OBSOLETE_SCAN_BUDGET_SEC = 60
_OBSOLETE_MAX_SINGLE_SIMS = 40


def _obsolete_is_protected(pkg_name):
    p = (pkg_name or "").strip().lower()
    return (not p) or bool(_OBSOLETE_PROTECTED_RE.match(p))


def _dpkg_pkg_files(pkg_name):
    """Dateiliste eines installierten Pakets aus /var/lib/dpkg/info (mit und ohne :arch). None, wenn unlesbar."""
    p = (pkg_name or "").strip()
    info_dir = "/var/lib/dpkg/info"
    lists = []
    try:
        for fn in os.listdir(info_dir):
            if fn == p + ".list" or (fn.startswith(p + ":") and fn.endswith(".list")):
                lists.append(os.path.join(info_dir, fn))
    except Exception:
        return None
    files = []
    for lf in lists:
        try:
            with open(lf, "r", encoding="utf-8", errors="ignore") as f:
                for raw_ln in f:
                    s = raw_ln.strip()
                    if s:
                        files.append(s)
        except Exception:
            return None
    return files


def _pkg_files_ship_service(files):
    for s in files:
        if s.startswith("/etc/init.d/") and s != "/etc/init.d/":
            return True
        if (s.startswith("/lib/systemd/system/") or s.startswith("/usr/lib/systemd/system/")) and (
            s.endswith(".service") or s.endswith(".socket") or s.endswith(".timer")
        ):
            return True
    return False


def _collect_loaded_paths():
    """Alle Dateien, die laufende Prozesse geladen haben (Bibliotheken aus /proc/*/maps, Programme aus /proc/*/exe)."""
    loaded = set()
    try:
        pids = [d for d in os.listdir("/proc") if d.isdigit()]
    except Exception:
        return None
    for pid in pids:
        try:
            loaded.add(os.readlink("/proc/{0}/exe".format(pid)).replace(" (deleted)", ""))
        except Exception:
            pass
        try:
            with open("/proc/{0}/maps".format(pid), "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    idx = ln.find("/")
                    if idx >= 0:
                        loaded.add(ln[idx:].strip().replace(" (deleted)", ""))
        except Exception:
            pass
    return loaded


def _pkg_in_use(files, loaded_paths):
    """True, wenn ein laufender Prozess eine Datei des Pakets geladen hat. Ohne /proc-Daten: True (vorsichtig)."""
    if loaded_paths is None:
        return True
    for s in files:
        if ".so" not in s and "/bin/" not in s and "/sbin/" not in s and "/libexec/" not in s:
            continue
        if s in loaded_paths:
            return True
        try:
            if os.path.realpath(s) in loaded_paths:
                return True
        except Exception:
            pass
    return False


def _parse_apt_sim_removed(sim_output):
    """Pakete, die 'apt-get -s purge/autoremove' entfernen wuerde. None bei Essential-Warnung oder ohne Ausgabe."""
    if sim_output is None:
        return None
    low = sim_output.lower()
    if "essential packages will be removed" in low or "potentially harmful" in low:
        return None
    removed = set()
    for ln in sim_output.splitlines():
        s = ln.strip()
        if s.startswith("Purg ") or s.startswith("Remv "):
            parts = s.split()
            if len(parts) >= 2:
                tok = parts[1].split(":", 1)[0].strip().lower()
                if tok:
                    removed.add(tok)
    return removed


def _apt_local_only_packages(candidates):
    """
    Bestaetigt per 'apt-cache policy', dass keine aktive Quelle das Paket mehr anbietet.
    Schlaegt die Abfrage fehl, gilt das Paket als NICHT obsolet (keine falschen Altlasten im Dashboard).
    """
    cand_list = sorted(set(c for c in candidates if c))
    confirmed = set()
    if not cand_list or not shutil.which("apt-cache"):
        return confirmed
    for idx in range(0, len(cand_list), 120):
        chunk = cand_list[idx:idx + 120]
        rc_p, out_p = run_cmd(["apt-cache", "policy"] + chunk, timeout=30)
        if rc_p != 0 or not out_p:
            continue
        cur_pkg = ""
        has_remote = False
        installed_ver = ""

        def _flush():
            if cur_pkg and cur_pkg in chunk and installed_ver and installed_ver != "(none)" and not has_remote:
                confirmed.add(cur_pkg)

        for raw_ln in out_p.splitlines():
            if not raw_ln.strip():
                continue
            if not raw_ln.startswith(" ") and raw_ln.rstrip().endswith(":"):
                _flush()
                cur_pkg = raw_ln.strip()[:-1].split(":", 1)[0].strip().lower()
                has_remote = False
                installed_ver = ""
                continue
            s = raw_ln.strip()
            if s.startswith("Installed:"):
                installed_ver = s.split(":", 1)[1].strip()
            elif re.match(r"^\d+\s+(?:https?|ftp|file|copy|mirror\+\w+|tor\+\w+|cdrom):", s):
                has_remote = True
        _flush()
    return confirmed


def detect_apt_obsolete_packages(installed_meta, budget_sec=_OBSOLETE_SCAN_BUDGET_SEC):
    """
    installed_meta: {paketname: {"essential": "yes"|""}} der installierten Pakete.
    Liefert (obsolete, safe_purge): alle Altlasten und die Teilmenge, die gefahrlos entfernt werden kann.
    """
    if not installed_meta or not shutil.which("apt-get") or not shutil.which("apt"):
        return set(), set()
    deadline = time.time() + max(10, budget_sec)

    raw = set()
    rc_o, out_o = run_cmd(["apt", "list", "~o"], timeout=40)
    if rc_o == 0 and out_o and "/" in out_o:
        lines = out_o.splitlines()
    else:
        # apt < 2.0 kennt das Muster ~o nicht
        rc_i, out_i = run_cmd(["apt", "list", "--installed"], timeout=60)
        lines = [ln for ln in (out_i or "").splitlines() if "[installed,local]" in ln] if rc_i == 0 else []
    for ln in lines:
        s = ln.strip()
        if not s or "/" not in s or s.lower().startswith(("listing", "warning")):
            continue
        name = s.split("/", 1)[0].split(":", 1)[0].strip().lower()
        if name in installed_meta:
            raw.add(name)
    if not raw:
        return set(), set()

    obsolete = _apt_local_only_packages(raw)
    if not obsolete:
        return set(), set()

    loaded_paths = _collect_loaded_paths()
    auto_installed = set()
    rc_a, out_a = run_cmd(["apt-mark", "showauto"], timeout=30)
    if rc_a == 0 and out_a:
        auto_installed = set(ln.strip().split(":", 1)[0].lower() for ln in out_a.splitlines() if ln.strip())
    candidates = set()
    for pkg in obsolete:
        pmeta = installed_meta.get(pkg) or {}
        if pmeta.get("essential") == "yes":
            continue
        # Nur Abhaengigkeiten, die APT selbst installiert hat, oder Bibliotheken. Ein von Hand
        # installiertes Programm (z. B. Hersteller-.deb ohne Paketquelle) entfernt der Agent nie.
        section = (pmeta.get("section") or "").split("/")[-1]
        if pkg not in auto_installed and section not in ("libs", "oldlibs"):
            continue
        if _obsolete_is_protected(pkg) or not _OBSOLETE_PURGE_NAME_RE.match(pkg):
            continue
        files = _dpkg_pkg_files(pkg)
        if files is None or _pkg_files_ship_service(files) or _pkg_in_use(files, loaded_paths):
            continue
        candidates.add(pkg)
    if not candidates:
        return obsolete, set()

    ordered = sorted(candidates)
    rc_sim, out_sim = run_cmd(["apt-get", "-s", "purge"] + ordered, timeout=40)
    sim_removed = _parse_apt_sim_removed(out_sim) if rc_sim == 0 else None
    if sim_removed is not None and sim_removed and sim_removed.issubset(candidates):
        return obsolete, set(candidates)

    # Mindestens ein Kandidat wuerde etwas anderes mitziehen: einzeln pruefen (mit Zeitbudget)
    safe = set()
    for pkg in ordered[:_OBSOLETE_MAX_SINGLE_SIMS]:
        if time.time() > deadline:
            break
        rc_one, out_one = run_cmd(["apt-get", "-s", "purge", pkg], timeout=15)
        rem_one = _parse_apt_sim_removed(out_one) if rc_one == 0 else None
        if rem_one and rem_one.issubset(candidates):
            safe.add(pkg)
    return obsolete, safe


def _read_installed_meta():
    meta = {}
    rc_q, out_q = run_cmd(["dpkg-query", "-W", "-f=${db:Status-Status}\t${Package}\t${Essential}\t${Section}\n"], timeout=30)
    if rc_q == 0 and out_q:
        for ln in out_q.splitlines():
            pts = ln.rstrip("\r\n").split("\t")
            if len(pts) >= 2 and pts[0].strip().lower() == "installed" and pts[1].strip():
                meta[pts[1].strip().lower()] = {
                    "essential": pts[2].strip().lower() if len(pts) >= 3 else "",
                    "section": pts[3].strip().lower() if len(pts) >= 4 else "",
                }
    return meta


def run_apt_obsolete_purge_job(host_name, secret, cfg, job, action, req_tokens, apt_env):
    """Auftrag 'apt_obsolete_purge <paket> ...': prueft live erneut und entfernt nur bestaetigte Altlasten."""
    req_pkgs = []
    for t in req_tokens:
        if t not in req_pkgs:
            req_pkgs.append(t)
    if action != "uninstall" or not req_pkgs:
        report_job_complete(host_name, secret, job, False, "Ungueltiger Auftrag zur Altlasten-Bereinigung.")
        return

    live_meta = _read_installed_meta()
    live_obs, live_safe = detect_apt_obsolete_packages(live_meta, budget_sec=120)
    to_purge = [p for p in req_pkgs if p in live_meta and p in live_safe]
    gone = [p for p in req_pkgs if p not in live_meta]
    blocked = [p for p in req_pkgs if p in live_meta and p not in live_safe]

    log_parts = []
    if gone:
        log_parts.append("[INFO] Bereits entfernt: " + ", ".join(gone))
    if blocked:
        log_parts.append(
            "[SICHERHEITS-STOPP] Nicht als gefahrlos entfernbare Altlast bestaetigt (aktive Quelle, Dienst, "
            "von laufendem Prozess geladen oder Abhaengigkeit): " + ", ".join(blocked) + ". Nichts entfernt."
        )
        report_job_complete(host_name, secret, job, False, "\n".join(log_parts))
        return
    if not to_purge:
        report_job_complete(host_name, secret, job, True, "\n".join(log_parts) or "Nichts zu tun.")
        return

    rc_sim, out_sim = run_cmd(["apt-get", "-s", "purge"] + to_purge, timeout=40)
    sim_rem = _parse_apt_sim_removed(out_sim) if rc_sim == 0 else None
    if not sim_rem or not sim_rem.issubset(live_safe):
        extra = sorted((sim_rem or set()) - live_safe)
        log_parts.append(
            "[SICHERHEITS-STOPP] APT-Trockenlauf wuerde weitere Pakete entfernen ({0}). Nichts entfernt.\n\n{1}".format(
                ", ".join(extra) if extra else "Trockenlauf fehlgeschlagen", out_sim or ""
            )
        )
        report_job_complete(host_name, secret, job, False, "\n".join(log_parts))
        return

    rc_prg, out_prg = run_cmd(["apt-get", "purge", "-y", "-o", "DPkg::Lock::Timeout=180"] + to_purge,
                              timeout=900, extra_env=apt_env)
    log_parts.append("[apt-get purge " + " ".join(to_purge) + "]\n" + (out_prg or ""))
    ok_prg = (rc_prg == 0)

    if ok_prg:
        # autoremove nur, wenn es ausschliesslich Altlasten entfernen wuerde (sonst nur melden)
        rc_asim, out_asim = run_cmd(["apt-get", "-s", "autoremove", "--purge"], timeout=40)
        auto_rem = _parse_apt_sim_removed(out_asim) if rc_asim == 0 else None
        if auto_rem:
            loaded_now = _collect_loaded_paths()
            unsafe = sorted(
                p for p in auto_rem
                if p not in live_obs or _obsolete_is_protected(p)
                or (_dpkg_pkg_files(p) is None) or _pkg_files_ship_service(_dpkg_pkg_files(p) or [])
                or _pkg_in_use(_dpkg_pkg_files(p) or [], loaded_now)
            )
            if unsafe:
                log_parts.append(
                    "[INFO] apt autoremove uebersprungen: es wuerde auch Pakete entfernen, die keine bestaetigten "
                    "Altlasten sind ({0}). Bei Bedarf von Hand pruefen.".format(", ".join(unsafe))
                )
            else:
                rc_ar, out_ar = run_cmd(["apt-get", "autoremove", "--purge", "-y", "-o", "DPkg::Lock::Timeout=120"],
                                        timeout=600, extra_env=apt_env)
                log_parts.append("[apt-get autoremove --purge]\n" + (out_ar or ""))

    hist = "OS-Altlasten entfernt ({0}): {1}".format(", ".join(to_purge), "erfolgreich" if ok_prg else "fehlgeschlagen")
    _, _, pend = send_heartbeat(host_name, secret, cfg, action_text=hist, do_apt_update=False)
    report_job_complete(host_name, secret, job, ok_prg, "\n\n".join(log_parts), reboot_req_str=pend.get("rebootRequired"))


def perform_cve_scan(host_name, secret):
    log_msg("Starte lokalen Linux/Proxmox SBOM-Scan fuer CVE-Pruefung...")
    os_rel = {}
    if os.path.isfile("/etc/os-release"):
        try:
            with open("/etc/os-release", "r", encoding="utf-8", errors="ignore") as f:
                for ln in f:
                    ln = ln.strip()
                    if not ln or ln.startswith("#") or "=" not in ln:
                        continue
                    k, v = ln.split("=", 1)
                    os_rel[k.strip()] = v.strip().strip('"').strip("'")
        except Exception:
            pass

    kernel_ver = ""
    arch_str = "x64"
    try:
        u = os.uname()
        kernel_ver = u.release
        arch_str = u.machine
    except Exception:
        pass

    pve_ver = ""
    if shutil.which("pveversion"):
        rc_pve, out_pve = run_cmd(["pveversion"], timeout=8)
        if rc_pve == 0 and out_pve:
            pve_ver = out_pve.splitlines()[0].strip()

    hw_model = read_first_line("/sys/devices/virtual/dmi/id/product_name")
    dpkg_pkgs = []
    if shutil.which("dpkg-query"):
        rc_d, out_d = run_cmd(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${source:Package}\n"], timeout=30)
        if rc_d == 0 and out_d:
            for ln in out_d.splitlines():
                parts = ln.strip().split("\t")
                if len(parts) >= 2 and parts[0].strip() and parts[1].strip():
                    src_p = parts[2].strip() if len(parts) >= 3 else ""
                    if " (" in src_p:
                        src_p = src_p.split(" (", 1)[0].strip()
                    dpkg_pkgs.append({
                        "pkg": parts[0].strip(),
                        "version": parts[1].strip(),
                        "source": src_p or parts[0].strip(),
                    })

    # Altlasten markieren; ein Fehler hier darf den CVE-Scan nie verhindern
    try:
        obs_set, safe_set = detect_apt_obsolete_packages(_read_installed_meta())
        for item in dpkg_pkgs:
            p_low = item["pkg"].lower()
            if p_low in obs_set:
                item["obsolete"] = True
                item["obsoleteSafePurge"] = p_low in safe_set
    except Exception as ex:
        log_msg("Altlasten-Erkennung uebersprungen: {0}".format(ex))

    sbom_obj = {
        "host": host_name,
        "platform": "linux",
        "osName": os_rel.get("PRETTY_NAME") or os_rel.get("NAME") or "Linux",
        "osVersion": os_rel.get("VERSION_ID") or "",
        "arch": arch_str,
        "kernel": kernel_ver,
        "pveVersion": pve_ver,
        "hardwareModel": hw_model,
        "osRelease": os_rel,
        "dpkgPackages": dpkg_pkgs,
    }

    sbom_raw = json.dumps(sbom_obj, ensure_ascii=False)
    try:
        code, raw_resp, _ = http_request(
            "/register.aspx?cve_report=1",
            method="POST",
            form_data={"host": host_name, "sbom": sbom_raw},
            secret=secret,
            timeout=240,
        )
        if code == 200 and raw_resp:
            resp_obj = json.loads(raw_resp)
            s = resp_obj.get("summary") or {}
            msg = "[CVE-SCAN OK] Gepruefte Komponenten: {0} | Gesamt-CVEs: {1} | KEV: {2} | Kritisch: {3} | Hoch: {4}".format(
                s.get("componentsCount", len(dpkg_pkgs)),
                s.get("total", 0),
                s.get("kevCount", 0),
                s.get("critical", 0),
                s.get("high", 0),
            )
            return True, msg
        return False, "HTTP {0}: {1}".format(code, (raw_resp or "")[:300])
    except urllib.error.HTTPError as he:
        err_b = ""
        try:
            err_b = he.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        return False, "CVE-Report HTTP {0}: {1}".format(he.code, err_b[:300])
    except Exception as ex:
        return False, "CVE-Scan Fehler: {0}".format(ex)


def _detect_local_pve_guest_type(local_node, vmid_int):
    q_conf = "/etc/pve/nodes/{0}/qemu-server/{1}.conf".format(local_node, vmid_int)
    if os.path.isfile(q_conf):
        return "qemu"
    l_conf = "/etc/pve/nodes/{0}/lxc/{1}.conf".format(local_node, vmid_int)
    if os.path.isfile(l_conf):
        return "lxc"
    return ""


def _get_pve_guest_live_status(gtype, vmid_int):
    bin_tool = "qm" if gtype == "qemu" else "pct"
    if not shutil.which(bin_tool):
        return "unknown"
    rc, out = run_cmd([bin_tool, "status", str(vmid_int)], timeout=8)
    if rc == 0 and out:
        m = re.search(r"status:\s*(\S+)", out.lower())
        if m:
            return m.group(1).strip()
    return "unknown"


def _scan_all_local_pve_locks(local_node):
    """Prueft ALLE lokalen VM- & LXC-Konfigurationen (ohne Slice-Cap) auf aktive Sperren (backup, migrate, snapshot, rollback, suspend...)."""
    locked = []
    for sub, gtype in (("qemu-server", "qemu"), ("lxc", "lxc")):
        dpath = "/etc/pve/nodes/{0}/{1}".format(local_node, sub)
        if not os.path.isdir(dpath):
            continue
        try:
            for fn in sorted(os.listdir(dpath)):
                if not fn.endswith(".conf"):
                    continue
                vid_s = fn[:-5]
                if not vid_s.isdigit():
                    continue
                meta = _parse_pve_guest_conf(local_node, gtype, int(vid_s))
                if meta.get("lock"):
                    locked.append((int(vid_s), gtype, meta["lock"]))
        except Exception:
            pass
    return locked


def _verify_zero_running_local_pve_guests(local_node):
    """Verifiziert vor einem Host-Reboot live ueber qm list + pct list (ohne 120er-Limit), dass wirklich 0 Gaeste laufen."""
    still_running = []
    if shutil.which("qm"):
        rc_q, out_q = run_cmd(["qm", "list"], timeout=10)
        if rc_q == 0 and out_q:
            for ln in out_q.splitlines()[1:]:
                pts = ln.split()
                if len(pts) >= 3 and pts[0].isdigit() and pts[2].lower() == "running":
                    still_running.append("VM {0} ({1})".format(pts[0], pts[1]))
    if shutil.which("pct"):
        rc_p, out_p = run_cmd(["pct", "list"], timeout=10)
        if rc_p == 0 and out_p:
            for ln in out_p.splitlines()[1:]:
                pts = ln.split()
                if len(pts) >= 2 and pts[0].isdigit() and pts[1].lower() == "running":
                    nm = pts[-1] if len(pts) >= 3 else ("ct-" + pts[0])
                    still_running.append("LXC {0} ({1})".format(pts[0], nm))
    active_locks = _scan_all_local_pve_locks(local_node)
    return still_running, active_locks


def _record_pve_maint_ha_state(local_node, started_sids, node_maint_enabled):
    st = load_state()
    st["pveMaintHaRestore"] = {
        "node": local_node,
        "nodeMaintEnabled": bool(node_maint_enabled),
        "startedSids": list(started_sids),
        "ts": int(time.time()),
    }
    save_json_file_atomic(STATE_FILE, st)
    try:
        os.sync()
    except Exception:
        pass


def restore_pve_ha_after_maintenance(wait_for_pmxcfs_sec=0):
    """
    Stellt nach einem geordneten PVE-Wartungs-Neustart (oder bei Abbruch) den HA-Zustand wieder her:
    - Deaktiviert 'ha-manager crm-command node-maintenance disable <node>' (PVE 7.3+)
    - Setzt zuvor als 'started' gespeicherte HA-Ressourcen wieder auf '--state started'
    """
    st = load_state()
    pend = st.get("pveMaintHaRestore")
    if not isinstance(pend, dict):
        return ""

    if wait_for_pmxcfs_sec > 0:
        deadline = time.time() + wait_for_pmxcfs_sec
        while time.time() < deadline:
            if os.path.isdir("/etc/pve/nodes"):
                break
            time.sleep(2)

    if not shutil.which("ha-manager"):
        st.pop("pveMaintHaRestore", None)
        save_json_file_atomic(STATE_FILE, st)
        return ""

    node_name = str(pend.get("node") or _resolve_local_pve_node()).strip()
    notes = []
    if pend.get("nodeMaintEnabled") and node_name:
        rc_nm, out_nm = run_cmd(["ha-manager", "crm-command", "node-maintenance", "disable", node_name], timeout=25)
        notes.append("node-maintenance disable {0} (rc={1})".format(node_name, rc_nm))
        log_msg("PVE HA node-maintenance disable {0}: rc={1} {2}".format(node_name, rc_nm, out_nm))

    restored_cnt = 0
    for sid in (pend.get("startedSids") or []):
        sid_s = str(sid or "").strip()
        if not re.match(r"^(vm|ct):\d+$", sid_s):
            continue
        rc_rs, out_rs = run_cmd(["ha-manager", "set", sid_s, "--state", "started"], timeout=25)
        log_msg("PVE HA Restore {0} -> started: rc={1} {2}".format(sid_s, rc_rs, out_rs))
        if rc_rs == 0:
            restored_cnt += 1

    st.pop("pveMaintHaRestore", None)
    save_json_file_atomic(STATE_FILE, st)
    if restored_cnt > 0 or notes:
        return "HA-Wartungsmodus beendet ({0} HA-Ressourcen aktiv)".format(restored_cnt)
    return ""


def _run_pve_upid_task(local_node, create_args, max_wait_sec=7200, task_hint_vmid=""):
    """
    Startet langlaufende Proxmox-Operationen (vzdump Backup, qm/pct Migration) als echten Proxmox-Worker-Task
    via 'pvesh create' und pollt die UPID, OHNE den Worker bei Timeout per SIGKILL abzuschiessen
    (verhindert verwaiste lock=backup / lock=migrate Sperren in /etc/pve!).
    """
    if not shutil.which("pvesh"):
        return False, "pvesh nicht gefunden."

    ensure_secure_dir()
    out_file = os.path.join(CONFIG_DIR, "pvesh_upid_{0}_{1}.tmp".format(os.getpid(), int(time.time() * 1000)))
    upid = ""
    raw_launch = ""
    try:
        fd = os.open(out_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as wf:
            env = os.environ.copy()
            env["LC_ALL"] = "C"
            env["LANG"] = "C"
            env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            proc = subprocess.Popen(
                ["pvesh", "create"] + list(create_args) + ["--output-format", "json"],
                stdout=wf,
                stderr=subprocess.STDOUT,
                env=env,
                universal_newlines=True,
                start_new_session=True,
            )
        try:
            rc_launch = proc.wait(timeout=45)
        except subprocess.TimeoutExpired:
            # NIEMALS proc.kill() aufrufen! Falls pvesh synchron auf den Worker wartet, ohne Kill weiterwarten:
            try:
                rc_launch = proc.wait(timeout=max(60, max_wait_sec - 45))
            except subprocess.TimeoutExpired:
                return False, (
                    "Proxmox-Task laeuft nach {0} Min. noch im Hintergrund weiter – "
                    "Prozess wurde zum Schutz vor verwaisten Gast-Locks NICHT abgebrochen."
                ).format(int(max_wait_sec // 60))

        if os.path.isfile(out_file):
            with open(out_file, "r", encoding="utf-8", errors="replace") as rf:
                raw_launch = rf.read().strip()
    except Exception as ex:
        return False, "Fehler beim Starten des Proxmox-Tasks: {0}".format(ex)
    finally:
        try:
            if os.path.isfile(out_file):
                os.remove(out_file)
        except Exception:
            pass

    m_upid = re.search(r"(UPID:[^\s\"'\\]+)", raw_launch)
    if m_upid:
        upid = m_upid.group(1).strip()
    elif rc_launch != 0:
        return False, "pvesh create fehlgeschlagen (rc={0}):\n{1}".format(rc_launch, raw_launch or "(keine Ausgabe)")
    else:
        return True, raw_launch or "Proxmox-Task synchron abgeschlossen (OK)."

    # UPID-Status ueber pvesh pollen (ohne Worker-Kill bei Zeitueberschreitung!)
    deadline = time.time() + max_wait_sec
    last_exit = ""
    while time.time() < deadline:
        rc_st, out_st = run_cmd(
            ["pvesh", "get", "/nodes/{0}/tasks/{1}/status".format(local_node, upid), "--output-format", "json"],
            timeout=15
        )
        if rc_st == 0 and out_st:
            try:
                st_obj = json.loads(out_st)
                if isinstance(st_obj, dict):
                    t_state = str(st_obj.get("status") or "").lower()
                    if t_state == "stopped":
                        last_exit = str(st_obj.get("exitstatus") or "OK").strip()
                        is_ok = (last_exit == "OK" or last_exit.startswith("WARNINGS"))
                        log_tail = ""
                        rc_lg, out_lg = run_cmd(
                            ["pvesh", "get", "/nodes/{0}/tasks/{1}/log".format(local_node, upid), "--limit", "60", "--output-format", "json"],
                            timeout=15
                        )
                        if rc_lg == 0 and out_lg:
                            try:
                                lg_arr = json.loads(out_lg)
                                if isinstance(lg_arr, list):
                                    log_tail = "\n".join(str(x.get("t") or "") for x in lg_arr if isinstance(x, dict))
                            except Exception:
                                pass
                        msg_done = "UPID: {0}\nStatus: {1}{2}".format(
                            upid, last_exit, ("\n" + log_tail) if log_tail else ""
                        )
                        return is_ok, msg_done
            except Exception:
                pass
        time.sleep(4)

    return False, (
        "Proxmox-Task ({0}) laeuft nach {1} Min. weiterhin im Hintergrund auf Node '{2}'. "
        "Der Task wurde NICHT hart abgebrochen, damit kein verwaistes Lock auf Gast {3} entsteht."
    ).format(upid, int(max_wait_sec // 60), local_node, task_hint_vmid or "-")


def _prune_old_rmm_snapshots(local_node, gtype, vmid_int, keep_count=3):
    """Behaelt maximal die neuesten 'keep_count' automatischen rmm_pre_patch_*-Snapshots (manuelle Snapshots bleiben unberuehrt)."""
    if not shutil.which("pvesh"):
        return ""
    api_sub = "qemu" if gtype == "qemu" else "lxc"
    tool = "qm" if gtype == "qemu" else "pct"
    rc_s, out_s = run_cmd(
        ["pvesh", "get", "/nodes/{0}/{1}/{2}/snapshot".format(local_node, api_sub, vmid_int), "--output-format", "json"],
        timeout=15
    )
    if rc_s != 0 or not out_s:
        return ""
    rmm_snaps = []
    try:
        arr = json.loads(out_s)
        if isinstance(arr, list):
            for item in arr:
                if not isinstance(item, dict):
                    continue
                sn = str(item.get("name") or "").strip()
                if re.match(r"^rmm_pre_patch_\d{8}_\d{6}$", sn):
                    rmm_snaps.append(sn)
    except Exception:
        return ""
    rmm_snaps.sort()
    if len(rmm_snaps) <= keep_count:
        return ""
    to_del = rmm_snaps[:-keep_count]
    pruned = []
    for old_sn in to_del:
        rc_d, _ = run_cmd([tool, "delsnapshot", str(vmid_int), old_sn], timeout=180)
        if rc_d == 0:
            pruned.append(old_sn)
    if pruned:
        return " (Auto-Retention: {0} aeltere RMM-Snapshots bereinigt: {1})".format(len(pruned), ", ".join(pruned))
    return ""


def _shutdown_single_pve_guest_graceful(local_node, vmid_int, gtype, ha_map, timeout_sec=180, persist_ha_stop=True):
    sid_str = "{0}:{1}".format("vm" if gtype == "qemu" else "ct", vmid_int)
    ha_entry = ha_map.get(vmid_int)
    ha_active = bool(ha_entry and str(ha_entry.get("state") or "started").lower() not in ("ignored", "disabled", "stopped"))
    logs = []

    if persist_ha_stop and ha_active and shutil.which("ha-manager"):
        rc_ha, out_ha = run_cmd(["ha-manager", "set", sid_str, "--state", "stopped"], timeout=20)
        logs.append("[HA-Manager] set {0} --state stopped (rc={1}) {2}".format(sid_str, rc_ha, out_ha))
        deadline = time.time() + timeout_sec
        while time.time() < deadline:
            if _get_pve_guest_live_status(gtype, vmid_int) == "stopped":
                return True, "\n".join(logs + ["Gast {0} sauber durch PVE-HA gestoppt.".format(vmid_int)])
            time.sleep(3)
        return False, "\n".join(logs + ["Timeout beim HA-Stopp von Gast {0} nach {1}s.".format(vmid_int, timeout_sec)])

    tool = "qm" if gtype == "qemu" else "pct"
    cmd = [tool, "shutdown", str(vmid_int), "--timeout", str(int(timeout_sec))]
    rc, out = run_cmd(cmd, timeout=int(timeout_sec) + 30)
    logs.append("[{0}] (rc={1}) {2}".format(" ".join(cmd), rc, out or "OK"))
    st_after = _get_pve_guest_live_status(gtype, vmid_int)
    if rc == 0 or st_after == "stopped":
        return True, "\n".join(logs)
    return False, "\n".join(logs + ["Gast {0} steht weiterhin auf Status '{1}'.".format(vmid_int, st_after)])


def _shutdown_all_local_pve_guests(pve_info, ha_map, for_maint_reboot=False):
    local_node = pve_info["pveNode"]
    all_local_vms = pve_info.get("_allLocalVms") if "_allLocalVms" in pve_info else (pve_info.get("pveVms") or [])
    vm_name_map = {int(v["vmid"]): v.get("name", str(v["vmid"])) for v in all_local_vms}

    # 1. Pre-Flight-Sperrpruefung ueber ALLE lokalen Gaeste BEVOR auch nur der erste Gast gestoppt wird!
    active_locks = _scan_all_local_pve_locks(local_node)
    if active_locks:
        lock_desc = ", ".join(
            ["{0} {1} ({2}: lock={3})".format(gt.upper(), vid, vm_name_map.get(vid, str(vid)), lk) for vid, gt, lk in active_locks]
        )
        return False, (
            "[VORAB-SPERRSCHUTZ] Abbruch VOR dem Herunterfahren (0 Gaeste gestoppt): "
            "Mindestens ein Gastsystem hat eine aktive Proxmox-Sperre -> {0}"
        ).format(lock_desc)

    running_guests = [
        v for v in all_local_vms
        if v.get("status") == "running" and not v.get("template")
    ]
    if not running_guests:
        return True, "Keine laufenden VMs oder LXC-Container auf Node '{0}' aktiv.".format(local_node)

    logs = []
    cluster_meta = pve_info.get("pveCluster") or {}
    online_peers = int(cluster_meta.get("nodesOnline") or 1) - 1

    # 2. Bei Wartungs-Reboot: HA-Gaeste NICHT dauerhaft auf 'stopped' lassen!
    #    Erst 'node-maintenance enable' (PVE 7.3+ bei aktiven Peers) aktivieren; nur jene HA-SIDs, die lokal verbleiben
    #    und aktiv per 'ha-manager set --state stopped' gestoppt werden muessen, werden fuer '--state started' beim Boot vorgemerkt.
    used_node_maint = False
    stopped_ha_sids = []
    if for_maint_reboot:
        local_started_ha_vids = []
        for v in running_guests:
            vid = int(v["vmid"])
            ha_e = ha_map.get(vid)
            if ha_e and str(ha_e.get("state") or "started").lower() == "started":
                local_started_ha_vids.append(vid)
        if local_started_ha_vids and shutil.which("ha-manager"):
            if cluster_meta.get("isCluster") and online_peers >= 1:
                rc_nm, out_nm = run_cmd(
                    ["ha-manager", "crm-command", "node-maintenance", "enable", local_node],
                    timeout=25
                )
                if rc_nm == 0:
                    used_node_maint = True
                    _record_pve_maint_ha_state(local_node, [], True)
                    logs.append("[HA-CRM] node-maintenance enable {0} aktiviert -> warte auf HA-Failover/Drain...".format(local_node))
                    deadline_nm = time.time() + 600
                    while time.time() < deadline_nm:
                        still_here = [
                            vid for vid in local_started_ha_vids
                            if _detect_local_pve_guest_type(local_node, vid)
                            and _get_pve_guest_live_status(_detect_local_pve_guest_type(local_node, vid), vid) == "running"
                        ]
                        if not still_here:
                            logs.append("[HA-CRM] Alle lokalen HA-Ressourcen von '{0}' migriert/gestoppt.".format(local_node))
                            break
                        time.sleep(4)
                else:
                    logs.append("[HA-Hinweis] node-maintenance nicht verfuegbar (rc={0}) -> nutze State-Save & Auto-Restore nach Reboot.".format(rc_nm))

            still_running_after_ha = []
            for g in running_guests:
                vid = int(g["vmid"])
                gt = _detect_local_pve_guest_type(local_node, vid)
                if gt and _get_pve_guest_live_status(gt, vid) == "running":
                    still_running_after_ha.append(g)
            running_guests = still_running_after_ha
            if not running_guests:
                return True, "\n".join(logs + ["Alle laufenden Gastsysteme auf '{0}' wurden durch PVE-HA uebernommen/gestoppt.".format(local_node)])

    # Umgekehrte Boot-Order: Applikations-VMs (hohe Order / ohne Order) zuerst, Basis-Infrastruktur (Order 1 = DC/Storage/DB) zuletzt!
    def shutdown_sort_key(v):
        bo = int(v.get("bootOrder") or 9999)
        return (0 if bo == 9999 else 1, -bo if bo != 9999 else 0, -int(v.get("vmid") or 0))

    ordered = sorted(running_guests, key=shutdown_sort_key)
    logs.append("Starte geordnetes Herunterfahren von {0} Gastsystem(en) auf '{1}'...".format(len(ordered), local_node))
    failed_ids = []

    for g in ordered:
        vid = int(g["vmid"])
        gt = g["type"]
        live_meta = _parse_pve_guest_conf(local_node, gt, vid)
        if live_meta.get("lock"):
            failed_ids.append("{0} ({1} - lock={2})".format(vid, g["name"], live_meta["lock"]))
            logs.append("[ABBRUCH-SCHUTZ] Gast {0} ({1}) erhielt waehrend des Ablaufs eine Sperre (lock={2})!".format(vid, g["name"], live_meta["lock"]))
            break
        if for_maint_reboot and shutil.which("ha-manager"):
            ha_e = ha_map.get(vid)
            if ha_e and str(ha_e.get("state") or "started").lower() == "started":
                sid_rec = "{0}:{1}".format("vm" if gt == "qemu" else "ct", vid)
                if sid_rec not in stopped_ha_sids:
                    stopped_ha_sids.append(sid_rec)
                    _record_pve_maint_ha_state(local_node, stopped_ha_sids, used_node_maint)
        logs.append("-> Fahre {0} {1} ({2}, Boot-Order: {3}) sauber herunter...".format(gt.upper(), vid, g["name"], g.get("bootOrderLabel", "-")))
        ok_g, msg_g = _shutdown_single_pve_guest_graceful(local_node, vid, gt, ha_map, timeout_sec=180, persist_ha_stop=True)
        logs.append(msg_g)
        if not ok_g:
            failed_ids.append("{0} ({1})".format(vid, g["name"]))

    if failed_ids:
        logs.append("FEHLER: Folgende Gastsysteme konnten nicht sauber gestoppt werden: " + ", ".join(failed_ids))
        if for_maint_reboot:
            rb_note = restore_pve_ha_after_maintenance()
            if rb_note:
                logs.append("[HA-ROLLBACK] " + rb_note)
        return False, "\n".join(logs)

    logs.append("Alle {0} Gastsysteme auf '{1}' wurden geordnet und sauber heruntergefahren.".format(len(ordered), local_node))
    return True, "\n".join(logs)


def _migrate_single_pve_guest(local_node, vmid_int, gtype, target_node, ha_map, guest_obj=None):
    if guest_obj and "PCIe-Local" in str(guest_obj.get("pinnedReason") or ""):
        return False, "Migration fuer VM {0} verweigert: Lokales PCIe-Hardware-Passthrough gebunden ({1}).".format(
            vmid_int, guest_obj.get("pinnedReason")
        )
    live_meta = _parse_pve_guest_conf(local_node, gtype, vmid_int)
    cur_lock = live_meta.get("lock") or (guest_obj.get("lock") if guest_obj else "")
    if cur_lock:
        return False, "Migration fuer Gast {0} verweigert: Aktive Sperre (lock={1}).".format(vmid_int, cur_lock)

    sid_str = "{0}:{1}".format("vm" if gtype == "qemu" else "ct", vmid_int)
    ha_entry = ha_map.get(vmid_int)
    ha_active = bool(ha_entry and str(ha_entry.get("state") or "started").lower() not in ("ignored", "disabled"))

    if ha_active and shutil.which("ha-manager"):
        rc_hm, out_hm = run_cmd(["ha-manager", "migrate", sid_str, target_node], timeout=30)
        if rc_hm != 0:
            return False, "[ha-manager migrate] fehlgeschlagen (rc={0}): {1}".format(rc_hm, out_hm)
        deadline = time.time() + 1800
        while time.time() < deadline:
            if not _detect_local_pve_guest_type(local_node, vmid_int):
                return True, "HA-Migration von {0} auf Cluster-Node '{1}' erfolgreich abgeschlossen.\n{2}".format(sid_str, target_node, out_hm)
            time.sleep(4)
        return False, "Timeout (30 Min.) beim Warten auf Abschluss der HA-Migration von {0} nach '{1}' (HA-CRM fuehrt Task ggf. im Hintergrund fort).".format(sid_str, target_node)

    live_st = _get_pve_guest_live_status(gtype, vmid_int)
    api_sub = "qemu" if gtype == "qemu" else "lxc"
    pvesh_args = ["/nodes/{0}/{1}/{2}/migrate".format(local_node, api_sub, vmid_int), "--target", target_node]
    if gtype == "qemu" and live_st == "running":
        pvesh_args.extend(["--online", "1", "--with-local-disks", "1"])
    elif gtype == "lxc" and live_st == "running":
        pvesh_args.extend(["--restart", "1"])

    ok_t, out_t = _run_pve_upid_task(local_node, pvesh_args, max_wait_sec=7200, task_hint_vmid=str(vmid_int))
    ok_m = ok_t and (not _detect_local_pve_guest_type(local_node, vmid_int))
    return ok_m, "[pvesh create {0}]\n{1}".format(" ".join(pvesh_args), out_t)


def execute_pve_job(host_name, secret, cfg, job, pkg_lower):
    vinfo = detect_virtualization_and_pve()
    if not vinfo.get("isPve"):
        report_job_complete(host_name, secret, job, False, "FEHLER: Dieser Host ist kein Proxmox VE Hypervisor.")
        return

    pve_info = collect_pve_cockpit_data(include_all_internal=True)
    local_node = pve_info["pveNode"]
    all_local_vms = pve_info.get("_allLocalVms") or pve_info.get("pveVms") or []
    ha_map, _ = _parse_pve_ha_and_replication()
    vm_by_id = {int(v["vmid"]): v for v in all_local_vms}

    # 1. Reiner Proxmox/Cluster-Status-Refresh
    if pkg_lower == "pve_refresh":
        _, _, pend = send_heartbeat(host_name, secret, cfg, action_text="Proxmox VE & Cluster-Status aktualisiert", do_apt_update=False)
        report_job_complete(
            host_name, secret, job, True,
            "Proxmox VE Node '{0}' ({1} Gäste, Cluster: {2}) aktualisiert.".format(
                local_node, len(vm_by_id), pve_info["pveCluster"]["clusterName"]
            ),
            reboot_req_str=pend.get("rebootRequired")
        )
        return

    # 2. Alle laufenden VMs/LXCs geordnet herunterfahren
    if pkg_lower == "pve_all_shutdown":
        ok_all, log_all = _shutdown_all_local_pve_guests(pve_info, ha_map, for_maint_reboot=False)
        act_msg = "Proxmox VE: Alle Gäste geordnet heruntergefahren" if ok_all else "Proxmox VE: Herunterfahren aller Gäste fehlgeschlagen"
        _, _, pend = send_heartbeat(host_name, secret, cfg, action_text=act_msg, do_apt_update=False)
        report_job_complete(host_name, secret, job, ok_all, log_all, reboot_req_str=pend.get("rebootRequired"))
        return

    # 3. Geordneter PVE-Wartungs-Neustart (Quorum/HA-Watchdog-Schutz, Vorab-Lock-Check, HA-Restore & 0-Guest-Live-Pruefung!)
    if pkg_lower in ("pve_maint_reboot", "pve_maint_reboot_force"):
        force_ha_override = (pkg_lower == "pve_maint_reboot_force")
        cl_meta = pve_info.get("pveCluster") or {}
        if cl_meta.get("haRebootBlocked") and not force_ha_override:
            msg_ha_blk = (
                "[CLUSTER-WATCHDOG-SCHUTZ] Wartungs-Neustart auf '{0}' verweigert!\n"
                "Grund: Im Corosync-Cluster '{1}' sind aktive Proxmox-HA-Ressourcen konfiguriert, aber nach Wegfall dieses Nodes "
                "verbleiben nur {2} von {3} benoetigten Quorum-Votes (z. B. 2-Node-Cluster ohne QDevice).\n"
                "Ein Reboot ohne Quorum loest auf dem verbleibenden Peer-Node nach ~60s einen Hardware/Softdog-Watchdog-Reset (Self-Fence) "
                "aus und reisst den gesamten Cluster herunter!\n"
                "Loesung: Zuerst ein QDevice einrichten oder HA-Ressourcen voruebergehend deaktivieren (bzw. bewussten Notfall-Override nutzen)."
            ).format(
                local_node,
                cl_meta.get("clusterName", "-"),
                cl_meta.get("votesAfterReboot", 0),
                cl_meta.get("quorumNeeded", 2),
            )
            _, _, pend = send_heartbeat(
                host_name, secret, cfg,
                action_text="PVE Wartungs-Neustart abgebrochen (2-Node HA-Watchdog-Schutz)",
                do_apt_update=False
            )
            report_job_complete(host_name, secret, job, False, msg_ha_blk, reboot_req_str=pend.get("rebootRequired"))
            return

        ok_all, log_all = _shutdown_all_local_pve_guests(pve_info, ha_map, for_maint_reboot=True)
        if not ok_all:
            _, _, pend = send_heartbeat(
                host_name, secret, cfg,
                action_text="PVE Wartungs-Neustart abgebrochen (Sicherheits-Stopp)",
                do_apt_update=False
            )
            report_job_complete(
                host_name, secret, job, False,
                log_all + "\n[SICHERHEITS-STOPP] Host-Reboot wurde abgebrochen, damit kein Gastsystem beschaedigt wird!",
                reboot_req_str=pend.get("rebootRequired")
            )
            return

        still_run, post_locks = _verify_zero_running_local_pve_guests(local_node)
        if still_run or post_locks:
            rb_note = restore_pve_ha_after_maintenance()
            why_parts = []
            if still_run:
                why_parts.append("Noch laufende Gäste: " + ", ".join(still_run))
            if post_locks:
                why_parts.append("Aktive Locks: " + ", ".join(["{0}:{1}".format(v, l) for v, _, l in post_locks]))
            if rb_note:
                why_parts.append(rb_note)
            _, _, pend = send_heartbeat(
                host_name, secret, cfg,
                action_text="PVE Wartungs-Neustart abgebrochen (Live-Nachpruefung: Gäste aktiv)",
                do_apt_update=False
            )
            report_job_complete(
                host_name, secret, job, False,
                log_all + "\n[LIVE-NACHPRUEFUNG ABBRUCH] " + " | ".join(why_parts),
                reboot_req_str=pend.get("rebootRequired")
            )
            return

        full_msg = log_all + "\n[VERIFIZIERT] 0 laufende Gäste & 0 aktive Sperren auf '{0}' -> leite jetzt Proxmox-Host-Reboot via systemctl reboot ein.".format(local_node)
        report_job_complete(host_name, secret, job, True, full_msg)
        try:
            send_heartbeat(host_name, secret, cfg, action_text="Proxmox VE Wartungs-Neustart eingeleitet (alle Gäste sauber gestoppt)", do_apt_update=False)
        except Exception:
            pass
        try:
            os.sync()
        except Exception:
            pass
        subprocess.Popen(
            ["/bin/sh", "-c", "sleep 3 && systemctl reboot"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True
        )
        return

    # 4. Komplette Node-Evakuierung auf einen anderen Corosync-Cluster-Knoten (pve_evacuate_<targetnode>)
    m_evac = re.match(r"^pve_evacuate_([a-z0-9][a-z0-9\-]{0,62})$", pkg_lower)
    if m_evac:
        req_target = m_evac.group(1)
        nodes_by_low = {n["name"].lower(): n for n in pve_info["pveCluster"]["nodes"] if n["online"] and not n["local"]}
        target_nd = nodes_by_low.get(req_target.lower())
        if not target_nd:
            report_job_complete(
                host_name, secret, job, False,
                "Ziel-Cluster-Node '{0}' ist nicht online oder kein gueltiger Peer von '{1}' (verfuegbar: {2}).".format(
                    req_target, local_node, ", ".join(sorted(n["name"] for n in nodes_by_low.values())) or "keine"
                )
            )
            return
        canon_target = target_nd["name"]

        running_list = [v for v in all_local_vms if v.get("status") == "running" and not v.get("template")]
        stopped_local_list = [v for v in all_local_vms if v.get("status") != "running" and not v.get("template") and not v.get("shared")]
        if not running_list:
            note_stopped = (
                " ({0} gestoppte lokale Gäste verbleiben auf '{1}' und koennen bei Bedarf einzeln offline migriert werden.)".format(len(stopped_local_list), local_node)
                if stopped_local_list else ""
            )
            report_job_complete(host_name, secret, job, True, "Keine laufenden Gäste auf '{0}' zum Evakuieren vorhanden.{1}".format(local_node, note_stopped))
            return

        # Vorab-Sperrpruefung auf allen zu evakuierenden laufenden Gaesten
        locked_running = [g for g in running_list if _parse_pve_guest_conf(local_node, g["type"], int(g["vmid"])).get("lock")]
        if locked_running:
            lk_txt = ", ".join(["{0} ({1})".format(g["vmid"], g["name"]) for g in locked_running])
            report_job_complete(
                host_name, secret, job, False,
                "Evakuierung abgebrochen (0 Gäste verschoben): Aktive Backup-/Migrations-Sperre auf -> {0}".format(lk_txt)
            )
            return

        # RAM-Kapazitaetspruefung auf dem Ziel-Cluster-Node gegen OOM-Ueberlastung
        req_ram_gb = sum(
            max(float(g.get("ramUsedGb") or 0.0), float(g.get("ramMaxGb") or 0.0) * 0.65)
            for g in running_list
        )
        tgt_used_gb = float(target_nd.get("ramUsedGb") or 0.0)
        tgt_max_gb = float(target_nd.get("ramMaxGb") or 0.0)
        if tgt_max_gb > 0 and (tgt_used_gb + req_ram_gb) > (tgt_max_gb * 0.94):
            report_job_complete(
                host_name, secret, job, False,
                (
                    "[RAM-UEBERLASTSCHUTZ] Evakuierung nach '{0}' abgebrochen!\n"
                    "Die {1} laufenden Gäste benoetigen ca. {2:.1f} GB RAM, Ziel-Node '{0}' belegt bereits {3:.1f} / {4:.1f} GB "
                    "(Prognose > 94% RAM / OOM-Killer-Gefahr). Bitte Gäste einzeln auf mehrere Cluster-Nodes verteilen."
                ).format(canon_target, len(running_list), req_ram_gb, tgt_used_gb, tgt_max_gb)
            )
            return

        ev_logs = ["Evakuiere {0} laufende Gastsystem(e) (~{1:.1f} GB RAM) von '{2}' nach '{3}'...".format(len(running_list), req_ram_gb, local_node, canon_target)]
        ev_ok = True
        for g in running_list:
            vid = int(g["vmid"])
            ok_m, msg_m = _migrate_single_pve_guest(local_node, vid, g["type"], canon_target, ha_map, guest_obj=g)
            ev_logs.append("--- Gast {0} ({1}) ---\n{2}".format(vid, g["name"], msg_m))
            if not ok_m:
                ev_ok = False
        if stopped_local_list:
            ev_logs.append("Hinweis: {0} gestoppte Gäste mit lokalem Storage verbleiben ausgeschaltet auf '{1}'.".format(len(stopped_local_list), local_node))

        act_ev = (
            "Proxmox VE Node nach '{0}' evakuiert ({1} Gäste)".format(canon_target, len(running_list))
            if ev_ok else "Proxmox VE Evakuierung nach '{0}' teilweise fehlgeschlagen".format(canon_target)
        )
        _, _, pend = send_heartbeat(host_name, secret, cfg, action_text=act_ev, do_apt_update=False)
        report_job_complete(host_name, secret, job, ev_ok, "\n".join(ev_logs), reboot_req_str=pend.get("rebootRequired"))
        return

    # 5. Einzel-VM / LXC auf anderen Corosync-Cluster-Knoten migrieren (pve_guest_migrate_<vmid>_<targetnode>)
    m_mig = re.match(r"^pve_guest_migrate_(\d{1,9})_([a-z0-9][a-z0-9\-]{0,62})$", pkg_lower)
    if m_mig:
        vid = int(m_mig.group(1))
        req_target = m_mig.group(2)
        gtype = _detect_local_pve_guest_type(local_node, vid)
        if not gtype:
            report_job_complete(host_name, secret, job, False, "Gast {0} wurde auf Node '{1}' nicht gefunden.".format(vid, local_node))
            return
        online_targets = {n["name"].lower(): n["name"] for n in pve_info["pveCluster"]["nodes"] if n["online"] and not n["local"]}
        canon_target = online_targets.get(req_target.lower(), "")
        if not canon_target:
            report_job_complete(
                host_name, secret, job, False,
                "Ziel-Node '{0}' ist nicht online oder kein Mitglied dieses Corosync-Clusters.".format(req_target)
            )
            return

        g_obj = vm_by_id.get(vid)
        g_label = "{0} ({1})".format(vid, g_obj["name"]) if g_obj else str(vid)
        ok_m, log_m = _migrate_single_pve_guest(local_node, vid, gtype, canon_target, ha_map, guest_obj=g_obj)
        act_m = (
            "PVE Gast {0} erfolgreich nach '{1}' migriert".format(g_label, canon_target)
            if ok_m else "PVE Migration von Gast {0} nach '{1}' fehlgeschlagen".format(g_label, canon_target)
        )
        _, _, pend = send_heartbeat(host_name, secret, cfg, action_text=act_m, do_apt_update=False)
        report_job_complete(host_name, secret, job, ok_m, log_m, reboot_req_str=pend.get("rebootRequired"))
        return

    # 6. Einzel-VM / LXC Aktion (start | shutdown | reboot | stop | snapshot | backup)
    m_guest = re.match(r"^pve_guest_(start|shutdown|reboot|stop|snapshot|backup)_(\d{1,9})$", pkg_lower)
    if m_guest:
        op_kind = m_guest.group(1)
        vid = int(m_guest.group(2))
        gtype = _detect_local_pve_guest_type(local_node, vid)
        if not gtype:
            report_job_complete(host_name, secret, job, False, "Gast {0} existiert nicht auf Proxmox-Node '{1}'.".format(vid, local_node))
            return

        g_obj = vm_by_id.get(vid)
        g_label = "{0} ({1})".format(vid, g_obj["name"]) if g_obj else str(vid)
        tool = "qm" if gtype == "qemu" else "pct"
        sid_str = "{0}:{1}".format("vm" if gtype == "qemu" else "ct", vid)
        ha_entry = ha_map.get(vid)
        ha_active = bool(ha_entry and str(ha_entry.get("state") or "started").lower() not in ("ignored", "disabled"))

        ok_op = False
        out_op = ""
        verb_de = op_kind

        if op_kind == "start":
            verb_de = "gestartet"
            if ha_active and shutil.which("ha-manager"):
                rc_h, out_h = run_cmd(["ha-manager", "set", sid_str, "--state", "started"], timeout=25)
                time.sleep(3)
                st_now = _get_pve_guest_live_status(gtype, vid)
                if st_now != "running":
                    rc_s, out_s = run_cmd([tool, "start", str(vid)], timeout=90)
                    ok_op = (rc_s == 0 or _get_pve_guest_live_status(gtype, vid) == "running")
                    out_op = "{0}\n{1}".format(out_h, out_s).strip()
                else:
                    ok_op = (rc_h == 0 or st_now == "running")
                    out_op = out_h or "Durch HA-Manager gestartet."
            else:
                rc_s, out_op = run_cmd([tool, "start", str(vid)], timeout=120)
                ok_op = (rc_s == 0 or _get_pve_guest_live_status(gtype, vid) == "running")

        elif op_kind == "shutdown":
            verb_de = "heruntergefahren"
            ok_op, out_op = _shutdown_single_pve_guest_graceful(local_node, vid, gtype, ha_map, timeout_sec=180, persist_ha_stop=True)

        elif op_kind == "reboot":
            verb_de = "neu gestartet"
            rc_r, out_op = run_cmd([tool, "reboot", str(vid), "--timeout", "180"], timeout=220)
            ok_op = (rc_r == 0)

        elif op_kind == "stop":
            verb_de = "hart gestoppt"
            live_lock = _parse_pve_guest_conf(local_node, gtype, vid).get("lock")
            if live_lock:
                ok_op = False
                out_op = (
                    "Force-Stop fuer Gast {0} verweigert: Aktive Proxmox-Sperre (lock={1})! "
                    "Ein erzwungener Stop mit aktivem Backup-/Migrations-Lock wuerde den Vorgang korrumpieren."
                ).format(g_label, live_lock)
            else:
                if ha_active and shutil.which("ha-manager"):
                    run_cmd(["ha-manager", "set", sid_str, "--state", "stopped"], timeout=20)
                stop_cmd = [tool, "stop", str(vid)]
                rc_k, out_op = run_cmd(stop_cmd, timeout=90)
                ok_op = (rc_k == 0 or _get_pve_guest_live_status(gtype, vid) == "stopped")

        elif op_kind == "snapshot":
            snap_name = "rmm_pre_patch_" + datetime.now().strftime("%Y%m%d_%H%M%S")
            verb_de = "gesichert (Snapshot " + snap_name + ")"
            rc_sn, out_op = run_cmd([
                tool, "snapshot", str(vid), snap_name,
                "--description", "Erstellt ueber RMM Proxmox-Cockpit am " + datetime.now().strftime("%d.%m.%Y %H:%M")
            ], timeout=300)
            ok_op = (rc_sn == 0)
            if ok_op:
                prune_msg = _prune_old_rmm_snapshots(local_node, gtype, vid, keep_count=3)
                if prune_msg:
                    out_op = (out_op + "\n" + prune_msg).strip()

        elif op_kind == "backup":
            verb_de = "gesichert (vzdump Backup)"
            bk_storages = [
                s["name"] for s in (pve_info.get("pveStorages") or [])
                if "backup" in str(s.get("content") or "").lower() and s.get("status") in ("available", "active", "")
            ]
            pbs_storages = [
                s["name"] for s in (pve_info.get("pveStorages") or [])
                if s.get("type") == "pbs" and s.get("status") in ("available", "active", "")
            ]
            chosen_store = pbs_storages[0] if pbs_storages else (bk_storages[0] if bk_storages else "")
            vz_args = ["/nodes/{0}/vzdump".format(local_node), "--vmid", str(vid), "--mode", "snapshot", "--compress", "zstd"]
            if chosen_store:
                vz_args.extend(["--storage", chosen_store])
            ok_op, out_op = _run_pve_upid_task(local_node, vz_args, max_wait_sec=7200, task_hint_vmid=str(vid))

        act_g = "PVE Gast {0} {1}: {2}".format(g_label, verb_de, "erfolgreich" if ok_op else "fehlgeschlagen")
        _, _, pend = send_heartbeat(host_name, secret, cfg, action_text=act_g, do_apt_update=False)
        report_job_complete(host_name, secret, job, ok_op, out_op or act_g, reboot_req_str=pend.get("rebootRequired"))
        return

    report_job_complete(host_name, secret, job, False, "Unbekannter Proxmox-RMM-Befehl: {0}".format(pkg_lower))


# ==============================================================================
# Docker Compose Stack Management (Phase 1: Lokaler Agent auf VMs & Debian-LXCs)
# ==============================================================================

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
# Deckt user:pass@ UND :pass@ (ohne Benutzer, z. B. redis://:pw@) bei jedem URL-Schema ab:
_URL_ANY_CREDS_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s@\"']*:[^/\s@\"']+)@")
_AUTH_HEADER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)?\s*)([^\s\"',;]+)")
_BEARER_TOKEN_RE = re.compile(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9\-._~+/]{12,}=*)")
_JSON_SECRET_KV_RE = re.compile(
    r"(?i)([\"'])([A-Za-z0-9_.\-]*(?:password|passwd|pwd|pass|passphrase|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|client[_-]?secret|auth[_-]?token|jwt[_-]?secret|encryption[_-]?key|credential)[A-Za-z0-9_.\-]*)\1"
    r"(\s*:\s*)(\"[^\"\\]*(?:\\.[^\"\\]*)*\"|'[^'\\]*(?:\\.[^'\\]*)*'|[^\s\"',}\]]+)"
)
_PROSE_SECRET_IS_RE = re.compile(
    r"(?i)\b((?:password|passwd|passphrase|secret|api[\s_-]?key|access[\s_-]?token|auth[\s_-]?token|admin[\s_-]?token|token)"
    r"(?:\s+for\s+[^\s:]+)?\s+is\s*:?\s*)(\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_CLI_LONG_SECRET_FLAG_RE = re.compile(
    r"(?i)(--(?:password|passwd|pass|token|api-key|apikey|secret|client-secret|auth-token|access-token)(?:=|\s+))"
    r"(\"[^\"]*\"|'[^']*'|[^\s\"';&|]+)"
)
_MYSQL_P_FLAG_RE = re.compile(
    r"(?i)(\b(?:mysql|mysqldump|mysqladmin|mysqlcheck|mariadb|mariadb-dump|mariadb-admin)\b[^\r\n;|&]*?\s-p)"
    r"(\"[^\"]+\"|'[^']+'|\s+[^\s\"';&|-][^\s\"';&|]*|[^\s\"';&|]+)"
)
_CLI_SHORT_AUTH_FLAG_RE = re.compile(
    r"(?i)(\b(?:docker\s+login|podman\s+login|helm\s+registry\s+login|redis-cli)\b[^\r\n;|&]*?\s-(?:p|a)\s+)"
    r"(\"[^\"]+\"|'[^']+'|[^\s\"';&|-][^\s\"';&|]*)"
)
_SECRET_KV_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|"
    r"client[_-]?secret|auth[_-]?token|jwt[_-]?secret|encryption[_-]?key)[A-Za-z0-9_.\-]*)"
    r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|[^\s\"'&,;]+)"
)
_CRITICAL_STACK_PATTERNS = (
    "npm", "nginx-proxy-manager", "npmplus", "traefik", "caddy", "haproxy",
    "authelia", "keycloak", "authentik", "rustdesk", "selkies",
    "postgres", "mariadb", "mysql", "redis", "crowdsec", "zabbix", "wireguard", "vaultwarden",
)


def redact_docker_log(text, max_len=14000):
    if not text:
        return ""
    s = _ANSI_ESCAPE_RE.sub("", str(text))
    s = _URL_ANY_CREDS_RE.sub(r"\1[REDACTED]@", s)
    s = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", s)
    s = _BEARER_TOKEN_RE.sub(r"\1 [REDACTED]", s)
    s = _JSON_SECRET_KV_RE.sub(r'\1\2\1\3"[REDACTED]"', s)
    s = _CLI_LONG_SECRET_FLAG_RE.sub(r"\1[REDACTED]", s)
    s = _MYSQL_P_FLAG_RE.sub(r"\1[REDACTED]", s)
    s = _CLI_SHORT_AUTH_FLAG_RE.sub(r"\1[REDACTED]", s)
    s = _PROSE_SECRET_IS_RE.sub(r"\1[REDACTED]", s)
    s = _SECRET_KV_RE.sub(r"\1\2[REDACTED]", s)
    s = s.strip()
    if max_len and len(s) > max_len:
        half = max(500, (max_len - 40) // 2)
        s = s[:half] + "\n...[AUSGABE GEKUERZT]...\n" + s[-half:]
    return s


def _terminate_process_group(proc):
    if proc is None:
        return
    try:
        if hasattr(os, "killpg") and hasattr(os, "getpgid"):
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGTERM)
            deadline = time.time() + 1.5
            while time.time() < deadline:
                if proc.poll() is not None:
                    return
                time.sleep(0.1)
            if proc.poll() is None:
                os.killpg(pgid, signal.SIGKILL)
                return
    except Exception:
        pass
    try:
        proc.kill()
    except Exception:
        pass


def run_docker_cmd(cmd, timeout=60, cwd=None, extra_env=None, binary_stdout=False):
    """Fuehrt Docker-Befehle strikt ohne Shell mit getrennten stdout/stderr-Pipes aus
    und beendet beim Timeout die gesamte Prozessgruppe."""
    if not isinstance(cmd, (list, tuple)) or not cmd:
        raise ValueError("run_docker_cmd erwartet eine nicht-leere Argumentliste")
    env = os.environ.copy()
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    env["COMPOSE_INTERACTIVE_NO_CLI"] = "1"
    if extra_env:
        env.update(extra_env)

    popen_kwargs = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
        "cwd": cwd if (cwd and os.path.isdir(cwd)) else None,
        "shell": False,
    }
    if hasattr(os, "setsid"):
        popen_kwargs["start_new_session"] = True

    proc = None
    try:
        proc = subprocess.Popen(list(cmd), **popen_kwargs)
        out_b, err_b = proc.communicate(timeout=timeout)
        err_s = (err_b or b"").decode("utf-8", errors="replace").strip()
        if binary_stdout:
            return proc.returncode, (out_b or b""), err_s
        out_s = (out_b or b"").decode("utf-8", errors="replace").strip()
        return proc.returncode, out_s, err_s
    except subprocess.TimeoutExpired:
        _terminate_process_group(proc)
        try:
            out_b, err_b = proc.communicate(timeout=2)
        except Exception:
            out_b, err_b = b"", b""
        t_msg = "Timeout nach {0}s".format(timeout)
        if binary_stdout:
            return 124, (out_b or b""), t_msg
        out_s = (out_b or b"").decode("utf-8", errors="replace").strip()
        return 124, out_s, t_msg
    except Exception as ex:
        if binary_stdout:
            return 1, b"", str(ex)
        return 1, "", str(ex)


def compute_docker_stack_id(project_name, working_dir, config_files):
    proj = str(project_name or "").strip()
    wdir = os.path.normpath(str(working_dir or "").strip()) if working_dir else ""
    norm_files = [os.path.normpath(str(cf).strip()) for cf in (config_files or []) if str(cf).strip()]
    canonical = proj + "\n" + wdir + "\n" + "\n".join(norm_files)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def _parse_json_or_ndjson(raw_text):
    txt = (raw_text or "").strip()
    if not txt:
        return []
    try:
        parsed = json.loads(txt)
        if isinstance(parsed, list):
            return [x for x in parsed if isinstance(x, dict)]
        if isinstance(parsed, dict):
            return [parsed]
    except Exception:
        pass
    items = []
    for ln in txt.splitlines():
        s = ln.strip()
        if not s or not s.startswith("{"):
            continue
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                items.append(obj)
        except Exception:
            pass
    return items


def _split_compose_path_list(raw_csv, working_dir):
    if not raw_csv:
        return []
    out = []
    for part in str(raw_csv).split(","):
        p = part.strip()
        if not p:
            continue
        # Ignoriere historische Rollback-Override-Dateien (.rmm-compose-rb-), damit Stacks ihre Original-stackId behalten:
        if ".rmm-compose-rb-" in p or ".rmm-compose-rb-" in os.path.basename(p):
            continue
        if not os.path.isabs(p) and working_dir:
            p = os.path.join(working_dir, p)
        p = os.path.normpath(p)
        if p not in out:
            out.append(p)
    return out


def _read_container_restart_count(c_obj):
    """Liest RestartCount sowohl auf Top-Level (echtes docker inspect) als auch aus .State (Fallback)."""
    if not isinstance(c_obj, dict):
        return 0
    top_rc = c_obj.get("RestartCount")
    if top_rc is not None:
        try:
            return int(top_rc)
        except Exception:
            pass
    st = c_obj.get("State")
    if isinstance(st, dict) and st.get("RestartCount") is not None:
        try:
            return int(st.get("RestartCount"))
        except Exception:
            pass
    return 0


def _read_container_started_at(c_obj):
    if not isinstance(c_obj, dict):
        return ""
    st = c_obj.get("State")
    if isinstance(st, dict):
        return str(st.get("StartedAt") or "").strip()
    return ""


def _scan_compose_yaml_build_services(config_files, file_reader=None):
    """Erkennt Services mit 'build:'-Abschnitt rein anhand der YAML-Schluesselstruktur,
    ohne jemals Umgebungsvariablen, .env-Dateien oder docker compose config auszulesen."""
    build_svcs = set()
    reader = file_reader
    if reader is None:
        def _default_reader(fp):
            with open(fp, "r", encoding="utf-8", errors="replace") as fh:
                return fh.read()
        reader = _default_reader

    for cf in (config_files or []):
        try:
            content = reader(cf)
        except Exception:
            continue
        in_services = False
        services_indent = -1
        cur_svc = ""
        svc_indent = -1
        for raw_ln in (content or "").splitlines():
            stripped = raw_ln.strip()
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_ln) - len(raw_ln.lstrip(" "))
            key_match = re.match(r'^([A-Za-z0-9._\-"\']+):\s*(.*)$', stripped)
            if not in_services:
                if key_match and key_match.group(1).strip("\"'") == "services":
                    in_services = True
                    services_indent = indent
                    cur_svc = ""
                    svc_indent = -1
                continue
            if indent <= services_indent:
                in_services = False
                cur_svc = ""
                if key_match and key_match.group(1).strip("\"'") == "services":
                    in_services = True
                    services_indent = indent
                continue
            if key_match:
                k_name = key_match.group(1).strip("\"'")
                if svc_indent < 0 or indent == svc_indent:
                    svc_indent = indent
                    cur_svc = k_name
                elif cur_svc and indent > svc_indent and k_name == "build":
                    build_svcs.add(cur_svc)
    return build_svcs


def _shorten_digest(dig):
    s = str(dig or "").strip()
    if s.startswith("sha256:") and len(s) >= 19:
        return "sha256:" + s[7:19]
    if "@" in s:
        after = s.split("@", 1)[1]
        if after.startswith("sha256:") and len(after) >= 19:
            return "sha256:" + after[7:19]
    return s[:19] if s else ""


def _extract_sha256_digests(repo_digests):
    res = set()
    for rd in (repo_digests or []):
        s = str(rd or "").strip()
        if "@sha256:" in s:
            d = "sha256:" + s.split("@sha256:", 1)[1].strip().lower()
            if re.match(r"^sha256:[0-9a-f]{64}$", d):
                res.add(d)
        elif re.match(r"^sha256:[0-9a-f]{64}$", s.lower()):
            res.add(s.lower())
    return res


def _is_suggested_critical_stack(project_name, services):
    hay = [str(project_name or "").lower()]
    for sv in (services or []):
        hay.append(str(sv.get("name") or "").lower())
        hay.append(str(sv.get("image") or "").lower())
    joined = " ".join(hay)
    for pat in _CRITICAL_STACK_PATTERNS:
        if pat in joined:
            return True
    return False


def _extract_digests_from_manifest_bytes(raw_bytes, header_digest, local_os, local_arch, local_variant):
    """Extrahiert sowohl den Top-Level-Digest als auch (bei Multi-Arch Manifest-Listen / OCI-Index)
    den plattformspezifischen Child-Digest."""
    digests = set()
    if header_digest and re.match(r"^sha256:[0-9a-f]{64}$", str(header_digest).strip().lower()):
        digests.add(str(header_digest).strip().lower())
    if raw_bytes:
        computed = "sha256:" + hashlib.sha256(raw_bytes).hexdigest().lower()
        digests.add(computed)
        try:
            doc = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            if isinstance(doc, dict) and isinstance(doc.get("manifests"), list):
                want_os = (local_os or "linux").lower()
                want_arch = (local_arch or "amd64").lower()
                want_var = (local_variant or "").lower()
                fallback_arch_digests = []
                for m_item in doc["manifests"]:
                    if not isinstance(m_item, dict):
                        continue
                    plat = m_item.get("platform")
                    mdig = str(m_item.get("digest") or "").strip().lower()
                    if not isinstance(plat, dict) or not re.match(r"^sha256:[0-9a-f]{64}$", mdig):
                        continue
                    p_os = str(plat.get("os") or "").lower()
                    p_arch = str(plat.get("architecture") or "").lower()
                    p_var = str(plat.get("variant") or "").lower()
                    if p_os == want_os and p_arch == want_arch:
                        fallback_arch_digests.append((p_var, mdig))
                for p_var, mdig in fallback_arch_digests:
                    if not want_var or not p_var or p_var == want_var:
                        digests.add(mdig)
                if fallback_arch_digests and not any((not want_var or not pv or pv == want_var) for pv, _ in fallback_arch_digests):
                    digests.add(fallback_arch_digests[0][1])
        except Exception:
            pass
    return digests


def _parse_oci_image_reference(image_ref):
    ref = str(image_ref or "").strip()
    if not ref or "@sha256:" in ref:
        return None
    last_slash = ref.rfind("/")
    last_colon = ref.rfind(":")
    if last_colon > last_slash:
        repo_part = ref[:last_colon]
        tag = ref[last_colon + 1:]
    else:
        repo_part = ref
        tag = "latest"
    if not repo_part or not tag:
        return None

    parts = repo_part.split("/", 1)
    first = parts[0]
    if len(parts) == 1:
        reg_host = "registry-1.docker.io"
        repo_name = "library/" + first
    elif "." in first or ":" in first or first == "localhost":
        reg_host = "registry-1.docker.io" if first in ("docker.io", "index.docker.io") else first
        repo_name = parts[1]
        if reg_host == "registry-1.docker.io" and "/" not in repo_name:
            repo_name = "library/" + repo_name
    else:
        reg_host = "registry-1.docker.io"
        repo_name = repo_part
    return reg_host, repo_name, tag


def _query_registry_digests_https_stdlib(image_ref, local_os, local_arch, local_variant):
    """Reiner Python-Stdlib HTTPS-Fallback fuer Hosts ohne installiertes docker-buildx-plugin."""
    parsed = _parse_oci_image_reference(image_ref)
    if not parsed:
        return set(), "invalid_ref"
    reg_host, repo_name, tag = parsed
    if reg_host == "localhost" or reg_host.startswith("127."):
        return set(), "local_registry"

    accept_hdr = (
        "application/vnd.oci.image.index.v1+json, "
        "application/vnd.docker.distribution.manifest.list.v2+json, "
        "application/vnd.oci.image.manifest.v1+json, "
        "application/vnd.docker.distribution.manifest.v2+json"
    )
    url = "https://{0}/v2/{1}/manifests/{2}".format(reg_host, repo_name, urllib.parse.quote(tag, safe=""))
    ctx = ssl.create_default_context()

    def _do_get(bearer_tok=""):
        hdrs = {"Accept": accept_hdr, "User-Agent": "CRMM-DockerCheck/{0}".format(AGENT_VERSION)}
        if bearer_tok:
            hdrs["Authorization"] = "Bearer " + bearer_tok
        req = urllib.request.Request(url, headers=hdrs, method="GET")
        with urllib.request.urlopen(req, timeout=14, context=ctx) as resp:
            raw_b = resp.read(2 * 1024 * 1024)
            dcd = resp.headers.get("Docker-Content-Digest") or resp.headers.get("docker-content-digest") or ""
            return resp.getcode(), raw_b, dcd

    try:
        code, raw_b, dcd = _do_get("")
        if code == 200:
            return _extract_digests_from_manifest_bytes(raw_b, dcd, local_os, local_arch, local_variant), ""
    except urllib.error.HTTPError as he:
        if he.code == 429:
            return set(), "rate_limit"
        if he.code == 401:
            www_auth = he.headers.get("WWW-Authenticate") or he.headers.get("www-authenticate") or ""
            if www_auth.lower().startswith("bearer "):
                m_realm = re.search(r'realm="([^"]+)"', www_auth)
                m_svc = re.search(r'service="([^"]+)"', www_auth)
                m_scope = re.search(r'scope="([^"]+)"', www_auth)
                if m_realm and m_realm.group(1).startswith("https://"):
                    q_params = {}
                    if m_svc:
                        q_params["service"] = m_svc.group(1)
                    if m_scope:
                        q_params["scope"] = m_scope.group(1)
                    tok_url = m_realm.group(1)
                    if q_params:
                        tok_url += ("&" if "?" in tok_url else "?") + urllib.parse.urlencode(q_params)
                    try:
                        t_req = urllib.request.Request(tok_url, headers={"User-Agent": "CRMM-DockerCheck/{0}".format(AGENT_VERSION)})
                        with urllib.request.urlopen(t_req, timeout=10, context=ctx) as t_resp:
                            t_doc = json.loads(t_resp.read(262144).decode("utf-8", errors="replace"))
                        tok = str(t_doc.get("token") or t_doc.get("access_token") or "").strip()
                        if tok:
                            c2, raw2, dcd2 = _do_get(tok)
                            if c2 == 200:
                                return _extract_digests_from_manifest_bytes(raw2, dcd2, local_os, local_arch, local_variant), ""
                    except urllib.error.HTTPError as he2:
                        if he2.code == 429:
                            return set(), "rate_limit"
                    except Exception:
                        return set(), "auth_error"
        return set(), "http_{0}".format(he.code)
    except Exception:
        return set(), "network_error"
    return set(), "unknown"


def query_remote_image_digests(image_ref, local_os="linux", local_arch="amd64", local_variant="", runner=None, https_fallback_fn=None):
    """Ermittelt Registry-Digests ohne Layer-Download (1. docker buildx imagetools inspect --raw,
    2. Python-Stdlib HTTPS Registry-Manifest Fallback). Gibt (set_of_digests, error_code) zurueck."""
    run_fn = runner or run_docker_cmd
    rc_bx, raw_bx, err_bx = run_fn(["docker", "buildx", "imagetools", "inspect", "--raw", image_ref], timeout=20, binary_stdout=True)
    err_low = (err_bx or "").lower()
    if "toomanyrequests" in err_low or "rate limit" in err_low or "429" in err_low:
        return set(), "rate_limit"
    if rc_bx == 0 and raw_bx:
        if isinstance(raw_bx, str):
            raw_bx = raw_bx.encode("utf-8")
        digs = _extract_digests_from_manifest_bytes(raw_bx, "", local_os, local_arch, local_variant)
        if digs:
            return digs, ""

    # Falls buildx fehlt ('not a docker command' / 'unknown shorthand'), Stdlib-HTTPS-Fallback nutzen
    buildx_missing = (
        "is not a docker command" in err_low
        or "unknown command" in err_low
        or "buildx" in err_low and ("not found" in err_low or "install" in err_low)
    )
    if buildx_missing or (rc_bx != 0 and not ("unauthorized" in err_low or "denied" in err_low or "forbidden" in err_low)):
        fb = https_fallback_fn or _query_registry_digests_https_stdlib
        return fb(image_ref, local_os, local_arch, local_variant)

    return set(), "inspect_failed"


def evaluate_service_update_status(config_image, has_build, repo_digests, remote_digests, remote_err=""):
    """Bestimmt strikt den Status pro Service:
    aktuell | Update verfügbar | fest gepinnt | lokaler Build | unbekannt.
    Fehler & Rate-Limits ergeben NIEMALS 'aktuell', sondern immer 'unbekannt'."""
    img = str(config_image or "").strip()
    if has_build:
        return "lokaler Build"
    if "@sha256:" in img.lower():
        return "fest gepinnt"
    local_digs = _extract_sha256_digests(repo_digests)
    if not local_digs:
        return "lokaler Build" if (img and "/" not in img) else "unbekannt"
    if remote_err or not remote_digests:
        return "unbekannt"
    norm_remote = set(str(d).strip().lower() for d in remote_digests if str(d).startswith("sha256:"))
    if not norm_remote:
        return "unbekannt"
    if local_digs & norm_remote:
        return "aktuell"
    return "Update verfügbar"


def _compute_next_docker_check_ts(now_ts=None):
    base = int(now_ts if now_ts is not None else time.time())
    rnd_word = struct.unpack(">H", os.urandom(2))[0]
    span = 2 * DOCKER_CHECK_JITTER_SEC + 1
    jitter = (rnd_word % span) - DOCKER_CHECK_JITTER_SEC
    return base + DOCKER_CHECK_INTERVAL_SEC + jitter


def _build_compose_cli_prefix(stack_internal):
    cmd = ["docker", "compose", "--project-name", stack_internal["name"]]
    if stack_internal.get("workingDir"):
        cmd.extend(["--project-directory", stack_internal["workingDir"]])
    for cf in (stack_internal.get("configFiles") or []):
        cmd.extend(["-f", cf])
    for ef in (stack_internal.get("envFiles") or []):
        cmd.extend(["--env-file", ef])
    for prof in (stack_internal.get("profiles") or []):
        cmd.extend(["--profile", prof])
    return cmd


def discover_local_docker_stacks(force_registry_check=False, runner=None, file_exists_fn=None, dir_exists_fn=None, yaml_reader_fn=None, https_fallback_fn=None, include_internal=False, persist_state_cache=None, cache_scope="host", state_path=None):
    """Ermittelt alle lokalen Docker-Compose-Stacks & Einzelcontainer ohne Dateisystem-Suche.
    Hosts ohne installiertes/laufendes Docker liefern (None, [])."""
    if runner is None and not shutil.which("docker"):
        return (None, []) if not include_internal else (None, [], {})

    st_file = state_path or STATE_FILE
    scope_key = str(cache_scope or "host").strip() or "host"
    use_state_cache = ((runner is None) or (state_path is not None)) if persist_state_cache is None else bool(persist_state_cache)

    run_fn = runner or run_docker_cmd
    is_file = file_exists_fn or os.path.isfile
    is_dir = dir_exists_fn or os.path.isdir

    rc_info, out_info, _ = run_fn(["docker", "info", "--format", "{{json .}}"], timeout=12)
    if rc_info != 0 or not out_info:
        return (None, []) if not include_internal else (None, [], {})

    docker_ver = ""
    docker_root_dir = "/var/lib/docker"
    swarm_active = False
    try:
        info_doc = json.loads(out_info)
        if isinstance(info_doc, dict):
            docker_ver = str(info_doc.get("ServerVersion") or "")
            docker_root_dir = str(info_doc.get("DockerRootDir") or "/var/lib/docker")
            sw = info_doc.get("Swarm")
            if isinstance(sw, dict) and str(sw.get("LocalNodeState") or "").lower() == "active":
                swarm_active = True
    except Exception:
        pass

    rc_cv, out_cv, _ = run_fn(["docker", "compose", "version", "--short"], timeout=8)
    compose_available = (rc_cv == 0 and bool((out_cv or "").strip()))
    compose_version = (out_cv or "").strip().splitlines()[0].strip() if compose_available else ""

    compose_ls_projects = {}
    if compose_available:
        rc_ls, out_ls, _ = run_fn(["docker", "compose", "ls", "-a", "--format", "json"], timeout=15)
        if rc_ls == 0 and out_ls:
            for item in _parse_json_or_ndjson(out_ls):
                p_name = str(item.get("Name") or "").strip()
                if p_name:
                    compose_ls_projects[p_name] = {
                        "statusRaw": str(item.get("Status") or ""),
                        "configFilesRaw": str(item.get("ConfigFiles") or ""),
                    }

    rc_ps, out_ps, _ = run_fn(["docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}"], timeout=15)
    container_ids = [ln.strip() for ln in (out_ps or "").splitlines() if re.match(r"^[0-9a-f]{12,64}$", ln.strip())]

    # WICHTIG: Config.Env wird gar nicht erst aus docker inspect abgefragt; RestartCount liegt auf Top-Level!
    inspect_fmt = (
        '{"Id":{{json .Id}},"Name":{{json .Name}},"Image":{{json .Image}},'
        '"ConfigImage":{{json .Config.Image}},"Labels":{{json .Config.Labels}},'
        '"RestartCount":{{json .RestartCount}},"State":{{json .State}},"RestartPolicy":{{json .HostConfig.RestartPolicy}}}'
    )
    containers = []
    for off in range(0, len(container_ids), 15):
        batch = container_ids[off:off + 15]
        rc_in, out_in, _ = run_fn(["docker", "inspect", "--format", inspect_fmt] + batch, timeout=20)
        if rc_in == 0 and out_in:
            containers.extend(_parse_json_or_ndjson(out_in))

    image_ids = sorted(set(str(c.get("Image") or "").strip() for c in containers if str(c.get("Image") or "").strip()))
    image_meta_map = {}
    img_fmt = (
        '{"Id":{{json .Id}},"RepoTags":{{json .RepoTags}},"RepoDigests":{{json .RepoDigests}},'
        '"Arch":{{json .Architecture}},"Os":{{json .Os}},"Variant":{{json .Variant}}}'
    )
    for off in range(0, len(image_ids), 15):
        batch = image_ids[off:off + 15]
        rc_im, out_im, _ = run_fn(["docker", "image", "inspect", "--format", img_fmt] + batch, timeout=20)
        if rc_im == 0 and out_im:
            for im_obj in _parse_json_or_ndjson(out_im):
                iid = str(im_obj.get("Id") or "").strip()
                if iid:
                    image_meta_map[iid] = im_obj

    grouped_compose = {}
    grouped_swarm = {}
    standalone_containers = []
    all_named_containers = []

    for c in containers:
        labels = c.get("Labels") if isinstance(c.get("Labels"), dict) else {}
        if str(labels.get("com.docker.compose.oneoff") or "False").lower() == "true":
            continue
        c_name = str(c.get("Name") or "").lstrip("/").strip() or str(c.get("Id") or "")[:12]
        c_state = str((c.get("State") or {}).get("Status") or "unknown").lower()
        c_img = str(c.get("ConfigImage") or "").strip()
        swarm_ns = str(labels.get("com.docker.stack.namespace") or "").strip()
        swarm_svc = str(labels.get("com.docker.swarm.service.id") or "").strip()
        comp_proj = str(labels.get("com.docker.compose.project") or "").strip()
        all_named_containers.append({
            "name": c_name[:64],
            "state": c_state[:20],
            "stack": (comp_proj or swarm_ns or "einzelcontainer")[:48],
            "image": c_img[:96],
        })

        if swarm_ns or swarm_svc:
            key = swarm_ns or "swarm"
            grouped_swarm.setdefault(key, []).append((c_name, c, labels))
        elif comp_proj:
            grouped_compose.setdefault(comp_proj, []).append((c_name, c, labels))
        else:
            standalone_containers.append((c_name, c, labels))

    all_named_containers.sort(key=lambda x: (0 if x["state"] == "running" else 1, x["name"].lower()))

    for ls_proj, ls_meta in compose_ls_projects.items():
        if ls_proj not in grouped_compose:
            grouped_compose[ls_proj] = []

    # Registry-Digest-Cache aus state.json laden (nextCheckAt pro Host bzw. CT, Rate-Limit global)
    now_ts = int(time.time())
    state_snap = load_state(st_file) if use_state_cache else {}
    reg_cache = state_snap.get("dockerRegistryCache") if isinstance(state_snap.get("dockerRegistryCache"), dict) else {}
    cached_images = dict(reg_cache.get("images")) if isinstance(reg_cache.get("images"), dict) else {}
    scopes_map = dict(reg_cache.get("scopes")) if isinstance(reg_cache.get("scopes"), dict) else {}
    scope_meta = scopes_map.get(scope_key) if isinstance(scopes_map.get(scope_key), dict) else {}
    if not scope_meta and scope_key == "host" and reg_cache.get("nextCheckAt"):
        scope_meta = {
            "nextCheckAt": int(reg_cache.get("nextCheckAt") or 0),
            "lastCheckedAt": str(reg_cache.get("lastCheckedAt") or ""),
        }
    next_check_ts = int(scope_meta.get("nextCheckAt") or 0)
    rate_limited_until = int(reg_cache.get("rateLimitedUntil") or 0)
    last_checked_str = str(scope_meta.get("lastCheckedAt") or "")
    do_live_registry = bool(force_registry_check or (now_ts >= next_check_ts and now_ts >= rate_limited_until))
    cache_dirty = False
    hit_rate_limit = False
    newly_updated_images = {}

    def _resolve_remote_for_image(config_img, img_info):
        nonlocal cache_dirty, hit_rate_limit, rate_limited_until
        ref = str(config_img or "").strip()
        if not ref or "@sha256:" in ref.lower():
            return [], ""
        loc_os = str((img_info or {}).get("Os") or "linux")
        loc_arch = str((img_info or {}).get("Arch") or "amd64")
        loc_var = str((img_info or {}).get("Variant") or "")
        cache_key = "{0}|{1}/{2}/{3}".format(ref, loc_os, loc_arch, loc_var)

        # Wenn ein anderer Scope auf demselben Host dasselbe Image gerade erst frisch geprueft hat, wiederverwenden:
        c_entry = cached_images.get(cache_key)
        if not force_registry_check and isinstance(c_entry, dict) and not c_entry.get("err"):
            if (now_ts - int(c_entry.get("ts") or 0)) <= 600 and c_entry.get("digests"):
                return (c_entry.get("digests") or []), ""

        if do_live_registry and not hit_rate_limit:
            digs, err_code = query_remote_image_digests(
                ref, local_os=loc_os, local_arch=loc_arch, local_variant=loc_var,
                runner=run_fn, https_fallback_fn=https_fallback_fn
            )
            if err_code == "rate_limit":
                hit_rate_limit = True
                rate_limited_until = now_ts + 1800
                cache_dirty = True
                return [], "rate_limit"
            new_item = {
                "digests": sorted(list(digs)),
                "err": err_code,
                "ts": now_ts,
            }
            cached_images[cache_key] = new_item
            newly_updated_images[cache_key] = new_item
            cache_dirty = True
            return sorted(list(digs)), err_code

        if isinstance(c_entry, dict):
            age = now_ts - int(c_entry.get("ts") or 0)
            if age <= 48 * 3600:
                return (c_entry.get("digests") or []), str(c_entry.get("err") or "")
        return [], "not_checked_yet"

    if do_live_registry:
        last_checked_str = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
        next_check_ts = _compute_next_docker_check_ts(now_ts)
        cache_dirty = True

    stacks_public = []
    internal_by_id = {}
    total_updates = 0

    # 1. Reguläre Docker-Compose-Projekte
    for proj_name in sorted(grouped_compose.keys()):
        c_list = grouped_compose[proj_name]
        ls_meta = compose_ls_projects.get(proj_name) or {}
        working_dir = ""
        cfg_files_raw = ""
        env_files_raw = ""
        profiles_set = []

        for _, _, lbls in c_list:
            if not working_dir and lbls.get("com.docker.compose.project.working_dir"):
                working_dir = str(lbls.get("com.docker.compose.project.working_dir") or "").strip()
            if not cfg_files_raw and lbls.get("com.docker.compose.project.config_files"):
                cfg_files_raw = str(lbls.get("com.docker.compose.project.config_files") or "").strip()
            if not env_files_raw and lbls.get("com.docker.compose.project.environment_file"):
                env_files_raw = str(lbls.get("com.docker.compose.project.environment_file") or "").strip()
            prof_csv = str(lbls.get("com.docker.compose.profiles") or "").strip()
            if prof_csv:
                for pr in prof_csv.split(","):
                    pr_clean = pr.strip()
                    if pr_clean and pr_clean not in profiles_set:
                        profiles_set.append(pr_clean)

        if not cfg_files_raw and ls_meta.get("configFilesRaw"):
            cfg_files_raw = ls_meta["configFilesRaw"]
        config_files = _split_compose_path_list(cfg_files_raw, working_dir)
        if not working_dir and config_files:
            working_dir = os.path.dirname(config_files[0])
        if working_dir:
            working_dir = os.path.normpath(working_dir)
        env_files = _split_compose_path_list(env_files_raw, working_dir)

        stack_id = compute_docker_stack_id(proj_name, working_dir, config_files)
        files_exist = bool(config_files) and all(is_file(cf) for cf in config_files)
        wdir_exists = bool(working_dir) and is_dir(working_dir)
        env_ok = all(is_file(ef) for ef in env_files) if env_files else True
        build_svcs = _scan_compose_yaml_build_services(config_files, file_reader=yaml_reader_fn) if files_exist else set()

        svc_grouped = {}
        for c_name, c_obj, lbls in c_list:
            s_name = str(lbls.get("com.docker.compose.service") or c_name).strip()
            svc_grouped.setdefault(s_name, []).append((c_name, c_obj, lbls))

        services_out = []
        internal_services = {}
        running_svcs = 0
        total_svcs = len(svc_grouped)
        stack_updates = 0

        for s_name in sorted(svc_grouped.keys()):
            replicas = svc_grouped[s_name]
            primary_cname, primary_c, _ = replicas[0]
            st_obj = primary_c.get("State") if isinstance(primary_c.get("State"), dict) else {}
            rp_obj = primary_c.get("RestartPolicy") if isinstance(primary_c.get("RestartPolicy"), dict) else {}
            rp_name = str(rp_obj.get("Name") or "")
            states = [str((rc_obj.get("State") or {}).get("Status") or "unknown").lower() for _, rc_obj, _ in replicas]
            any_running = any(s == "running" for s in states)
            if any_running:
                running_svcs += 1
            eff_state = "running" if any_running else (states[0] if states else "stopped")
            exit_code = int(st_obj.get("ExitCode") or 0)
            is_oneshot_ok = (not any_running and eff_state == "exited" and exit_code == 0 and rp_name in ("", "no"))

            hlth_obj = st_obj.get("Health") if isinstance(st_obj.get("Health"), dict) else {}
            health_str = str(hlth_obj.get("Status") or "none").lower()

            img_id = str(primary_c.get("Image") or "").strip()
            cfg_img = str(primary_c.get("ConfigImage") or "").strip()
            img_info = image_meta_map.get(img_id) or {}
            repo_digs = img_info.get("RepoDigests") or []
            has_build = (s_name in build_svcs)
            rem_digs, rem_err = ([], "")
            if not has_build and "@sha256:" not in cfg_img.lower() and repo_digs:
                rem_digs, rem_err = _resolve_remote_for_image(cfg_img, img_info)

            upd_status = evaluate_service_update_status(cfg_img, has_build, repo_digs, rem_digs, rem_err)
            if upd_status == "Update verfügbar":
                stack_updates += 1

            loc_short = _shorten_digest(repo_digs[0]) if repo_digs else _shorten_digest(img_id)
            rem_short = _shorten_digest(rem_digs[0]) if rem_digs else ""

            services_out.append({
                "name": s_name[:80],
                "containerNames": [rc_name[:64] for rc_name, _, _ in replicas[:8]],
                "image": cfg_img[:160],
                "state": eff_state,
                "exitCode": exit_code,
                "health": health_str,
                "replicas": len(replicas),
                "localDigestShort": loc_short,
                "remoteDigestShort": rem_short,
                "updateStatus": upd_status,
                "statusDetail": rem_err if rem_err else "",
                "oneShotOk": is_oneshot_ok,
            })
            internal_services[s_name] = {
                "name": s_name,
                "configImage": cfg_img,
                "imageId": img_id,
                "wasRunning": any_running,
                "isOneShotOk": is_oneshot_ok,
                "restartPolicy": rp_name,
                "hasBuild": has_build,
                "isPinned": ("@sha256:" in cfg_img.lower()),
                "hasRegistryDigests": bool(repo_digs),
                "health": health_str,
                "containerIds": [str(rc_obj.get("Id") or "") for _, rc_obj, _ in replicas],
                "restartCount": max([_read_container_restart_count(rc_obj) for _, rc_obj, _ in replicas] or [0]),
            }

        read_only_reason = ""
        updatable = True
        if not compose_available:
            updatable = False
            read_only_reason = "Docker Compose v2 Plugin fehlt"
        elif not c_list:
            updatable = False
            read_only_reason = "Keine Container aktiv/vorhanden"
        elif not wdir_exists or not files_exist:
            updatable = False
            read_only_reason = "Compose-Datei fehlt auf Disk (z. B. Portainer-verwaltet)"
        elif not env_ok:
            updatable = False
            read_only_reason = "env-Datei fehlt auf Disk"
        elif running_svcs == 0:
            updatable = False
            read_only_reason = "Stack ist aktuell komplett gestoppt"

        if running_svcs == total_svcs and total_svcs > 0:
            stack_state = "running"
        elif running_svcs > 0:
            stack_state = "partial"
        else:
            stack_state = "stopped"

        total_updates += stack_updates
        sug_crit = _is_suggested_critical_stack(proj_name, services_out)

        stack_cnames = sorted(list(set(cn[:64] for cn, _, _ in c_list)))[:24]
        pub_entry = {
            "stackId": stack_id,
            "name": proj_name[:80],
            "kind": "compose",
            "status": stack_state,
            "workingDir": (working_dir or "")[:180],
            "configFiles": [os.path.basename(cf)[:80] for cf in config_files[:8]],
            "profiles": [pr[:40] for pr in profiles_set[:8]],
            "containerNames": stack_cnames,
            "runningServices": running_svcs,
            "totalServices": total_svcs,
            "runningCount": running_svcs,
            "totalCount": total_svcs,
            "updatable": updatable,
            "readOnlyReason": read_only_reason,
            "updatesAvailable": stack_updates,
            "suggestedCritical": sug_crit,
            "configFilesCount": len(config_files),
            "lastCheckedAt": last_checked_str,
            "services": services_out,
        }
        stacks_public.append(pub_entry)
        internal_by_id[stack_id] = {
            "stackId": stack_id,
            "name": proj_name,
            "workingDir": working_dir,
            "configFiles": config_files,
            "envFiles": env_files,
            "profiles": profiles_set,
            "updatable": updatable,
            "readOnlyReason": read_only_reason,
            "dockerRootDir": docker_root_dir,
            "services": internal_services,
        }

    # 2. Docker Swarm Stacks (nur Anzeige)
    for sw_name in sorted(grouped_swarm.keys()):
        sw_list = grouped_swarm[sw_name]
        sid = compute_docker_stack_id("swarm:" + sw_name, "", [])
        svcs = []
        run_cnt = 0
        for c_name, c_obj, _ in sw_list[:30]:
            st_s = str((c_obj.get("State") or {}).get("Status") or "unknown").lower()
            if st_s == "running":
                run_cnt += 1
            svcs.append({
                "name": c_name[:80],
                "containerNames": [c_name[:64]],
                "image": str(c_obj.get("ConfigImage") or "")[:160],
                "state": st_s,
                "health": str(((c_obj.get("State") or {}).get("Health") or {}).get("Status") or "none").lower(),
                "replicas": 1,
                "localDigestShort": _shorten_digest(c_obj.get("Image")),
                "remoteDigestShort": "",
                "updateStatus": "unbekannt",
                "oneShotOk": False,
            })
        stacks_public.append({
            "stackId": sid,
            "name": sw_name[:80],
            "kind": "swarm",
            "status": "running" if run_cnt > 0 else "stopped",
            "containerNames": [cn[:64] for cn, _, _ in sw_list[:24]],
            "runningServices": run_cnt,
            "totalServices": len(sw_list),
            "updatable": False,
            "readOnlyReason": "Docker Swarm Stack (nur Anzeige)",
            "updatesAvailable": 0,
            "suggestedCritical": _is_suggested_critical_stack(sw_name, svcs),
            "configFilesCount": 0,
            "lastCheckedAt": last_checked_str,
            "services": svcs,
        })

    # 3. Einzelcontainer ohne Compose (nur Anzeige)
    for c_name, c_obj, _ in sorted(standalone_containers, key=lambda x: x[0]):
        sid = compute_docker_stack_id("standalone:" + c_name, "", [str(c_obj.get("Id") or "")[:12]])
        st_obj = c_obj.get("State") if isinstance(c_obj.get("State"), dict) else {}
        st_s = str(st_obj.get("Status") or "unknown").lower()
        hlth_s = str((st_obj.get("Health") or {}).get("Status") or "none").lower()
        cfg_img = str(c_obj.get("ConfigImage") or "").strip()
        img_id = str(c_obj.get("Image") or "").strip()
        img_info = image_meta_map.get(img_id) or {}
        repo_digs = img_info.get("RepoDigests") or []
        rem_digs, rem_err = ([], "")
        if "@sha256:" not in cfg_img.lower() and repo_digs:
            rem_digs, rem_err = _resolve_remote_for_image(cfg_img, img_info)
        upd_st = evaluate_service_update_status(cfg_img, False, repo_digs, rem_digs, rem_err)
        svcs = [{
            "name": c_name[:80],
            "containerNames": [c_name[:64]],
            "image": cfg_img[:160],
            "state": st_s,
            "health": hlth_s,
            "replicas": 1,
            "localDigestShort": _shorten_digest(repo_digs[0]) if repo_digs else _shorten_digest(img_id),
            "remoteDigestShort": _shorten_digest(rem_digs[0]) if rem_digs else "",
            "updateStatus": upd_st,
            "oneShotOk": False,
        }]
        stacks_public.append({
            "stackId": sid,
            "name": c_name[:80],
            "kind": "standalone",
            "status": "running" if st_s == "running" else "stopped",
            "containerNames": [c_name[:64]],
            "runningServices": 1 if st_s == "running" else 0,
            "totalServices": 1,
            "updatable": False,
            "readOnlyReason": "Einzelcontainer ohne Docker Compose (nur Anzeige)",
            "updatesAvailable": 1 if upd_st == "Update verfügbar" else 0,
            "suggestedCritical": _is_suggested_critical_stack(c_name, svcs),
            "configFilesCount": 0,
            "lastCheckedAt": last_checked_str,
            "services": svcs,
        })

    if use_state_cache and cache_dirty:
        try:
            def _merge_reg_cache(cur_reg):
                merged_imgs = dict(cur_reg.get("images")) if isinstance(cur_reg.get("images"), dict) else {}
                merged_imgs.update(newly_updated_images)
                if len(merged_imgs) > 500:
                    sorted_keys = sorted(merged_imgs.keys(), key=lambda k: int((merged_imgs[k] or {}).get("ts") or 0))
                    for old_k in sorted_keys[:-400]:
                        merged_imgs.pop(old_k, None)
                merged_scopes = dict(cur_reg.get("scopes")) if isinstance(cur_reg.get("scopes"), dict) else {}
                if do_live_registry:
                    merged_scopes[scope_key] = {
                        "lastCheckedAt": last_checked_str,
                        "nextCheckAt": next_check_ts,
                    }
                eff_rl = max(int(cur_reg.get("rateLimitedUntil") or 0), int(rate_limited_until or 0))
                out_reg = {
                    "rateLimitedUntil": eff_rl,
                    "scopes": merged_scopes,
                    "images": merged_imgs,
                }
                if scope_key == "host":
                    out_reg["lastCheckedAt"] = last_checked_str
                    out_reg["nextCheckAt"] = next_check_ts
                elif "lastCheckedAt" in cur_reg:
                    out_reg["lastCheckedAt"] = cur_reg.get("lastCheckedAt")
                    out_reg["nextCheckAt"] = cur_reg.get("nextCheckAt", 0)
                return out_reg

            update_state_section_atomic("dockerRegistryCache", _merge_reg_cache, state_path=st_file)
        except Exception:
            pass

    compose_only_cnt = sum(1 for s in stacks_public if s.get("kind") == "compose")
    docker_summary = {
        "dockerAvailable": True,
        "dockerVersion": docker_ver,
        "composeAvailable": compose_available,
        "composeVersion": compose_version,
        "swarmActive": swarm_active,
        "stacksCount": len(stacks_public),
        "composeStacksCount": compose_only_cnt,
        "updatableStacksCount": sum(1 for s in stacks_public if s.get("updatable")),
        "updatesAvailableCount": total_updates,
        "containersTotal": len(all_named_containers),
        "containersRunning": sum(1 for x in all_named_containers if x.get("state") == "running"),
        "containers": all_named_containers[:50],
        "lastCheckedAt": last_checked_str,
        "rateLimited": hit_rate_limit or (now_ts < rate_limited_until),
        "truncated": False,
    }
    if include_internal:
        return docker_summary, stacks_public, internal_by_id
    return docker_summary, stacks_public


def _check_docker_free_disk_space(docker_root_dir, working_dir, statvfs_fn=None):
    """Prueft freien Speicherplatz auf /var/lib/docker: mind. max(2 GiB, min(5 GiB, 5% des Volumes))."""
    svfs = statvfs_fn or (os.statvfs if hasattr(os, "statvfs") else None)
    if svfs is None:
        return True, ""
    probe_path = docker_root_dir if (docker_root_dir and os.path.exists(docker_root_dir)) else (working_dir or "/")
    try:
        st = svfs(probe_path)
        free_b = int(st.f_bavail) * int(st.f_frsize)
        total_b = int(st.f_blocks) * int(st.f_frsize)
        two_gb = 2 * 1024 * 1024 * 1024
        five_gb = 5 * 1024 * 1024 * 1024
        req_b = max(two_gb, min(five_gb, int(total_b * 0.05)))
        if free_b < req_b:
            return False, "Zu wenig freier Speicherplatz unter '{0}': {1:.2f} GiB frei, mindestens {2:.2f} GiB erforderlich.".format(
                probe_path, free_b / float(1024 ** 3), req_b / float(1024 ** 3)
            )
    except Exception as ex:
        return False, "Speicherplatz-Pruefung fuer '{0}' fehlgeschlagen: {1}".format(probe_path, ex)
    return True, ""


def _inspect_project_live_services(project_name, run_fn):
    rc_ps, out_ps, _ = run_fn(
        ["docker", "ps", "-a", "--no-trunc", "--filter", "label=com.docker.compose.project=" + project_name, "--format", "{{.ID}}"],
        timeout=15
    )
    cids = [ln.strip() for ln in (out_ps or "").splitlines() if re.match(r"^[0-9a-f]{12,64}$", ln.strip())]
    if not cids:
        return {}
    inspect_fmt = (
        '{"Id":{{json .Id}},"Name":{{json .Name}},"Image":{{json .Image}},'
        '"Labels":{{json .Config.Labels}},"RestartCount":{{json .RestartCount}},'
        '"State":{{json .State}},"RestartPolicy":{{json .HostConfig.RestartPolicy}}}'
    )
    rc_in, out_in, _ = run_fn(["docker", "inspect", "--format", inspect_fmt] + cids, timeout=20)
    if rc_in != 0 or not out_in:
        return {}
    by_svc = {}
    for obj in _parse_json_or_ndjson(out_in):
        lbls = obj.get("Labels") if isinstance(obj.get("Labels"), dict) else {}
        if str(lbls.get("com.docker.compose.oneoff") or "False").lower() == "true":
            continue
        sname = str(lbls.get("com.docker.compose.service") or "").strip()
        if not sname:
            continue
        by_svc.setdefault(sname, []).append(obj)
    return by_svc


def _wait_for_stack_services_healthy(
    project_name,
    expected_running_services,
    run_fn,
    timeout_sec=180,
    poll_interval_sec=3.0,
    min_stable_polls=2,
    min_stable_sec=30.0,
    clock_fn=None,
):
    """Prueft bis zu timeout_sec Sekunden: running, healthy (falls Healthcheck existiert), keine Neustarts.
    Erfolg erst nach mindestens min_stable_sec (30s) durchgehend stabil ohne RestartCount-Anstieg
    und ohne State.StartedAt-Wechsel. Einmal-Container (RestartPolicy '', 'no' mit ExitCode 0) gelten als OK."""
    clk = clock_fn or time.monotonic
    start_t = float(clk())
    deadline = start_t + max(5.0, float(timeout_sec))
    req_stable_sec = max(0.0, float(min_stable_sec))
    req_stable_polls = max(1, int(min_stable_polls))

    baseline_restarts = {}
    baseline_started_at = {}
    stable_cids_by_svc = {}
    stable_since = None
    stable_streak = 0
    last_summary = ""

    while True:
        now_t = float(clk())
        by_svc = _inspect_project_live_services(project_name, run_fn)
        all_ready = True
        pending_notes = []

        for sname in expected_running_services:
            objs = by_svc.get(sname) or []
            if not objs:
                return False, "Service '{0}' hat nach 'up -d' keinen Container.".format(sname)
            cur_cids = sorted(str(o.get("Id") or "")[:12] for o in objs)
            if stable_since is not None and sname in stable_cids_by_svc and stable_cids_by_svc[sname] != cur_cids:
                return False, "Container-ID von Service '{0}' hat sich waehrend der Stabilitaetspruefung geaendert (Neuerstellung/Crash).".format(sname)

            for c_obj in objs:
                cid = str(c_obj.get("Id") or "")[:12]
                st = c_obj.get("State") if isinstance(c_obj.get("State"), dict) else {}
                rp = str((c_obj.get("RestartPolicy") or {}).get("Name") or "")
                status = str(st.get("Status") or "unknown").lower()
                exit_code = int(st.get("ExitCode") or 0)
                restarts = _read_container_restart_count(c_obj)
                started_at = _read_container_started_at(c_obj)
                hlth = str((st.get("Health") or {}).get("Status") or "none").lower()

                base_r = baseline_restarts.setdefault(cid, restarts)
                if restarts > base_r or status == "restarting":
                    return False, "Service '{0}' ist instabil / neu gestartet (Status={1}, RestartCount={2}->{3}).".format(
                        sname, status, base_r, restarts
                    )
                if status in ("dead", "paused"):
                    return False, "Service '{0}' ist im Fehlerstatus '{1}'.".format(sname, status)
                if status == "exited":
                    if exit_code == 0 and rp in ("", "no"):
                        continue
                    return False, "Service '{0}' hat sich mit Exit-Code {1} beendet.".format(sname, exit_code)

                if status == "running" and started_at:
                    prev_sa = baseline_started_at.get(cid)
                    if prev_sa is None:
                        baseline_started_at[cid] = started_at
                    elif prev_sa != started_at:
                        return False, "Service '{0}' wurde waehrend der Stabilitaetspruefung neu gestartet (StartedAt {1} -> {2}).".format(
                            sname, prev_sa, started_at
                        )

                if hlth == "unhealthy":
                    return False, "Healthcheck von Service '{0}' meldet 'unhealthy'.".format(sname)
                if hlth == "starting":
                    all_ready = False
                    pending_notes.append("{0}: health=starting".format(sname))
                elif status != "running":
                    all_ready = False
                    pending_notes.append("{0}: state={1}".format(sname, status))

        if all_ready:
            if stable_since is None:
                stable_since = now_t
                stable_streak = 1
                stable_cids_by_svc = {
                    sn: sorted(str(o.get("Id") or "")[:12] for o in (by_svc.get(sn) or []))
                    for sn in expected_running_services
                }
            else:
                stable_streak += 1
            stable_elapsed = now_t - stable_since
            if stable_streak >= req_stable_polls and stable_elapsed >= req_stable_sec:
                return True, "Alle {0} aktualisierten Services laufen seit {1:.0f}s durchgehend stabil (Healthchecks gruen).".format(
                    len(expected_running_services), max(stable_elapsed, req_stable_sec)
                )
            last_summary = "stabil seit {0:.1f}s/{1:.0f}s".format(stable_elapsed, req_stable_sec)
        else:
            stable_since = None
            stable_streak = 0
            stable_cids_by_svc = {}
            last_summary = ", ".join(pending_notes)

        if now_t >= deadline:
            return False, "Zeitlimit ({0}s) bei Health-/Stabilitaetspruefung ueberschritten ({1}).".format(int(timeout_sec), last_summary or "noch nicht stabil")
        if poll_interval_sec > 0:
            time.sleep(poll_interval_sec)


def execute_docker_stack_update(
    stack_id,
    job_id="",
    runner=None,
    statvfs_fn=None,
    file_exists_fn=None,
    dir_exists_fn=None,
    yaml_reader_fn=None,
    https_fallback_fn=None,
    health_timeout_sec=180,
    poll_interval_sec=3.0,
    min_stable_polls=2,
    min_stable_sec=30.0,
    clock_fn=None,
    lock_file_path=None,
    disk_check_fn=None,
    cache_scope="host",
    state_path=None,
):
    """Aktualisiert einen einzelnen Docker-Compose-Stack sicher inkl. Pre-Flight-Checks,
    selektivem Pull/Build, Erhalt gestoppter Services, >=30s Stabilitaets-/Health-Check,
    Override-freiem Rollback via Image-Retag + 'up -d --pull never --no-build' (stackId bleibt 100% identisch!)
    und N-1 Image-Aufraeumen."""
    sid = str(stack_id or "").strip().lower()
    if not DOCKER_STACK_ID_RE.match(sid):
        return False, "Sicherheitsabbruch: Ungueltige stackId '{0}' (16 Hex-Zeichen erwartet).".format(redact_docker_log(stack_id, 64))

    run_fn = runner or run_docker_cmd
    lck_path = lock_file_path or DOCKER_LOCK_FILE
    lock_fd = None
    try:
        if runner is None:
            ensure_secure_dir()
        else:
            lck_dir = os.path.dirname(os.path.abspath(lck_path))
            if lck_dir and not os.path.isdir(lck_dir):
                os.makedirs(lck_dir, mode=0o700)
        if HAS_POSIX_PTY:
            lock_fd = os.open(lck_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except IOError:
                os.close(lock_fd)
                lock_fd = None
                return False, "Auf diesem Host laeuft bereits ein anderer Docker-Job (Datei-Lock aktiv)."

        # a) Stack lokal frisch ermitteln & stackId verifizieren
        dk_meta, _, internal_map = discover_local_docker_stacks(
            force_registry_check=False,
            runner=run_fn,
            file_exists_fn=file_exists_fn,
            dir_exists_fn=dir_exists_fn,
            yaml_reader_fn=yaml_reader_fn,
            https_fallback_fn=https_fallback_fn,
            include_internal=True,
            cache_scope=cache_scope,
            state_path=state_path,
        )
        if dk_meta is None:
            return False, "Docker ist auf diesem Host nicht verfuegbar oder laeuft nicht."
        st = internal_map.get(sid)
        if not st:
            return False, "Stack mit ID '{0}' wurde lokal auf diesem Host nicht gefunden (Inventar ggf. veraltet – bitte zuerst 'Jetzt pruefen' ausfuehren).".format(sid)
        if not st.get("updatable"):
            return False, "Stack '{0}' ({1}) kann nicht aktualisiert werden: {2}".format(st["name"], sid, st.get("readOnlyReason") or "nur Anzeige")

        proj_name = st["name"]
        wdir = st["workingDir"]
        base_cmd = _build_compose_cli_prefix(st)
        logs = ["=== Docker-Compose Stack-Update: {0} (stackId={1}) ===".format(proj_name, sid)]

        # b) Compose-Konfiguration & freien Speicherplatz vorab pruefen
        if disk_check_fn is not None:
            ok_disk, msg_disk = disk_check_fn(st.get("dockerRootDir"), wdir)
        else:
            ok_disk, msg_disk = _check_docker_free_disk_space(st.get("dockerRootDir"), wdir, statvfs_fn=statvfs_fn)
        if not ok_disk:
            return False, msg_disk

        rc_cfg, _, err_cfg = run_fn(base_cmd + ["config", "--quiet"], timeout=45, cwd=wdir)
        if rc_cfg != 0:
            return False, "Vorab-Pruefung 'docker compose config --quiet' fehlgeschlagen (Container blieben unberuehrt):\n" + redact_docker_log(err_cfg, 3000)

        # c) Laufende Services, Original-Image-Namen & Image-IDs pruefen (inkl. Konfliktpruefung geteilter Image-Tags!)
        svcs_map = st.get("services") or {}
        running_services = sorted([sn for sn, sm in svcs_map.items() if sm.get("wasRunning")])
        stopped_services = sorted([sn for sn, sm in svcs_map.items() if not sm.get("wasRunning") and not sm.get("isOneShotOk")])
        if not running_services:
            return False, "Keine laufenden Services in Stack '{0}' gefunden – gestoppte Services werden nicht automatisch gestartet.".format(proj_name)

        pull_services = [sn for sn in running_services if not svcs_map[sn].get("hasBuild") and not svcs_map[sn].get("isPinned")]
        build_services = [sn for sn in running_services if svcs_map[sn].get("hasBuild")]

        if not pull_services and not build_services:
            return True, "Alle laufenden Services in Stack '{0}' sind fest per SHA-256-Digest gepinnt – kein Update erforderlich.".format(proj_name)

        # Pruefung vor dem Pull: Teilen sich laufende Services denselben configImage-Namen mit unterschiedlichen alten Image-IDs?
        shared_img_owners = {}
        svc_config_images = {}
        old_image_ids = {}
        for sn in running_services:
            old_iid = str(svcs_map[sn].get("imageId") or "").strip()
            cfg_img = str(svcs_map[sn].get("configImage") or "").strip()
            if not old_iid or not cfg_img:
                return False, "Konnte aktuellen Image-Namen oder Image-ID fuer Service '{0}' nicht ermitteln – Abbruch vor Pull.".format(sn)
            if "@sha256:" not in cfg_img.lower():
                prev_owner = shared_img_owners.get(cfg_img)
                if prev_owner is not None and prev_owner[1] != old_iid:
                    return False, (
                        "Sicherheitsabbruch vor Pull: Services '{0}' ({1}) und '{2}' ({3}) teilen sich denselben Image-Tag '{4}', "
                        "laufen aber aktuell auf unterschiedlichen Image-IDs. Ein eindeutiger Tag-Rollback waere nicht moeglich – "
                        "bitte Stack zuerst konsistent auf denselben Stand bringen."
                    ).format(prev_owner[0], _shorten_digest(prev_owner[1]), sn, _shorten_digest(old_iid), cfg_img)
                shared_img_owners[cfg_img] = (sn, old_iid)
            old_image_ids[sn] = old_iid
            svc_config_images[sn] = cfg_img

        safe_jid = re.sub(r"[^a-z0-9]", "", str(job_id or "").lower())[:12] or str(int(time.time()))
        rollback_tags = {}

        def _cleanup_rollback_tags():
            for rb_tag in list(rollback_tags.values()):
                run_fn(["docker", "image", "rm", rb_tag], timeout=20)
            rollback_tags.clear()

        for idx, sn in enumerate(running_services):
            old_iid = old_image_ids[sn]
            rb_tag = "rmm-rollback-{0}-{1}:{2}".format(sid, idx, safe_jid)
            rc_tg, _, err_tg = run_fn(["docker", "image", "tag", old_iid, rb_tag], timeout=20)
            if rc_tg != 0:
                _cleanup_rollback_tags()
                return False, "Konnte Rollback-Schutz-Tag fuer Service '{0}' nicht anlegen: {1}".format(sn, redact_docker_log(err_tg, 800))
            rollback_tags[sn] = rb_tag

        if stopped_services:
            logs.append("[INFO] Absichtlich gestoppte Services bleiben unangetastet: " + ", ".join(stopped_services))

        # d) Pull fuer Image-Services & 'build --pull' fuer Build-Services (laufende Container bleiben bei Fehler unberuehrt!)
        if pull_services:
            logs.append("[1/3] Lade neue Images fuer: " + ", ".join(pull_services))
            rc_pl, out_pl, err_pl = run_fn(base_cmd + ["pull"] + pull_services, timeout=900, cwd=wdir)
            if rc_pl != 0:
                _cleanup_rollback_tags()
                logs.append("[ABBRUCH] 'docker compose pull' fehlgeschlagen (laufende Container blieben unberuehrt):")
                logs.append(redact_docker_log((out_pl + "\n" + err_pl).strip(), 4000))
                return False, "\n".join(logs)

        if build_services:
            logs.append("[1b/3] Baue lokale Build-Services neu (--pull): " + ", ".join(build_services))
            rc_bd, out_bd, err_bd = run_fn(base_cmd + ["build", "--pull"] + build_services, timeout=1200, cwd=wdir)
            if rc_bd != 0:
                _cleanup_rollback_tags()
                logs.append("[ABBRUCH] 'docker compose build --pull' fehlgeschlagen (laufende Container blieben unberuehrt):")
                logs.append(redact_docker_log((out_bd + "\n" + err_bd).strip(), 4000))
                return False, "\n".join(logs)

        # e) 'docker compose up -d' NUR fuer die vorher laufenden Services (niemals compose down / --remove-orphans!)
        up_flags = ["up", "-d"]
        if stopped_services:
            up_flags.append("--no-deps")
        logs.append("[2/3] Aktualisiere laufende Container ({0})...".format(", ".join(running_services)))
        rc_up, out_up, err_up = run_fn(base_cmd + up_flags + running_services, timeout=300, cwd=wdir)

        ok_health = False
        health_msg = ""
        if rc_up == 0:
            ok_health, health_msg = _wait_for_stack_services_healthy(
                proj_name, running_services, run_fn,
                timeout_sec=health_timeout_sec,
                poll_interval_sec=poll_interval_sec,
                min_stable_polls=min_stable_polls,
                min_stable_sec=min_stable_sec,
                clock_fn=clock_fn,
            )
        else:
            health_msg = "'docker compose up -d' fehlgeschlagen: " + redact_docker_log((out_up + "\n" + err_up).strip(), 2500)

        # g) Automatischer Rollback OHNE Override-Datei: Alte Image-ID wieder auf Original-configImage taggen + 'up -d --pull never --no-build'
        if not ok_health:
            logs.append("[FEHLER] Update-Verifikation fehlgeschlagen: " + health_msg)
            for sn in running_services:
                for c_obj in (_inspect_project_live_services(proj_name, run_fn).get(sn) or [])[:1]:
                    cid_fail = str(c_obj.get("Id") or "")[:12]
                    if cid_fail:
                        rc_lg, out_lg, err_lg = run_fn(["docker", "logs", "--tail", "25", cid_fail], timeout=10)
                        snip = redact_docker_log(((out_lg or "") + "\n" + (err_lg or "")).strip(), 900)
                        if snip:
                            logs.append("--- Letzte Container-Logs ({0}) ---\n{1}".format(sn, snip))
            logs.append("[ROLLBACK] Tagge vorherige Image-IDs auf Original-Namen zurueck und starte 'up -d --pull never --no-build' mit Original-Compose-Dateien...")

            rb_ok = False
            rb_health_msg = ""
            tag_err = ""
            try:
                for sn in running_services:
                    cfg_img = svc_config_images[sn]
                    if "@sha256:" in cfg_img.lower():
                        continue
                    rc_rt, _, err_rt = run_fn(["docker", "image", "tag", old_image_ids[sn], cfg_img], timeout=20)
                    if rc_rt != 0:
                        tag_err = "Konnte altes Image {0} nicht auf '{1}' zuruecktaggen: {2}".format(
                            _shorten_digest(old_image_ids[sn]), cfg_img, redact_docker_log(err_rt, 400)
                        )
                        break

                if tag_err:
                    rb_health_msg = tag_err
                else:
                    rb_flags = ["up", "-d", "--pull", "never", "--no-build"]
                    if stopped_services:
                        rb_flags.append("--no-deps")
                    rb_cmd = base_cmd + rb_flags + running_services
                    rc_rb, out_rb, err_rb = run_fn(rb_cmd, timeout=300, cwd=wdir)
                    if rc_rb == 0:
                        rb_ok, rb_health_msg = _wait_for_stack_services_healthy(
                            proj_name, running_services, run_fn,
                            timeout_sec=max(45, int(health_timeout_sec)),
                            poll_interval_sec=poll_interval_sec,
                            min_stable_polls=min_stable_polls,
                            min_stable_sec=min_stable_sec,
                            clock_fn=clock_fn,
                        )
                    else:
                        rb_health_msg = redact_docker_log((out_rb + "\n" + err_rb).strip(), 2500)
            finally:
                _cleanup_rollback_tags()

            if rb_ok:
                logs.append("[ROLLBACK OK] Vorherige Container-Images laufen mit unveraenderter stackId wieder stabil ({0}).".format(rb_health_msg))
            else:
                logs.append("[ROLLBACK FEHLGESCHLAGEN] Manuelle Pruefung erforderlich! Detail: {0}".format(rb_health_msg))
            return False, redact_docker_log("\n".join(logs), 14000)

        # h) Erfolg: Genau 1 vorherige Image-Version pro Service behalten (rmm-prev-...), nur aeltere ersetzte Version entfernen
        logs.append("[3/3] " + health_msg)
        post_by_svc = _inspect_project_live_services(proj_name, run_fn)
        updated_cnt = 0
        unchanged_cnt = 0
        for sn in running_services:
            old_iid = old_image_ids.get(sn, "")
            new_objs = post_by_svc.get(sn) or []
            new_iid = str(new_objs[0].get("Image") or "").strip() if new_objs else old_iid
            svc_hash = hashlib.sha256(sn.encode("utf-8")).hexdigest()[:8]
            prev_keep_tag = "rmm-prev-{0}-{1}:latest".format(sid, svc_hash)

            if new_iid and old_iid and new_iid != old_iid:
                updated_cnt += 1
                logs.append("  -> Service '{0}': aktualisiert ({1} -> {2})".format(sn, _shorten_digest(old_iid), _shorten_digest(new_iid)))
                rc_oldp, out_oldp, _ = run_fn(["docker", "image", "inspect", "--format", "{{.Id}}", prev_keep_tag], timeout=10)
                ancient_prev_id = (out_oldp or "").strip() if rc_oldp == 0 else ""
                run_fn(["docker", "image", "tag", old_iid, prev_keep_tag], timeout=15)
                if sn in rollback_tags:
                    run_fn(["docker", "image", "rm", rollback_tags.pop(sn)], timeout=15)
                if ancient_prev_id and ancient_prev_id not in (old_iid, new_iid):
                    run_fn(["docker", "image", "rm", ancient_prev_id], timeout=25)
            else:
                unchanged_cnt += 1
                logs.append("  -> Service '{0}': bereits auf neuestem Digest ({1})".format(sn, _shorten_digest(old_iid)))

        _cleanup_rollback_tags()
        logs.append("Ergebnis: {0} Service(s) aktualisiert, {1} unveraendert (vorherige Image-Version lokal als Rollback-Reserve behalten).".format(updated_cnt, unchanged_cnt))
        return True, redact_docker_log("\n".join(logs), 14000)
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(lock_fd)
            except Exception:
                pass


# ==============================================================================
# Phase 2: Proxmox Community-Script LXCs (/usr/bin/update) & Agentenlose Docker-LXCs (pct exec)
# ==============================================================================

def _split_pve_tags(tags_raw):
    if not tags_raw:
        return []
    out = []
    for tok in re.split(r"[;,\s]+", str(tags_raw).strip().lower()):
        t = tok.strip()
        if t and t not in out:
            out.append(t)
    return out


def _has_community_script_tag(tags_raw):
    tags = _split_pve_tags(tags_raw)
    return any(t in COMMUNITY_SCRIPT_TAGS for t in tags)


def validate_community_update_script_origin(script_text):
    """Prueft strikt vor Backup & Ausfuehrung, dass alle URLs in /usr/bin/update ausschliesslich per HTTPS auf
    raw.githubusercontent.com/community-scripts/ oder github.com/community-scripts/ zeigen.
    Veraltete/fremde Quellen (git.community-scripts.org, tteck, http://, Fremd-Domains) werden gesperrt."""
    txt = str(script_text or "")
    non_comment_lines = []
    for raw_ln in txt.splitlines():
        s = raw_ln.strip()
        if not s or s.startswith("#"):
            continue
        # The official entrypoint names the project website in one variable. It is no code source, so only this
        # plain assignment is exempt; code may still come from GitHub (organisation community-scripts) only.
        if COMMUNITY_WEBSITE_LINE_RE.match(s):
            continue
        non_comment_lines.append(s)
    active_txt = "\n".join(non_comment_lines)

    if re.search(r"(?i)\bhttp://", active_txt):
        return False, "Unsichere HTTP-URL in /usr/bin/update erkannt – bitte im Container manuell korrigieren."
    if "git.community-scripts.org" in active_txt:
        return False, "Stillgelegte Adresse git.community-scripts.org in /usr/bin/update – bitte im Container manuell korrigieren."
    if re.search(r"(?i)(?:github(?:usercontent)?\.com/tteck/|tteck\.github\.io)", active_txt):
        return False, "Veraltete tteck-Quelle in /usr/bin/update – bitte im Container manuell korrigieren."

    urls = re.findall(r"https?://[^\s\"'`<>|;)\]]+", active_txt)
    if not urls:
        return False, "Keine gueltige community-scripts HTTPS-URL in /usr/bin/update gefunden – bitte manuell korrigieren."

    for u in urls:
        u_clean = u.rstrip("\\")
        try:
            sp = urllib.parse.urlsplit(u_clean)
        except Exception:
            return False, "Ungueltige URL in /usr/bin/update – bitte manuell korrigieren."
        host_lc = (sp.netloc or "").lower()
        path_s = sp.path or ""
        if sp.scheme.lower() != "https":
            return False, "Nicht-HTTPS-URL ('{0}') in /usr/bin/update – bitte manuell korrigieren.".format(sp.scheme)
        if host_lc not in ("raw.githubusercontent.com", "github.com"):
            return False, "Fremde Update-Domain ('{0}') in /usr/bin/update – bitte manuell korrigieren.".format(host_lc or u_clean[:48])
        if not path_s.startswith("/community-scripts/") or ".." in path_s.split("/"):
            return False, "Fremder Repository-Pfad ('{0}') in /usr/bin/update – bitte manuell korrigieren.".format(path_s[:64])

    return True, ""


def parse_community_update_script_text(script_text):
    """Liest den Slug rein statisch wie detect_service() in update-apps.sh aus /usr/bin/update,
    validiert strikt gegen ^[a-zA-Z0-9._-]+$ und prueft die URL-Herkunft (A4)
    OHNE /usr/bin/update still umzuschreiben oder auszufuehren."""
    txt = str(script_text or "")
    legacy_gitea = ("git.community-scripts.org" in txt)
    origin_ok, origin_err = validate_community_update_script_origin(txt)
    raw_cand = ""

    for var_name in ("UPDATE_SCRIPT_NAME", "SCRIPT_SLUG"):
        m_var = re.search(
            r"^[ \t]*export[ \t]+" + var_name + r"=(?:\"([^\r\n\"]*)\"|'([^\r\n']*)'|([^\s;#\r\n]+))",
            txt,
            re.MULTILINE,
        )
        if m_var:
            raw_cand = (m_var.group(1) if m_var.group(1) is not None else (
                m_var.group(2) if m_var.group(2) is not None else m_var.group(3)
            )) or ""
            raw_cand = raw_cand.strip()
            break

    if not raw_cand:
        m_ct = re.search(r"/(?:ct|tools/addon)/([^\s\"'/;#\r\n]+)\.sh(?:\b|$)", txt)
        if m_ct:
            raw_cand = (m_ct.group(1) or "").strip()

    is_valid = bool(raw_cand and COMMUNITY_SCRIPT_SLUG_RE.match(raw_cand))
    return {
        "slug": raw_cand if is_valid else "",
        "rawCandidate": raw_cand[:64],
        "slugValid": is_valid,
        "legacyGiteaUrl": legacy_gitea,
        "updateOriginValid": origin_ok,
        "updateOriginError": origin_err,
    }


def _tokenize_shell_call_words(line_text):
    """Zerlegt einen Shell-Aufruf unter Beachtung von \"...\" (inkl. $(...)), '...' und Backslash-Escapes in Argumente."""
    words = []
    cur = []
    in_quote = None
    in_word = False
    paren_depth = 0
    i = 0
    n = len(line_text)
    while i < n:
        ch = line_text[i]
        if in_quote == "'":
            if ch == "'":
                in_quote = None
            else:
                cur.append(ch)
            i += 1
            continue
        if in_quote == '"':
            if ch == "\\" and (i + 1) < n:
                cur.append(line_text[i + 1])
                i += 2
                continue
            if ch == "$" and (i + 1) < n and line_text[i + 1] == "(":
                paren_depth += 1
                cur.append("$(")
                i += 2
                continue
            if ch == ")" and paren_depth > 0:
                paren_depth -= 1
                cur.append(")")
                i += 1
                continue
            if ch == '"' and paren_depth == 0:
                in_quote = None
                i += 1
                continue
            cur.append(ch)
            i += 1
            continue

        # Ausserhalb von Anfuehrungszeichen
        if ch in (";", "&", "|") and paren_depth == 0:
            break
        if ch == "#" and not in_word and paren_depth == 0:
            break
        if ch.isspace() and paren_depth == 0:
            if in_word:
                words.append("".join(cur))
                cur = []
                in_word = False
            i += 1
            continue
        if ch in ("'", '"') and paren_depth == 0:
            in_quote = ch
            in_word = True
            i += 1
            continue
        if ch == "\\" and (i + 1) < n:
            in_word = True
            cur.append(line_text[i + 1])
            i += 2
            continue
        if ch == "$" and (i + 1) < n and line_text[i + 1] == "(":
            in_word = True
            paren_depth += 1
            cur.append("$(")
            i += 2
            continue
        if ch == ")" and paren_depth > 0:
            paren_depth -= 1
            cur.append(")")
            i += 1
            continue
        in_word = True
        cur.append(ch)
        i += 1

    if in_quote is not None or paren_depth != 0:
        return None
    if in_word:
        words.append("".join(cur))
    return words


def parse_community_ct_template_script(script_text, is_alpine=False):
    """Extrahiert check_for_gh_release sowie Template-CPU/RAM (var_cpu / var_ram) aus ct/<slug>.sh.
    A10: Versionsanzeige NUR auswerten, wenn GENAU EIN check_for_gh_release vorkommt und weder
    feste Version (3. Argument) noch Tag-Praefix (5. Argument) gesetzt ist – sonst strikt leer ('unbekannt')."""
    txt = str(script_text or "")
    gh_app = ""
    gh_app_lc = ""
    gh_repo = ""

    gh_calls = []
    for ln in txt.splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or "check_for_gh_release" not in s:
            continue
        m_pos = re.search(r"\bcheck_for_gh_release\b", s)
        if not m_pos:
            continue
        # Ignoriere Funktionsdefinitionen falls jemals inline vorhanden
        prefix = s[:m_pos.start()].strip()
        if prefix.endswith("function"):
            continue
        tail = s[m_pos.start():]
        tokens = _tokenize_shell_call_words(tail)
        gh_calls.append(tokens)

    if len(gh_calls) == 1 and gh_calls[0] is not None:
        toks = gh_calls[0]
        # toks[0] = check_for_gh_release, [1] = app, [2] = owner/repo, [3] = pinned_ver, [4] = pre_release/note, [5] = tag_prefix
        if 3 <= len(toks) <= 6 and toks[0] == "check_for_gh_release":
            cand_app = str(toks[1] or "").strip()
            cand_repo = str(toks[2] or "").strip()
            pinned_arg3 = str(toks[3] if len(toks) > 3 else "").strip()
            prefix_arg5 = str(toks[5] if len(toks) > 5 else "").strip()
            cand_lc = re.sub(r"\s+", "", cand_app.lower())
            if (
                not pinned_arg3
                and not prefix_arg5
                and "$" not in cand_app
                and "$" not in cand_repo
                and re.match(r"^[a-z0-9._-]+$", cand_lc)
                and re.match(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$", cand_repo)
            ):
                gh_app = cand_app
                gh_app_lc = cand_lc
                gh_repo = cand_repo

    # OS-spezifische var_cpu / var_ram Erkennung (z. B. Alpine vs. Debian in vaultwarden.sh / docker.sh)
    cpu_default = 0
    ram_default = 0
    cpu_alpine = 0
    ram_alpine = 0
    cpu_other = 0
    ram_other = 0
    branch_ctx = ""

    for raw_ln in txt.splitlines():
        s = raw_ln.strip()
        if not s or s.startswith("#"):
            continue
        if re.search(r'(?:var_os|PCT_OSTYPE).*={1,2}.*"alpine"', s):
            branch_ctx = "alpine"
            continue
        if branch_ctx == "alpine" and s == "else":
            branch_ctx = "other"
            continue
        if branch_ctx in ("alpine", "other") and s == "fi":
            branch_ctx = ""
            continue

        m_cpu = re.search(r"\bvar_cpu=.*?(\d+)", s)
        if m_cpu:
            val_c = int(m_cpu.group(1))
            if branch_ctx == "alpine" and not cpu_alpine:
                cpu_alpine = val_c
            elif branch_ctx == "other" and not cpu_other:
                cpu_other = val_c
            elif not branch_ctx and not cpu_default:
                cpu_default = val_c

        m_ram = re.search(r"\bvar_ram=.*?(\d+)", s)
        if m_ram:
            val_r = int(m_ram.group(1))
            if branch_ctx == "alpine" and not ram_alpine:
                ram_alpine = val_r
            elif branch_ctx == "other" and not ram_other:
                ram_other = val_r
            elif not branch_ctx and not ram_default:
                ram_default = val_r

    if is_alpine:
        eff_cpu = cpu_alpine or cpu_default or cpu_other
        eff_ram = ram_alpine or ram_default or ram_other
    else:
        eff_cpu = cpu_other or cpu_default or cpu_alpine
        eff_ram = ram_other or ram_default or ram_alpine

    return {
        "ghAppName": gh_app,
        "ghAppLc": gh_app_lc,
        "ghRepo": gh_repo,
        "templateCpu": eff_cpu,
        "templateRamMb": eff_ram,
    }


def _is_dockge_self_stack_dir(working_dir, config_files=None):
    w_norm = str(working_dir or "").replace("\\", "/").rstrip("/")
    for d_root in DOCKGE_SELF_MANAGED_DIRS:
        dr = d_root.rstrip("/")
        if w_norm == dr or w_norm.startswith(dr + "/"):
            return True
    for cf in (config_files or []):
        cf_norm = str(cf or "").replace("\\", "/")
        for d_root in DOCKGE_SELF_MANAGED_DIRS:
            dr = d_root.rstrip("/")
            if cf_norm == dr or cf_norm.startswith(dr + "/"):
                return True
    return False


def classify_pve_lxc_update_mode(has_cs_tag, update_script_present, slug, slug_valid, has_docker, has_own_agent):
    """Bestimmt die strikte Update-Methode pro LXC gemaess Phase-2-Spezifikation (inkl. A9 Dockge):
    - App ohne Docker: 'community_only'
    - App in SELF_MANAGED_COMPOSE_SLUGS (ausser dockge): 'community_self_compose' (aktualisiert seine Container selbst)
    - Slug 'dockge': 'dockge_partial_compose' (Dockge aktualisiert /opt/dockge selbst; eigene Stacks bleiben separat aktualisierbar)
    - Slug 'docker': 'split_os_and_compose' ('Betriebssystem' = update, 'Docker-Stacks' = Compose)
    - Unbekannter Community-CT mit Docker: 'both_uncombined' (beides getrennt anzeigen, nichts automatisch kombinieren)
    - CT ohne Community-Tag, ohne eigenen Agent, mit Docker: 'compose_only_pct' (Weg B)
    - Hat der CT einen eigenen RMM-Agent: 'community_update' laeuft ueber PVE-Host, Compose-Stacks verwaltet NUR der Agent im CT."""
    warnings = []
    if has_cs_tag:
        if not update_script_present:
            warnings.append("Tag 'community-script' gesetzt, aber /usr/bin/update fehlt im Container.")
            if has_docker and not has_own_agent:
                return "compose_only_pct", False, warnings
            return "missing_update_script", False, warnings
        if not slug_valid or not slug:
            warnings.append("Ungueltiger oder nicht lesbarer App-Slug in /usr/bin/update.")
            return "invalid_slug", False, warnings

        slug_lc = slug.lower()
        if slug_lc == "dockge":
            return "dockge_partial_compose", True, warnings
        if slug_lc in SELF_MANAGED_COMPOSE_SLUGS:
            return "community_self_compose", True, warnings
        if slug_lc == "docker":
            return "split_os_and_compose", True, warnings
        if has_docker:
            return "both_uncombined", True, warnings
        return "community_only", True, warnings

    if has_docker and not has_own_agent:
        return "compose_only_pct", False, warnings
    return "none", False, warnings


def _parse_pve_storage_cfg_backup_names(storage_cfg_text=None):
    """Liest Backup-faehige Storage-Namen aus /etc/pve/storage.cfg (Fallback wie get_backup_storages() in update-apps.sh)."""
    txt = storage_cfg_text
    if txt is None:
        if not os.path.isfile("/etc/pve/storage.cfg"):
            return set()
        try:
            with open("/etc/pve/storage.cfg", "r", encoding="utf-8", errors="ignore") as f:
                txt = f.read()
        except Exception:
            return set()

    backup_names = set()
    cur_type = ""
    cur_name = ""
    has_content = False
    has_backup = False
    disabled = False

    def _flush():
        if cur_name and not disabled:
            if cur_type == "pbs" or has_backup or (not has_content and cur_type == "dir"):
                backup_names.add(cur_name)

    for raw_ln in (txt or "").splitlines():
        s = raw_ln.rstrip()
        if not s.strip() or s.strip().startswith("#"):
            continue
        m_hdr = re.match(r"^([a-z0-9_\-]+):\s*(\S+)", s)
        if m_hdr:
            _flush()
            cur_type = m_hdr.group(1).strip().lower()
            cur_name = m_hdr.group(2).strip()
            has_content = False
            has_backup = False
            disabled = False
        elif cur_name:
            st_ln = s.strip()
            if st_ln.startswith("disable"):
                disabled = True
            elif st_ln.startswith("content"):
                has_content = True
                if "backup" in st_ln.lower():
                    has_backup = True
    _flush()
    return backup_names


def _list_active_pve_backup_storages(pve_storages, storage_cfg_text=None):
    """Liefert alle aktiven Backup-faehigen Storages des Proxmox-Nodes, sortiert nach Prioritaet:
    1. Proxmox Backup Server (pbs), 2. Shared Network Storage (nfs/cifs/cephfs), 3. Lokales Verzeichnis (dir)."""
    cfg_bk_names = _parse_pve_storage_cfg_backup_names(storage_cfg_text)
    candidates = []
    seen = set()

    for st in (pve_storages or []):
        if not isinstance(st, dict):
            continue
        name = str(st.get("name") or "").strip()
        if not name or name in seen or not PVE_STORAGE_NAME_RE.match(name):
            continue
        status = str(st.get("status") or "available").strip().lower()
        if status not in ("available", "active", ""):
            continue
        stype = str(st.get("type") or "dir").strip().lower()
        content = str(st.get("content") or "").strip().lower()
        is_bk = (stype == "pbs") or ("backup" in content) or (not content and name in cfg_bk_names)
        if not is_bk:
            continue
        seen.add(name)
        tot_gb = float(st.get("totalGb") or 0.0)
        used_gb = float(st.get("usedGb") or 0.0)
        free_gb = round(max(0.0, tot_gb - used_gb), 1) if tot_gb > 0 else 0.0
        prio = 0 if stype == "pbs" else (1 if bool(st.get("shared")) or stype in ("nfs", "cifs", "cephfs", "smb") else 2)
        candidates.append({
            "name": name,
            "type": stype,
            "shared": bool(st.get("shared")) or stype == "pbs",
            "freeGb": free_gb,
            "totalGb": tot_gb,
            "usedPct": float(st.get("usedPct") or 0.0),
            "_prio": prio,
        })

    candidates.sort(key=lambda x: (x["_prio"], x["name"].lower()))
    for c in candidates:
        c.pop("_prio", None)
    return candidates


def _pull_ct_file_readonly(vmid_int, ct_path, host_runner=None, max_bytes=262144):
    """Liest eine Datei aus einem LXC-Container rein passiv per 'pct pull' in ein 0700-Host-Tempverzeichnis,
    OHNE Code im Container auszufuehren."""
    run_fn = host_runner or run_docker_cmd
    tmp_dir = tempfile.mkdtemp(prefix=".rmm-pctpull-{0}-".format(vmid_int), dir="/tmp" if os.path.isdir("/tmp") else None)
    try:
        os.chmod(tmp_dir, 0o700)
        dst_file = os.path.join(tmp_dir, "pulled.dat")
        rc, _, _ = run_fn(["pct", "pull", str(vmid_int), ct_path, dst_file], timeout=12)
        if rc != 0 or not os.path.isfile(dst_file) or os.path.islink(dst_file):
            return False, ""
        with open(dst_file, "rb") as f:
            raw = f.read(max_bytes)
        if not raw:
            return False, ""
        return True, raw.decode("utf-8", errors="replace")
    except Exception:
        return False, ""
    finally:
        try:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        except Exception:
            pass


def make_pct_ct_docker_env(vmid_int, host_runner=None):
    """Baut die komplette, Shell-Injektions-freie pct-exec Laufzeitumgebung fuer Weg B
    (agentenlose LXC-Container wie Alpine/Debian ohne Python und ohne bash im CT)."""
    host_run = host_runner or run_docker_cmd
    vid_s = str(int(vmid_int))

    def pct_runner(cmd, timeout=60, cwd=None, extra_env=None, binary_stdout=False):
        if not isinstance(cmd, (list, tuple)) or not cmd:
            raise ValueError("pct_runner erwartet eine nicht-leere Argumentliste")
        env_pairs = ["LC_ALL=C", "LANG=C", "COMPOSE_INTERACTIVE_NO_CLI=1"]
        if extra_env:
            for ek, ev in extra_env.items():
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(ek)):
                    env_pairs.append("{0}={1}".format(ek, str(ev)))
        if cwd:
            # Konstantes POSIX-/bin/sh Positional-Exec ohne jegliche String-Interpolation!
            full_cmd = [
                "pct", "exec", vid_s, "--",
                "env",
            ] + env_pairs + [
                "/bin/sh", "-c", 'cd "$1" && shift && exec "$@"', "sh", str(cwd)
            ] + [str(x) for x in cmd]
        else:
            full_cmd = ["pct", "exec", vid_s, "--", "env"] + env_pairs + [str(x) for x in cmd]
        return host_run(full_cmd, timeout=timeout, binary_stdout=binary_stdout)

    def ct_file_exists(fp):
        if not fp:
            return False
        rc, _, _ = host_run(["pct", "exec", vid_s, "--", "test", "-f", str(fp)], timeout=8)
        return rc == 0

    def ct_dir_exists(dp):
        if not dp:
            return False
        rc, _, _ = host_run(["pct", "exec", vid_s, "--", "test", "-d", str(dp)], timeout=8)
        return rc == 0

    def ct_yaml_reader(fp):
        ok_p, txt = _pull_ct_file_readonly(vmid_int, str(fp), host_runner=host_run, max_bytes=524288)
        if not ok_p:
            raise IOError("Konnte Compose-Datei {0} in CT {1} nicht lesen".format(fp, vid_s))
        return txt

    def ct_disk_check(docker_root_dir, working_dir):
        probe = str(docker_root_dir or working_dir or "/")
        rc_d, out_d, _ = host_run(["pct", "exec", vid_s, "--", "df", "-Pk", probe], timeout=10)
        if rc_d != 0 or not out_d:
            rc_d, out_d, _ = host_run(["pct", "exec", vid_s, "--", "df", "-Pk", "/"], timeout=10)
        if rc_d != 0 or not out_d:
            return False, "Speicherplatz-Pruefung (df -Pk) in LXC {0} fehlgeschlagen.".format(vid_s)
        lines = [ln.strip() for ln in out_d.splitlines() if ln.strip()]
        if len(lines) < 2:
            return False, "Unerwartete df-Ausgabe in LXC {0}.".format(vid_s)
        cols = lines[-1].split()
        if len(cols) < 4 or not cols[1].isdigit() or not cols[3].isdigit():
            return False, "Konnte freien Speicherplatz in LXC {0} nicht auswerten.".format(vid_s)
        total_b = int(cols[1]) * 1024
        free_b = int(cols[3]) * 1024
        two_gb = 2 * 1024 * 1024 * 1024
        five_gb = 5 * 1024 * 1024 * 1024
        req_b = max(two_gb, min(five_gb, int(total_b * 0.05)))
        if free_b < req_b:
            return False, "Zu wenig freier Speicherplatz in LXC {0} ('{1}'): {2:.2f} GiB frei, mind. {3:.2f} GiB erforderlich.".format(
                vid_s, probe, free_b / float(1024 ** 3), req_b / float(1024 ** 3)
            )
        return True, ""

    return {
        "runner": pct_runner,
        "file_exists_fn": ct_file_exists,
        "dir_exists_fn": ct_dir_exists,
        "yaml_reader_fn": ct_yaml_reader,
        "disk_check_fn": ct_disk_check,
    }


def _fetch_https_text_stdlib(url, extra_headers=None, timeout=10, max_bytes=262144):
    ctx = ssl.create_default_context()
    hdrs = {"User-Agent": "CRMM-Agent/{0}".format(AGENT_VERSION)}
    if extra_headers:
        hdrs.update(extra_headers)
    req = urllib.request.Request(url, headers=hdrs, method="GET")
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read(max_bytes).decode("utf-8", errors="replace")
        resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
        return resp.getcode(), raw, resp_hdrs


def _detect_ct_has_own_rmm_agent(vmid_int, host_runner=None):
    run_fn = host_runner or run_docker_cmd
    vid_s = str(int(vmid_int))
    for sec_path in ("/etc/crmm/secret",):
        rc, _, _ = run_fn(["pct", "exec", vid_s, "--", "test", "-s", sec_path], timeout=6)
        if rc == 0:
            return True
    return False


def _detect_ct_is_alpine(vmid_int, ostype_hint="", host_runner=None):
    if str(ostype_hint or "").strip().lower() == "alpine":
        return True
    if str(ostype_hint or "").strip().lower() in ("debian", "ubuntu", "devuan", "centos", "rocky", "alma", "fedora", "archlinux", "opensuse"):
        return False
    run_fn = host_runner or run_docker_cmd
    rc, _, _ = run_fn(["pct", "exec", str(int(vmid_int)), "--", "test", "-f", "/etc/alpine-release"], timeout=6)
    return rc == 0


def discover_pve_lxc_containers_phase2(
    local_node,
    local_vms,
    pve_storages,
    force_refresh=False,
    target_vmid=None,
    host_runner=None,
    http_fetch_fn=None,
    https_registry_fallback_fn=None,
    state_path=None,
    inventory_ttl_sec=CT_INVENTORY_CACHE_TTL_SEC,
):
    """Erkennt alle lokalen, laufenden, ungesperrten LXC-Container (keine Templates, NIEMALS VMs):
    - Community-Script-LXCs (Tag community-script / proxmox-helper-scripts + /usr/bin/update + Herkunftspruefung)
    - Agentenlose Docker-LXCs via pct exec (Weg B; niemals Doppelverwaltung falls eigener Agent im CT)
    - A6: 30-Minuten-Inventar-Cache fuer Heartbeats, nextCheckAt pro CT, und atomares Schluessel-Merge ohne dockerRegistryCache zu ueberschreiben."""
    run_fn = host_runner or run_docker_cmd
    fetch_fn = http_fetch_fn or _fetch_https_text_stdlib
    st_file = state_path or STATE_FILE
    use_disk_state = (host_runner is None) or (state_path is not None)

    backup_storages = _list_active_pve_backup_storages(pve_storages)
    preferred_backup = backup_storages[0]["name"] if backup_storages else ""

    eligible_cts = []
    for guest in (local_vms or []):
        if not isinstance(guest, dict):
            continue
        if str(guest.get("type") or "").lower() != "lxc":
            continue
        if bool(guest.get("template")):
            continue
        if str(guest.get("status") or "").lower() != "running":
            continue
        if str(guest.get("lock") or "").strip():
            continue
        vid_c = int(guest.get("vmid") or 0)
        if vid_c <= 0:
            continue
        eligible_cts.append(guest)

    vm_sig = AGENT_VERSION + "||" + "|".join(
        "{0}:{1}:{2}:{3}:{4}".format(
            int(g.get("vmid") or 0),
            str(g.get("name") or ""),
            str(g.get("tags") or ""),
            int(g.get("vcpus") or 1),
            int(g.get("memoryMb") or 0),
        )
        for g in sorted(eligible_cts, key=lambda x: int(x.get("vmid") or 0))
    )

    now_ts = int(time.time())
    state_init = load_state(st_file) if use_disk_state else {}
    cs_cache = state_init.get("pveCommunityLxcCache") if isinstance(state_init.get("pveCommunityLxcCache"), dict) else {}

    # A6: CT-Inventar fuer Heartbeats maximal alle 30 Min. neu per pct exec erheben, sonst aus Cache liefern
    if use_disk_state and not force_refresh and target_vmid is None and inventory_ttl_sec > 0:
        inv_snap = cs_cache.get("inventorySnapshot")
        if isinstance(inv_snap, dict):
            snap_ts = int(inv_snap.get("capturedAt") or 0)
            snap_apps = inv_snap.get("apps")
            snap_sum = inv_snap.get("summary")
            ct_next_map = cs_cache.get("ctNextCheckAt") if isinstance(cs_cache.get("ctNextCheckAt"), dict) else {}
            reg_scopes = ((state_init.get("dockerRegistryCache") or {}).get("scopes") or {}) if isinstance(state_init.get("dockerRegistryCache"), dict) else {}
            any_due = False
            for g in eligible_cts:
                v_s = str(int(g.get("vmid") or 0))
                if v_s in ct_next_map and now_ts >= int(ct_next_map.get(v_s) or 0):
                    any_due = True
                    break
                sc_m = reg_scopes.get("ct:" + v_s)
                if isinstance(sc_m, dict) and now_ts >= int(sc_m.get("nextCheckAt") or 0):
                    any_due = True
                    break
            if (
                not any_due
                and isinstance(snap_apps, list)
                and isinstance(snap_sum, dict)
                and inv_snap.get("vmSignature") == vm_sig
                and (now_ts - snap_ts) < int(inventory_ttl_sec)
            ):
                lr_live = cs_cache.get("lastRunByVmid") if isinstance(cs_cache.get("lastRunByVmid"), dict) else {}
                cached_apps = []
                for ap in snap_apps:
                    if not isinstance(ap, dict):
                        continue
                    ap_copy = dict(ap)
                    lr = lr_live.get(str(ap_copy.get("vmid") or ""))
                    if isinstance(lr, dict):
                        ap_copy["lastRun"] = {
                            "status": str(lr.get("status") or ""),
                            "exitCode": int(lr.get("exitCode") or 0),
                            "reason": str(lr.get("reason") or "")[:240],
                            "updatedAt": str(lr.get("updatedAt") or ""),
                            "backupVolid": str(lr.get("backupVolid") or "")[:140],
                        }
                    cached_apps.append(ap_copy)
                sum_copy = dict(snap_sum)
                sum_copy["preferredBackupStorage"] = preferred_backup
                sum_copy["backupStorages"] = backup_storages
                return cached_apps, sum_copy

    slug_tpl_cache = dict(cs_cache.get("slugTemplates")) if isinstance(cs_cache.get("slugTemplates"), dict) else {}
    gh_rel_cache = dict(cs_cache.get("githubReleases")) if isinstance(cs_cache.get("githubReleases"), dict) else {}
    ct_ver_cache = dict(cs_cache.get("ctVersions")) if isinstance(cs_cache.get("ctVersions"), dict) else {}
    ct_next_map = dict(cs_cache.get("ctNextCheckAt")) if isinstance(cs_cache.get("ctNextCheckAt"), dict) else {}
    last_run_map = dict(cs_cache.get("lastRunByVmid")) if isinstance(cs_cache.get("lastRunByVmid"), dict) else {}
    gh_rate_limited_until = int(cs_cache.get("rateLimitedUntil") or 0)
    last_checked_str = str(cs_cache.get("lastCheckedAt") or "")

    state_dirty = False
    gh_hit_ratelimit = False

    def _get_template_meta(slug_s, is_alp, allow_live):
        nonlocal state_dirty
        cache_k = "{0}|alpine={1}".format(slug_s.lower(), "1" if is_alp else "0")
        cached_t = slug_tpl_cache.get(cache_k)
        if not allow_live and isinstance(cached_t, dict) and (now_ts - int(cached_t.get("ts") or 0)) <= 48 * 3600:
            return cached_t
        raw_script = ""
        raw_cache_k = "raw:" + slug_s.lower()
        raw_entry = slug_tpl_cache.get(raw_cache_k)
        if not force_refresh and isinstance(raw_entry, dict) and (now_ts - int(raw_entry.get("ts") or 0)) <= 12 * 3600:
            raw_script = str(raw_entry.get("text") or "")
        else:
            url_ct = "https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main/ct/{0}.sh".format(
                urllib.parse.quote(slug_s, safe="")
            )
            try:
                code_s, txt_s, _ = fetch_fn(url_ct, timeout=10, max_bytes=196608)
                if code_s == 200 and txt_s:
                    raw_script = txt_s
                    slug_tpl_cache[raw_cache_k] = {"text": txt_s[:131072], "ts": now_ts}
                    state_dirty = True
            except Exception:
                raw_script = str((raw_entry or {}).get("text") or "")

        if not raw_script:
            return cached_t if isinstance(cached_t, dict) else {}
        parsed_t = parse_community_ct_template_script(raw_script, is_alpine=is_alp)
        parsed_t["ts"] = now_ts
        slug_tpl_cache[cache_k] = parsed_t
        state_dirty = True
        return parsed_t

    def _get_latest_gh_release(repo_s, allow_live):
        nonlocal state_dirty, gh_hit_ratelimit, gh_rate_limited_until
        c_rel = gh_rel_cache.get(repo_s)
        if not allow_live and isinstance(c_rel, dict) and (now_ts - int(c_rel.get("ts") or 0)) <= 48 * 3600:
            return str(c_rel.get("latest") or ""), str(c_rel.get("err") or "")
        if gh_hit_ratelimit or now_ts < gh_rate_limited_until:
            return "", "github_rate_limit"
        if not force_refresh and isinstance(c_rel, dict) and (now_ts - int(c_rel.get("ts") or 0)) <= 11 * 3600 and c_rel.get("latest"):
            return str(c_rel.get("latest") or ""), ""

        gh_url = "https://api.github.com/repos/{0}/releases/latest".format(repo_s)
        try:
            code_g, raw_g, hdrs_g = fetch_fn(
                gh_url,
                extra_headers={
                    "Accept": "application/vnd.github+json",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
                timeout=10,
                max_bytes=262144,
            )
            if hdrs_g.get("x-ratelimit-remaining") == "0":
                gh_hit_ratelimit = True
                gh_rate_limited_until = now_ts + 3600
                state_dirty = True
            if code_g == 200 and raw_g:
                doc_g = json.loads(raw_g)
                tag = str((doc_g or {}).get("tag_name") or "").strip()
                if tag.startswith("v") or tag.startswith("V"):
                    tag = tag[1:]
                if tag:
                    gh_rel_cache[repo_s] = {"latest": tag[:48], "err": "", "ts": now_ts}
                    state_dirty = True
                    return tag[:48], ""
            gh_rel_cache[repo_s] = {"latest": "", "err": "empty_tag", "ts": now_ts}
            state_dirty = True
            return "", "empty_tag"
        except urllib.error.HTTPError as he:
            if he.code in (403, 429):
                gh_hit_ratelimit = True
                gh_rate_limited_until = now_ts + 3600
                state_dirty = True
                return "", "github_rate_limit"
            gh_rel_cache[repo_s] = {"latest": "", "err": "http_{0}".format(he.code), "ts": now_ts}
            state_dirty = True
            return "", "http_{0}".format(he.code)
        except Exception:
            return "", "network_error"

    apps_out = []
    community_cnt = 0
    app_updates_cnt = 0
    ct_docker_updates_cnt = 0
    any_gh_live_checked = False

    for guest in eligible_cts:
        vmid = int(guest.get("vmid") or 0)
        vmid_s = str(vmid)
        refresh_this_ct = bool(force_refresh and (target_vmid is None or int(target_vmid) == vmid))
        ct_due_gh = bool(refresh_this_ct or (now_ts >= int(ct_next_map.get(vmid_s) or 0) and now_ts >= gh_rate_limited_until))

        tags_raw = str(guest.get("tags") or "")
        has_cs_tag = _has_community_script_tag(tags_raw)
        ostype_raw = str(guest.get("ostype") or "").strip().lower()
        is_alpine = _detect_ct_is_alpine(vmid, ostype_hint=ostype_raw, host_runner=run_fn)
        has_own_agent = _detect_ct_has_own_rmm_agent(vmid, host_runner=run_fn)

        rc_upd_f, _, _ = run_fn(["pct", "exec", vmid_s, "--", "test", "-f", "/usr/bin/update"], timeout=6)
        upd_present = (rc_upd_f == 0)

        slug = ""
        slug_valid = False
        legacy_gitea = False
        origin_valid = False
        origin_error = ""
        raw_slug_cand = ""
        if has_cs_tag and upd_present:
            ok_pull, upd_txt = _pull_ct_file_readonly(vmid, "/usr/bin/update", host_runner=run_fn, max_bytes=65536)
            if ok_pull and upd_txt:
                parsed_u = parse_community_update_script_text(upd_txt)
                slug = parsed_u["slug"]
                slug_valid = parsed_u["slugValid"]
                legacy_gitea = parsed_u["legacyGiteaUrl"]
                origin_valid = parsed_u["updateOriginValid"]
                origin_error = parsed_u["updateOriginError"]
                raw_slug_cand = parsed_u["rawCandidate"]
            else:
                origin_error = "/usr/bin/update konnte nicht gelesen werden – bitte manuell pruefen."

        # Docker-Praesenz im CT pruefen (ausser bei community_self_compose ohne Dockge)
        has_docker = False
        is_pure_self_managed = bool(
            has_cs_tag and upd_present and slug_valid
            and slug.lower() in SELF_MANAGED_COMPOSE_SLUGS
            and slug.lower() != "dockge"
        )
        if not is_pure_self_managed:
            rc_dk, out_dk, _ = run_fn(["pct", "exec", vmid_s, "--", "docker", "info", "--format", "{{.ServerVersion}}"], timeout=8)
            has_docker = (rc_dk == 0 and bool((out_dk or "").strip()))

        upd_mode, is_comm_ct, mode_warnings = classify_pve_lxc_update_mode(
            has_cs_tag=has_cs_tag,
            update_script_present=upd_present,
            slug=slug,
            slug_valid=slug_valid,
            has_docker=has_docker,
            has_own_agent=has_own_agent,
        )
        if upd_mode == "none":
            continue

        # Offer the repair if the entry point is missing, unreadable or points to an outdated/foreign source
        repair_slug, repair_source = "", ""
        if has_cs_tag and not (upd_present and slug_valid and origin_valid):
            repair_slug, repair_source = suggest_community_repair_slug(slug, guest.get("name"))

        warnings = list(mode_warnings)
        if is_comm_ct and not origin_valid:
            warnings.append(origin_error or "Update-Quelle in /usr/bin/update ungültig – bitte manuell korrigieren.")
        if raw_slug_cand and not slug_valid:
            warnings.append("Abgelehnter Roh-Slug: '{0}'".format(redact_docker_log(raw_slug_cand, 40)))

        if is_comm_ct:
            community_cnt += 1

        # Versions- & Ressourcenpruefung (A10: nur bei genau 1 check_for_gh_release ohne 3./5. Arg; sonst immer 'unbekannt')
        ver_status = "unbekannt"
        installed_ver = ""
        latest_ver = ""
        gh_repo = ""
        tpl_cpu = 0
        tpl_ram_mb = 0
        cur_cpu = int(guest.get("vcpus") or 1)
        cur_ram_mb = int(guest.get("memoryMb") or 0)

        if is_comm_ct and slug:
            tpl_meta = _get_template_meta(slug, is_alpine, allow_live=ct_due_gh)
            tpl_cpu = int(tpl_meta.get("templateCpu") or 0)
            tpl_ram_mb = int(tpl_meta.get("templateRamMb") or 0)
            gh_repo = str(tpl_meta.get("ghRepo") or "")
            gh_app_lc = str(tpl_meta.get("ghAppLc") or "")

            if tpl_cpu > 0 and cur_cpu > 0 and cur_cpu < tpl_cpu:
                warnings.append("Template empfiehlt {0} vCPU fuer Updates (aktuell {1} vCPU – Exit 113 moeglich).".format(tpl_cpu, cur_cpu))
            if tpl_ram_mb > 0 and cur_ram_mb > 0 and cur_ram_mb < tpl_ram_mb:
                warnings.append("Template empfiehlt {0} MB RAM fuer Updates (aktuell {1} MB RAM – Exit 113 moeglich).".format(tpl_ram_mb, cur_ram_mb))

            if gh_repo and gh_app_lc:
                ok_v, ver_txt = _pull_ct_file_readonly(vmid, "/root/." + gh_app_lc, host_runner=run_fn, max_bytes=256)
                if ok_v and ver_txt.strip():
                    iv = ver_txt.strip().splitlines()[0].strip()
                    if iv.startswith("v") or iv.startswith("V"):
                        iv = iv[1:]
                    installed_ver = iv[:48]
                if ct_due_gh or (vmid_s not in ct_ver_cache):
                    lat_v, lat_err = _get_latest_gh_release(gh_repo, allow_live=True)
                    latest_ver = lat_v
                    ct_ver_cache[vmid_s] = {
                        "latest": latest_ver,
                        "err": lat_err,
                        "ts": now_ts,
                    }
                    any_gh_live_checked = True
                    state_dirty = True
                else:
                    c_ct = ct_ver_cache.get(vmid_s) or {}
                    latest_ver = str(c_ct.get("latest") or "")
                    lat_err = str(c_ct.get("err") or "")

                if installed_ver and latest_ver and not lat_err:
                    ver_status = "aktuell" if (installed_ver == latest_ver) else "Update verfügbar"
                else:
                    ver_status = "unbekannt"
            else:
                ver_status = "unbekannt"

            if ct_due_gh:
                ct_next_map[vmid_s] = _compute_next_docker_check_ts(now_ts)
                any_gh_live_checked = True
                state_dirty = True

        if ver_status == "Update verfügbar":
            app_updates_cnt += 1

        # Weg B: Docker-Compose-Stacks im CT via pct exec ermitteln (mit eigenem cache_scope='ct:<vmid>'!)
        ct_docker_meta = None
        ct_docker_stacks = []
        compose_managed_by = "none"
        if upd_mode in ("split_os_and_compose", "both_uncombined", "compose_only_pct", "dockge_partial_compose"):
            if has_own_agent:
                compose_managed_by = "own_agent"
            elif has_docker:
                compose_managed_by = "pct_exec"
                pct_env = make_pct_ct_docker_env(vmid, host_runner=run_fn)
                dk_m, dk_s = discover_local_docker_stacks(
                    force_registry_check=refresh_this_ct,
                    runner=pct_env["runner"],
                    file_exists_fn=pct_env["file_exists_fn"],
                    dir_exists_fn=pct_env["dir_exists_fn"],
                    yaml_reader_fn=pct_env["yaml_reader_fn"],
                    https_fallback_fn=https_registry_fallback_fn,
                    include_internal=False,
                    persist_state_cache=use_disk_state,
                    cache_scope="ct:" + vmid_s,
                    state_path=st_file,
                )
                if dk_m is not None:
                    if upd_mode == "dockge_partial_compose":
                        adj_stacks = []
                        adj_upd_total = 0
                        adj_updatable_cnt = 0
                        for st_item in (dk_s or []):
                            st_c = dict(st_item)
                            if _is_dockge_self_stack_dir(st_c.get("workingDir"), st_c.get("configFiles")):
                                st_c["updatable"] = False
                                st_c["readOnlyReason"] = "Dockge aktualisiert seine Container selbst (/opt/dockge)"
                            else:
                                if st_c.get("updatable"):
                                    adj_updatable_cnt += 1
                                adj_upd_total += int(st_c.get("updatesAvailable") or 0)
                            adj_stacks.append(st_c)
                        dk_m = dict(dk_m)
                        dk_m["updatableStacksCount"] = adj_updatable_cnt
                        dk_m["updatesAvailableCount"] = adj_upd_total
                        dk_s = adj_stacks
                    ct_docker_meta = dk_m
                    ct_docker_stacks = dk_s
                    ct_docker_updates_cnt += int(dk_m.get("updatesAvailableCount") or 0)

        rc_rb, _, _ = run_fn(["pct", "exec", vmid_s, "--", "test", "-e", "/var/run/reboot-required"], timeout=6)
        ct_reboot_req = (rc_rb == 0)
        last_run = last_run_map.get(vmid_s) if isinstance(last_run_map.get(vmid_s), dict) else {}

        suggested_crit = bool(
            (slug and any(p in slug.lower() for p in _CRITICAL_STACK_PATTERNS))
            or any(p in str(guest.get("name") or "").lower() for p in _CRITICAL_STACK_PATTERNS)
        )

        apps_out.append({
            "vmid": vmid,
            "name": str(guest.get("name") or ("ct-" + vmid_s))[:64],
            "ostype": "alpine" if is_alpine else (ostype_raw or "linux"),
            "cores": cur_cpu,
            "memoryMb": cur_ram_mb,
            "storage": str(guest.get("storage") or "-"),
            "tags": tags_raw[:120],
            "hasCommunityTag": has_cs_tag,
            "updateScriptPresent": upd_present,
            "isCommunityScript": is_comm_ct,
            "slug": slug,
            "slugValid": slug_valid,
            "legacyGiteaUrl": legacy_gitea,
            "updateOriginValid": origin_valid if is_comm_ct else False,
            "updateOriginError": (origin_error[:200] if (is_comm_ct and not origin_valid) else ""),
            "repairable": bool(repair_source),
            "repairSlug": repair_slug,
            "repairSlugSource": repair_source,
            "hasOwnAgent": has_own_agent,
            "hasDocker": has_docker,
            "updateMode": upd_mode,
            "composeManagedBy": compose_managed_by,
            "versionStatus": ver_status,
            "installedVersion": installed_ver,
            "latestVersion": latest_ver,
            "githubRepo": gh_repo,
            "templateCpu": tpl_cpu,
            "templateRamMb": tpl_ram_mb,
            "rebootRequired": ct_reboot_req,
            "suggestedCritical": suggested_crit,
            "warnings": warnings[:6],
            "lastRun": {
                "status": str(last_run.get("status") or ""),
                "exitCode": int(last_run.get("exitCode") or 0),
                "reason": str(last_run.get("reason") or "")[:240],
                "updatedAt": str(last_run.get("updatedAt") or ""),
                "backupVolid": str(last_run.get("backupVolid") or "")[:140],
            } if last_run else None,
            "docker": ct_docker_meta,
            "dockerStacks": ct_docker_stacks,
        })

    if any_gh_live_checked or force_refresh or not last_checked_str:
        last_checked_str = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
        state_dirty = True

    summary_obj = {
        "totalManagedLxc": len(apps_out),
        "communityLxcCount": community_cnt,
        "appUpdatesAvailable": app_updates_cnt,
        "ctDockerUpdatesAvailable": ct_docker_updates_cnt,
        "preferredBackupStorage": preferred_backup,
        "backupStorages": backup_storages,
        "lastCheckedAt": last_checked_str,
        "githubRateLimited": gh_hit_ratelimit or (now_ts < gh_rate_limited_until),
    }

    # A6: Atomar NUR pveCommunityLxcCache aktualisieren -> dockerRegistryCache der inneren CT-Aufrufe bleibt 100% erhalten!
    if use_disk_state:
        try:
            def _merge_pve_lxc_cache(cur_cs):
                merged_tpl = dict(cur_cs.get("slugTemplates")) if isinstance(cur_cs.get("slugTemplates"), dict) else {}
                merged_tpl.update(slug_tpl_cache)
                merged_gh = dict(cur_cs.get("githubReleases")) if isinstance(cur_cs.get("githubReleases"), dict) else {}
                merged_gh.update(gh_rel_cache)
                merged_ver = dict(cur_cs.get("ctVersions")) if isinstance(cur_cs.get("ctVersions"), dict) else {}
                merged_ver.update(ct_ver_cache)
                merged_next = dict(cur_cs.get("ctNextCheckAt")) if isinstance(cur_cs.get("ctNextCheckAt"), dict) else {}
                merged_next.update(ct_next_map)
                merged_lr = dict(cur_cs.get("lastRunByVmid")) if isinstance(cur_cs.get("lastRunByVmid"), dict) else {}
                return {
                    "lastCheckedAt": last_checked_str,
                    "rateLimitedUntil": max(int(cur_cs.get("rateLimitedUntil") or 0), int(gh_rate_limited_until or 0)),
                    "slugTemplates": merged_tpl,
                    "githubReleases": merged_gh,
                    "ctVersions": merged_ver,
                    "ctNextCheckAt": merged_next,
                    "lastRunByVmid": merged_lr,
                    "inventorySnapshot": {
                        "capturedAt": now_ts,
                        "localNode": str(local_node or ""),
                        "vmSignature": vm_sig,
                        "apps": apps_out,
                        "summary": summary_obj,
                    },
                }

            update_state_section_atomic("pveCommunityLxcCache", _merge_pve_lxc_cache, state_path=st_file)
        except Exception:
            pass

    return apps_out, summary_obj


# ==============================================================================
# Phase 2b: Hybrid-Erkennung & Update von Linux-Docker-VMs auf Proxmox via QEMU-Guest-Agent (qm guest exec)
# ==============================================================================

def _qga_probe_ping(vmid_int, host_runner=None):
    run_fn = host_runner or run_docker_cmd
    if host_runner is None and not shutil.which("qm"):
        return False
    rc, _, _ = run_fn(["qm", "guest", "cmd", str(int(vmid_int)), "ping"], timeout=4)
    return rc == 0


def _parse_qga_exec_json(raw_out):
    txt = str(raw_out or "").strip()
    if not txt:
        return None
    try:
        doc = json.loads(txt)
        if isinstance(doc, dict):
            return doc
    except Exception:
        pass
    m_brace = re.search(r"\{.*\}", txt, re.DOTALL)
    if m_brace:
        try:
            doc = json.loads(m_brace.group(0))
            if isinstance(doc, dict):
                return doc
        except Exception:
            pass
    return None


def _qga_exec_cmd(vmid_int, cmd_args, timeout=60, host_runner=None, binary_stdout=False):
    """Fuehrt eine Argumentliste ohne Shell-Interpolation ueber 'qm guest exec' im Gast aus.
    Nutzt --synchronous 0 + exec-status Polling, damit auch mehrminuetige Docker-Pulls & APT-Upgrades
    niemals am 30s-Standardtimeout von synchronem QMP scheitern."""
    if not isinstance(cmd_args, (list, tuple)) or not cmd_args:
        raise ValueError("_qga_exec_cmd erwartet eine nicht-leere Argumentliste")
    run_fn = host_runner or run_docker_cmd
    vid_s = str(int(vmid_int))
    eff_timeout = max(5, int(timeout or 60))

    rc_start, out_start, err_start = run_fn(
        ["qm", "guest", "exec", vid_s, "--synchronous", "0", "--"] + [str(x) for x in cmd_args],
        timeout=12,
    )
    start_doc = _parse_qga_exec_json(out_start) if rc_start == 0 else None

    if isinstance(start_doc, dict) and "exited" in start_doc:
        ex_code = int(start_doc.get("exitcode") if start_doc.get("exitcode") is not None else (1 if start_doc.get("signal") else 0))
        out_s = str(start_doc.get("out-data") or "")
        err_s = str(start_doc.get("err-data") or "")
        return ex_code, (out_s.encode("utf-8") if binary_stdout else out_s), err_s

    if isinstance(start_doc, dict) and start_doc.get("pid") is not None:
        pid_s = str(int(start_doc["pid"]))
        deadline = time.time() + eff_timeout
        delays = [0.15, 0.30, 0.60, 1.0]
        poll_idx = 0
        while time.time() < deadline:
            time.sleep(delays[min(poll_idx, len(delays) - 1)])
            poll_idx += 1
            rc_st, out_st, _ = run_fn(["qm", "guest", "exec-status", vid_s, pid_s], timeout=12)
            if rc_st != 0:
                continue
            st_doc = _parse_qga_exec_json(out_st)
            if isinstance(st_doc, dict) and int(st_doc.get("exited") or 0) == 1:
                ex_code = int(st_doc.get("exitcode") if st_doc.get("exitcode") is not None else (1 if st_doc.get("signal") else 0))
                out_s = str(st_doc.get("out-data") or "")
                err_s = str(st_doc.get("err-data") or "")
                return ex_code, (out_s.encode("utf-8") if binary_stdout else out_s), err_s
        try:
            run_fn(["qm", "guest", "exec", vid_s, "--synchronous", "0", "--", "kill", "-TERM", pid_s], timeout=6)
        except Exception:
            pass
        empty_out = b"" if binary_stdout else ""
        return 124, empty_out, "QGA-Timeout nach {0}s in VM {1}".format(eff_timeout, vid_s)

    # Fallback auf synchronen Aufruf (falls aeltere PVE-Version --synchronous 0 nicht kennt)
    rc_sync, out_sync, err_sync = run_fn(
        ["qm", "guest", "exec", vid_s, "--"] + [str(x) for x in cmd_args],
        timeout=eff_timeout + 5,
    )
    sync_doc = _parse_qga_exec_json(out_sync) if rc_sync == 0 else None
    if isinstance(sync_doc, dict) and int(sync_doc.get("exited") or 0) == 1:
        ex_code = int(sync_doc.get("exitcode") if sync_doc.get("exitcode") is not None else 0)
        out_s = str(sync_doc.get("out-data") or "")
        err_s = str(sync_doc.get("err-data") or "")
        return ex_code, (out_s.encode("utf-8") if binary_stdout else out_s), err_s

    empty_out = b"" if binary_stdout else ""
    return (rc_sync if rc_sync != 0 else 1), empty_out, (err_start or err_sync or "QGA guest-exec nicht verfuegbar")


def make_qga_vm_docker_env(vmid_int, host_runner=None):
    """Shell-Injektions-freie qm-guest-exec Laufzeitumgebung fuer agentenlose Linux-Docker-VMs."""
    vid = int(vmid_int)

    def qga_runner(cmd, timeout=60, cwd=None, extra_env=None, binary_stdout=False):
        if not isinstance(cmd, (list, tuple)) or not cmd:
            raise ValueError("qga_runner erwartet eine nicht-leere Argumentliste")
        env_pairs = ["LC_ALL=C", "LANG=C", "COMPOSE_INTERACTIVE_NO_CLI=1", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"]
        if extra_env:
            for ek, ev in extra_env.items():
                if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", str(ek)):
                    env_pairs.append("{0}={1}".format(ek, str(ev)))
        if cwd:
            inner = ["env"] + env_pairs + ["/bin/sh", "-c", 'cd "$1" && shift && exec "$@"', "sh", str(cwd)] + [str(x) for x in cmd]
        else:
            inner = ["env"] + env_pairs + [str(x) for x in cmd]
        return _qga_exec_cmd(vid, inner, timeout=timeout, host_runner=host_runner, binary_stdout=binary_stdout)

    def vm_file_exists(fp):
        if not fp:
            return False
        rc, _, _ = _qga_exec_cmd(vid, ["test", "-f", str(fp)], timeout=8, host_runner=host_runner)
        return rc == 0

    def vm_dir_exists(dp):
        if not dp:
            return False
        rc, _, _ = _qga_exec_cmd(vid, ["test", "-d", str(dp)], timeout=8, host_runner=host_runner)
        return rc == 0

    def vm_yaml_reader(fp):
        rc, out_txt, err_txt = _qga_exec_cmd(vid, ["head", "-c", "131072", str(fp)], timeout=10, host_runner=host_runner)
        if rc != 0:
            raise IOError("Konnte Compose-Datei {0} in VM {1} nicht lesen: {2}".format(fp, vid, err_txt))
        return out_txt

    def vm_disk_check(docker_root_dir, working_dir):
        probe = str(docker_root_dir or working_dir or "/")
        rc_d, out_d, _ = _qga_exec_cmd(vid, ["df", "-Pk", probe], timeout=10, host_runner=host_runner)
        if rc_d != 0 or not out_d:
            rc_d, out_d, _ = _qga_exec_cmd(vid, ["df", "-Pk", "/"], timeout=10, host_runner=host_runner)
        if rc_d != 0 or not out_d:
            return False, "Speicherplatz-Pruefung (df -Pk) in VM {0} fehlgeschlagen.".format(vid)
        lines = [ln.strip() for ln in out_d.splitlines() if ln.strip()]
        if len(lines) < 2:
            return False, "Unerwartete df-Ausgabe in VM {0}.".format(vid)
        cols = lines[-1].split()
        if len(cols) < 4 or not cols[1].isdigit() or not cols[3].isdigit():
            return False, "Konnte freien Speicherplatz in VM {0} nicht auswerten.".format(vid)
        total_b = int(cols[1]) * 1024
        free_b = int(cols[3]) * 1024
        two_gb = 2 * 1024 * 1024 * 1024
        five_gb = 5 * 1024 * 1024 * 1024
        req_b = max(two_gb, min(five_gb, int(total_b * 0.05)))
        if free_b < req_b:
            return False, "Zu wenig freier Speicherplatz in VM {0} ('{1}'): {2:.2f} GiB frei, mind. {3:.2f} GiB erforderlich.".format(
                vid, probe, free_b / float(1024 ** 3), req_b / float(1024 ** 3)
            )
        return True, ""

    return {
        "runner": qga_runner,
        "file_exists_fn": vm_file_exists,
        "dir_exists_fn": vm_dir_exists,
        "yaml_reader_fn": vm_yaml_reader,
        "disk_check_fn": vm_disk_check,
    }


def _detect_vm_has_own_rmm_agent_qga(vmid_int, host_runner=None):
    for sec_path in ("/etc/crmm/secret",):
        rc, _, _ = _qga_exec_cmd(vmid_int, ["test", "-s", sec_path], timeout=6, host_runner=host_runner)
        if rc == 0:
            return True
    return False


def _scan_vm_apt_pending_via_qga(vmid_int, do_apt_update=False, host_runner=None):
    """Prueft offene Debian/Ubuntu APT-Abhaengigkeiten & Reboot-Flag in einer agentenlosen Linux-Docker-VM."""
    qga_env = make_qga_vm_docker_env(vmid_int, host_runner=host_runner)
    qrun = qga_env["runner"]
    rc_apt_bin, _, _ = qrun(["which", "apt-get"], timeout=6)
    if rc_apt_bin != 0:
        return {"aptAvailable": False, "pendingCount": 0, "securityCount": 0, "samplePackages": [], "rebootRequired": False}

    if do_apt_update:
        qrun(["apt-get", "update", "-q", "-o", "DPkg::Lock::Timeout=60"], timeout=180, extra_env={"DEBIAN_FRONTEND": "noninteractive"})

    rc_sim, out_sim, _ = qrun(
        ["apt-get", "-s", "dist-upgrade", "-o", "DPkg::Lock::Timeout=20"],
        timeout=60,
        extra_env={"DEBIAN_FRONTEND": "noninteractive"},
    )
    pkgs = []
    sec_cnt = 0
    if rc_sim == 0 and out_sim:
        for ln in out_sim.splitlines():
            if not ln.startswith("Inst "):
                continue
            m = re.match(r"^Inst\s+(\S+)\s+(?:\[([^\]]+)\]\s+)?\(([^\s\)]+)(?:\s+([^\)]*))?\)", ln.strip())
            if not m:
                continue
            p_name, _, _, orig_raw = m.groups()
            is_sec = bool(re.search(r"security", orig_raw or "", re.IGNORECASE))
            if is_sec:
                sec_cnt += 1
            pkgs.append(p_name.strip()[:48] + (" [SEC]" if is_sec else ""))

    rc_rb, _, _ = qrun(["test", "-e", "/var/run/reboot-required"], timeout=6)
    return {
        "aptAvailable": True,
        "pendingCount": len(pkgs),
        "securityCount": sec_cnt,
        "samplePackages": pkgs[:18],
        "rebootRequired": (rc_rb == 0),
    }


def discover_pve_linux_vms_qga(
    local_node,
    local_vms,
    pve_storages,
    force_refresh=False,
    target_vmid=None,
    host_runner=None,
    https_registry_fallback_fn=None,
    state_path=None,
    inventory_ttl_sec=CT_INVENTORY_CACHE_TTL_SEC,
):
    """Hybrid-Erkennung laufender Linux-VMs auf Proxmox:
    - Hat die VM einen eigenen RMM-Agent: liefert Verknuepfungshinweis (qgaHostname, hasOwnAgent=True), keine Doppelverwaltung!
    - Agentenlose Linux-VM mit aktivem QEMU-Guest-Agent & Docker: ermittelt Docker-Stacks, alle Container-Namen & APT-Abhaengigkeiten."""
    run_fn = host_runner or run_docker_cmd
    st_file = state_path or STATE_FILE
    use_disk_state = (host_runner is None) or (state_path is not None)

    backup_storages = _list_active_pve_backup_storages(pve_storages)
    preferred_backup = backup_storages[0]["name"] if backup_storages else ""

    eligible_vms = []
    for guest in (local_vms or []):
        if not isinstance(guest, dict):
            continue
        if str(guest.get("type") or "").lower() != "qemu":
            continue
        if bool(guest.get("template")):
            continue
        if str(guest.get("status") or "").lower() != "running":
            continue
        if str(guest.get("lock") or "").strip():
            continue
        ost_lc = str(guest.get("ostype") or "").strip().lower()
        if ost_lc.startswith("win") or ost_lc in ("w2k", "w2k3", "w2k8", "wxp", "wvista"):
            continue
        vid_v = int(guest.get("vmid") or 0)
        if vid_v <= 0:
            continue
        eligible_vms.append(guest)

    qvm_sig = AGENT_VERSION + "||" + "|".join(
        "{0}:{1}:{2}:{3}".format(
            int(g.get("vmid") or 0),
            str(g.get("name") or ""),
            str(g.get("ostype") or ""),
            "1" if g.get("qgaEnabled") else "0",
        )
        for g in sorted(eligible_vms, key=lambda x: int(x.get("vmid") or 0))
    )

    now_ts = int(time.time())
    state_init = load_state(st_file) if use_disk_state else {}
    vm_cache = state_init.get("pveLinuxVmCache") if isinstance(state_init.get("pveLinuxVmCache"), dict) else {}

    if use_disk_state and not force_refresh and target_vmid is None and inventory_ttl_sec > 0:
        inv_snap = vm_cache.get("inventorySnapshot")
        if isinstance(inv_snap, dict):
            snap_ts = int(inv_snap.get("capturedAt") or 0)
            snap_vms = inv_snap.get("vms")
            snap_sum = inv_snap.get("summary")
            if (
                isinstance(snap_vms, list)
                and isinstance(snap_sum, dict)
                and inv_snap.get("vmSignature") == qvm_sig
                and (now_ts - snap_ts) < int(inventory_ttl_sec)
            ):
                sum_copy = dict(snap_sum)
                sum_copy["preferredBackupStorage"] = preferred_backup
                sum_copy["backupStorages"] = backup_storages
                return snap_vms, sum_copy

    vms_out = []
    qga_docker_vms_cnt = 0
    vm_docker_updates_cnt = 0
    vm_apt_updates_cnt = 0
    last_checked_str = datetime.now().strftime("%d.%m.%Y %H:%M:%S")

    for guest in eligible_vms:
        vmid = int(guest.get("vmid") or 0)
        vmid_s = str(vmid)
        refresh_this_vm = bool(force_refresh and (target_vmid is None or int(target_vmid) == vmid))

        if not _qga_probe_ping(vmid, host_runner=run_fn):
            continue

        rc_os, os_txt, _ = _qga_exec_cmd(vmid, ["head", "-c", "4096", "/etc/os-release"], timeout=6, host_runner=run_fn)
        if rc_os != 0 or not os_txt:
            continue

        os_pretty = "Linux"
        os_id = "linux"
        for ln in os_txt.splitlines():
            s = ln.strip()
            if s.startswith("PRETTY_NAME="):
                os_pretty = s.split("=", 1)[1].strip().strip('"').strip("'")[:64]
            elif s.startswith("ID="):
                os_id = s.split("=", 1)[1].strip().strip('"').strip("'").lower()[:24]

        rc_hn, hn_txt, _ = _qga_exec_cmd(vmid, ["hostname"], timeout=6, host_runner=run_fn)
        qga_hostname = (hn_txt or "").strip().splitlines()[0].strip()[:64] if (rc_hn == 0 and hn_txt and hn_txt.strip()) else ""

        has_own_agent = _detect_vm_has_own_rmm_agent_qga(vmid, host_runner=run_fn)
        if has_own_agent:
            vms_out.append({
                "vmid": vmid,
                "name": str(guest.get("name") or ("vm-" + vmid_s))[:64],
                "qgaHostname": qga_hostname,
                "osPretty": os_pretty,
                "distro": os_id,
                "cores": int(guest.get("vcpus") or 1),
                "memoryMb": int(guest.get("memoryMb") or 0),
                "storage": str(guest.get("storage") or "-"),
                "vmUuid": str(guest.get("vmUuid") or ""),
                "macs": list(guest.get("macs") or []),
                "qgaReachable": True,
                "hasOwnAgent": True,
                "hasDocker": False,
                "managedBy": "own_agent",
            })
            continue

        qga_env = make_qga_vm_docker_env(vmid, host_runner=run_fn)
        rc_dk, out_dk, _ = qga_env["runner"](["docker", "info", "--format", "{{.ServerVersion}}"], timeout=10)
        has_docker = (rc_dk == 0 and bool((out_dk or "").strip()))
        if not has_docker:
            continue

        dk_m, dk_s = discover_local_docker_stacks(
            force_registry_check=refresh_this_vm,
            runner=qga_env["runner"],
            file_exists_fn=qga_env["file_exists_fn"],
            dir_exists_fn=qga_env["dir_exists_fn"],
            yaml_reader_fn=qga_env["yaml_reader_fn"],
            https_fallback_fn=https_registry_fallback_fn,
            include_internal=False,
            persist_state_cache=use_disk_state,
            cache_scope="vm:" + vmid_s,
            state_path=st_file,
        )
        if dk_m is None:
            continue

        apt_info = _scan_vm_apt_pending_via_qga(vmid, do_apt_update=refresh_this_vm, host_runner=run_fn)
        qga_docker_vms_cnt += 1
        vm_docker_updates_cnt += int(dk_m.get("updatesAvailableCount") or 0)
        if int(apt_info.get("pendingCount") or 0) > 0:
            vm_apt_updates_cnt += 1

        suggested_crit = any(p in str(guest.get("name") or "").lower() for p in _CRITICAL_STACK_PATTERNS)

        vms_out.append({
            "vmid": vmid,
            "name": str(guest.get("name") or ("vm-" + vmid_s))[:64],
            "qgaHostname": qga_hostname,
            "osPretty": os_pretty,
            "distro": os_id,
            "cores": int(guest.get("vcpus") or 1),
            "memoryMb": int(guest.get("memoryMb") or 0),
            "storage": str(guest.get("storage") or "-"),
            "vmUuid": str(guest.get("vmUuid") or ""),
            "macs": list(guest.get("macs") or []),
            "qgaReachable": True,
            "hasOwnAgent": False,
            "hasDocker": True,
            "managedBy": "qga_exec",
            "aptAvailable": bool(apt_info.get("aptAvailable")),
            "aptPendingCount": int(apt_info.get("pendingCount") or 0),
            "aptSecurityCount": int(apt_info.get("securityCount") or 0),
            "aptSamplePackages": list(apt_info.get("samplePackages") or []),
            "rebootRequired": bool(apt_info.get("rebootRequired")),
            "suggestedCritical": suggested_crit,
            "docker": dk_m,
            "dockerStacks": dk_s,
        })

    vm_summary = {
        "agentlessDockerVmCount": qga_docker_vms_cnt,
        "vmDockerUpdatesAvailable": vm_docker_updates_cnt,
        "vmAptHostsWithUpdates": vm_apt_updates_cnt,
        "preferredBackupStorage": preferred_backup,
        "backupStorages": backup_storages,
        "lastCheckedAt": last_checked_str,
    }

    if use_disk_state:
        try:
            def _save_vm_cache(cur_vc):
                return {
                    "lastCheckedAt": last_checked_str,
                    "inventorySnapshot": {
                        "capturedAt": now_ts,
                        "localNode": str(local_node or ""),
                        "vmSignature": qvm_sig,
                        "vms": vms_out,
                        "summary": vm_summary,
                    },
                }
            update_state_section_atomic("pveLinuxVmCache", _save_vm_cache, state_path=st_file)
        except Exception:
            pass

    return vms_out, vm_summary


def execute_vm_qga_docker_stack_update(
    vmid_int,
    stack_id_hex,
    job_id="",
    host_runner=None,
    pve_info_override=None,
    https_fallback_fn=None,
    state_path=None,
):
    """Aktualisiert einen Docker-Compose-Stack in einer agentenlosen Linux-VM ueber qm guest exec inkl. 180s Healthcheck & Auto-Rollback."""
    vid = int(vmid_int)
    sid = str(stack_id_hex or "").strip().lower()
    if vid <= 0 or not DOCKER_STACK_ID_RE.match(sid):
        return False, "Ungueltige VM-ID oder Stack-ID."

    run_fn = host_runner or run_docker_cmd
    pve_info = pve_info_override if isinstance(pve_info_override, dict) else collect_pve_cockpit_data(include_all_internal=True)
    local_node = str(pve_info.get("pveNode") or _resolve_local_pve_node())
    all_vms = pve_info.get("_allLocalVms") or pve_info.get("pveVms") or []
    guest_entry = next((g for g in all_vms if int(g.get("vmid") or 0) == vid), None)
    if not guest_entry:
        return False, "VM {0} wurde auf Proxmox-Node '{1}' nicht gefunden.".format(vid, local_node)
    if str(guest_entry.get("type") or "").lower() != "qemu" or bool(guest_entry.get("template")):
        return False, "Gast {0} ist keine reguläre QEMU-VM.".format(vid)
    if str(guest_entry.get("status") or "").lower() != "running":
        return False, "VM {0} ({1}) laeuft aktuell nicht.".format(vid, guest_entry.get("name"))
    live_meta = _parse_pve_guest_conf(local_node, "qemu", vid)
    cur_lock = str(guest_entry.get("lock") or live_meta.get("lock") or "").strip()
    if cur_lock:
        return False, "VM {0} ist durch Proxmox gesperrt (lock={1}).".format(vid, cur_lock)

    if not _qga_probe_ping(vid, host_runner=run_fn):
        return False, "QEMU-Guest-Agent antwortet in VM {0} nicht (bitte qemu-guest-agent pruefen).".format(vid)
    if _detect_vm_has_own_rmm_agent_qga(vid, host_runner=run_fn):
        return False, "Keine Doppelverwaltung: In VM {0} laeuft ein eigener RMM-Agent – bitte direkt ueber den RMM-Host-Eintrag der VM aktualisieren.".format(vid)

    qga_env = make_qga_vm_docker_env(vid, host_runner=run_fn)
    return execute_docker_stack_update(
        sid,
        job_id=job_id,
        runner=qga_env["runner"],
        file_exists_fn=qga_env["file_exists_fn"],
        dir_exists_fn=qga_env["dir_exists_fn"],
        yaml_reader_fn=qga_env["yaml_reader_fn"],
        https_fallback_fn=https_fallback_fn,
        disk_check_fn=qga_env["disk_check_fn"],
        lock_file_path=DOCKER_LOCK_FILE,
        cache_scope="vm:" + str(vid),
        state_path=state_path,
    )


def execute_vm_qga_apt_update(
    vmid_int,
    requested_storage="",
    job_id="",
    host_runner=None,
    upid_runner=None,
    pve_info_override=None,
):
    """Aktualisiert Debian/Ubuntu APT-Systemabhaengigkeiten in einer agentenlosen Linux-Docker-VM
    nach zwingendem Pflicht-vzdump-Backup (und optionalem qm snapshot)."""
    vid = int(vmid_int)
    if vid <= 0:
        return False, "Ungueltige VM-ID."

    run_fn = host_runner or run_docker_cmd
    upid_fn = upid_runner or _run_pve_upid_task

    lock_fd = None
    try:
        if HAS_POSIX_PTY:
            lock_dir = os.path.dirname(DOCKER_LOCK_FILE)
            if lock_dir and not os.path.isdir(lock_dir):
                os.makedirs(lock_dir, mode=0o700)
            lock_fd = os.open(DOCKER_LOCK_FILE, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except (IOError, OSError):
                return False, "Auf diesem Proxmox-Host laeuft bereits eine andere Docker-/Container-Operation."

        pve_info = pve_info_override if isinstance(pve_info_override, dict) else collect_pve_cockpit_data(include_all_internal=True)
        local_node = str(pve_info.get("pveNode") or _resolve_local_pve_node())
        all_vms = pve_info.get("_allLocalVms") or pve_info.get("pveVms") or []
        guest_entry = next((g for g in all_vms if int(g.get("vmid") or 0) == vid), None)
        if not guest_entry or str(guest_entry.get("type") or "").lower() != "qemu" or bool(guest_entry.get("template")):
            return False, "VM {0} wurde auf Node '{1}' nicht als aktive QEMU-VM gefunden.".format(vid, local_node)
        if str(guest_entry.get("status") or "").lower() != "running":
            return False, "VM {0} ({1}) laeuft aktuell nicht.".format(vid, guest_entry.get("name"))
        live_meta = _parse_pve_guest_conf(local_node, "qemu", vid)
        cur_lock = str(guest_entry.get("lock") or live_meta.get("lock") or "").strip()
        if cur_lock:
            return False, "VM {0} ist aktuell gesperrt (lock={1}).".format(vid, cur_lock)

        if not _qga_probe_ping(vid, host_runner=run_fn):
            return False, "QEMU-Guest-Agent antwortet in VM {0} nicht.".format(vid)
        if _detect_vm_has_own_rmm_agent_qga(vid, host_runner=run_fn):
            return False, "Keine Doppelverwaltung: In VM {0} laeuft ein eigener RMM-Agent – bitte APT-Updates direkt auf dem RMM-Host der VM starten.".format(vid)

        bk_storages = _list_active_pve_backup_storages(pve_info.get("pveStorages") or [])
        if not bk_storages:
            return False, "Pflicht-Backup nicht moeglich: Kein aktiver Backup-Storage auf Node '{0}' verfuegbar.".format(local_node)

        req_store = str(requested_storage or "").strip()
        if req_store:
            if not PVE_STORAGE_NAME_RE.match(req_store):
                return False, "Ungueltiger Backup-Storage-Name."
            valid_names = {b["name"].lower(): b["name"] for b in bk_storages}
            if req_store.lower() not in valid_names:
                return False, "Backup-Storage '{0}' ist auf '{1}' nicht aktiv verfuegbar.".format(req_store, local_node)
            chosen_storage = valid_names[req_store.lower()]
        else:
            chosen_storage = bk_storages[0]["name"]

        vm_name = str(guest_entry.get("name") or ("vm-" + str(vid)))
        qga_env = make_qga_vm_docker_env(vid, host_runner=run_fn)
        qrun = qga_env["runner"]

        ok_disk, disk_err = qga_env["disk_check_fn"]("/", "/")
        if not ok_disk:
            return False, disk_err

        rc_pre_dk, out_pre_dk, _ = qrun(["docker", "ps", "--format", "{{.Names}}"], timeout=12)
        pre_running_containers = sorted([x.strip() for x in (out_pre_dk or "").splitlines() if x.strip()]) if rc_pre_dk == 0 else []

        logs = ["=== Linux-VM System- & APT-Abhaengigkeiten aktualisieren: VM {0} ({1}) ===".format(vid, vm_name)]
        if pre_running_containers:
            logs.append("[Vorab-Status] Laufende Docker-Container ({0}): {1}".format(len(pre_running_containers), ", ".join(pre_running_containers[:15])))

        logs.append("[1/3] Erstelle Pflicht-Backup (vzdump zstd) von VM {0} auf Storage '{1}'...".format(vid, chosen_storage))
        vz_args = [
            "/nodes/{0}/vzdump".format(local_node),
            "--vmid", str(vid),
            "--mode", "snapshot",
            "--compress", "zstd",
            "--storage", chosen_storage,
            "--notes-template", "{{guestname}} - RMM Pre-APT-Update",
        ]
        ok_bk, out_bk = upid_fn(local_node, vz_args, max_wait_sec=7200, task_hint_vmid=str(vid))
        if not ok_bk:
            logs.append("[SICHERHEITS-ABBRUCH] Pflicht-vzdump-Backup fehlgeschlagen – in der VM wurde NICHTS veraendert!")
            logs.append(redact_docker_log(out_bk, 3500))
            return False, "\n".join(logs)

        backup_volid = _find_latest_ct_backup_volid(vid, chosen_storage, upid_log_text=out_bk, host_runner=run_fn)
        logs.append("  -> VM-Backup erfolgreich gesichert: {0}".format(backup_volid))

        cand_snap = "rmm_pre_patch_" + datetime.now().strftime("%Y%m%d_%H%M%S")
        rc_sn, _, _ = run_fn([
            "qm", "snapshot", str(vid), cand_snap,
            "--description", "RMM Pre-APT-Update am {0}".format(datetime.now().strftime("%d.%m.%Y %H:%M"))
        ], timeout=180)
        if rc_sn == 0:
            logs.append("  -> Zusaetzlicher VM-Snapshot erstellt: {0}".format(cand_snap))
            if host_runner is None:
                try:
                    _prune_old_rmm_snapshots(local_node, "qemu", vid, keep_count=3)
                except Exception:
                    pass

        logs.append("[2/3] Fuehre 'apt-get update && apt-get dist-upgrade -y' unbeaufsichtigt via QEMU-Guest-Agent aus...")
        safe_jid = re.sub(r"[^a-zA-Z0-9]", "", str(job_id or "apt"))[:16] or "apt"
        tmp_log = "/tmp/.rmm-qga-apt-{0}.log".format(safe_jid)
        apt_script = (
            'umask 077 && rm -f "$1" && '
            'export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a APT_LISTCHANGES_FRONTEND=none && '
            'apt-get update -q -o DPkg::Lock::Timeout=120 >"$1" 2>&1 && '
            'apt-get dist-upgrade -y -o DPkg::Lock::Timeout=180 '
            '-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold >>"$1" 2>&1'
        )
        rc_apt, _, err_apt = qrun(["/bin/sh", "-c", apt_script, "sh", tmp_log], timeout=2400)
        _, apt_tail, _ = qrun(["tail", "-c", "10000", tmp_log], timeout=10)
        qrun(["rm", "-f", tmp_log], timeout=8)

        if apt_tail:
            logs.append(redact_docker_log(apt_tail.strip(), 8000))
        elif err_apt:
            logs.append(redact_docker_log(err_apt.strip(), 2500))

        if rc_apt != 0:
            logs.append("[FEHLER] apt-get dist-upgrade endete mit Exit-Code {0}. Gesichertes Backup: {1}".format(rc_apt, backup_volid))
            return False, "\n".join(logs)

        missing_containers = []
        if pre_running_containers:
            deadline_dk = time.time() + 45
            while time.time() < deadline_dk:
                rc_post, out_post, _ = qrun(["docker", "ps", "--format", "{{.Names}}"], timeout=10)
                cur_running = set(x.strip() for x in (out_post or "").splitlines() if x.strip()) if rc_post == 0 else set()
                missing_containers = [c for c in pre_running_containers if c not in cur_running]
                if not missing_containers:
                    break
                time.sleep(3)

        if missing_containers:
            logs.append("[FEHLER] Nach dem APT-Update laufen folgende zuvor aktive Docker-Container nicht mehr: {0}".format(", ".join(missing_containers)))
            logs.append("Gesichertes Backup fuer manuelle Pruefung: {0}".format(backup_volid))
            return False, "\n".join(logs)

        rc_rb, _, _ = qrun(["test", "-e", "/var/run/reboot-required"], timeout=6)
        rb_note = " (HINWEIS: /var/run/reboot-required gesetzt – VM-Neustart empfohlen, wurde nicht automatisch ausgefuehrt)" if rc_rb == 0 else ""
        logs.append("[3/3] APT-Systemupdate erfolgreich abgeschlossen{0}.".format(rb_note))
        return True, "\n".join(logs)
    finally:
        if lock_fd is not None and HAS_POSIX_PTY:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(lock_fd)
            except Exception:
                pass


def _list_ct_active_services(vmid_int, is_alpine, host_runner=None):
    """Ermittelt vor und nach dem Community-Update alle laufenden Systemdienste im Container."""
    run_fn = host_runner or run_docker_cmd
    vid_s = str(int(vmid_int))
    transient_prefixes = (
        "apt-daily", "dpkg-db-backup", "fstrim", "logrotate", "man-db",
        "systemd-tmpfiles", "e2scrub", "motd-news", "unattended-upgrades",
    )
    active = set()
    if is_alpine:
        rc, out, _ = run_fn(["pct", "exec", vid_s, "--", "rc-status", "-s"], timeout=10)
        if rc == 0 and out:
            for ln in out.splitlines():
                m = re.match(r"^\s*([A-Za-z0-9_.\-@]+)\s+\[\s*started\s*\]", ln)
                if m:
                    svc = m.group(1).strip()
                    if svc and not svc.startswith(transient_prefixes):
                        active.add(svc)
    else:
        rc, out, _ = run_fn([
            "pct", "exec", vid_s, "--",
            "systemctl", "list-units", "--type=service", "--state=running", "--no-legend", "--no-pager"
        ], timeout=10)
        if rc == 0 and out:
            for ln in out.splitlines():
                pts = ln.strip().split()
                if pts and pts[0].endswith(".service"):
                    svc = pts[0].strip()
                    if not svc.startswith(transient_prefixes) and not svc.startswith("user@"):
                        active.add(svc)
    return sorted(list(active))


def _list_ct_running_docker_containers(vmid_int, host_runner=None):
    run_fn = host_runner or run_docker_cmd
    vid_s = str(int(vmid_int))
    rc, out, _ = run_fn(["pct", "exec", vid_s, "--", "docker", "ps", "--format", "{{.Names}}"], timeout=10)
    if rc != 0 or not out:
        return []
    return sorted([ln.strip() for ln in out.splitlines() if ln.strip()])


_BASE_OS_SYSTEM_SERVICE_PREFIXES = (
    "getty", "container-getty", "console-getty", "serial-getty", "agetty",
    "ssh", "sshd", "cron", "crond", "rsyslog", "syslog", "systemd-",
    "dbus", "networking", "ifup", "chrony", "ntp", "ntpd", "acpid",
    "udev", "rpcbind", "nfs-", "smartd", "haveged", "rngd", "apparmor",
    "ufw", "fail2ban", "postfix", "exim4", "unattended-upgrades", "networking",
)


def _normalize_service_unit_base(unit_name):
    s = str(unit_name or "").strip()
    if s.endswith(".service"):
        s = s[:-8]
    return s


def _service_version_family_key(base_name):
    return re.sub(r"[@\-_]?\d+(?:\.\d+)*", "", str(base_name or "").lower())


def _classify_missing_ct_services(pre_services, post_services, slug=""):
    """A3: Unterscheidet kritisch fehlende App-/Docker-Dienste (Fehler) von umbenannten Versionsdiensten
    (z. B. php8.2-fpm -> php8.3-fpm) und Basis-Systemdiensten (z. B. getty, ssh) (nur Warnung)."""
    post_set = set(str(x) for x in (post_services or []))
    post_bases = {_normalize_service_unit_base(x): x for x in post_set}
    post_families = {}
    for pb, orig_u in post_bases.items():
        fam = _service_version_family_key(pb)
        if fam:
            post_families.setdefault(fam, []).append(orig_u)

    critical_missing = []
    warning_notes = []
    slug_lc = re.sub(r"[^a-z0-9]", "", str(slug or "").lower())

    for pre_u in (pre_services or []):
        if pre_u in post_set:
            continue
        base_u = _normalize_service_unit_base(pre_u)
        base_lc = base_u.lower()
        fam_k = _service_version_family_key(base_u)

        # 1. Umbenannter Versionsdienst (z. B. php8.2-fpm -> php8.3-fpm, postgresql@15-main -> postgresql@16-main)?
        repl_candidates = [u for u in post_families.get(fam_k, []) if u != pre_u] if (fam_k and fam_k != base_lc) else []
        if repl_candidates:
            warning_notes.append("Versionsdienst umbenannt: {0} -> {1}".format(pre_u, ", ".join(sorted(repl_candidates))))
            continue

        # 2. Basis-Betriebssystemdienst (getty, ssh, cron, syslog, systemd-*, ...)?
        base_clean = re.sub(r"[^a-z0-9]", "", base_lc)
        is_slug_match = bool(slug_lc and len(slug_lc) >= 3 and (slug_lc in base_clean or base_clean in slug_lc))
        is_core_app_or_docker = base_lc.startswith(("docker", "containerd")) or is_slug_match
        if not is_core_app_or_docker and any(base_lc == p.rstrip("-") or base_lc.startswith(p) for p in _BASE_OS_SYSTEM_SERVICE_PREFIXES):
            warning_notes.append("Systemdienst nach Update nicht mehr aktiv: {0}".format(pre_u))
            continue

        # 3. App- oder Docker-Dienst fehlt -> harter Fehler!
        critical_missing.append(pre_u)

    return critical_missing, warning_notes


def _check_ct_docker_containers_healthy(
    vmid_int,
    pre_names,
    host_runner=None,
    wait_timeout_sec=120,
    poll_sec=3.0,
    min_stable_polls=2,
    min_stable_sec=30.0,
    clock_fn=None,
):
    """A3: Prueft nach einem LXC-Update, dass JEDER vorher laufende Docker-Container wieder vorhanden ist
    (fehlende Container = Fehler!) und mindestens min_stable_sec (30s) durchgehend ohne Neustart / StartedAt-Wechsel
    stabil (und bei Healthcheck 'healthy') laeuft."""
    expected = sorted(set(str(n).strip() for n in (pre_names or []) if str(n).strip()))
    if not expected:
        return True, ""

    run_fn = host_runner or run_docker_cmd
    clk = clock_fn or time.monotonic
    vid_s = str(int(vmid_int))
    start_t = float(clk())
    deadline = start_t + max(5.0, float(wait_timeout_sec))
    req_stable_sec = max(0.0, float(min_stable_sec))
    req_stable_polls = max(1, int(min_stable_polls))

    fmt = (
        '{"Id":{{json .Id}},"Name":{{json .Name}},"RestartCount":{{json .RestartCount}},'
        '"State":{{json .State}},"RestartPolicy":{{json .HostConfig.RestartPolicy}}}'
    )
    baseline_restarts = {}
    baseline_started_at = {}
    stable_cids = {}
    stable_since = None
    stable_streak = 0
    last_issue = ""

    while True:
        now_t = float(clk())
        rc_ps, out_ps, _ = run_fn(["pct", "exec", vid_s, "--", "docker", "ps", "-a", "--no-trunc", "--format", "{{.ID}}"], timeout=12)
        cids = [ln.strip() for ln in (out_ps or "").splitlines() if re.match(r"^[0-9a-f]{12,64}$", ln.strip())]
        if not cids:
            stable_since = None
            stable_streak = 0
            last_issue = "Keine Docker-Container mehr vorhanden (vorher aktiv: {0})".format(", ".join(expected[:6]))
        else:
            objs = []
            for off in range(0, len(cids), 40):
                rc_in, out_in, _ = run_fn(["pct", "exec", vid_s, "--", "docker", "inspect", "--format", fmt] + cids[off:off + 40], timeout=15)
                if rc_in == 0 and out_in:
                    objs.extend(_parse_json_or_ndjson(out_in))
            by_name = {}
            for o in objs:
                nm = str(o.get("Name") or "").lstrip("/").strip()
                if nm:
                    by_name[nm] = o

            missing = [nm for nm in expected if nm not in by_name]
            issues = []
            waiting = []
            if missing:
                waiting.append("fehlende Container: " + ", ".join(missing))

            for nm in expected:
                c_obj = by_name.get(nm)
                if not c_obj:
                    continue
                cid = str(c_obj.get("Id") or nm)[:12]
                if stable_since is not None and nm in stable_cids and stable_cids[nm] != cid:
                    return False, "Docker-Health-Fehler im CT nach Update: Container '{0}' wurde waehrend der Stabilitaetspruefung neu erstellt.".format(nm)
                st = c_obj.get("State") if isinstance(c_obj.get("State"), dict) else {}
                rp = str((c_obj.get("RestartPolicy") or {}).get("Name") or "")
                status = str(st.get("Status") or "unknown").lower()
                exit_code = int(st.get("ExitCode") or 0)
                restarts = _read_container_restart_count(c_obj)
                started_at = _read_container_started_at(c_obj)
                hlth = str((st.get("Health") or {}).get("Status") or "none").lower()

                base_r = baseline_restarts.setdefault(cid, restarts)
                if restarts > base_r or status == "restarting":
                    issues.append("{0}: instabil/neugestartet (Status={1}, RestartCount={2}->{3})".format(nm, status, base_r, restarts))
                    continue
                if status in ("dead", "paused"):
                    issues.append("{0}: {1}".format(nm, status))
                    continue
                if status == "exited":
                    if exit_code == 0 and rp in ("", "no"):
                        continue
                    issues.append("{0}: exited (Code {1})".format(nm, exit_code))
                    continue
                if status == "running" and started_at:
                    prev_sa = baseline_started_at.get(cid)
                    if prev_sa is None:
                        baseline_started_at[cid] = started_at
                    elif prev_sa != started_at:
                        issues.append("{0}: StartedAt gewechselt ({1} -> {2})".format(nm, prev_sa, started_at))
                        continue
                if hlth == "unhealthy":
                    issues.append("{0}: unhealthy".format(nm))
                elif hlth == "starting":
                    waiting.append("{0}: health=starting".format(nm))
                elif status != "running":
                    waiting.append("{0}: {1}".format(nm, status))

            if issues:
                return False, "Docker-Health-Fehler im CT nach Update: " + ", ".join(issues)

            if not waiting:
                if stable_since is None:
                    stable_since = now_t
                    stable_streak = 1
                    stable_cids = {nm: str((by_name.get(nm) or {}).get("Id") or nm)[:12] for nm in expected}
                else:
                    stable_streak += 1
                stable_elapsed = now_t - stable_since
                if stable_streak >= req_stable_polls and stable_elapsed >= req_stable_sec:
                    return True, "Alle {0} vorher aktiven Docker-Container im CT laufen seit {1:.0f}s durchgehend stabil.".format(
                        len(expected), max(stable_elapsed, req_stable_sec)
                    )
                last_issue = "stabil seit {0:.1f}s/{1:.0f}s".format(stable_elapsed, req_stable_sec)
            else:
                stable_since = None
                stable_streak = 0
                stable_cids = {}
                last_issue = ", ".join(waiting)

        if now_t >= deadline:
            return False, "Docker-Container im CT nach Update fehlerhaft oder nicht bereit innerhalb von {0}s ({1}).".format(
                int(wait_timeout_sec), last_issue
            )
        if poll_sec > 0:
            time.sleep(poll_sec)


def _find_latest_ct_backup_volid(vmid_int, storage_name, upid_log_text="", host_runner=None):
    run_fn = host_runner or run_docker_cmd
    vid_s = str(int(vmid_int))
    # 1. Aus pvesm list <storage> (exakt wie update-apps.sh Zeile 700)
    rc_l, out_l, _ = run_fn(["pvesm", "list", storage_name], timeout=15)
    matches = []
    if rc_l == 0 and out_l:
        pat_tar = "vzdump-lxc-{0}-".format(vid_s)
        pat_pbs = "/ct/{0}/".format(vid_s)
        for ln in out_l.splitlines()[1:]:
            pts = ln.strip().split()
            if not pts:
                continue
            volid = pts[0].strip()
            if pat_tar in volid or pat_pbs in volid:
                matches.append(volid)
    if matches:
        matches.sort()
        return matches[-1]
    # 2. Fallback aus vzdump Task-Log
    m_arc = re.search(r"creating (?:vzdump|Proxmox Backup Server) archive ['\"]([^'\"]+)['\"]", str(upid_log_text or ""))
    if m_arc:
        return m_arc.group(1).strip()
    return "{0}:backup/vzdump-lxc-{1}-<aktuell>".format(storage_name, vid_s)


def _check_lingering_ct_update_processes(vmid_int, host_runner=None):
    """Prueft nach einem Timeout im Container, ob noch ein Update-/Paketmanager-Prozess weiterlaeuft."""
    run_fn = host_runner or run_docker_cmd
    vid_s = str(int(vmid_int))
    rc_ps, out_ps, _ = run_fn(["pct", "exec", vid_s, "--", "ps", "-eo", "pid,args"], timeout=8)
    if rc_ps != 0 or not out_ps:
        rc_ps, out_ps, _ = run_fn(["pct", "exec", vid_s, "--", "ps", "w"], timeout=8)
    if rc_ps != 0 or not out_ps:
        return []
    suspects = []
    kw_re = re.compile(r"\b(/usr/bin/update|community-scripts|apt-get|apt|dpkg|apk|cargo|docker\s+compose)\b", re.IGNORECASE)
    for ln in out_ps.splitlines()[1:]:
        s = ln.strip()
        if not s or "ps -eo" in s or s.endswith(" ps w"):
            continue
        if kw_re.search(s):
            suspects.append(s[:120])
    return suspects[:8]


def _extract_ct_errinfo_detail(vmid_int, raw_output, host_runner=None):
    """Liest .errinfo im CT aus (wie update-apps.sh Zeile 642-647)."""
    run_fn = host_runner or run_docker_cmd
    vid_s = str(int(vmid_int))
    probe_sh = (
        'f=$(find /root /tmp -maxdepth 1 -name "*.errinfo" -newer /tmp/.cs-update-start 2>/dev/null | head -n1); '
        '[ -n "$f" ] || exit 0; '
        'm=$(sed -n "s/^MESSAGE=//p" "$f" | head -n1); '
        '[ -n "$m" ] || m=$(sed -n "s/^COMMAND=//p" "$f" | head -n1); '
        'printf "%s" "$m"'
    )
    rc_e, out_e, _ = run_fn(["pct", "exec", vid_s, "--", "/bin/sh", "-c", probe_sh], timeout=8)
    if rc_e == 0 and (out_e or "").strip():
        return redact_docker_log(out_e.strip(), 240)
    clean_out = _ANSI_ESCAPE_RE.sub("", str(raw_output or "")).replace("\r", "\n")
    err_lines = [
        ln.strip() for ln in clean_out.splitlines()
        if re.search(r"(✖|✘|\[ERROR\]|^E:\s|\berror\b)", ln, re.IGNORECASE)
    ]
    if err_lines:
        return redact_docker_log(err_lines[-1], 240)
    return ""


def _record_ct_last_run_state(vmid_int, status_str, exit_code, reason_str, backup_volid="", state_path=None, persist=True):
    if not persist:
        return
    st_file = state_path or STATE_FILE
    try:
        def _upd_lr(cur_cs):
            lr_map = dict(cur_cs.get("lastRunByVmid")) if isinstance(cur_cs.get("lastRunByVmid"), dict) else {}
            lr_map[str(int(vmid_int))] = {
                "status": status_str,
                "exitCode": int(exit_code),
                "reason": str(reason_str or "")[:240],
                "backupVolid": str(backup_volid or "")[:140],
                "updatedAt": datetime.now().strftime("%d.%m.%Y %H:%M:%S"),
            }
            cur_cs["lastRunByVmid"] = lr_map
            return cur_cs

        update_state_section_atomic("pveCommunityLxcCache", _upd_lr, state_path=st_file)
    except Exception:
        pass


def suggest_community_repair_slug(file_slug, ct_name):
    """Suggests the app name for a repair: first from the existing file, then from the container name. An administrator confirms it."""
    s = str(file_slug or "").strip().lower()
    if COMMUNITY_REPAIR_SLUG_RE.match(s):
        return s, "file"
    n = re.sub(r"[^a-z0-9-]+", "-", str(ct_name or "").strip().lower()).strip("-")
    return (n if COMMUNITY_REPAIR_SLUG_RE.match(n) else ""), "name"


def execute_ct_update_repair(vmid_int, requested_slug, pve_info=None, host_runner=None, guest_conf_fn=None,
                             guest_status_fn=None, http_fetch_fn=None, lock_file_path=None):
    """Writes the official /usr/bin/update into a community-scripts container if it is missing or points to an
    outdated or foreign source. Runs nothing from the internet and never replaces a working entry point.
    The previous file is kept in the container as /root/update.<time>.bak."""
    vid = int(vmid_int)
    slug = str(requested_slug or "").strip()
    run_fn = host_runner or run_docker_cmd
    if not COMMUNITY_REPAIR_SLUG_RE.match(slug):
        return False, "Ungueltiger App-Name '{0}'.".format(redact_docker_log(slug, 40))
    lck_path = lock_file_path or DOCKER_LOCK_FILE
    if host_runner is None:
        ensure_secure_dir()
    lock_fd = None
    tmp_dir = ""
    try:
        if HAS_POSIX_PTY:
            lock_fd = os.open(lck_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except (IOError, OSError):
                return False, "Auf diesem Proxmox-Host laeuft bereits ein anderes Container-/Docker-Update."

        if pve_info is None:
            pve_info = collect_pve_cockpit_data(include_all_internal=True)
        guest = next((g for g in (pve_info.get("_allLocalVms") or pve_info.get("pveVms") or []) if int(g.get("vmid") or 0) == vid), None)
        if not guest or str(guest.get("type") or "").lower() != "lxc" or guest.get("template"):
            return False, "Gast {0} ist kein lokaler LXC-Container.".format(vid)
        conf = (guest_conf_fn or _parse_pve_guest_conf)(str(pve_info.get("pveNode") or _resolve_local_pve_node()).strip(), "lxc", vid)
        if conf.get("lock") or guest.get("lock"):
            return False, "LXC {0} hat eine aktive Proxmox-Sperre.".format(vid)
        if (guest_status_fn or _get_pve_guest_live_status)("lxc", vid) != "running":
            return False, "LXC {0} laeuft nicht.".format(vid)
        if not _has_community_script_tag(str(conf.get("tags") or guest.get("tags") or "")):
            return False, "LXC {0} besitzt kein Proxmox-Tag 'community-script'.".format(vid)
        if _check_lingering_ct_update_processes(vid, host_runner=run_fn):
            return False, "In LXC {0} laeuft noch ein Update- oder Paketprozess.".format(vid)

        rc_exists, _, _ = run_fn(["pct", "exec", str(vid), "--", "test", "-e", "/usr/bin/update"], timeout=8)
        if rc_exists == 0:
            ok_old, old_txt = _pull_ct_file_readonly(vid, "/usr/bin/update", host_runner=run_fn, max_bytes=65536)
            if ok_old:
                old = parse_community_update_script_text(old_txt)
                if old["slugValid"] and old["updateOriginValid"]:
                    return False, "/usr/bin/update in LXC {0} ist bereits gueltig (App '{1}'), nichts geaendert.".format(vid, old["slug"])

        # The app must exist in the official repository and support updates
        try:
            code, body, _ = (http_fetch_fn or _fetch_https_text_stdlib)(
                "https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main/ct/{0}.sh".format(slug), timeout=15, max_bytes=262144)
        except urllib.error.HTTPError as he:
            code, body = he.code, ""
        except Exception as ex:
            return False, "GitHub nicht erreichbar, nichts geaendert: {0}".format(redact_docker_log(str(ex), 120))
        if code != 200 or "update_script" not in body:
            return False, "Die App '{0}' gibt es bei community-scripts nicht (HTTP {1}), nichts geaendert.".format(slug, code)

        new_txt = COMMUNITY_UPDATE_ENTRYPOINT.replace("@SLUG@", slug)
        chk = parse_community_update_script_text(new_txt)
        if not chk["updateOriginValid"] or chk["slug"] != slug:
            return False, "Interner Fehler: neue Datei besteht die Herkunftspruefung nicht."
        rc_bash, _, _ = run_fn(["pct", "exec", str(vid), "--", "test", "-x", "/usr/bin/env", "-a", "-e", "/bin/bash"], timeout=8)
        rc_curl, _, _ = run_fn(["pct", "exec", str(vid), "--", "test", "-x", "/usr/bin/curl"], timeout=8)
        if rc_bash != 0 or rc_curl != 0:
            return False, "Im LXC {0} fehlen bash oder curl, nichts geaendert.".format(vid)

        backup = ""
        if rc_exists == 0:
            backup = "/root/update.{0}.bak".format(datetime.now().strftime("%Y%m%d-%H%M%S"))
            rc_cp, _, err_cp = run_fn(["pct", "exec", str(vid), "--", "cp", "-p", "/usr/bin/update", backup], timeout=15)
            if rc_cp != 0:
                return False, "Sicherungskopie fehlgeschlagen, nichts geaendert: {0}".format(redact_docker_log(err_cp or "", 160))
        tmp_dir = tempfile.mkdtemp(prefix=".rmm-pctpush-")
        src = os.path.join(tmp_dir, "update")
        with open(src, "w") as f:
            f.write(new_txt)
        # Write beside the target, then rename: a link at /usr/bin/update is replaced, not followed
        tmp_ct = "/usr/bin/.update.crmm"
        rc_rm, _, _ = run_fn(["pct", "exec", str(vid), "--", "rm", "-f", tmp_ct], timeout=15)
        rc_push, _, err_push = run_fn(["pct", "push", str(vid), src, tmp_ct, "--perms", "0755", "--user", "0", "--group", "0"], timeout=30)
        rc_mv = 1
        if rc_rm == 0 and rc_push == 0:
            rc_mv, _, err_push = run_fn(["pct", "exec", str(vid), "--", "mv", "-f", tmp_ct, "/usr/bin/update"], timeout=15)
        if rc_mv != 0:
            return False, "Schreiben in LXC {0} fehlgeschlagen: {1}".format(vid, redact_docker_log(err_push or "", 160))
        ok_new, written = _pull_ct_file_readonly(vid, "/usr/bin/update", host_runner=run_fn, max_bytes=65536)
        if not ok_new or written != new_txt:
            return False, "Kontrolle fehlgeschlagen: /usr/bin/update in LXC {0} entspricht nicht der erwarteten Datei.".format(vid)
        return True, "/usr/bin/update in LXC {0} fuer '{1}' neu angelegt.{2} Es wurde noch nichts aktualisiert.".format(
            vid, slug, " Alte Datei: {0}.".format(backup) if backup else "")
    finally:
        if tmp_dir:
            shutil.rmtree(tmp_dir, ignore_errors=True)
        if lock_fd is not None:
            os.close(lock_fd)


def execute_ct_community_appupdate(
    vmid_int,
    requested_storage="",
    job_id="",
    pve_info=None,
    host_runner=None,
    upid_runner_fn=None,
    guest_conf_fn=None,
    guest_status_fn=None,
    http_fetch_fn=None,
    update_timeout_sec=CT_APPUPDATE_TIMEOUT_SEC,
    service_retry_wait_sec=4.0,
    docker_health_timeout_sec=120,
    docker_poll_sec=3.0,
    docker_min_stable_polls=2,
    docker_min_stable_sec=30.0,
    clock_fn=None,
    lock_file_path=None,
    state_path=None,
):
    """Fuehrt docker_ct_<vmid>_appupdate streng kontrolliert ueber den Proxmox-Host aus:
    1. Host-Lock (immer nur 1 CT gleichzeitig) & Validierung (lokaler, laufender LXC ohne Lock, Community-Tag + /usr/bin/update + gueltiger Slug)
    2. Pflicht-vzdump-Backup ueber _run_pve_upid_task (Abbruch vor Update bei Fehler!) + optionaler Snapshot
    3. pct exec mit ash (Alpine) bzw. bash, PHS_SILENT=1, TERM=dumb, no-op clear im PATH, stdin=DEVNULL, Prozessgruppen-Timeout + Lingering-Check
    4. Exit 0 = OK + Dienst-/Container-/reboot-required-Pruefung (kein Auto-Reboot);
       Exit 75/113/114 = 'Uebersprungen' mit Grund (keine CPU/RAM-Aenderung);
       Fehler = NIEMALS automatisches pct restore (Schutz vor Datenverlust), sondern Backup-Name & manuelle Restore-Schritte."""
    vid = int(vmid_int)
    run_fn = host_runner or run_docker_cmd
    upid_fn = upid_runner_fn or _run_pve_upid_task
    conf_fn = guest_conf_fn or _parse_pve_guest_conf
    status_fn = guest_status_fn or _get_pve_guest_live_status
    persist_state = (host_runner is None) or (state_path is not None)
    lck_path = lock_file_path or DOCKER_LOCK_FILE
    lock_fd = None

    try:
        if host_runner is None:
            ensure_secure_dir()
        else:
            lck_dir = os.path.dirname(os.path.abspath(lck_path))
            if lck_dir and not os.path.isdir(lck_dir):
                os.makedirs(lck_dir, mode=0o700)
        if HAS_POSIX_PTY:
            lock_fd = os.open(lck_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except IOError:
                os.close(lock_fd)
                lock_fd = None
                return False, "locked", "Auf diesem Proxmox-Host laeuft bereits ein anderes Container-/Docker-Update (immer nur 1 CT gleichzeitig)."

        if pve_info is None:
            pve_info = collect_pve_cockpit_data(include_all_internal=True)
        local_node = str(pve_info.get("pveNode") or _resolve_local_pve_node()).strip()
        all_vms = pve_info.get("_allLocalVms") or pve_info.get("pveVms") or []
        guest_entry = None
        for g in all_vms:
            if int(g.get("vmid") or 0) == vid:
                guest_entry = g
                break

        if not guest_entry or str(guest_entry.get("type") or "").lower() != "lxc":
            return False, "failed", "Sicherheitsabbruch: Gast {0} ist kein lokaler LXC-Container auf Proxmox-Node '{1}' (VMs werden niemals ueber den Host-Updater verwaltet).".format(vid, local_node)
        if bool(guest_entry.get("template")):
            return False, "failed", "LXC {0} ist ein Template und kann nicht aktualisiert werden.".format(vid)

        live_meta = conf_fn(local_node, "lxc", vid)
        if live_meta.get("lock") or guest_entry.get("lock"):
            lk = live_meta.get("lock") or guest_entry.get("lock")
            return False, "failed", "LXC {0} ({1}) hat eine aktive Proxmox-Sperre (lock={2}) – Update abgebrochen.".format(vid, guest_entry.get("name"), lk)

        live_st = status_fn("lxc", vid)
        if live_st != "running":
            return False, "failed", "LXC {0} ({1}) laeuft aktuell nicht (Status: {2}).".format(vid, guest_entry.get("name"), live_st)

        tags_combined = str(live_meta.get("tags") or guest_entry.get("tags") or "")
        if not _has_community_script_tag(tags_combined):
            return False, "failed", (
                "LXC {0} ({1}) besitzt kein Proxmox-Tag 'community-script' (oder 'proxmox-helper-scripts'). "
                "Bitte Tag in Proxmox pruefen."
            ).format(vid, guest_entry.get("name"))

        rc_uf, _, _ = run_fn(["pct", "exec", str(vid), "--", "test", "-f", "/usr/bin/update"], timeout=8)
        if rc_uf != 0:
            return False, "failed", "In LXC {0} ({1}) wurde /usr/bin/update nicht gefunden.".format(vid, guest_entry.get("name"))

        ok_pull, upd_txt = _pull_ct_file_readonly(vid, "/usr/bin/update", host_runner=run_fn, max_bytes=65536)
        if not ok_pull or not upd_txt:
            return False, "failed", "Konnte /usr/bin/update aus LXC {0} nicht per 'pct pull' lesen.".format(vid)

        parsed_u = parse_community_update_script_text(upd_txt)
        if not parsed_u["slugValid"] or not parsed_u["slug"]:
            return False, "failed", "Sicherheitsabbruch: Ungueltiger oder leerer App-Slug ('{0}') in /usr/bin/update von LXC {1}.".format(
                redact_docker_log(parsed_u["rawCandidate"], 40), vid
            )
        if not parsed_u["updateOriginValid"]:
            return False, "failed", (
                "Sicherheitsabbruch vor Backup & Ausfuehrung in LXC {0}: {1} "
                "Es werden ausschliesslich HTTPS-Quellen unter raw.githubusercontent.com/community-scripts/ "
                "oder github.com/community-scripts/ akzeptiert (bitte /usr/bin/update manuell korrigieren)."
            ).format(vid, parsed_u["updateOriginError"] or "Ungueltige Update-Quelle – bitte manuell korrigieren.")

        # A4: Laeuft im CT bereits ein Update- oder Paketmanager-Prozess, NICHT starten!
        active_upd_procs = _check_lingering_ct_update_processes(vid, host_runner=run_fn)
        if active_upd_procs:
            return False, "failed", (
                "Start abgebrochen: In LXC {0} laeuft aktuell noch ein Update- oder Paketprozess ({1}). "
                "Bitte Abschluss abwarten, bevor ein neues App-Update gestartet wird."
            ).format(vid, "; ".join(redact_docker_log(p, 80) for p in active_upd_procs[:3]))

        slug = parsed_u["slug"]
        ct_name = str(guest_entry.get("name") or ("ct-" + str(vid)))
        rootfs_storage = str(live_meta.get("storage") or guest_entry.get("storage") or "local-lvm")
        ostype_raw = str(live_meta.get("ostype") or guest_entry.get("ostype") or "").strip().lower()
        is_alpine = _detect_ct_is_alpine(vid, ostype_hint=ostype_raw, host_runner=run_fn)
        cur_cpu = int(live_meta.get("cores") or guest_entry.get("vcpus") or 1)
        cur_ram_mb = int(live_meta.get("memory") or guest_entry.get("memoryMb") or 0)

        # Optional Template-Ressourcenhinweis fuer Exit 113 Meldung ermitteln (niemals automatisch aendern!)
        tpl_cpu = 0
        tpl_ram_mb = 0
        if http_fetch_fn is not None or host_runner is None:
            try:
                fetch_fn = http_fetch_fn or _fetch_https_text_stdlib
                c_t, t_txt, _ = fetch_fn(
                    "https://raw.githubusercontent.com/community-scripts/ProxmoxVE/main/ct/{0}.sh".format(urllib.parse.quote(slug, safe="")),
                    timeout=8, max_bytes=196608
                )
                if c_t == 200 and t_txt:
                    tm = parse_community_ct_template_script(t_txt, is_alpine=is_alpine)
                    tpl_cpu = int(tm.get("templateCpu") or 0)
                    tpl_ram_mb = int(tm.get("templateRamMb") or 0)
            except Exception:
                pass

        # Backup-Ziel-Storage validieren (Pflicht!)
        bk_storages = _list_active_pve_backup_storages(pve_info.get("pveStorages") or [])
        if not bk_storages:
            return False, "failed", (
                "Pflicht-Backup vor Update nicht moeglich: Auf Proxmox-Node '{0}' ist kein aktiver Backup-Storage "
                "(PBS / vzdump-Verzeichnis) verfuegbar. Das Container-Update wurde zu deiner Sicherheit NICHT gestartet."
            ).format(local_node)

        req_store = str(requested_storage or "").strip()
        if req_store:
            if not PVE_STORAGE_NAME_RE.match(req_store):
                return False, "failed", "Ungueltiger Backup-Storage-Name: '{0}'.".format(redact_docker_log(req_store, 48))
            valid_names = {b["name"].lower(): b["name"] for b in bk_storages}
            if req_store.lower() not in valid_names:
                return False, "failed", "Gewuehlter Backup-Storage '{0}' ist auf Node '{1}' nicht aktiv oder nicht Backup-faehig (verfuegbar: {2}).".format(
                    req_store, local_node, ", ".join(b["name"] for b in bk_storages)
                )
            chosen_storage = valid_names[req_store.lower()]
        else:
            chosen_storage = bk_storages[0]["name"]

        logs = [
            "=== Community-Script LXC-Update: CT {0} ({1} | App-Slug: {2} | OS: {3}) ===".format(
                vid, ct_name, slug, "Alpine" if is_alpine else (ostype_raw or "Debian/Linux")
            )
        ]
        if parsed_u["legacyGiteaUrl"]:
            logs.append("[WARNUNG] /usr/bin/update verweist noch auf die alte Domain 'git.community-scripts.org' (wurde gemaess Richtlinie nicht still umgeschrieben).")

        # Vorher aktive Dienste & laufende Docker-Container festhalten
        pre_services = _list_ct_active_services(vid, is_alpine, host_runner=run_fn)
        pre_docker_containers = _list_ct_running_docker_containers(vid, host_runner=run_fn)
        if pre_services:
            logs.append("[Vorab-Status] Aktive Dienste ({0}): {1}".format(len(pre_services), ", ".join(pre_services[:12])))
        if pre_docker_containers:
            logs.append("[Vorab-Status] Laufende Docker-Container ({0}): {1}".format(len(pre_docker_containers), ", ".join(pre_docker_containers[:12])))

        # 1. Pflicht-Backup via vzdump (_run_pve_upid_task)
        logs.append("[1/3] Erstelle Pflicht-Backup (vzdump zstd) von CT {0} auf Storage '{1}'...".format(vid, chosen_storage))
        vz_args = [
            "/nodes/{0}/vzdump".format(local_node),
            "--vmid", str(vid),
            "--mode", "snapshot",
            "--compress", "zstd",
            "--storage", chosen_storage,
            "--notes-template", "{{guestname}} - RMM Pre-Update (" + slug + ")",
        ]
        ok_bk, out_bk = upid_fn(local_node, vz_args, max_wait_sec=7200, task_hint_vmid=str(vid))
        if not ok_bk:
            logs.append("[SICHERHEITS-ABBRUCH] Pflicht-vzdump-Backup fehlgeschlagen – im Container wurde NICHTS veraendert!")
            logs.append(redact_docker_log(out_bk, 3500))
            _record_ct_last_run_state(vid, "backup_failed", 235, "Pflicht-vzdump-Backup fehlgeschlagen", state_path=state_path, persist=persist_state)
            return False, "failed", "\n".join(logs)

        backup_volid = _find_latest_ct_backup_volid(vid, chosen_storage, upid_log_text=out_bk, host_runner=run_fn)
        logs.append("  -> Backup erfolgreich gesichert: {0}".format(backup_volid))

        # Optionaler zusaetzlicher Snapshot (sofern Rootfs-Storage Snapshots unterstuetzt)
        snap_name = ""
        cand_snap = "rmm_pre_patch_" + datetime.now().strftime("%Y%m%d_%H%M%S")
        rc_sn, out_sn, err_sn = run_fn([
            "pct", "snapshot", str(vid), cand_snap,
            "--description", "RMM Pre-AppUpdate ({0}) am {1}".format(slug, datetime.now().strftime("%d.%m.%Y %H:%M"))
        ], timeout=180)
        if rc_sn == 0:
            snap_name = cand_snap
            logs.append("  -> Zusaetzlicher Storage-Snapshot erstellt: {0}".format(snap_name))
            if host_runner is None:
                try:
                    prune_note = _prune_old_rmm_snapshots(local_node, "lxc", vid, keep_count=3)
                    if prune_note:
                        logs.append("  ->" + prune_note)
                except Exception:
                    pass
        else:
            logs.append("  -> Hinweis: Rootfs-Storage ('{0}') unterstuetzt keinen LXC-Snapshot – Pflicht-vzdump-Backup steht bereit.".format(rootfs_storage))

        def _format_manual_restore_steps():
            lines = [
                "--- WICHTIG: KEIN automatisches Restore ausgefuehrt (Schutz vor Datenverlust seit Backup-Start!) ---",
                "Gesichertes Backup : {0} (Storage: {1})".format(backup_volid, chosen_storage),
            ]
            if snap_name:
                lines.append("Storage-Snapshot   : {0}".format(snap_name))
                lines.append(
                    "Manueller Rollback per Snapshot (schnell): pct stop {0} && pct rollback {0} {1} && pct start {0}".format(vid, snap_name)
                )
            lines.append(
                "Manuelle Wiederherstellung aus vzdump-Backup: pct stop {0} && pct restore {0} \"{1}\" --storage {2} --force && pct start {0}".format(
                    vid, backup_volid, rootfs_storage
                )
            )
            return "\n".join(lines)

        # 2. Unbeaufsichtigte Ausfuehrung von /usr/bin/update im CT (Alpine=ash, sonst bash; PHS_SILENT=1, TERM=dumb, no-op clear, stdin=/dev/null)
        if is_alpine:
            upd_shell = "ash"
        else:
            rc_bash, _, _ = run_fn(["pct", "exec", str(vid), "--", "test", "-x", "/bin/bash"], timeout=6)
            upd_shell = "bash" if rc_bash == 0 else "sh"

        run_fn(["pct", "exec", str(vid), "--", "touch", "/tmp/.cs-update-start"], timeout=8)
        inner_script = (
            "mkdir -p /root/.rmm-nc && chmod 700 /root/.rmm-nc && "
            "printf '#!/bin/sh\\n:\\n' > /root/.rmm-nc/clear && chmod 755 /root/.rmm-nc/clear && "
            "export PATH=\"/root/.rmm-nc:$PATH\" TERM=dumb PHS_SILENT=1 DEBIAN_FRONTEND=noninteractive && "
            "/usr/bin/update </dev/null"
        )
        logs.append("[2/3] Starte unbeaufsichtigtes Update in CT {0} ({1}, PHS_SILENT=1, TERM=dumb, Zeitlimit {2} Min.)...".format(
            vid, upd_shell, max(1, int(update_timeout_sec // 60))
        ))

        rc_upd, out_upd, err_upd = run_fn(
            ["pct", "exec", str(vid), "--", upd_shell, "-c", inner_script],
            timeout=update_timeout_sec,
        )
        combined_out = ((out_upd or "") + ("\n" + err_upd if err_upd else "")).strip()

        # Timeout-Nachpruefung auf weiterlaufende Update-Prozesse im Container
        if rc_upd == 124:
            lingering = _check_lingering_ct_update_processes(vid, host_runner=run_fn)
            run_fn(["pct", "exec", str(vid), "--", "rm", "-rf", "/root/.rmm-nc"], timeout=8)
            logs.append("[TIMEOUT] Zeitlimit ({0}s) erreicht – Host-Prozessgruppe wurde beendet.".format(int(update_timeout_sec)))
            if lingering:
                logs.append("[WARNUNG] Im Container CT {0} laufen noch folgende Update-/Paket-Prozesse weiter:\n  - {1}".format(
                    vid, "\n  - ".join(redact_docker_log(x, 120) for x in lingering)
                ))
            else:
                logs.append("[PRUEFUNG] Im Container CT {0} laeuft kein Update-Prozess mehr.".format(vid))
            if combined_out:
                logs.append("--- Letzte Ausgabe ---\n" + redact_docker_log(combined_out, 4500))
            logs.append(_format_manual_restore_steps())
            _record_ct_last_run_state(vid, "failed", 124, "Zeitlimit ueberschritten", backup_volid=backup_volid, state_path=state_path, persist=persist_state)
            return False, "failed", "\n".join(logs)

        err_detail = ""
        if rc_upd != 0:
            err_detail = _extract_ct_errinfo_detail(vid, combined_out, host_runner=run_fn)
        run_fn(["pct", "exec", str(vid), "--", "rm", "-rf", "/root/.rmm-nc", "/tmp/.cs-update-start"], timeout=8)

        # Spezielle Upstream-Exit-Codes 75 / 113 / 114 -> sauber als 'Uebersprungen' melden (kein Fehler, kein Restore!)
        if rc_upd in (75, 113, 114):
            if rc_upd == 75:
                skip_reason = "Erfordert manuelle Benutzereingabe im interaktiven Modus (Exit 75 – bitte per Konsole 'pct enter {0}' -> 'update' ausfuehren).".format(vid)
            elif rc_upd == 113:
                need_parts = []
                if tpl_cpu > 0:
                    need_parts.append("{0} vCPU".format(tpl_cpu))
                if tpl_ram_mb > 0:
                    need_parts.append("{0} MB RAM".format(tpl_ram_mb))
                need_txt = (" | Template-Bedarf: " + " / ".join(need_parts)) if need_parts else ""
                skip_reason = (
                    "Zu wenig CPU/RAM im Container fuer das Update-Skript (Exit 113 – aktuell zugewiesen: {0} vCPU / {1} MB RAM{2}). "
                    "Ressourcen wurden NICHT automatisch geaendert."
                ).format(cur_cpu, cur_ram_mb, need_txt)
            else:
                skip_reason = "Speicherplatz im Container kritisch knapp, z. B. /boot >80% belegt (Exit 114)."

            logs.append("[UEBERSPRUNGEN] " + skip_reason)
            if combined_out:
                logs.append("--- Skript-Ausgabe ---\n" + redact_docker_log(combined_out, 3000))
            _record_ct_last_run_state(vid, "skipped", rc_upd, skip_reason, backup_volid=backup_volid, state_path=state_path, persist=persist_state)
            return True, "skipped", "[UEBERSPRUNGEN] CT {0} ({1} / {2}): {3}\n\n{4}".format(
                vid, ct_name, slug, skip_reason, "\n".join(logs)
            )

        if rc_upd != 0:
            fail_hdr = "Update-Skript in CT {0} ({1}) mit Exit-Code {2} fehlgeschlagen{3}.".format(
                vid, slug, rc_upd, (": " + err_detail) if err_detail else ""
            )
            logs.append("[FEHLER] " + fail_hdr)
            if combined_out:
                logs.append("--- Skript-Ausgabe ---\n" + redact_docker_log(combined_out, 5000))
            logs.append(_format_manual_restore_steps())
            _record_ct_last_run_state(vid, "failed", rc_upd, fail_hdr, backup_volid=backup_volid, state_path=state_path, persist=persist_state)
            return False, "failed", "\n".join(logs)

        # 3. Nachpruefung nach Exit 0: CT laeuft, vorher aktive Dienste laufen wieder, Docker healthy, reboot-required melden
        logs.append("[3/3] Update-Skript beendet (Exit 0) – pruefe Container-, Dienst- & Docker-Gesundheit...")
        if combined_out:
            logs.append("--- Update-Ausgabe (gekuerzt) ---\n" + redact_docker_log(combined_out, 4500))

        post_st = status_fn("lxc", vid)
        if post_st != "running":
            msg_dead = "Container CT {0} steht nach dem Update nicht mehr auf 'running' (Status: {1})!".format(vid, post_st)
            logs.append("[FEHLER] " + msg_dead)
            logs.append(_format_manual_restore_steps())
            _record_ct_last_run_state(vid, "failed", 1, msg_dead, backup_volid=backup_volid, state_path=state_path, persist=persist_state)
            return False, "failed", "\n".join(logs)

        if pre_services:
            post_services = set(_list_ct_active_services(vid, is_alpine, host_runner=run_fn))
            crit_missing, svc_warnings = _classify_missing_ct_services(pre_services, post_services, slug=slug)
            if crit_missing and service_retry_wait_sec > 0:
                time.sleep(service_retry_wait_sec)
                post_services = set(_list_ct_active_services(vid, is_alpine, host_runner=run_fn))
                crit_missing, svc_warnings = _classify_missing_ct_services(pre_services, post_services, slug=slug)
            for sw_note in svc_warnings:
                logs.append("  -> [WARNUNG] " + sw_note)
            if crit_missing:
                svc_err = "Folgende vorher aktiven App-/Docker-Dienste laufen nach dem Update in CT {0} nicht mehr: {1}".format(
                    vid, ", ".join(crit_missing)
                )
                logs.append("[FEHLER] " + svc_err)
                logs.append(_format_manual_restore_steps())
                _record_ct_last_run_state(vid, "failed", 1, svc_err, backup_volid=backup_volid, state_path=state_path, persist=persist_state)
                return False, "failed", "\n".join(logs)
            logs.append("  -> Dienstpruefung bestanden ({0} vorher aktive Dienste geprueft).".format(len(pre_services)))

        if pre_docker_containers:
            ok_dk_h, msg_dk_h = _check_ct_docker_containers_healthy(
                vid,
                pre_docker_containers,
                host_runner=run_fn,
                wait_timeout_sec=docker_health_timeout_sec,
                poll_sec=docker_poll_sec,
                min_stable_polls=docker_min_stable_polls,
                min_stable_sec=docker_min_stable_sec,
                clock_fn=clock_fn,
            )
            if not ok_dk_h:
                logs.append("[FEHLER] " + msg_dk_h)
                logs.append(_format_manual_restore_steps())
                _record_ct_last_run_state(vid, "failed", 1, msg_dk_h, backup_volid=backup_volid, state_path=state_path, persist=persist_state)
                return False, "failed", "\n".join(logs)
            logs.append("  -> " + msg_dk_h)

        rc_rbr, _, _ = run_fn(["pct", "exec", str(vid), "--", "test", "-e", "/var/run/reboot-required"], timeout=6)
        if rc_rbr == 0:
            logs.append("[HINWEIS] /var/run/reboot-required im Container erkannt – CT {0} wurde NICHT automatisch neu gestartet (bitte Wartungs-Neustart einplanen).".format(vid))

        _record_ct_last_run_state(vid, "ok", 0, "Erfolgreich aktualisiert", backup_volid=backup_volid, state_path=state_path, persist=persist_state)
        logs.append("[ERFOLG] Community-Script-Update fuer CT {0} ({1} / {2}) erfolgreich abgeschlossen.".format(vid, ct_name, slug))
        return True, "ok", redact_docker_log("\n".join(logs), 14000)
    finally:
        if lock_fd is not None:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            except Exception:
                pass
            try:
                os.close(lock_fd)
            except Exception:
                pass


def execute_ct_docker_stack_update(
    vmid_int,
    stack_id,
    job_id="",
    pve_info=None,
    host_runner=None,
    guest_conf_fn=None,
    guest_status_fn=None,
    https_fallback_fn=None,
    health_timeout_sec=180,
    poll_interval_sec=3.0,
    min_stable_polls=2,
    min_stable_sec=30.0,
    clock_fn=None,
    lock_file_path=None,
    state_path=None,
):
    """Weg B: Aktualisiert einen Docker-Compose-Stack in einem lokalen, laufenden, agentenlosen LXC
    ueber 'pct exec <vmid> -- ...' (verweigert strikt VMs, CTs mit eigenem Agent, SELF_MANAGED_COMPOSE_SLUGS
    sowie /opt/dockge in Dockge-CTs)."""
    vid = int(vmid_int)
    sid = str(stack_id or "").strip().lower()
    if not DOCKER_STACK_ID_RE.match(sid):
        return False, "Sicherheitsabbruch: Ungueltige stackId '{0}'.".format(redact_docker_log(stack_id, 64))

    run_fn = host_runner or run_docker_cmd
    conf_fn = guest_conf_fn or _parse_pve_guest_conf
    status_fn = guest_status_fn or _get_pve_guest_live_status

    if pve_info is None:
        pve_info = collect_pve_cockpit_data(include_all_internal=True)
    local_node = str(pve_info.get("pveNode") or _resolve_local_pve_node()).strip()
    all_vms = pve_info.get("_allLocalVms") or pve_info.get("pveVms") or []
    guest_entry = None
    for g in all_vms:
        if int(g.get("vmid") or 0) == vid:
            guest_entry = g
            break

    if not guest_entry or str(guest_entry.get("type") or "").lower() != "lxc":
        return False, "Sicherheitsabbruch: Gast {0} ist kein lokaler LXC-Container auf Node '{1}' (VMs werden nie ueber pct exec verwaltet).".format(vid, local_node)
    if bool(guest_entry.get("template")):
        return False, "LXC {0} ist ein Template.".format(vid)

    live_meta = conf_fn(local_node, "lxc", vid)
    if live_meta.get("lock") or guest_entry.get("lock"):
        return False, "LXC {0} hat eine aktive Proxmox-Sperre (lock={1}).".format(vid, live_meta.get("lock") or guest_entry.get("lock"))
    if status_fn("lxc", vid) != "running":
        return False, "LXC {0} laeuft aktuell nicht.".format(vid)
    if _detect_ct_has_own_rmm_agent(vid, host_runner=run_fn):
        return False, "Keine Doppelverwaltung: In LXC {0} ist ein eigener RMM-Agent installiert – bitte Docker-Stacks direkt auf dem Host-Eintrag des Containers aktualisieren.".format(vid)

    is_dockge_ct = False
    tags_combined = str(live_meta.get("tags") or guest_entry.get("tags") or "")
    if _has_community_script_tag(tags_combined):
        ok_pull, upd_txt = _pull_ct_file_readonly(vid, "/usr/bin/update", host_runner=run_fn, max_bytes=65536)
        if ok_pull and upd_txt:
            pu = parse_community_update_script_text(upd_txt)
            if pu["slugValid"]:
                sl_lc = pu["slug"].lower()
                if sl_lc == "dockge":
                    is_dockge_ct = True
                elif sl_lc in SELF_MANAGED_COMPOSE_SLUGS:
                    return False, (
                        "App '{0}' in LXC {1} aktualisiert seine Container selbst ueber '/usr/bin/update' – "
                        "bitte ausschliesslich das Community-App-Update verwenden."
                    ).format(pu["slug"], vid)

    pct_env = make_pct_ct_docker_env(vid, host_runner=run_fn)
    if is_dockge_ct:
        _, _, int_map = discover_local_docker_stacks(
            force_registry_check=False,
            runner=pct_env["runner"],
            file_exists_fn=pct_env["file_exists_fn"],
            dir_exists_fn=pct_env["dir_exists_fn"],
            yaml_reader_fn=pct_env["yaml_reader_fn"],
            https_fallback_fn=https_fallback_fn,
            include_internal=True,
            persist_state_cache=False,
            cache_scope="ct:" + str(vid),
            state_path=state_path,
        )
        cand_st = (int_map or {}).get(sid)
        if cand_st and _is_dockge_self_stack_dir(cand_st.get("workingDir"), cand_st.get("configFiles")):
            return False, (
                "Dockge in LXC {0} aktualisiert seine eigenen Container in '/opt/dockge' selbst ueber '/usr/bin/update' – "
                "nur eigene Stacks ausserhalb von '/opt/dockge' koennen separat aktualisiert werden."
            ).format(vid)

    return execute_docker_stack_update(
        sid,
        job_id=job_id,
        runner=pct_env["runner"],
        file_exists_fn=pct_env["file_exists_fn"],
        dir_exists_fn=pct_env["dir_exists_fn"],
        yaml_reader_fn=pct_env["yaml_reader_fn"],
        https_fallback_fn=https_fallback_fn,
        disk_check_fn=pct_env["disk_check_fn"],
        health_timeout_sec=health_timeout_sec,
        poll_interval_sec=poll_interval_sec,
        min_stable_polls=min_stable_polls,
        min_stable_sec=min_stable_sec,
        clock_fn=clock_fn,
        lock_file_path=lock_file_path or DOCKER_LOCK_FILE,
        cache_scope="ct:" + str(vid),
        state_path=state_path,
    )


def execute_docker_job(host_name, secret, cfg, job, pkg_lower, action):
    j_id = str(job.get("id") or "").strip()
    vinfo = detect_virtualization_and_pve()

    if pkg_lower == "docker_refresh":
        dk_meta, dk_stacks = discover_local_docker_stacks(force_registry_check=True)
        lxc_apps = []
        lxc_sum = {}
        vm_apps = []
        vm_sum = {}
        if vinfo.get("isPve"):
            pve_info = collect_pve_cockpit_data(include_all_internal=True)
            all_vms = pve_info.get("_allLocalVms") or pve_info.get("pveVms") or []
            loc_nd = pve_info.get("pveNode") or _resolve_local_pve_node()
            lxc_apps, lxc_sum = discover_pve_lxc_containers_phase2(
                local_node=loc_nd,
                local_vms=all_vms,
                pve_storages=pve_info.get("pveStorages") or [],
                force_refresh=True,
            )
            vm_apps, vm_sum = discover_pve_linux_vms_qga(
                local_node=loc_nd,
                local_vms=all_vms,
                pve_storages=pve_info.get("pveStorages") or [],
                force_refresh=True,
            )
        if dk_meta is None and not vinfo.get("isPve"):
            report_job_complete(host_name, secret, job, False, "Docker ist auf diesem Host nicht installiert oder aktiv.")
            return

        parts = []
        if dk_meta is not None:
            parts.append("{0} Host-Stacks ({1} Updates)".format(dk_meta.get("stacksCount", 0), dk_meta.get("updatesAvailableCount", 0)))
        if vinfo.get("isPve"):
            parts.append("{0} verwaltete LXCs ({1} App-Updates, {2} CT-Stack-Updates)".format(
                lxc_sum.get("totalManagedLxc", len(lxc_apps)),
                lxc_sum.get("appUpdatesAvailable", 0),
                lxc_sum.get("ctDockerUpdatesAvailable", 0),
            ))
            if vm_sum.get("agentlessDockerVmCount", 0) > 0:
                parts.append("{0} QGA-Docker-VMs ({1} Stack-Updates)".format(
                    vm_sum.get("agentlessDockerVmCount", 0),
                    vm_sum.get("vmDockerUpdatesAvailable", 0),
                ))
        act_msg = "Docker & LXC-Apps geprueft: " + ", ".join(parts)
        summary = "Update-Pruefung abgeschlossen: " + ", ".join(parts) + "."
        report_job_complete(host_name, secret, job, True, summary)
        try:
            send_heartbeat(host_name, secret, cfg, action_text=act_msg, do_apt_update=False)
        except Exception as hb_ex:
            log_msg("Heartbeat nach docker_refresh fehlgeschlagen (Outbox sichert Ergebnis): {0}".format(hb_ex))
        return

    m_upd = re.match(r"^docker_update_([0-9a-f]{16})$", pkg_lower)
    if m_upd:
        if action != "upgrade":
            report_job_complete(host_name, secret, job, False, "Sicherheitsabbruch: Docker-Stack-Updates erfordern zwingend action=upgrade.")
            return
        stack_id = m_upd.group(1)
        mark_job_in_flight(j_id, pkg_lower, action)
        ok_u, log_u = execute_docker_stack_update(stack_id, job_id=j_id)
        if ok_u:
            try:
                discover_local_docker_stacks(force_registry_check=True)
            except Exception:
                pass
        act_u = "Docker-Stack ({0}) {1}".format(stack_id[:8], "erfolgreich aktualisiert" if ok_u else "Update fehlgeschlagen")
        # WICHTIG: Zuerst Ergebnis persistent in 0600-Outbox sichern & senden, DANN Heartbeat (falls NPMplus gerade neu startet!)
        report_job_complete(host_name, secret, job, ok_u, log_u)
        try:
            send_heartbeat(host_name, secret, cfg, action_text=act_u, do_apt_update=False)
        except Exception as hb_ex:
            log_msg("Heartbeat nach Docker-Update wird beim naechsten Zyklus nachgeholt: {0}".format(hb_ex))
        return

    m_ct_ref = re.match(r"^docker_ct_(\d{1,9})_refresh$", pkg_lower)
    if m_ct_ref:
        if not vinfo.get("isPve"):
            report_job_complete(host_name, secret, job, False, "Dieser Host ist kein Proxmox VE Hypervisor.")
            return
        ct_id = int(m_ct_ref.group(1))
        pve_info = collect_pve_cockpit_data(include_all_internal=True)
        all_vms = pve_info.get("_allLocalVms") or pve_info.get("pveVms") or []
        lxc_apps, _ = discover_pve_lxc_containers_phase2(
            local_node=pve_info.get("pveNode") or _resolve_local_pve_node(),
            local_vms=all_vms,
            pve_storages=pve_info.get("pveStorages") or [],
            force_refresh=True,
            target_vmid=ct_id,
        )
        found_ct = next((x for x in lxc_apps if int(x.get("vmid") or 0) == ct_id), None)
        msg_ref = (
            "LXC {0} ({1}) geprueft: App-Status='{2}', CT-Docker-Stacks={3}.".format(
                ct_id,
                found_ct.get("name"),
                found_ct.get("versionStatus"),
                len(found_ct.get("dockerStacks") or []),
            )
            if found_ct else "LXC {0} geprueft (aktuell nicht laufend, gesperrt oder kein Community-/Docker-LXC).".format(ct_id)
        )
        report_job_complete(host_name, secret, job, True, msg_ref)
        try:
            send_heartbeat(host_name, secret, cfg, action_text="LXC {0} Update-Pruefung abgeschlossen".format(ct_id), do_apt_update=False)
        except Exception as hb_ex:
            log_msg("Heartbeat nach docker_ct_refresh wird beim naechsten Zyklus nachgeholt: {0}".format(hb_ex))
        return

    m_ct_rep = re.match(r"^docker_ct_(\d{1,9})_repair$", pkg_lower)
    if m_ct_rep:
        if action != "upgrade" or not vinfo.get("isPve"):
            report_job_complete(host_name, secret, job, False, "Reparatur nur auf einem Proxmox-Host mit action=upgrade moeglich.")
            return
        ct_id = int(m_ct_rep.group(1))
        mark_job_in_flight(j_id, pkg_lower, action)
        ok_r, log_r = execute_ct_update_repair(ct_id, str(job.get("version") or ""))
        report_job_complete(host_name, secret, job, ok_r, log_r)
        try:
            if ok_r:
                pve_info = collect_pve_cockpit_data(include_all_internal=True)
                discover_pve_lxc_containers_phase2(
                    local_node=pve_info.get("pveNode") or _resolve_local_pve_node(),
                    local_vms=pve_info.get("_allLocalVms") or pve_info.get("pveVms") or [],
                    pve_storages=pve_info.get("pveStorages") or [],
                    force_refresh=True,
                    target_vmid=ct_id,
                )
            send_heartbeat(host_name, secret, cfg, action_text="LXC {0} Update-Datei {1}".format(ct_id, "repariert" if ok_r else "nicht repariert"), do_apt_update=False)
        except Exception as hb_ex:
            log_msg("Heartbeat nach Reparatur wird beim naechsten Zyklus nachgeholt: {0}".format(hb_ex))
        return

    m_ct_app = re.match(r"^docker_ct_(\d{1,9})_appupdate$", pkg_lower)
    if m_ct_app:
        if action != "upgrade":
            report_job_complete(host_name, secret, job, False, "Sicherheitsabbruch: LXC-App-Updates erfordern zwingend action=upgrade.")
            return
        if not vinfo.get("isPve"):
            report_job_complete(host_name, secret, job, False, "Dieser Host ist kein Proxmox VE Hypervisor.")
            return
        ct_id = int(m_ct_app.group(1))
        req_storage = str(job.get("version") or "").strip()
        mark_job_in_flight(j_id, pkg_lower, action, version=req_storage)
        ok_a, outcome_a, log_a = execute_ct_community_appupdate(
            ct_id,
            requested_storage=req_storage,
            job_id=j_id,
        )
        if outcome_a == "skipped":
            act_a = "LXC {0} Community-App-Update uebersprungen".format(ct_id)
        elif ok_a:
            act_a = "LXC {0} Community-App-Update erfolgreich abgeschlossen".format(ct_id)
        else:
            act_a = "LXC {0} Community-App-Update fehlgeschlagen".format(ct_id)

        # WICHTIG: Ergebnis ZUERST in 0600-Outbox persistieren & zustellen (ueberlebt NPMplus-/Authelia-Neustart!)
        report_job_complete(host_name, secret, job, ok_a, log_a)
        try:
            if ok_a and outcome_a == "ok":
                pve_info = collect_pve_cockpit_data(include_all_internal=True)
                discover_pve_lxc_containers_phase2(
                    local_node=pve_info.get("pveNode") or _resolve_local_pve_node(),
                    local_vms=pve_info.get("_allLocalVms") or pve_info.get("pveVms") or [],
                    pve_storages=pve_info.get("pveStorages") or [],
                    force_refresh=True,
                    target_vmid=ct_id,
                )
            send_heartbeat(host_name, secret, cfg, action_text=act_a, do_apt_update=False)
        except Exception as hb_ex:
            log_msg("Heartbeat nach LXC-App-Update wird beim naechsten Zyklus nachgeholt: {0}".format(hb_ex))
        return

    m_ct_stk = re.match(r"^docker_ct_(\d{1,9})_update_([0-9a-f]{16})$", pkg_lower)
    if m_ct_stk:
        if action != "upgrade":
            report_job_complete(host_name, secret, job, False, "Sicherheitsabbruch: LXC-Docker-Stack-Updates erfordern zwingend action=upgrade.")
            return
        if not vinfo.get("isPve"):
            report_job_complete(host_name, secret, job, False, "Dieser Host ist kein Proxmox VE Hypervisor.")
            return
        ct_id = int(m_ct_stk.group(1))
        stack_id = m_ct_stk.group(2)
        mark_job_in_flight(j_id, pkg_lower, action)
        ok_cs, log_cs = execute_ct_docker_stack_update(ct_id, stack_id, job_id=j_id)
        act_cs = "LXC {0} Docker-Stack ({1}) {2}".format(
            ct_id, stack_id[:8], "erfolgreich aktualisiert" if ok_cs else "Update fehlgeschlagen"
        )
        # WICHTIG: Ergebnis ZUERST in 0600-Outbox persistieren & zustellen!
        report_job_complete(host_name, secret, job, ok_cs, log_cs)
        try:
            if ok_cs:
                pve_info = collect_pve_cockpit_data(include_all_internal=True)
                discover_pve_lxc_containers_phase2(
                    local_node=pve_info.get("pveNode") or _resolve_local_pve_node(),
                    local_vms=pve_info.get("_allLocalVms") or pve_info.get("pveVms") or [],
                    pve_storages=pve_info.get("pveStorages") or [],
                    force_refresh=True,
                    target_vmid=ct_id,
                )
            send_heartbeat(host_name, secret, cfg, action_text=act_cs, do_apt_update=False)
        except Exception as hb_ex:
            log_msg("Heartbeat nach LXC-Stack-Update wird beim naechsten Zyklus nachgeholt: {0}".format(hb_ex))
        return

    m_vm_ref = re.match(r"^docker_vm_(\d{1,9})_refresh$", pkg_lower)
    if m_vm_ref:
        if not vinfo.get("isPve"):
            report_job_complete(host_name, secret, job, False, "Dieser Host ist kein Proxmox VE Hypervisor.")
            return
        vm_id = int(m_vm_ref.group(1))
        pve_info = collect_pve_cockpit_data(include_all_internal=True)
        all_vms = pve_info.get("_allLocalVms") or pve_info.get("pveVms") or []
        vm_apps, _ = discover_pve_linux_vms_qga(
            local_node=pve_info.get("pveNode") or _resolve_local_pve_node(),
            local_vms=all_vms,
            pve_storages=pve_info.get("pveStorages") or [],
            force_refresh=True,
            target_vmid=vm_id,
        )
        found_vm = next((x for x in vm_apps if int(x.get("vmid") or 0) == vm_id), None)
        msg_vref = (
            "Linux-VM {0} ({1}) via QGA geprueft: Docker-Stacks={2}, offene APT-Pakete={3}.".format(
                vm_id,
                found_vm.get("name"),
                len(found_vm.get("dockerStacks") or []),
                int(found_vm.get("aptPendingCount") or 0),
            )
            if found_vm else "VM {0} geprueft (kein aktiver QEMU-Guest-Agent oder Verwaltung ueber eigenen RMM-Agent).".format(vm_id)
        )
        report_job_complete(host_name, secret, job, True, msg_vref)
        try:
            send_heartbeat(host_name, secret, cfg, action_text="Proxmox VM {0} Update-Pruefung abgeschlossen".format(vm_id), do_apt_update=False)
        except Exception as hb_ex:
            log_msg("Heartbeat nach docker_vm_refresh wird beim naechsten Zyklus nachgeholt: {0}".format(hb_ex))
        return

    m_vm_apt = re.match(r"^docker_vm_(\d{1,9})_aptupdate$", pkg_lower)
    if m_vm_apt:
        if action != "upgrade":
            report_job_complete(host_name, secret, job, False, "Sicherheitsabbruch: VM-APT-Updates erfordern zwingend action=upgrade.")
            return
        if not vinfo.get("isPve"):
            report_job_complete(host_name, secret, job, False, "Dieser Host ist kein Proxmox VE Hypervisor.")
            return
        vm_id = int(m_vm_apt.group(1))
        req_storage = str(job.get("version") or "").strip()
        mark_job_in_flight(j_id, pkg_lower, action, version=req_storage)
        ok_va, log_va = execute_vm_qga_apt_update(vm_id, requested_storage=req_storage, job_id=j_id)
        act_va = "Proxmox VM {0} APT-Systemupdate {1}".format(vm_id, "erfolgreich abgeschlossen" if ok_va else "fehlgeschlagen")
        report_job_complete(host_name, secret, job, ok_va, log_va)
        try:
            if ok_va:
                pve_info = collect_pve_cockpit_data(include_all_internal=True)
                discover_pve_linux_vms_qga(
                    local_node=pve_info.get("pveNode") or _resolve_local_pve_node(),
                    local_vms=pve_info.get("_allLocalVms") or pve_info.get("pveVms") or [],
                    pve_storages=pve_info.get("pveStorages") or [],
                    force_refresh=True,
                    target_vmid=vm_id,
                )
            send_heartbeat(host_name, secret, cfg, action_text=act_va, do_apt_update=False)
        except Exception as hb_ex:
            log_msg("Heartbeat nach VM-APT-Update wird beim naechsten Zyklus nachgeholt: {0}".format(hb_ex))
        return

    m_vm_stk = re.match(r"^docker_vm_(\d{1,9})_update_([0-9a-f]{16})$", pkg_lower)
    if m_vm_stk:
        if action != "upgrade":
            report_job_complete(host_name, secret, job, False, "Sicherheitsabbruch: VM-Docker-Stack-Updates erfordern zwingend action=upgrade.")
            return
        if not vinfo.get("isPve"):
            report_job_complete(host_name, secret, job, False, "Dieser Host ist kein Proxmox VE Hypervisor.")
            return
        vm_id = int(m_vm_stk.group(1))
        stack_id = m_vm_stk.group(2)
        mark_job_in_flight(j_id, pkg_lower, action)
        ok_vs, log_vs = execute_vm_qga_docker_stack_update(vm_id, stack_id, job_id=j_id)
        act_vs = "Proxmox VM {0} Docker-Stack ({1}) {2}".format(
            vm_id, stack_id[:8], "erfolgreich aktualisiert" if ok_vs else "Update fehlgeschlagen"
        )
        report_job_complete(host_name, secret, job, ok_vs, log_vs)
        try:
            if ok_vs:
                pve_info = collect_pve_cockpit_data(include_all_internal=True)
                discover_pve_linux_vms_qga(
                    local_node=pve_info.get("pveNode") or _resolve_local_pve_node(),
                    local_vms=pve_info.get("_allLocalVms") or pve_info.get("pveVms") or [],
                    pve_storages=pve_info.get("pveStorages") or [],
                    force_refresh=True,
                    target_vmid=vm_id,
                )
            send_heartbeat(host_name, secret, cfg, action_text=act_vs, do_apt_update=False)
        except Exception as hb_ex:
            log_msg("Heartbeat nach VM-Stack-Update wird beim naechsten Zyklus nachgeholt: {0}".format(hb_ex))
        return

    report_job_complete(host_name, secret, job, False, "Abgelehnter oder unbekannter Docker-Job-Parameter: {0}".format(redact_docker_log(pkg_lower, 80)))


def execute_job(host_name, secret, cfg, job):
    j_id = str(job.get("id") or "").strip()
    pkg_id = str(job.get("packageId") or "").strip()
    pkg_lower = pkg_id.lower()
    action = str(job.get("action") or "install").strip().lower()

    log_msg("Starte Job #{0}: action={1} packageId={2}".format(j_id, action, pkg_id))

    prev_state, prev_meta = check_job_already_queued_or_interrupted(j_id)
    if prev_state == "outbox":
        log_msg("Job #{0} liegt bereits fertig in der Outbox -> stelle Ergebnis erneut zu.".format(j_id))
        flush_job_outbox(host_name, secret, max_attempts_per_item=2)
        return
    if prev_state == "interrupted":
        warn_intr = (
            "Sicherheits-Stopp: Job #{0} ({1}) wurde durch einen Agent-Neustart oder System-Absturz unterbrochen "
            "und zur Vermeidung inkonsistenter Zustände nicht blind wiederholt. Bitte aktuellen Stack-/Host-Zustand prüfen."
        ).format(j_id, prev_meta.get("packageId") or pkg_id)
        log_msg(warn_intr)
        report_job_complete(host_name, secret, job, False, warn_intr)
        return

    if pkg_lower.startswith("docker_"):
        execute_docker_job(host_name, secret, cfg, job, pkg_lower, action)
        return

    if pkg_lower.startswith("pve_"):
        execute_pve_job(host_name, secret, cfg, job, pkg_lower)
        return

    if action == "cvescan" or pkg_lower == "cve_scan":
        ok_cve, msg_cve = perform_cve_scan(host_name, secret)
        report_job_complete(host_name, secret, job, ok_cve, msg_cve)
        return

    apt_env = {
        "DEBIAN_FRONTEND": "noninteractive",
        "NEEDRESTART_MODE": "a",
        "APT_LISTCHANGES_FRONTEND": "none",
    }

    # 1. Self-Update (Kiosk / Agent aktualisieren)
    if pkg_lower in ("crmm-agent", SERVICE_NAME):
        ok, msg, should_restart_svc = perform_self_update(host_name, secret, job)
        report_job_complete(host_name, secret, job, ok, msg)
        try:
            send_heartbeat(host_name, secret, cfg, action_text=("Paket crmm-agent aktualisiert erfolgreich" if ok else "Paket crmm-agent aktualisiert fehlgeschlagen"))
        except Exception:
            pass
        if should_restart_svc:
            log_msg("Starte Agent-Dienst nach Self-Update neu...")
            subprocess.Popen(
                ["/bin/sh", "-c", "sleep 2 && systemctl restart {0}".format(SERVICE_NAME)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True
            )
        return

    # 2. RustDesk Linux Provisioning / Reparatur / Deinstallation (inkl. RustDesk-Server & Public Key)
    if pkg_lower in ("rustdesk", "rustdesk-managed", "rustdesk-linux"):
        if action == "uninstall":
            if shutil.which("systemctl"):
                run_cmd(["systemctl", "stop", "rustdesk"], timeout=20)
                run_cmd(["systemctl", "disable", "rustdesk"], timeout=20)
            rc_rm, out_rm = run_cmd(["apt-get", "remove", "-y", "-o", "DPkg::Lock::Timeout=120", "rustdesk"], timeout=300, extra_env=apt_env)
            ok_rm = (rc_rm == 0)
            _, _, pend_rm = send_heartbeat(host_name, secret, cfg, action_text=("Paket {0} deinstalliert {1}".format(pkg_id, "erfolgreich" if ok_rm else "fehlgeschlagen")), do_apt_update=False)
            report_job_complete(host_name, secret, job, ok_rm, out_rm, reboot_req_str=pend_rm.get("rebootRequired"))
            return
        else:
            ok_rd, out_rd = install_or_repair_rustdesk_linux()
            _, _, pend_rd = send_heartbeat(host_name, secret, cfg, action_text=("Paket {0} installiert {1}".format(pkg_id, "erfolgreich" if ok_rd else "fehlgeschlagen")), do_apt_update=False)
            report_job_complete(host_name, secret, job, ok_rd, out_rd, reboot_req_str=pend_rd.get("rebootRequired"))
            return

    # 3. Windows-spezifisches Hilfspaket freundlich quittieren
    if pkg_lower in ("pswindowsupdate", "winupdate_install_module"):
        report_job_complete(host_name, secret, job, True, "Linux-System nutzt APT nativ (kein PSWindowsUpdate erforderlich).")
        return

    # 4. System-Neustart
    if pkg_lower == "winupdate_reboot" or action == "reboot":
        report_job_complete(host_name, secret, job, True, "System-Neustart via systemctl reboot eingeleitet.")
        try:
            send_heartbeat(host_name, secret, cfg, action_text="Paket winupdate_reboot installiert erfolgreich")
        except Exception:
            pass
        try:
            os.sync()
        except Exception:
            pass
        subprocess.Popen(
            ["/bin/sh", "-c", "sleep 3 && systemctl reboot"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True
        )
        return

    # 5. APT Update-Suche (winupdate_search)
    if pkg_lower == "winupdate_search":
        rc, out = run_cmd(
            ["apt-get", "update", "-o", "DPkg::Lock::Timeout=120"],
            timeout=300,
            extra_env=apt_env
        )
        ok = (rc == 0)
        _, _, pend_obj = send_heartbeat(
            host_name,
            secret,
            cfg,
            action_text=("Paket winupdate_search installiert erfolgreich" if ok else "Paket winupdate_search installiert fehlgeschlagen"),
            do_apt_update=False
        )
        cnt = len(pend_obj.get("pendingUpdates") or [])
        sec_cnt = pend_obj.get("securityCount", 0)
        summary = "APT-Paketlisten aktualisiert: {0} ausstehende Updates ({1} Security).\n{2}".format(cnt, sec_cnt, out)
        report_job_complete(host_name, secret, job, ok, summary, reboot_req_str=pend_obj.get("rebootRequired"))
        return

    # 6. APT Voll-Patch / Dist-Upgrade (winupdate_install ODER upgrade all)
    if pkg_lower == "winupdate_install" or (action == "upgrade" and pkg_lower == "all"):
        rc_u, out_u = run_cmd(
            ["apt-get", "update", "-q", "-o", "DPkg::Lock::Timeout=120"],
            timeout=300,
            extra_env=apt_env
        )
        rc_d, out_d = run_cmd(
            [
                "apt-get", "dist-upgrade", "-y",
                "-o", "DPkg::Lock::Timeout=180",
                "-o", "Dpkg::Options::=--force-confdef",
                "-o", "Dpkg::Options::=--force-confold",
            ],
            timeout=2400,
            extra_env=apt_env
        )
        rc_a, out_a = run_cmd(
            ["apt-get", "autoremove", "-y", "-o", "DPkg::Lock::Timeout=60"],
            timeout=300,
            extra_env=apt_env
        )
        ok = (rc_u == 0 and rc_d == 0)
        full_log = "[apt-get update]\n{0}\n\n[apt-get dist-upgrade]\n{1}\n\n[apt-get autoremove]\n{2}".format(out_u, out_d, out_a)

        if pkg_lower == "winupdate_install":
            hist_msg = "Paket winupdate_install installiert erfolgreich" if ok else "Paket winupdate_install installiert fehlgeschlagen"
        else:
            hist_msg = "Paket all aktualisiert erfolgreich" if ok else "Paket all aktualisiert fehlgeschlagen"

        _, _, pend_after = send_heartbeat(host_name, secret, cfg, action_text=hist_msg, do_apt_update=False)
        report_job_complete(host_name, secret, job, ok, full_log, reboot_req_str=pend_after.get("rebootRequired"))
        return

    # 7. Einzelne APT-Pakete installieren / aktualisieren / entfernen
    tokens = [t.strip().lower() for t in pkg_id.split() if t.strip()]
    if not tokens or any(not re.match(r"^[a-z0-9][a-z0-9.+_-]{0,99}$", t) for t in tokens):
        report_job_complete(host_name, secret, job, False, "Ungueltiger APT-Paketname: {0}".format(pkg_id))
        return

    # 7a. Vorgaenger-OS-Altlasten entfernen (aus dem CVE-Popup)
    if tokens[0] == "apt_obsolete_purge":
        run_apt_obsolete_purge_job(host_name, secret, cfg, job, action, tokens[1:], apt_env)
        return

    if action == "uninstall":
        cmd = ["apt-get", "remove", "-y", "-o", "DPkg::Lock::Timeout=120"] + tokens
        verb = "deinstalliert"
    elif action == "upgrade":
        run_cmd(["apt-get", "update", "-q", "-o", "DPkg::Lock::Timeout=120"], timeout=240, extra_env=apt_env)
        cmd = [
            "apt-get", "install", "--only-upgrade", "-y",
            "-o", "DPkg::Lock::Timeout=180",
            "-o", "Dpkg::Options::=--force-confdef",
            "-o", "Dpkg::Options::=--force-confold",
        ] + tokens
        verb = "aktualisiert"
    else:
        run_cmd(["apt-get", "update", "-q", "-o", "DPkg::Lock::Timeout=120"], timeout=240, extra_env=apt_env)
        cmd = [
            "apt-get", "install", "-y",
            "-o", "DPkg::Lock::Timeout=180",
            "-o", "Dpkg::Options::=--force-confdef",
            "-o", "Dpkg::Options::=--force-confold",
        ] + tokens
        verb = "installiert"

    rc_p, out_p = run_cmd(cmd, timeout=1200, extra_env=apt_env)
    ok_p = (rc_p == 0)
    hist_line = "Paket {0} {1} {2}".format(pkg_id, verb, "erfolgreich" if ok_p else "fehlgeschlagen")
    _, _, pend_p = send_heartbeat(host_name, secret, cfg, action_text=hist_line, do_apt_update=False)
    report_job_complete(host_name, secret, job, ok_p, out_p, reboot_req_str=pend_p.get("rebootRequired"))


def _poll_terminal_only_loop(host_name, secret, stop_evt):
    """Haelt waehrend langlaufender Jobs (Backups, Migrationen, APT-Upgrades) den Host-Online-Status & Live-Root-Terminals aktiv."""
    while not stop_evt.wait(POLL_INTERVAL_SEC):
        try:
            q = "/jobs.aspx?host=" + urllib.parse.quote(host_name) + "&term_only=1"
            code, raw, _ = http_request(q, method="GET", secret=secret, timeout=15)
            if code == 200 and raw:
                resp = json.loads(raw)
                if isinstance(resp, dict) and resp.get("terminal"):
                    start_console_worker_if_needed(host_name, secret, resp.get("terminal"))
        except Exception:
            pass


def run_once_mode():
    cfg = load_config()
    secret = get_or_create_secret()
    host_name = get_clean_hostname(cfg)
    try:
        recover_interrupted_in_flight_jobs_on_startup(host_name)
        flush_job_outbox(host_name, secret, max_attempts_per_item=1)
    except Exception:
        pass
    ha_note = restore_pve_ha_after_maintenance(wait_for_pmxcfs_sec=15)
    init_act = "Linux RMM-Agent v{0} verbunden".format(AGENT_VERSION)
    if ha_note:
        init_act += " • " + ha_note
    try:
        code, raw, pend = send_heartbeat(host_name, secret, cfg, action_text=init_act, do_apt_update=True)
        eff_host = get_clean_hostname(load_config())
        log_msg("Initialer Heartbeat fuer {0} gesendet (HTTP {1}, {2} Updates offen): {3}".format(
            eff_host, code, len(pend.get("pendingUpdates") or []), raw[:200]
        ))
    except Exception as ex:
        log_msg("[FEHLER] Initialer Heartbeat fuer {0} fehlgeschlagen: {1}".format(host_name, ex))
        sys.exit(1)


def main_loop():
    cfg = load_config()
    secret = get_or_create_secret()
    host_name = get_clean_hostname(cfg)
    log_msg("{0} Linux RMM-Agent v{1} gestartet fuer Host '{2}' -> {3}".format(TENANT_NAME, AGENT_VERSION, host_name, SERVER_BASE_URL))

    try:
        recover_interrupted_in_flight_jobs_on_startup(host_name)
        flush_job_outbox(host_name, secret, max_attempts_per_item=2)
    except Exception:
        pass

    boot_ha_note = restore_pve_ha_after_maintenance(wait_for_pmxcfs_sec=45)

    last_heartbeat = 0.0
    last_apt_refresh = 0.0
    first_boot = True

    while True:
        now = time.time()
        cfg = load_config()
        host_name = get_clean_hostname(cfg)

        try:
            flushed_cnt = flush_job_outbox(host_name, secret, max_attempts_per_item=1)
            if flushed_cnt > 0:
                last_heartbeat = 0.0
        except Exception:
            pass

        if first_boot or (now - last_heartbeat) >= HEARTBEAT_INTERVAL_SEC:
            do_apt = first_boot or ((now - last_apt_refresh) >= APT_REFRESH_INTERVAL_SEC)
            if first_boot:
                act_txt = "Linux RMM-Agent v{0} aktiv".format(AGENT_VERSION)
                if boot_ha_note:
                    act_txt += " • " + boot_ha_note
            else:
                act_txt = "Quellverwaltung aktiv / Heartbeat"
            try:
                send_heartbeat(host_name, secret, cfg, action_text=act_txt, do_apt_update=do_apt)
                cfg = load_config()
                host_name = get_clean_hostname(cfg)
                last_heartbeat = time.time()
                if do_apt:
                    last_apt_refresh = last_heartbeat
                first_boot = False
                boot_ha_note = ""
            except urllib.error.HTTPError as hex_err:
                log_msg("Heartbeat HTTP-Fehler {0}: {1}".format(hex_err.code, hex_err.reason))
            except Exception as ex:
                log_msg("Heartbeat Verbindungsfehler: {0}".format(ex))

        for _ in range(5):
            try:
                q = "/jobs.aspx?host=" + urllib.parse.quote(host_name)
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
                keep_stop = threading.Event()
                keep_thr = threading.Thread(
                    target=_poll_terminal_only_loop,
                    args=(host_name, secret, keep_stop),
                    daemon=True
                )
                keep_thr.start()
                try:
                    execute_job(host_name, secret, cfg, job)
                finally:
                    keep_stop.set()
                last_heartbeat = time.time()
            except Exception as ex:
                log_msg("Job-Poll Hinweis: {0}".format(ex))
                break

        time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    if "--print-host" in sys.argv:
        sys.stdout.write(get_clean_hostname(load_config()) + "\n")
        sys.exit(0)
    if "--detect-gui" in sys.argv:
        g = detect_gui_environment()
        sys.stdout.write("1\n" if g.get("hasGui") else "0\n")
        sys.exit(0)
    if "--setup-rustdesk" in sys.argv:
        ok_s, msg_s = install_or_repair_rustdesk_linux()
        log_msg(msg_s)
        sys.exit(0 if ok_s else 1)
    if "--once" in sys.argv:
        run_once_mode()
    else:
        main_loop()
