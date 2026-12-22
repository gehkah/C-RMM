import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

logger = logging.getLogger("windowsstager.db")

SAFE_IFACE_RE = re.compile(r"^[A-Za-z0-9._-]{1,15}$")
SAFE_HOSTNAME_TPL_RE = re.compile(r"^[A-Za-z0-9\-{}]{1,30}$")
SAFE_REPO_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
SAFE_HOST_OR_IP_RE = re.compile(r"^[A-Za-z0-9.\-]{1,128}$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9._\-]{1,128}$")
SAFE_HTTP_URL_RE = re.compile(r"^https?://[^\s'\"<>\\]{1,200}$")
SAFE_SITEKEY_ITEM_RE = re.compile(r"^[A-Za-z0-9ÄÖÜäöüß ._()&/:\-\*\|]{1,140}$")

MAX_HOST_LOG_CHARS = 65536

DEFAULT_BASE_URL = os.environ.get("RMM_BASE_URL", "").strip().rstrip("/") or "https://rmm.example.com"


def now_str() -> str:
    return datetime.now().strftime("%d.%m.%Y %H:%M:%S")


def get_data_dir() -> Path:
    raw = os.environ.get("STAGER_DATA_DIR", "./data")
    p = Path(raw).resolve()
    p.mkdir(parents=True, exist_ok=True)
    return p


def get_db_path() -> Path:
    db_dir = get_data_dir() / "db"
    db_dir.mkdir(parents=True, exist_ok=True)
    return db_dir / "stager.db"


def get_runtime_http_port() -> str:
    raw = os.environ.get("STAGER_HTTP_PORT", "8080").strip()
    try:
        port = int(raw)
        if 1 <= port <= 65535:
            return str(port)
    except ValueError:
        pass
    return "8080"


def detect_primary_ip() -> str:
    env_ip = os.environ.get("STAGER_SERVER_IP", "").strip()
    if env_ip:
        try:
            return str(ipaddress.IPv4Address(env_ip))
        except ValueError:
            logger.warning("Ungueltige STAGER_SERVER_IP in Umgebungsvariable ignoriert: %r", env_ip)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127."):
                return ip
    except Exception:
        pass
    try:
        hostname_ips = socket.gethostbyname_ex(socket.gethostname())[2]
        for ip in hostname_ips:
            if not ip.startswith("127."):
                return ip
    except Exception:
        pass
    return "127.0.0.1"


def normalize_mac(mac: str) -> str:
    cleaned = re.sub(r"[^0-9A-Fa-f]", "", mac or "").upper()
    if len(cleaned) != 12:
        raise ValueError(f"Ungueltige MAC-Adresse: '{mac}' (erwartet: 12 Hex-Zeichen)")
    return ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))


def slugify_rmm(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", (name or "").strip().lower()).strip("-")
    return slug[:40] or "rmm"


def extract_site_key_value(raw: str) -> str:
    s = (raw or "").strip()
    if "|" in s:
        _, key = s.split("|", 1)
        return key.strip()
    return s


def clean_site_keys_list(items: Any) -> List[str]:
    if isinstance(items, str):
        raw_list = [x.strip() for x in re.split(r"[\r\n,]+", items) if x.strip()]
    elif isinstance(items, list):
        raw_list = [str(x).strip() for x in items if str(x).strip()]
    else:
        raw_list = []

    seen = set()
    cleaned: List[str] = []
    for entry in raw_list:
        entry_clean = re.sub(r"\s+", " ", entry).strip()
        if not entry_clean or not SAFE_SITEKEY_ITEM_RE.match(entry_clean):
            continue
        low = entry_clean.lower()
        if low not in seen:
            seen.add(low)
            cleaned.append(entry_clean)
    return cleaned


def append_host_log_text(existing: str, addition: str, max_chars: int = MAX_HOST_LOG_CHARS) -> str:
    combined = (existing or "") + (addition or "")
    if len(combined) <= max_chars:
        return combined
    prefix = "[... aeltere Eintraege gekuerzt ...]\n"
    keep_len = max(256, max_chars - len(prefix))
    tail = combined[-keep_len:]
    nl_pos = tail.find("\n")
    if 0 <= nl_pos < len(tail) - 1:
        tail = tail[nl_pos + 1 :]
    return prefix + tail


def validate_setting_value(key: str, raw_val: Any) -> str:
    if isinstance(raw_val, (list, dict)):
        val = json.dumps(raw_val, ensure_ascii=False)
    else:
        val = str(raw_val if raw_val is not None else "").strip()

    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise ValueError(f"Einstellung '{key}' enthaelt unzulaessige Steuerzeichen oder Zeilenumbrueche.")

    if key == "server_ip":
        try:
            return str(ipaddress.IPv4Address(val))
        except ValueError:
            raise ValueError(f"Ungueltige IPv4-Adresse fuer server_ip: '{val}'")

    if key == "http_port":
        try:
            port = int(val)
        except ValueError:
            raise ValueError(f"Ungueltiger Port fuer http_port: '{val}'")
        if not (1 <= port <= 65535):
            raise ValueError("http_port muss zwischen 1 und 65535 liegen.")
        return str(port)

    if key == "network_interface":
        if val and not SAFE_IFACE_RE.match(val):
            raise ValueError(
                "Ungueltiger Interface-Name (erlaubt: 1-15 Zeichen [A-Za-z0-9._-], z.B. eth0 oder ens18)."
            )
        return val

    if key == "proxydhcp_enabled":
        low = val.lower()
        if low not in {"true", "false"}:
            raise ValueError("proxydhcp_enabled muss 'true' oder 'false' sein.")
        return low

    if key == "unknown_mac_mode":
        if val not in {"quarantine", "default_profile"}:
            raise ValueError("unknown_mac_mode muss 'quarantine' oder 'default_profile' sein.")
        return val

    if key == "default_profile_id":
        try:
            pid = int(val)
        except ValueError:
            raise ValueError("default_profile_id muss eine positive Ganzzahl sein.")
        if pid < 1:
            raise ValueError("default_profile_id muss >= 1 sein.")
        return str(pid)

    if key == "hostname_template":
        if not SAFE_HOSTNAME_TPL_RE.match(val):
            raise ValueError("Ungueltiges Hostname-Muster (erlaubt: Buchstaben, Ziffern, '-', '{MAC4}').")
        return val

    if key == "choco_base_url":
        cleaned = val.rstrip("/")
        if not SAFE_HTTP_URL_RE.match(cleaned):
            raise ValueError("Ungueltige choco_base_url (erwartet https://... oder http://... ohne Leerzeichen).")
        return cleaned

    if key == "choco_repo_id":
        if not SAFE_REPO_ID_RE.match(val):
            raise ValueError("Ungueltige choco_repo_id (erlaubt: [A-Za-z0-9._-], max. 64 Zeichen).")
        return val

    if key == "rmm_bootstrap_token":
        if val and not SAFE_TOKEN_RE.match(val):
            raise ValueError("Ungueltiger rmm_bootstrap_token (erlaubt: [A-Za-z0-9._-], max. 128 Zeichen).")
        return val

    if key == "ntp_server":
        if not SAFE_HOST_OR_IP_RE.match(val):
            raise ValueError("Ungueltiger ntp_server (erwartet Hostname oder IP).")
        return val

    if key == "known_site_keys":
        try:
            parsed = json.loads(val) if isinstance(val, str) else raw_val
            if not isinstance(parsed, list):
                raise ValueError("known_site_keys muss eine JSON-Liste sein.")
            return json.dumps(clean_site_keys_list(parsed), ensure_ascii=False)
        except Exception as exc:
            raise ValueError(f"Ungueltige known_site_keys: {exc}")

    if key == "active_winpe_iso_id":
        if val and not val.isdigit():
            raise ValueError("active_winpe_iso_id muss leer oder eine Ganzzahl sein.")
        return val

    return val


@contextmanager
def get_conn():
    conn = sqlite3.connect(str(get_db_path()), timeout=20.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


DEFAULT_SETTINGS: Dict[str, str] = {
    "server_ip": "",
    "http_port": os.environ.get("STAGER_HTTP_PORT", "8080"),
    "network_interface": os.environ.get("STAGER_INTERFACE", ""),
    "proxydhcp_enabled": "true",
    "unknown_mac_mode": "quarantine",
    "default_profile_id": "1",
    "hostname_template": "STAGE-{MAC4}",
    "choco_base_url": DEFAULT_BASE_URL,
    "choco_repo_id": "crmm",
    "rmm_bootstrap_token": "",
    "known_site_keys": "[]",
    "ntp_server": "pool.ntp.org",
    "active_winpe_iso_id": "",
}


def _ensure_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    existing = {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in existing:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _generate_strong_password() -> str:
    return secrets.token_urlsafe(12).replace("-", "A").replace("_", "9") + "!"


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS rmm_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                slug TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL UNIQUE,
                choco_base_url TEXT NOT NULL,
                choco_repo_id TEXT NOT NULL DEFAULT 'crmm',
                rmm_bootstrap_token TEXT NOT NULL DEFAULT '',
                known_site_keys_json TEXT NOT NULL DEFAULT '[]',
                is_default INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS isos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                filename TEXT NOT NULL UNIQUE,
                slug TEXT NOT NULL UNIQUE,
                os_family TEXT NOT NULL DEFAULT 'win11',
                size_mb REAL NOT NULL DEFAULT 0,
                extracted INTEGER NOT NULL DEFAULT 0,
                has_boot_wim INTEGER NOT NULL DEFAULT 0,
                editions_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS profiles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                os_family TEXT NOT NULL DEFAULT 'win11',
                rmm_target_id INTEGER,
                iso_id INTEGER,
                wim_index INTEGER NOT NULL DEFAULT 6,
                edition_name TEXT NOT NULL DEFAULT 'Windows 11 Pro',
                locale TEXT NOT NULL DEFAULT 'de-CH',
                ui_language TEXT NOT NULL DEFAULT '',
                keyboard TEXT NOT NULL DEFAULT '0807:00000807',
                timezone TEXT NOT NULL DEFAULT 'W. Europe Standard Time',
                disk_mode TEXT NOT NULL DEFAULT 'uefi_gpt_auto',
                target_disk_id INTEGER NOT NULL DEFAULT 0,
                bypass_win11_hw_checks INTEGER NOT NULL DEFAULT 0,
                driver_folder TEXT NOT NULL DEFAULT 'win11',
                local_admin_user TEXT NOT NULL DEFAULT 'localadmin',
                local_admin_password TEXT NOT NULL DEFAULT '',
                enable_rdp INTEGER NOT NULL DEFAULT 1,
                enable_icmp_ping INTEGER NOT NULL DEFAULT 1,
                join_mode TEXT NOT NULL DEFAULT 'workgroup',
                workgroup_name TEXT NOT NULL DEFAULT 'WORKGROUP',
                domain_name TEXT NOT NULL DEFAULT '',
                domain_ou TEXT NOT NULL DEFAULT '',
                domain_user TEXT NOT NULL DEFAULT '',
                domain_password TEXT NOT NULL DEFAULT '',
                site_key TEXT NOT NULL DEFAULT '',
                packages_json TEXT NOT NULL DEFAULT '["crmm-agent","rustdesk-managed"]',
                install_windows_updates INTEGER NOT NULL DEFAULT 0,
                debloat_win11 INTEGER NOT NULL DEFAULT 1,
                classic_context_menu INTEGER NOT NULL DEFAULT 1,
                taskbar_align_left INTEGER NOT NULL DEFAULT 1,
                taskbar_minimal_pins INTEGER NOT NULL DEFAULT 1,
                always_on INTEGER NOT NULL DEFAULT 0,
                enforce_settings INTEGER NOT NULL DEFAULT 0,
                autologon_enabled INTEGER NOT NULL DEFAULT 0,
                autologon_user TEXT NOT NULL DEFAULT '',
                autologon_domain TEXT NOT NULL DEFAULT '',
                autologon_password TEXT NOT NULL DEFAULT '',
                custom_post_ps1 TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS bundles (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                description TEXT NOT NULL DEFAULT '',
                packages_json TEXT NOT NULL DEFAULT '[]',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT NOT NULL UNIQUE,
                hostname TEXT NOT NULL DEFAULT '',
                serial_or_uuid TEXT NOT NULL DEFAULT '',
                ip_address TEXT NOT NULL DEFAULT '',
                profile_id INTEGER,
                site_key_override TEXT NOT NULL DEFAULT '',
                extra_packages_json TEXT NOT NULL DEFAULT '[]',
                preserved_host_secret TEXT NOT NULL DEFAULT '',
                armed INTEGER NOT NULL DEFAULT 0,
                stage_token TEXT NOT NULL DEFAULT '',
                stage_token_expires_at REAL NOT NULL DEFAULT 0,
                progress_token TEXT NOT NULL DEFAULT '',
                progress_token_expires_at REAL NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'discovered',
                progress_pct INTEGER NOT NULL DEFAULT 0,
                status_message TEXT NOT NULL DEFAULT '',
                logs_text TEXT NOT NULL DEFAULT '',
                last_seen_at TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            """
        )

        # Sichere Migration bestehender SQLite-Datenbanken
        _ensure_column(conn, "profiles", "ui_language", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "profiles", "rmm_target_id", "INTEGER")
        prof_cols_before = {row["name"] for row in conn.execute("PRAGMA table_info(profiles)").fetchall()}
        _ensure_column(conn, "profiles", "debloat_win11", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "profiles", "classic_context_menu", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "profiles", "taskbar_align_left", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "profiles", "taskbar_minimal_pins", "INTEGER NOT NULL DEFAULT 1")
        _ensure_column(conn, "profiles", "always_on", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "profiles", "enforce_settings", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "profiles", "autologon_enabled", "INTEGER NOT NULL DEFAULT 0")
        _ensure_column(conn, "profiles", "autologon_user", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "profiles", "autologon_domain", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "profiles", "autologon_password", "TEXT NOT NULL DEFAULT ''")
        if "debloat_win11" not in prof_cols_before:
            # Server-Profile standardmaessig ohne Win11-Desktop-Debloat/Taskbar-Tweaks vorbelegen
            conn.execute(
                """
                UPDATE profiles SET
                    debloat_win11 = 0, classic_context_menu = 0,
                    taskbar_align_left = 0, taskbar_minimal_pins = 0
                WHERE LOWER(os_family) = 'srv2022'
                """
            )
        _ensure_column(conn, "hosts", "stage_token_expires_at", "REAL NOT NULL DEFAULT 0")
        _ensure_column(conn, "hosts", "progress_token", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "hosts", "progress_token_expires_at", "REAL NOT NULL DEFAULT 0")

        # catalog_cache auf Composite PK (rmm_target_id, id) migrieren
        cc_cols = {row["name"] for row in conn.execute("PRAGMA table_info(catalog_cache)").fetchall()}
        if not cc_cols or "rmm_target_id" not in cc_cols:
            conn.execute("DROP TABLE IF EXISTS catalog_cache")
            conn.execute(
                """
                CREATE TABLE catalog_cache (
                    rmm_target_id INTEGER NOT NULL DEFAULT 1,
                    id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    version TEXT NOT NULL,
                    category TEXT NOT NULL,
                    description TEXT NOT NULL,
                    size_mb REAL NOT NULL DEFAULT 0,
                    synced_at TEXT NOT NULL,
                    PRIMARY KEY (rmm_target_id, id)
                )
                """
            )

        ts = now_str()
        runtime_port = get_runtime_http_port()
        defaults = dict(DEFAULT_SETTINGS)
        defaults["server_ip"] = detect_primary_ip()
        defaults["http_port"] = runtime_port

        raw_iface = os.environ.get("STAGER_INTERFACE", "").strip()
        if raw_iface and SAFE_IFACE_RE.match(raw_iface):
            defaults["network_interface"] = raw_iface
        else:
            defaults["network_interface"] = ""

        for k, v in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings (key, value, updated_at) VALUES (?, ?, ?)",
                (k, v, ts),
            )

        # http_port immer synchron mit dem tatsaechlichen uvicorn-Port (STAGER_HTTP_PORT) halten
        conn.execute(
            "UPDATE settings SET value = ?, updated_at = ? WHERE key = 'http_port'",
            (runtime_port, ts),
        )

        # Falls STAGER_SERVER_IP explizit via Env gesetzt wurde, validieren & aktualisieren:
        env_ip = os.environ.get("STAGER_SERVER_IP", "").strip()
        if env_ip:
            try:
                valid_ip = str(ipaddress.IPv4Address(env_ip))
                conn.execute(
                    "UPDATE settings SET value = ?, updated_at = ? WHERE key = 'server_ip'",
                    (valid_ip, ts),
                )
            except ValueError:
                logger.warning("STAGER_SERVER_IP='%s' ist keine gueltige IPv4-Adresse.", env_ip)

        # Falls RMM_BASE_URL / CHOCO_REPO_ID explizit via Env gesetzt wurden, immer synchronisieren:
        env_choco_url = os.environ.get("RMM_BASE_URL", "").strip()
        if env_choco_url:
            try:
                valid_url = validate_setting_value("choco_base_url", env_choco_url)
                conn.execute(
                    "UPDATE settings SET value = ?, updated_at = ? WHERE key = 'choco_base_url'",
                    (valid_url, ts),
                )
            except ValueError as exc:
                logger.warning("RMM_BASE_URL ungueltig: %s", exc)

        env_repo_id = os.environ.get("CHOCO_REPO_ID", "").strip()
        if env_repo_id:
            try:
                valid_repo = validate_setting_value("choco_repo_id", env_repo_id)
                conn.execute(
                    "UPDATE settings SET value = ?, updated_at = ? WHERE key = 'choco_repo_id'",
                    (valid_repo, ts),
                )
            except ValueError as exc:
                logger.warning("CHOCO_REPO_ID ungueltig: %s", exc)

        # RMM-Ziel aus RMM_BASE_URL anlegen
        rmm_count = conn.execute("SELECT COUNT(*) FROM rmm_targets").fetchone()[0]
        if rmm_count == 0:
            cur_settings = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM settings").fetchall()}
            cur_url = (cur_settings.get("choco_base_url") or DEFAULT_BASE_URL).strip().rstrip("/")
            cur_repo = (cur_settings.get("choco_repo_id") or "crmm").strip() or "crmm"
            cur_bt = (cur_settings.get("rmm_bootstrap_token") or "").strip()

            conn.execute(
                """
                INSERT INTO rmm_targets (
                    slug, name, choco_base_url, choco_repo_id, rmm_bootstrap_token,
                    known_site_keys_json, is_default, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "rmm",
                    DEFAULT_BASE_URL.split("://", 1)[-1],
                    cur_url or DEFAULT_BASE_URL,
                    cur_repo,
                    cur_bt,
                    "[]",
                    1,
                    ts,
                ),
            )

        default_rmm_row = conn.execute(
            "SELECT id FROM rmm_targets ORDER BY is_default DESC, id ASC LIMIT 1"
        ).fetchone()

        default_rmm_id = int(default_rmm_row["id"]) if default_rmm_row else 1

        # Bestehende Profile ohne rmm_target_id auf das Standard-RMM zuordnen
        conn.execute(
            "UPDATE profiles SET rmm_target_id = ? WHERE rmm_target_id IS NULL",
            (default_rmm_id,),
        )

        # Initiale Staging-Profile mit jeweils eigenem Zufallspasswort anlegen
        prof_count = conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
        if prof_count == 0:
            pwd_ws = _generate_strong_password()
            pwd_srv = _generate_strong_password()
            base_packages = json.dumps(["crmm-agent", "rustdesk-managed"])
            seed_profiles = [
                ("Windows 11 Pro - Arbeitsplatz", "RMM-Agent und Fernwartung, weitere Pakete nach Bedarf", "win11",
                 default_rmm_id, 5, "Windows 11 Pro", "win11", "localadmin", pwd_ws, "", base_packages),
                ("Windows Server 2022 Standard (Desktop Experience)", "Server mit RDP, Ping, RMM-Agent und Fernwartung", "srv2022",
                 default_rmm_id, 2, "Windows Server 2022 SERVERSTANDARD", "srv2022", "Administrator", pwd_srv, "", base_packages),
            ]
            for sp in seed_profiles:
                is_win11 = 1 if sp[2] != "srv2022" else 0
                conn.execute(
                    """
                    INSERT INTO profiles (
                        name, description, os_family, rmm_target_id, wim_index, edition_name,
                        driver_folder, local_admin_user, local_admin_password,
                        site_key, packages_json,
                        debloat_win11, classic_context_menu, taskbar_align_left, taskbar_minimal_pins,
                        updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (*sp, is_win11, is_win11, is_win11, is_win11, ts),
                )

            try:
                conf_dir = get_data_dir() / "config"
                conf_dir.mkdir(parents=True, exist_ok=True)
                pwd_note = conf_dir / "initial_profile_passwords.txt"
                lines = [
                    "# Initial generierte lokale Admin-Passwoerter der Standard-Profile.",
                    "# Bitte eigene Passwoerter im Web-UI setzen und diese Datei anschliessend loeschen!",
                    f"# Erstellt am: {ts}",
                    "",
                ]
                for sp in seed_profiles:
                    lines.append(f"{sp[0]} | Benutzer: {sp[7]} | Passwort: {sp[8]}")
                pwd_note.write_text("\n".join(lines) + "\n", encoding="utf-8")
                if os.name != "nt":
                    os.chmod(pwd_note, 0o600)
                logger.info(
                    "Initiale Profil-Passwoerter wurden in %s gespeichert (bitte im Web-UI aendern und Datei loeschen).",
                    pwd_note,
                )
            except Exception as exc:
                logger.warning("Konnte initial_profile_passwords.txt nicht schreiben: %s", exc)

        bundle_count = conn.execute("SELECT COUNT(*) FROM bundles").fetchone()[0]
        if bundle_count == 0:
            seed_bundles = [
                ("RMM Pflicht-Basis", "RMM-Agent und Fernwartung", json.dumps(["crmm-agent", "rustdesk-managed"])),
                ("Arbeitsplatz Standard-Software", "Browser, Archivierung, Editor und PDF",
                 json.dumps(["7zip", "firefox", "googlechrome", "notepadplusplus", "adobereader", "vlc", "vcredist140"])),
                ("Server-Werkzeuge", "Diagnose- und Verwaltungs-Werkzeuge",
                 json.dumps(["7zip", "notepadplusplus", "sysinternals", "putty", "winscp"])),
            ]
            for sb in seed_bundles:
                conn.execute(
                    "INSERT INTO bundles (name, description, packages_json, updated_at) VALUES (?, ?, ?, ?)",
                    (*sb, ts),
                )


def list_rmm_targets() -> List[Dict[str, Any]]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM rmm_targets ORDER BY is_default DESC, id ASC"
        ).fetchall()
    return [dict(r) for r in rows]


def get_rmm_target(target_id: Optional[int] = None) -> Dict[str, Any]:
    with get_conn() as conn:
        row = None
        if target_id:
            row = conn.execute("SELECT * FROM rmm_targets WHERE id = ?", (int(target_id),)).fetchone()
        if not row:
            row = conn.execute("SELECT * FROM rmm_targets ORDER BY is_default DESC, id ASC LIMIT 1").fetchone()
        if row:
            return dict(row)
    s = get_settings()
    return {
        "id": 1,
        "slug": "default",
        "name": "Standard RMM",
        "choco_base_url": s.get("choco_base_url", DEFAULT_BASE_URL),
        "choco_repo_id": s.get("choco_repo_id", "crmm"),
        "rmm_bootstrap_token": s.get("rmm_bootstrap_token", ""),
        "known_site_keys_json": s.get("known_site_keys", "[]"),
        "is_default": 1,
    }


def merge_settings_with_rmm_target(
    settings: Dict[str, str],
    rmm_target: Optional[Dict[str, Any]],
) -> Dict[str, str]:
    merged = dict(settings)
    if not rmm_target:
        return merged
    if rmm_target.get("choco_base_url"):
        merged["choco_base_url"] = str(rmm_target["choco_base_url"]).strip().rstrip("/")
    if rmm_target.get("choco_repo_id"):
        merged["choco_repo_id"] = str(rmm_target["choco_repo_id"]).strip()
    merged["rmm_bootstrap_token"] = str(rmm_target.get("rmm_bootstrap_token") or "").strip()
    if rmm_target.get("known_site_keys_json"):
        merged["known_site_keys"] = str(rmm_target["known_site_keys_json"])
    return merged


def get_settings() -> Dict[str, str]:
    with get_conn() as conn:
        rows = conn.execute("SELECT key, value FROM settings").fetchall()
        res = dict(DEFAULT_SETTINGS)
        for r in rows:
            res[r["key"]] = r["value"]
        if not res.get("server_ip"):
            res["server_ip"] = detect_primary_ip()
        # Laufender uvicorn-Port hat immer Vorrang (verhindert defekte PXE-URLs bei Port-Drift)
        res["http_port"] = get_runtime_http_port()
        return res


def update_settings(updates: Dict[str, Any]) -> Dict[str, str]:
    ts = now_str()
    validated: Dict[str, str] = {}
    clear_bootstrap = bool(updates.get("clear_rmm_bootstrap_token"))

    for k, v in updates.items():
        if k not in DEFAULT_SETTINGS:
            continue
        if k == "http_port":
            continue
        if k == "rmm_bootstrap_token":
            raw_tok = str(v if v is not None else "").strip()
            if clear_bootstrap:
                validated[k] = ""
                continue
            if raw_tok in ("", "__KEEP__"):
                continue
            validated[k] = validate_setting_value(k, raw_tok)
            continue
        validated[k] = validate_setting_value(k, v)

    if clear_bootstrap and "rmm_bootstrap_token" not in validated:
        validated["rmm_bootstrap_token"] = ""

    with get_conn() as conn:
        for k, val_str in validated.items():
            conn.execute(
                """
                INSERT INTO settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (k, val_str, ts),
            )
    return get_settings()


def row_to_dict(row: Optional[sqlite3.Row]) -> Optional[Dict[str, Any]]:
    if row is None:
        return None
    return dict(row)
