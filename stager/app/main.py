import asyncio
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import time
import zipfile
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from fastapi import Depends, FastAPI, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import RedirectResponse, FileResponse, PlainTextResponse, Response
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app.choco_sync import (
    ensure_seed_catalog,
    get_catalog_stats,
    search_catalog,
    sync_all_rmm_catalogs,
    sync_catalog_for_target,
    validate_package_ids,
)
from app.db import (
    append_host_log_text,
    clean_site_keys_list,
    get_conn,
    get_data_dir,
    get_rmm_target,
    get_settings,
    init_db,
    list_rmm_targets,
    normalize_mac,
    now_str,
    slugify_rmm,
    update_settings,
    validate_setting_value,
)
from app.i18n import LogLanguage, checkin, web_messages
from app.pxe_builder import (
    build_secureboot_pxe_from_iso,
    get_system_health,
    refresh_boot_wim_script,
    reload_dnsmasq_proxydhcp,
    scan_and_extract_isos,
    start_background_iso_scan,
)
from app.unattend import (
    build_autounattend_xml,
    build_poststage_ps1,
    resolve_autologon_profile_fields,
    sanitize_hostname,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
for _handler in logging.getLogger().handlers:
    _handler.addFilter(LogLanguage())
logger = logging.getLogger("windowsstager.main")

STAGE_TOKEN_TTL_SEC = 180          # 3 Min. fuer WinPE -> unattend.xml Abruf
COUNTDOWN_TOKEN_TTL_SEC = 90       # 90 Sek. fuer 15s Auto-Countdown + Abruf
PROGRESS_TOKEN_TTL_SEC = 6 * 3600  # 6 Std. fuer Windows Setup + Updates + Choco

MAX_ISO_UPLOAD_BYTES = int(os.environ.get("STAGER_MAX_ISO_BYTES", str(12 * 1024 * 1024 * 1024)))
MAX_DRIVER_UPLOAD_BYTES = int(os.environ.get("STAGER_MAX_DRIVER_BYTES", str(512 * 1024 * 1024)))
MAX_DRIVER_EXTRACT_BYTES = int(os.environ.get("STAGER_MAX_DRIVER_EXTRACT_BYTES", str(1024 * 1024 * 1024)))
MAX_DRIVER_ZIP_FILES = int(os.environ.get("STAGER_MAX_DRIVER_ZIP_FILES", "2000"))

security = HTTPBasic(auto_error=False)


def verify_admin(
    request: Request,
    credentials: Optional[HTTPBasicCredentials] = Depends(security),
) -> str:
    expected_pwd = os.environ.get("STAGER_ADMIN_PASSWORD", "").strip()
    if not expected_pwd:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="STAGER_ADMIN_PASSWORD ist nicht gesetzt – Admin-Zugriff ist aus Sicherheitsgruenden gesperrt.",
        )

    expected_user = os.environ.get("STAGER_ADMIN_USER", "admin").strip() or "admin"
    user_ok = bool(credentials) and secrets.compare_digest(credentials.username or "", expected_user)
    pwd_ok = bool(credentials) and secrets.compare_digest(credentials.password or "", expected_pwd)
    if not (user_ok and pwd_ok):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentifizierung erforderlich (WindowsStager Admin)",
            headers={"WWW-Authenticate": 'Basic realm="CRMM WindowsStager"'},
        )

    # CSRF-Schutz fuer alle zustandsveraendernden Admin-Anfragen (inkl. multipart & no-body POSTs)
    if request.method.upper() in {"POST", "PUT", "DELETE", "PATCH"}:
        req_host = (request.headers.get("host") or "").strip().lower()
        origin = (request.headers.get("origin") or "").strip()
        if origin:
            origin_netloc = urlparse(origin).netloc.lower()
            if not req_host or origin_netloc != req_host:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="CSRF-Schutz: Ungueltiger Origin-Header.",
                )
        if not (request.headers.get("x-requested-with") or "").strip():
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="CSRF-Schutz: X-Requested-With Header erforderlich.",
            )

    return credentials.username or expected_user


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ensure_seed_catalog()
    if not os.environ.get("STAGER_ADMIN_PASSWORD", "").strip():
        logger.error(
            "STAGER_ADMIN_PASSWORD ist leer! Alle Admin-Endpunkte bleiben gesperrt, bis ein Passwort gesetzt wird."
        )
    try:
        reload_dnsmasq_proxydhcp()
    except Exception as exc:
        logger.warning("ProxyDHCP-Reload beim Start fehlgeschlagen: %s", exc)
    # ISO-Extraktion asynchron im Hintergrund starten, damit API & Web-UI sofort erreichbar sind
    start_background_iso_scan()

    # Falls im lokalen Katalog eines RMM-Ziels nur der Offline-Basis-Seed (<= 20 Pakete) liegt, automatisch Live-Sync starten
    async def _initial_catalog_sync() -> None:
        try:
            stats = get_catalog_stats()
            by_target = stats.get("by_target") or {}
            for t in list_rmm_targets():
                tid = int(t["id"])
                cnt = int((by_target.get(str(tid)) or {}).get("total_packages") or 0)
                if cnt <= 20:
                    res = await sync_catalog_for_target(tid)
                    logger.info("Automatischer Initial-Katalog-Sync (%s): %s", t["name"], res)
        except Exception as exc:
            logger.warning("Automatischer Initial-Katalog-Sync fehlgeschlagen: %s", exc)

    asyncio.create_task(_initial_catalog_sync())
    yield


app = FastAPI(
    title="C'RMM WindowsStager",
    description="100% Secure-Boot UEFI PXE Provisioning & RMM-Server Integration",
    version="1.1.0",
    lifespan=lifespan,
)

# Nur WinPE und das frisch installierte Windows sprechen HTTP (dort gibt es noch kein vertrautes Zertifikat).
# Die Verwaltung laeuft ausschliesslich ueber HTTPS, damit das Passwort nie im Klartext uebertragen wird.
HTTP_PATHS = ("/api/boot/", "/healthz")


@app.middleware("http")
async def require_https(request: Request, call_next):
    if request.url.scheme != "https" and not request.url.path.startswith(HTTP_PATHS):
        if request.method == "GET":
            return RedirectResponse(f"https://{request.url.hostname}{request.url.path}")
        return PlainTextResponse("HTTPS required", status_code=403)
    return await call_next(request)


STATIC_DIR = Path(__file__).parent / "static"
STATIC_DIR.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# =====================================================================
# Pydantic Request Models
# =====================================================================
class RmmTargetPayload(BaseModel):
    name: str
    choco_base_url: str
    choco_repo_id: str = "crmm"
    rmm_bootstrap_token: str = ""
    clear_rmm_bootstrap_token: bool = False
    known_site_keys_list: List[str] = Field(default_factory=list)
    is_default: int = 0


class ProfilePayload(BaseModel):
    name: str
    description: str = ""
    os_family: str = "win11"
    rmm_target_id: Optional[int] = None
    iso_id: Optional[int] = None
    wim_index: int = 6
    edition_name: str = "Windows 11 Pro"
    locale: str = "de-CH"
    ui_language: str = ""
    keyboard: str = "0807:00000807"
    timezone: str = "W. Europe Standard Time"
    disk_mode: str = "uefi_gpt_auto"
    target_disk_id: int = 0
    bypass_win11_hw_checks: int = 0
    driver_folder: str = "win11"
    local_admin_user: str = "localadmin"
    local_admin_password: str = ""
    enable_rdp: int = 1
    enable_icmp_ping: int = 1
    join_mode: str = "workgroup"
    workgroup_name: str = "WORKGROUP"
    domain_name: str = ""
    domain_ou: str = ""
    domain_user: str = ""
    domain_password: str = ""
    clear_domain_password: bool = False
    site_key: str = ""
    packages: List[str] = Field(default_factory=lambda: ["crmm-agent", "rustdesk-managed"])
    install_windows_updates: int = 0
    debloat_win11: int = 1
    classic_context_menu: int = 1
    taskbar_align_left: int = 1
    taskbar_minimal_pins: int = 1
    always_on: int = 0
    enforce_settings: int = 0
    autologon_enabled: int = 0
    autologon_user: str = ""
    autologon_domain: str = ""
    autologon_password: str = ""
    custom_post_ps1: str = ""


class HostPayload(BaseModel):
    mac: str
    hostname: str
    profile_id: Optional[int] = None
    site_key_override: str = ""
    extra_packages: List[str] = Field(default_factory=list)
    preserved_host_secret: str = ""
    clear_preserved_secret: bool = False
    armed: int = 0


class ArmPayload(BaseModel):
    armed: int = 1
    profile_id: Optional[int] = None
    hostname: Optional[str] = None
    site_key_override: Optional[str] = None


class BundlePayload(BaseModel):
    name: str
    description: str = ""
    packages: List[str] = Field(default_factory=list)


class BootProgressPayload(BaseModel):
    mac: str
    token: str
    status: str = "provisioning_choco"
    progress_pct: int = 50
    message: str = ""


# =====================================================================
# Hilfsfunktionen (Serialisierung ohne Klartext-Geheimnisse & Limits)
# =====================================================================
def resolve_iso_for_profile(conn, profile: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    iso_id = profile.get("iso_id")
    if iso_id:
        row = conn.execute("SELECT * FROM isos WHERE id = ? AND extracted = 1", (iso_id,)).fetchone()
        if row:
            return dict(row)
    os_fam = (profile.get("os_family") or "win11").strip().lower()
    row = conn.execute(
        "SELECT * FROM isos WHERE os_family = ? AND extracted = 1 ORDER BY id DESC LIMIT 1",
        (os_fam,),
    ).fetchone()
    if row:
        return dict(row)
    row = conn.execute("SELECT * FROM isos WHERE extracted = 1 ORDER BY id DESC LIMIT 1").fetchone()
    return dict(row) if row else None


def serialize_profile(row_dict: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row_dict)
    out["packages"] = json.loads(out.get("packages_json") or "[]")
    out["has_admin_password"] = bool(out.get("local_admin_password"))
    out["has_domain_password"] = bool(out.get("domain_password"))
    out.pop("local_admin_password", None)
    out.pop("domain_password", None)
    out["has_autologon_password"] = bool(out.get("autologon_password"))
    out.pop("autologon_password", None)
    return out


def serialize_host(row_dict: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(row_dict)
    out["extra_packages"] = json.loads(out.get("extra_packages_json") or "[]")
    out["has_preserved_secret"] = bool(out.get("preserved_host_secret"))
    out.pop("preserved_host_secret", None)
    out.pop("stage_token", None)
    out.pop("stage_token_expires_at", None)
    out.pop("progress_token", None)
    out.pop("progress_token_expires_at", None)
    return out


def serialize_settings(settings_dict: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(settings_dict)
    out["has_rmm_bootstrap_token"] = bool(out.get("rmm_bootstrap_token"))
    out.pop("rmm_bootstrap_token", None)
    try:
        out["known_site_keys_list"] = json.loads(out.get("known_site_keys") or "[]")
    except Exception:
        out["known_site_keys_list"] = []
    return out


def serialize_rmm_target(row_dict: Dict[str, Any], catalog_by_target: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    out = dict(row_dict)
    out["has_rmm_bootstrap_token"] = bool(out.get("rmm_bootstrap_token"))
    out.pop("rmm_bootstrap_token", None)
    try:
        out["known_site_keys_list"] = json.loads(out.get("known_site_keys_json") or "[]")
    except Exception:
        out["known_site_keys_list"] = []
    if catalog_by_target is not None:
        info = catalog_by_target.get(str(out.get("id"))) or {}
        out["catalog_count"] = int(info.get("total_packages") or 0)
        out["catalog_last_sync"] = info.get("last_sync") or ""
    return out


def _save_upload_with_limit(upload_file: UploadFile, dest_path: Path, max_bytes: int, chunk_size: int = 4 * 1024 * 1024) -> int:
    total = 0
    tmp_path = dest_path.with_suffix(dest_path.suffix + ".part")
    try:
        with tmp_path.open("wb") as out:
            while True:
                chunk = upload_file.file.read(chunk_size)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"Upload ueberschreitet das maximale Limit ({round(max_bytes / (1024 * 1024))} MB).",
                    )
                out.write(chunk)
        tmp_path.replace(dest_path)
        return total
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _extract_driver_zip_safely(zip_path: Path, extract_sub: Path) -> None:
    extract_sub = extract_sub.resolve()
    extract_sub.mkdir(parents=True, exist_ok=True)
    extracted_files = 0
    extracted_bytes = 0
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            members = zf.infolist()
            if len(members) > MAX_DRIVER_ZIP_FILES:
                raise HTTPException(
                    status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                    detail=f"ZIP enthaelt zu viele Eintraege (Limit: {MAX_DRIVER_ZIP_FILES}).",
                )
            for member in members:
                # Symlinks im ZIP ablehnen
                if ((member.external_attr >> 16) & 0o170000) == 0o120000:
                    continue
                rel_name = member.filename.replace("\\", "/").lstrip("/")
                if not rel_name:
                    continue
                dest_p = (extract_sub / rel_name).resolve()
                # Sicherer ZipSlip-Schutz via Path.is_relative_to (kein Praefix-Bypass moeglich)
                if not dest_p.is_relative_to(extract_sub):
                    continue
                if member.is_dir():
                    dest_p.mkdir(parents=True, exist_ok=True)
                    continue
                extracted_files += 1
                if extracted_files > MAX_DRIVER_ZIP_FILES:
                    raise HTTPException(
                        status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                        detail=f"ZIP enthaelt zu viele Dateien (Limit: {MAX_DRIVER_ZIP_FILES}).",
                    )
                dest_p.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(member) as src_f, dest_p.open("wb") as dst_f:
                    while True:
                        buf = src_f.read(1024 * 1024)
                        if not buf:
                            break
                        extracted_bytes += len(buf)
                        if extracted_bytes > MAX_DRIVER_EXTRACT_BYTES:
                            raise HTTPException(
                                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                                detail=(
                                    f"Entpackte Treiber-Groesse ueberschreitet das Limit "
                                    f"({round(MAX_DRIVER_EXTRACT_BYTES / (1024 * 1024))} MB)."
                                ),
                            )
                        dst_f.write(buf)
    except HTTPException:
        shutil.rmtree(extract_sub, ignore_errors=True)
        raise
    except zipfile.BadZipFile:
        shutil.rmtree(extract_sub, ignore_errors=True)
        raise HTTPException(status_code=400, detail="Ungueltiges ZIP-Archiv.")


# =====================================================================
# Healthcheck & Client PXE-Boot-Tool Direktdownload (ohne Admin-Login)
# =====================================================================
@app.get("/healthz", include_in_schema=False)
def healthz():
    with get_conn() as conn:
        conn.execute("SELECT 1").fetchone()
    return {"status": "ok"}


@app.get("/static-messages.js", include_in_schema=False)
def messages_js():
    """English texts of the server messages for static/i18n.js."""
    return Response("window.STAGER_MESSAGES = " + json.dumps(web_messages()) + ";", media_type="text/javascript")


@app.get("/pxe", include_in_schema=False)
@app.get("/download/CrmmPxeBoot.exe", include_in_schema=False)
def download_pxe_boot_tool():
    exe_path = STATIC_DIR / "tools" / "CrmmPxeBoot.exe"
    if not exe_path.is_file():
        raise HTTPException(status_code=404, detail="CrmmPxeBoot.exe ist nicht hinterlegt.")
    return FileResponse(
        str(exe_path),
        media_type="application/octet-stream",
        filename="CrmmPxeBoot.exe",
    )


# =====================================================================
# Web-UI Einstiegspunkt
# =====================================================================
@app.get("/", include_in_schema=False)
def serve_index(_user: str = Depends(verify_admin)):
    return FileResponse(str(STATIC_DIR / "index.html"))


# =====================================================================
# Admin REST API
# =====================================================================
@app.get("/api/dashboard")
def api_dashboard(_user: str = Depends(verify_admin)):
    with get_conn() as conn:
        hosts_total = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]
        hosts_waiting = conn.execute("SELECT COUNT(*) FROM hosts WHERE status = 'winpe_ready' AND armed = 0").fetchone()[0]
        hosts_active = conn.execute(
            "SELECT COUNT(*) FROM hosts WHERE armed = 1 OR status IN ('installing_os', 'provisioning_choco')"
        ).fetchone()[0]
        hosts_completed = conn.execute("SELECT COUNT(*) FROM hosts WHERE status = 'completed'").fetchone()[0]
        profiles_total = conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
        isos_total = conn.execute("SELECT COUNT(*) FROM isos").fetchone()[0]

    cat_stats = get_catalog_stats()
    rmm_targets = [serialize_rmm_target(t, cat_stats.get("by_target")) for t in list_rmm_targets()]

    return {
        "health": get_system_health(),
        "catalog": cat_stats,
        "counts": {
            "hosts_total": hosts_total,
            "hosts_waiting": hosts_waiting,
            "hosts_active": hosts_active,
            "hosts_completed": hosts_completed,
            "profiles_total": profiles_total,
            "isos_total": isos_total,
        },
        "settings": serialize_settings(get_settings()),
        "rmm_targets": rmm_targets,
    }


# =====================================================================
# RMM-Ziel Konfiguration (RMM-Server)
# =====================================================================
@app.get("/api/rmm-targets")
def api_list_rmm_targets(_user: str = Depends(verify_admin)):
    cat_stats = get_catalog_stats()
    targets = [serialize_rmm_target(t, cat_stats.get("by_target")) for t in list_rmm_targets()]
    return {"rmm_targets": targets}


@app.post("/api/rmm-targets")
def api_create_rmm_target(payload: RmmTargetPayload, _user: str = Depends(verify_admin)):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="RMM-Name darf nicht leer sein.")
    try:
        base_url = validate_setting_value("choco_base_url", payload.choco_base_url)
        repo_id = validate_setting_value("choco_repo_id", payload.choco_repo_id)
        bt_raw = (payload.rmm_bootstrap_token or "").strip()
        bt = "" if bt_raw in ("", "__KEEP__") else validate_setting_value("rmm_bootstrap_token", bt_raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    site_keys = clean_site_keys_list(payload.known_site_keys_list)
    ts = now_str()
    base_slug = slugify_rmm(name)

    try:
        with get_conn() as conn:
            used_slugs = {r["slug"] for r in conn.execute("SELECT slug FROM rmm_targets").fetchall()}
            slug = base_slug
            idx = 2
            while slug in used_slugs:
                slug = f"{base_slug}-{idx}"
                idx += 1

            is_def = 1 if payload.is_default else 0
            if is_def:
                conn.execute("UPDATE rmm_targets SET is_default = 0")

            cur = conn.execute(
                """
                INSERT INTO rmm_targets (
                    slug, name, choco_base_url, choco_repo_id, rmm_bootstrap_token,
                    known_site_keys_json, is_default, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    slug,
                    name,
                    base_url,
                    repo_id,
                    bt,
                    json.dumps(site_keys, ensure_ascii=False),
                    is_def,
                    ts,
                ),
            )
            new_id = int(cur.lastrowid)
            row = conn.execute("SELECT * FROM rmm_targets WHERE id = ?", (new_id,)).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail=f"Ein RMM-Ziel mit dem Namen '{name}' existiert bereits.")

    ensure_seed_catalog(new_id)
    cat_stats = get_catalog_stats()
    return {"ok": True, "rmm_target": serialize_rmm_target(dict(row), cat_stats.get("by_target"))}


@app.put("/api/rmm-targets/{target_id}")
def api_update_rmm_target(target_id: int, payload: RmmTargetPayload, _user: str = Depends(verify_admin)):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="RMM-Name darf nicht leer sein.")
    try:
        base_url = validate_setting_value("choco_base_url", payload.choco_base_url)
        repo_id = validate_setting_value("choco_repo_id", payload.choco_repo_id)
        bt_raw = (payload.rmm_bootstrap_token or "").strip()
        if not payload.clear_rmm_bootstrap_token and bt_raw not in ("", "__KEEP__"):
            validate_setting_value("rmm_bootstrap_token", bt_raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    site_keys = clean_site_keys_list(payload.known_site_keys_list)
    ts = now_str()

    try:
        with get_conn() as conn:
            existing = conn.execute("SELECT * FROM rmm_targets WHERE id = ?", (target_id,)).fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="RMM-Ziel nicht gefunden.")

            if payload.clear_rmm_bootstrap_token:
                bt_to_save = ""
            elif bt_raw in ("", "__KEEP__"):
                bt_to_save = existing["rmm_bootstrap_token"]
            else:
                bt_to_save = bt_raw

            is_def = 1 if payload.is_default else int(existing["is_default"] or 0)
            if payload.is_default:
                conn.execute("UPDATE rmm_targets SET is_default = 0")

            conn.execute(
                """
                UPDATE rmm_targets SET
                    name = ?, choco_base_url = ?, choco_repo_id = ?, rmm_bootstrap_token = ?,
                    known_site_keys_json = ?,
                    is_default = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    name,
                    base_url,
                    repo_id,
                    bt_to_save,
                    json.dumps(site_keys, ensure_ascii=False),
                    is_def,
                    ts,
                    target_id,
                ),
            )
            row = conn.execute("SELECT * FROM rmm_targets WHERE id = ?", (target_id,)).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail=f"Ein RMM-Ziel mit dem Namen '{name}' existiert bereits.")

    cat_stats = get_catalog_stats()
    return {"ok": True, "rmm_target": serialize_rmm_target(dict(row), cat_stats.get("by_target"))}


@app.delete("/api/rmm-targets/{target_id}")
def api_delete_rmm_target(target_id: int, _user: str = Depends(verify_admin)):
    with get_conn() as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM rmm_targets").fetchone()[0]
        if cnt <= 1:
            raise HTTPException(status_code=400, detail="Mindestens ein RMM-Ziel muss erhalten bleiben.")
        fallback = conn.execute(
            "SELECT id FROM rmm_targets WHERE id != ? ORDER BY is_default DESC, id ASC LIMIT 1",
            (target_id,),
        ).fetchone()
        fallback_id = int(fallback["id"]) if fallback else None
        if fallback_id is not None:
            conn.execute("UPDATE profiles SET rmm_target_id = ? WHERE rmm_target_id = ?", (fallback_id, target_id))
            conn.execute("UPDATE rmm_targets SET is_default = 1 WHERE id = ? AND NOT EXISTS (SELECT 1 FROM rmm_targets WHERE id != ? AND is_default = 1)", (fallback_id, target_id))
        conn.execute("DELETE FROM catalog_cache WHERE rmm_target_id = ?", (target_id,))
        conn.execute("DELETE FROM rmm_targets WHERE id = ?", (target_id,))
    return {"ok": True}


@app.post("/api/rmm-targets/{target_id}/sync")
async def api_sync_single_rmm_target(target_id: int, _user: str = Depends(verify_admin)):
    return await sync_catalog_for_target(target_id)


@app.get("/api/settings")
def api_get_settings(_user: str = Depends(verify_admin)):
    return serialize_settings(get_settings())


@app.put("/api/settings")
def api_put_settings(payload: Dict[str, Any], _user: str = Depends(verify_admin)):
    old = get_settings()
    if "known_site_keys_list" in payload and isinstance(payload["known_site_keys_list"], list):
        cleaned_sk = clean_site_keys_list(payload["known_site_keys_list"])
        payload["known_site_keys"] = json.dumps(cleaned_sk, ensure_ascii=False)

    try:
        updated = update_settings(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    pxe_status = reload_dnsmasq_proxydhcp()
    wim_refreshed = False
    if old.get("server_ip") != updated.get("server_ip"):
        wim_refreshed = refresh_boot_wim_script()
    return {
        "ok": True,
        "settings": serialize_settings(updated),
        "proxydhcp": pxe_status,
        "boot_wim_refreshed": wim_refreshed,
    }


@app.get("/api/catalog")
def api_get_catalog(
    q: str = Query(""),
    category: str = Query(""),
    limit: int = Query(300),
    rmm_target_id: Optional[int] = Query(None),
    _user: str = Depends(verify_admin),
):
    return search_catalog(query=q, category=category, limit=limit, rmm_target_id=rmm_target_id)


@app.post("/api/catalog/sync")
async def api_sync_catalog(
    rmm_target_id: Optional[int] = Query(None),
    _user: str = Depends(verify_admin),
):
    if rmm_target_id is not None:
        return await sync_catalog_for_target(rmm_target_id)
    return await sync_all_rmm_catalogs()


@app.get("/api/bundles")
def api_get_bundles(_user: str = Depends(verify_admin)):
    with get_conn() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM bundles ORDER BY id ASC").fetchall()]
    for r in rows:
        r["packages"] = json.loads(r.get("packages_json") or "[]")
    return {"bundles": rows}


@app.post("/api/bundles")
def api_create_bundle(payload: BundlePayload, _user: str = Depends(verify_admin)):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Bundle-Name darf nicht leer sein.")
    try:
        pkgs = validate_package_ids(payload.packages, enforce_kiosk=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    ts = now_str()
    with get_conn() as conn:
        conn.execute(
            """
            INSERT INTO bundles (name, description, packages_json, updated_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(name) DO UPDATE SET
                description = excluded.description,
                packages_json = excluded.packages_json,
                updated_at = excluded.updated_at
            """,
            (name, payload.description.strip(), json.dumps(pkgs), ts),
        )
    return api_get_bundles(_user)


@app.delete("/api/bundles/{bundle_id}")
def api_delete_bundle(bundle_id: int, _user: str = Depends(verify_admin)):
    with get_conn() as conn:
        conn.execute("DELETE FROM bundles WHERE id = ?", (bundle_id,))
    return {"ok": True}


# =====================================================================
# Staging-Profile CRUD
# =====================================================================
@app.get("/api/profiles")
def api_list_profiles(_user: str = Depends(verify_admin)):
    with get_conn() as conn:
        rows = [
            serialize_profile(dict(r))
            for r in conn.execute(
                """
                SELECT p.*, rt.name AS rmm_target_name, rt.choco_base_url AS rmm_choco_base_url,
                       rt.choco_repo_id AS rmm_choco_repo_id
                FROM profiles p
                LEFT JOIN rmm_targets rt ON rt.id = p.rmm_target_id
                ORDER BY p.id ASC
                """
            ).fetchall()
        ]
    return {"profiles": rows}


@app.post("/api/profiles")
def api_create_profile(payload: ProfilePayload, _user: str = Depends(verify_admin)):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Profilname darf nicht leer sein.")
    if not payload.local_admin_password or payload.local_admin_password == "__KEEP__":
        raise HTTPException(status_code=400, detail="Lokales Admin-Passwort muss fuer ein neues Profil gesetzt werden.")
    try:
        pkgs = validate_package_ids(payload.packages, enforce_kiosk=True)
        autologon = resolve_autologon_profile_fields(payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    rmm_target = get_rmm_target(payload.rmm_target_id)
    rmm_target_id = int(rmm_target["id"])
    ts = now_str()
    try:
        with get_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO profiles (
                    name, description, os_family, rmm_target_id, iso_id, wim_index, edition_name,
                    locale, ui_language, keyboard, timezone, disk_mode, target_disk_id, bypass_win11_hw_checks,
                    driver_folder, local_admin_user, local_admin_password, enable_rdp, enable_icmp_ping,
                    join_mode, workgroup_name, domain_name, domain_ou, domain_user, domain_password,
                    site_key, packages_json, install_windows_updates,
                    debloat_win11, classic_context_menu, taskbar_align_left, taskbar_minimal_pins,
                    always_on, enforce_settings, autologon_enabled, autologon_user, autologon_domain, autologon_password,
                    custom_post_ps1, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    name,
                    payload.description.strip(),
                    payload.os_family.strip(),
                    rmm_target_id,
                    payload.iso_id,
                    payload.wim_index,
                    payload.edition_name.strip(),
                    payload.locale.strip(),
                    payload.ui_language.strip(),
                    payload.keyboard.strip(),
                    payload.timezone.strip(),
                    payload.disk_mode.strip(),
                    payload.target_disk_id,
                    1 if payload.bypass_win11_hw_checks else 0,
                    payload.driver_folder.strip(),
                    payload.local_admin_user.strip() or "localadmin",
                    payload.local_admin_password,
                    1 if payload.enable_rdp else 0,
                    1 if payload.enable_icmp_ping else 0,
                    payload.join_mode.strip(),
                    payload.workgroup_name.strip() or "WORKGROUP",
                    payload.domain_name.strip(),
                    payload.domain_ou.strip(),
                    payload.domain_user.strip(),
                    "" if payload.domain_password == "__KEEP__" else payload.domain_password,
                    payload.site_key.strip(),
                    json.dumps(pkgs),
                    1 if payload.install_windows_updates else 0,
                    1 if payload.debloat_win11 else 0,
                    1 if payload.classic_context_menu else 0,
                    1 if payload.taskbar_align_left else 0,
                    1 if payload.taskbar_minimal_pins else 0,
                    1 if payload.always_on else 0,
                    1 if payload.enforce_settings else 0,
                    *autologon,
                    payload.custom_post_ps1,
                    ts,
                ),
            )
            row = conn.execute(
                """
                SELECT p.*, rt.name AS rmm_target_name, rt.choco_base_url AS rmm_choco_base_url,
                       rt.choco_repo_id AS rmm_choco_repo_id
                FROM profiles p
                LEFT JOIN rmm_targets rt ON rt.id = p.rmm_target_id
                WHERE p.id = ?
                """,
                (cur.lastrowid,),
            ).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail=f"Ein Profil mit dem Namen '{name}' existiert bereits.")
    return {"ok": True, "profile": serialize_profile(dict(row))}


@app.put("/api/profiles/{profile_id}")
def api_update_profile(profile_id: int, payload: ProfilePayload, _user: str = Depends(verify_admin)):
    name = payload.name.strip()
    if not name:
        raise HTTPException(status_code=400, detail="Profilname darf nicht leer sein.")
    try:
        pkgs = validate_package_ids(payload.packages, enforce_kiosk=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    ts = now_str()
    try:
        with get_conn() as conn:
            existing = conn.execute("SELECT * FROM profiles WHERE id = ?", (profile_id,)).fetchone()
            if not existing:
                raise HTTPException(status_code=404, detail="Profil nicht gefunden.")

            rmm_target = get_rmm_target(payload.rmm_target_id or existing["rmm_target_id"])
            rmm_target_id = int(rmm_target["id"])

            # Leeres Feld oder __KEEP__ behaelt das bestehende Passwort sicher bei (kein versehentliches Leeren!)
            if payload.local_admin_password in ("", "__KEEP__"):
                admin_pwd = existing["local_admin_password"]
            else:
                admin_pwd = payload.local_admin_password

            if payload.clear_domain_password:
                dom_pwd = ""
            elif payload.domain_password in ("", "__KEEP__"):
                dom_pwd = existing["domain_password"]
            else:
                dom_pwd = payload.domain_password

            try:
                autologon = resolve_autologon_profile_fields(payload, dict(existing))
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc))

            conn.execute(
                """
                UPDATE profiles SET
                    name = ?, description = ?, os_family = ?, rmm_target_id = ?, iso_id = ?, wim_index = ?, edition_name = ?,
                    locale = ?, ui_language = ?, keyboard = ?, timezone = ?, disk_mode = ?, target_disk_id = ?, bypass_win11_hw_checks = ?,
                    driver_folder = ?, local_admin_user = ?, local_admin_password = ?, enable_rdp = ?, enable_icmp_ping = ?,
                    join_mode = ?, workgroup_name = ?, domain_name = ?, domain_ou = ?, domain_user = ?, domain_password = ?,
                    site_key = ?, packages_json = ?, install_windows_updates = ?,
                    debloat_win11 = ?, classic_context_menu = ?, taskbar_align_left = ?, taskbar_minimal_pins = ?,
                    always_on = ?, enforce_settings = ?, autologon_enabled = ?, autologon_user = ?, autologon_domain = ?, autologon_password = ?,
                    custom_post_ps1 = ?, updated_at = ?
                WHERE id = ?
                """,
                (
                    name,
                    payload.description.strip(),
                    payload.os_family.strip(),
                    rmm_target_id,
                    payload.iso_id,
                    payload.wim_index,
                    payload.edition_name.strip(),
                    payload.locale.strip(),
                    payload.ui_language.strip(),
                    payload.keyboard.strip(),
                    payload.timezone.strip(),
                    payload.disk_mode.strip(),
                    payload.target_disk_id,
                    1 if payload.bypass_win11_hw_checks else 0,
                    payload.driver_folder.strip(),
                    payload.local_admin_user.strip() or "localadmin",
                    admin_pwd,
                    1 if payload.enable_rdp else 0,
                    1 if payload.enable_icmp_ping else 0,
                    payload.join_mode.strip(),
                    payload.workgroup_name.strip() or "WORKGROUP",
                    payload.domain_name.strip(),
                    payload.domain_ou.strip(),
                    payload.domain_user.strip(),
                    dom_pwd,
                    payload.site_key.strip(),
                    json.dumps(pkgs),
                    1 if payload.install_windows_updates else 0,
                    1 if payload.debloat_win11 else 0,
                    1 if payload.classic_context_menu else 0,
                    1 if payload.taskbar_align_left else 0,
                    1 if payload.taskbar_minimal_pins else 0,
                    1 if payload.always_on else 0,
                    1 if payload.enforce_settings else 0,
                    *autologon,
                    payload.custom_post_ps1,
                    ts,
                    profile_id,
                ),
            )
            row = conn.execute(
                """
                SELECT p.*, rt.name AS rmm_target_name, rt.choco_base_url AS rmm_choco_base_url,
                       rt.choco_repo_id AS rmm_choco_repo_id
                FROM profiles p
                LEFT JOIN rmm_targets rt ON rt.id = p.rmm_target_id
                WHERE p.id = ?
                """,
                (profile_id,),
            ).fetchone()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail=f"Ein Profil mit dem Namen '{name}' existiert bereits.")
    return {"ok": True, "profile": serialize_profile(dict(row))}


@app.delete("/api/profiles/{profile_id}")
def api_delete_profile(profile_id: int, _user: str = Depends(verify_admin)):
    with get_conn() as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM profiles").fetchone()[0]
        if cnt <= 1:
            raise HTTPException(status_code=400, detail="Mindestens ein Staging-Profil muss erhalten bleiben.")
        conn.execute("UPDATE hosts SET profile_id = NULL WHERE profile_id = ?", (profile_id,))
        conn.execute("DELETE FROM profiles WHERE id = ?", (profile_id,))
    return {"ok": True}


# =====================================================================
# Hosts & Staging-Queue CRUD + Live Preview
# =====================================================================
@app.get("/api/hosts")
def api_list_hosts(_user: str = Depends(verify_admin)):
    with get_conn() as conn:
        rows = conn.execute(
            """
            SELECT h.*, p.name AS profile_name, p.os_family AS profile_os_family, p.site_key AS profile_site_key,
                   p.rmm_target_id AS profile_rmm_target_id, rt.name AS rmm_target_name,
                   rt.choco_base_url AS rmm_choco_base_url
            FROM hosts h
            LEFT JOIN profiles p ON p.id = h.profile_id
            LEFT JOIN rmm_targets rt ON rt.id = p.rmm_target_id
            ORDER BY
                CASE WHEN h.status = 'winpe_ready' AND h.armed = 0 THEN 0
                     WHEN h.armed = 1 OR h.status IN ('installing_os', 'provisioning_choco') THEN 1
                     ELSE 2 END,
                h.id DESC
            """
        ).fetchall()
    return {"hosts": [serialize_host(dict(r)) for r in rows]}


@app.post("/api/hosts")
def api_create_or_update_host(payload: HostPayload, _user: str = Depends(verify_admin)):
    try:
        mac = normalize_mac(payload.mac)
        extra_pkgs = validate_package_ids(payload.extra_packages, enforce_kiosk=False)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    hostname = sanitize_hostname(payload.hostname, mac)
    ts = now_str()
    armed_int = 1 if payload.armed else 0
    status_val = "armed" if armed_int else "discovered"
    incoming_secret = payload.preserved_host_secret.strip()

    with get_conn() as conn:
        prof_id = payload.profile_id
        if not prof_id:
            first_prof = conn.execute("SELECT id FROM profiles ORDER BY id ASC LIMIT 1").fetchone()
            prof_id = first_prof["id"] if first_prof else None

        existing = conn.execute("SELECT * FROM hosts WHERE mac = ?", (mac,)).fetchone()
        if existing:
            if payload.clear_preserved_secret:
                secret_to_save = ""
            elif incoming_secret in ("", "__KEEP__"):
                secret_to_save = existing["preserved_host_secret"]
            else:
                secret_to_save = incoming_secret

            new_status = "armed" if armed_int else (
                "discovered" if existing["status"] == "armed" else existing["status"]
            )
            new_pct = 0 if armed_int else existing["progress_pct"]
            new_msg = (
                "Scharfgeschaltet – bereit fuer naechsten PXE-Boot / WinPE-Abruf"
                if armed_int
                else (
                    "Staging-Freigabe zurueckgezogen (gesichert)"
                    if existing["armed"] == 1
                    else existing["status_message"]
                )
            )
            # Bestehenden stage_token bei Aenderung / Entschaerfung immer invalidieren; checkin.cmd erzeugt frischen Einmal-Token
            conn.execute(
                """
                UPDATE hosts SET
                    hostname = ?,
                    profile_id = ?,
                    site_key_override = ?,
                    extra_packages_json = ?,
                    preserved_host_secret = ?,
                    armed = ?,
                    stage_token = '',
                    stage_token_expires_at = 0,
                    status = ?,
                    progress_pct = ?,
                    status_message = ?
                WHERE id = ?
                """,
                (
                    hostname,
                    prof_id,
                    payload.site_key_override.strip(),
                    json.dumps(extra_pkgs),
                    secret_to_save,
                    armed_int,
                    new_status,
                    new_pct,
                    new_msg,
                    existing["id"],
                ),
            )
        else:
            secret_to_save = "" if (payload.clear_preserved_secret or incoming_secret == "__KEEP__") else incoming_secret
            conn.execute(
                """
                INSERT INTO hosts (
                    mac, hostname, profile_id, site_key_override, extra_packages_json,
                    preserved_host_secret, armed, stage_token, stage_token_expires_at,
                    status, progress_pct, status_message, last_seen_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, '', 0, ?, ?, ?, ?, ?)
                """,
                (
                    mac,
                    hostname,
                    prof_id,
                    payload.site_key_override.strip(),
                    json.dumps(extra_pkgs),
                    secret_to_save,
                    armed_int,
                    status_val,
                    0,
                    "Scharfgeschaltet – bereit fuer PXE-Boot" if armed_int else "Erfasst (nicht scharfgeschaltet)",
                    ts,
                    ts,
                ),
            )
        row = conn.execute("SELECT * FROM hosts WHERE mac = ?", (mac,)).fetchone()
    return {"ok": True, "host": serialize_host(dict(row))}


@app.post("/api/hosts/{host_id}/arm")
def api_arm_host(host_id: int, payload: ArmPayload, _user: str = Depends(verify_admin)):
    ts = now_str()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Host nicht gefunden.")
        host = dict(row)
        prof_id = payload.profile_id if payload.profile_id is not None else host["profile_id"]
        if not prof_id:
            first_prof = conn.execute("SELECT id FROM profiles ORDER BY id ASC LIMIT 1").fetchone()
            prof_id = first_prof["id"] if first_prof else None
        hostname = sanitize_hostname(payload.hostname or host["hostname"], host["mac"])
        sk = payload.site_key_override if payload.site_key_override is not None else host["site_key_override"]

        if payload.armed:
            new_logs = append_host_log_text(
                host.get("logs_text", ""),
                f"[{ts}] Admin-Freigabe fuer Staging ({hostname})\n",
            )
            conn.execute(
                """
                UPDATE hosts SET
                    armed = 1, profile_id = ?, hostname = ?, site_key_override = ?,
                    stage_token = '', stage_token_expires_at = 0,
                    progress_token = '', progress_token_expires_at = 0,
                    status = 'armed', progress_pct = 5,
                    status_message = 'Freigegeben! WinPE startet Installation beim naechsten Poll (<= 5 Sek.)...',
                    logs_text = ?
                WHERE id = ?
                """,
                (prof_id, hostname, sk.strip(), new_logs, host_id),
            )
        else:
            conn.execute(
                """
                UPDATE hosts SET
                    armed = 0,
                    stage_token = '', stage_token_expires_at = 0,
                    status = 'discovered',
                    status_message = 'Staging-Freigabe zurueckgezogen (gesichert)'
                WHERE id = ?
                """,
                (host_id,),
            )
        updated = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
    return {"ok": True, "host": serialize_host(dict(updated))}


@app.delete("/api/hosts/{host_id}")
def api_delete_host(host_id: int, _user: str = Depends(verify_admin)):
    with get_conn() as conn:
        conn.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
    return {"ok": True}


@app.get("/api/hosts/{host_id}/preview")
def api_preview_host_configs(host_id: int, _user: str = Depends(verify_admin)):
    settings = get_settings()
    with get_conn() as conn:
        h_row = conn.execute("SELECT * FROM hosts WHERE id = ?", (host_id,)).fetchone()
        if not h_row:
            raise HTTPException(status_code=404, detail="Host nicht gefunden.")
        host = dict(h_row)
        p_row = (
            conn.execute("SELECT * FROM profiles WHERE id = ?", (host["profile_id"],)).fetchone()
            if host.get("profile_id")
            else conn.execute("SELECT * FROM profiles ORDER BY id ASC LIMIT 1").fetchone()
        )
        if not p_row:
            raise HTTPException(status_code=400, detail="Kein Staging-Profil vorhanden.")
        profile = dict(p_row)
        iso = resolve_iso_for_profile(conn, profile)

    rmm_target = get_rmm_target(profile.get("rmm_target_id"))
    return {
        "hostname": sanitize_hostname(host.get("hostname", ""), host.get("mac", "")),
        "rmm_target_name": rmm_target.get("name", ""),
        "autounattend_xml": build_autounattend_xml(
            host, profile, settings, iso=iso, redact_secrets=True, rmm_target=rmm_target
        ),
        "poststage_ps1": build_poststage_ps1(
            host, profile, settings, redact_secrets=True, rmm_target=rmm_target
        ),
    }


# =====================================================================
# ISOs, Secure-Boot PXE Builder & Treiber-Verwaltung
# =====================================================================
@app.get("/api/isos")
def api_list_isos(_user: str = Depends(verify_admin)):
    with get_conn() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM isos ORDER BY id DESC").fetchall()]
    for r in rows:
        r["editions"] = json.loads(r.get("editions_json") or "[]")
    return {"isos": rows, "active_winpe_iso_id": get_settings().get("active_winpe_iso_id", "")}


@app.post("/api/isos/scan")
def api_scan_isos(_user: str = Depends(verify_admin)):
    rows = scan_and_extract_isos()
    for r in rows:
        r["editions"] = json.loads(r.get("editions_json") or "[]")
    return {"ok": True, "isos": rows, "health": get_system_health()}


@app.post("/api/isos/upload")
def api_upload_iso(file: UploadFile = File(...), _user: str = Depends(verify_admin)):
    safe_name = re.sub(r"[^A-Za-z0-9._\-]", "_", Path(file.filename or "windows.iso").name)
    if not safe_name.lower().endswith(".iso"):
        raise HTTPException(status_code=400, detail="Nur originale .iso-Dateien sind erlaubt.")
    dest = get_data_dir() / "isos" / safe_name
    dest.parent.mkdir(parents=True, exist_ok=True)
    _save_upload_with_limit(file, dest, MAX_ISO_UPLOAD_BYTES, chunk_size=16 * 1024 * 1024)
    rows = scan_and_extract_isos()
    return {"ok": True, "filename": safe_name, "isos": rows}


@app.post("/api/isos/{iso_id}/activate-pxe")
def api_activate_iso_pxe(iso_id: int, _user: str = Depends(verify_admin)):
    try:
        res = build_secureboot_pxe_from_iso(iso_id)
        return res
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.delete("/api/isos/{iso_id}")
def api_delete_iso(iso_id: int, _user: str = Depends(verify_admin)):
    data_dir = get_data_dir()
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM isos WHERE id = ?", (iso_id,)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="ISO nicht gefunden.")
        iso = dict(row)
        conn.execute("DELETE FROM isos WHERE id = ?", (iso_id,))

    iso_file = data_dir / "isos" / iso["filename"]
    extract_dir = data_dir / "smb" / "isos" / iso["slug"]
    if iso_file.exists():
        iso_file.unlink()
    if extract_dir.exists():
        shutil.rmtree(extract_dir, ignore_errors=True)
    return {"ok": True}


@app.get("/api/drivers")
def api_list_drivers(_user: str = Depends(verify_admin)):
    drv_root = get_data_dir() / "smb" / "drivers"
    result: Dict[str, List[str]] = {"winpe": [], "win11": [], "srv2022": []}
    for bucket in result.keys():
        folder = drv_root / bucket
        folder.mkdir(parents=True, exist_ok=True)
        result[bucket] = sorted([str(p.relative_to(folder)) for p in folder.rglob("*.inf")])
    return {"drivers": result}


@app.post("/api/drivers/upload")
def api_upload_driver(
    bucket: str = Form("winpe"),
    file: UploadFile = File(...),
    _user: str = Depends(verify_admin),
):
    if bucket not in {"winpe", "win11", "srv2022"}:
        raise HTTPException(status_code=400, detail="Ungueltiger Treiber-Ordner (erlaubt: winpe, win11, srv2022).")
    target_dir = (get_data_dir() / "smb" / "drivers" / bucket).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    fname = re.sub(r"[^A-Za-z0-9._\-]", "_", Path(file.filename or "driver.zip").name)
    if not fname.lower().endswith((".zip", ".inf", ".sys", ".cat")):
        raise HTTPException(status_code=400, detail="Nur .zip, .inf, .sys oder .cat Dateien sind erlaubt.")
    uploaded_path = target_dir / fname
    _save_upload_with_limit(file, uploaded_path, MAX_DRIVER_UPLOAD_BYTES, chunk_size=2 * 1024 * 1024)

    if fname.lower().endswith(".zip"):
        try:
            extract_sub = (target_dir / Path(fname).stem).resolve()
            if not extract_sub.is_relative_to(target_dir):
                raise HTTPException(status_code=400, detail="Ungueltiger Dateiname.")
            _extract_driver_zip_safely(uploaded_path, extract_sub)
        finally:
            uploaded_path.unlink(missing_ok=True)

    if os.name != "nt":
        subprocess.run(["chmod", "-R", "a+rX", str(target_dir)], check=False)

    return api_list_drivers(_user)


# =====================================================================
# WinPE & FirstBoot Maschinen-Endpunkte (KEIN Browser-BasicAuth)
# =====================================================================
@app.get("/api/boot/checkin.cmd", response_class=PlainTextResponse)
def boot_checkin_cmd(
    request: Request,
    mac: str = Query(...),
    has_os: Optional[str] = Query(default=None),
):
    return checkin(_boot_checkin(request, mac, has_os))


def _boot_checkin(request: Request, mac: str, has_os: Optional[str]) -> str:
    try:
        norm_mac = normalize_mac(mac)
    except ValueError:
        return 'set "STAGER_MODE=WAIT"\r\nset "STAGER_MSG=Ungueltige MAC-Adresse"\r\n'

    client_ip = request.client.host if request.client else ""
    settings = get_settings()
    ts = now_str()
    now_ts = time.time()

    with get_conn() as conn:
        row = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm_mac,)).fetchone()
        host = dict(row) if row else None

        # 1. Unbekannter PXE-Client meldet sich aus WinPE (Race-Condition-sicher via INSERT OR IGNORE)
        if host is None:
            unknown_mode = settings.get("unknown_mac_mode", "quarantine")
            def_prof_id = int(settings.get("default_profile_id") or 1)
            p_row = conn.execute("SELECT * FROM profiles WHERE id = ?", (def_prof_id,)).fetchone()
            if not p_row:
                p_row = conn.execute("SELECT * FROM profiles ORDER BY id ASC LIMIT 1").fetchone()

            mac_tail = norm_mac.replace(":", "")[-4:]
            tpl = settings.get("hostname_template", "STAGE-{MAC4}") or "STAGE-{MAC4}"
            auto_hostname = sanitize_hostname(tpl.replace("{MAC4}", mac_tail), norm_mac)

            if unknown_mode == "default_profile" and p_row:
                profile = dict(p_row)
                iso = resolve_iso_for_profile(conn, profile)
                if iso:
                    # WICHTIG: armed = 0 + status = 'countdown_pending', damit STRG+C beim Countdown nicht beim
                    # naechsten PXE-Boot automatisch die Festplatte loescht!
                    token = secrets.token_hex(24)
                    exp = now_ts + COUNTDOWN_TOKEN_TTL_SEC
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO hosts (
                            mac, hostname, ip_address, profile_id, armed, stage_token, stage_token_expires_at,
                            status, progress_pct, status_message, logs_text, last_seen_at, created_at
                        ) VALUES (?, ?, ?, ?, 0, ?, ?, 'countdown_pending', 5, ?, ?, ?, ?)
                        """,
                        (
                            norm_mac,
                            auto_hostname,
                            client_ip,
                            profile["id"],
                            token,
                            exp,
                            f"Auto-Staging Countdown aktiv ({profile['name']})",
                            f"[{ts}] WinPE Auto-Staging Countdown mit Default-Profil '{profile['name']}'\n",
                            ts,
                            ts,
                        ),
                    )
                    if cur.rowcount == 1:
                        disk_id = max(0, int(profile.get("target_disk_id") or 0))
                        return (
                            'set "STAGER_MODE=COUNTDOWN_INSTALL"\r\n'
                            f'set "STAGER_HOSTNAME={auto_hostname}"\r\n'
                            f'set "STAGER_ISO_SLUG={iso["slug"]}"\r\n'
                            f'set "STAGER_DISK_ID={disk_id}"\r\n'
                            f'set "STAGER_TOKEN={token}"\r\n'
                        )
                    # Gleichzeitiger Check-in derselben MAC: bestehenden Datensatz laden und regulär weiterbehandeln
                    row = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm_mac,)).fetchone()
                    host = dict(row) if row else None

            if host is None:
                # Standard: Sichere Quarantaene-Warteschlange in WinPE (kein unbeabsichtigtes Ueberschreiben!)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO hosts (
                        mac, hostname, ip_address, profile_id, armed, stage_token, stage_token_expires_at,
                        status, progress_pct, status_message, logs_text, last_seen_at, created_at
                    ) VALUES (?, ?, ?, ?, 0, '', 0, 'winpe_ready', 0, ?, ?, ?, ?)
                    """,
                    (
                        norm_mac,
                        auto_hostname,
                        client_ip,
                        p_row["id"] if p_row else None,
                        "In WinPE bereit (Secure Boot) – wartet auf Freigabe im Web-UI",
                        f"[{ts}] Neues PXE-Geraet ({client_ip}) in WinPE erkannt\n",
                        ts,
                        ts,
                    ),
                )
                if cur.rowcount == 1:
                    return (
                        'set "STAGER_MODE=WAIT"\r\n'
                        f'set "STAGER_MSG=Neu erkannt ({auto_hostname}) - Warte auf Freigabe im Web-UI"\r\n'
                    )
                row = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm_mac,)).fetchone()
                host = dict(row) if row else None

        if host is None:
            return 'set "STAGER_MODE=WAIT"\r\nset "STAGER_MSG=Bitte erneut versuchen"\r\n'

        # 2. Bekannter Host ist NICHT scharfgeschaltet
        if int(host.get("armed") or 0) == 0:
            cur_status = host.get("status") or "discovered"

            # Wenn vorheriges Windows Setup abgebrochen wurde und KEIN lokales Windows auf der Disk ist,
            # automatisch zurueck auf winpe_ready setzen statt Endlos-Rebootloop!
            if cur_status == "installing_os" and has_os == "0":
                new_logs = append_host_log_text(
                    host.get("logs_text", ""),
                    f"[{ts}] WinPE Check-in ohne lokales Windows nach abgebrochenem Setup – automatisch auf winpe_ready zurueckgesetzt\n",
                )
                msg = "Vorheriges Windows Setup abgebrochen – in WinPE bereit fuer [Jetzt Stagen]"
                conn.execute(
                    """
                    UPDATE hosts SET
                        ip_address = ?, stage_token = '', stage_token_expires_at = 0,
                        status = 'winpe_ready', progress_pct = 0, status_message = ?,
                        logs_text = ?, last_seen_at = ?
                    WHERE id = ?
                    """,
                    (client_ip, msg, new_logs, ts, host["id"]),
                )
                return f'set "STAGER_MODE=WAIT"\r\nset "STAGER_MSG={msg}"\r\n'

            # Bereits laufendes/abgeschlossenes Staging + PXE auf Boot-Platz 1 -> lokal von NVMe/SSD weiterbooten!
            if cur_status in {"installing_os", "provisioning_choco", "completed"}:
                conn.execute(
                    "UPDATE hosts SET ip_address = ?, stage_token = '', stage_token_expires_at = 0, last_seen_at = ? WHERE id = ?",
                    (client_ip, ts, host["id"]),
                )
                return 'set "STAGER_MODE=REBOOT_LOCAL"\r\n'

            # Abgebrochener Auto-Countdown (STRG+C / Reboot) -> sicher in WinPE-Warteschlange parken
            if cur_status == "countdown_pending":
                new_logs = append_host_log_text(
                    host.get("logs_text", ""),
                    f"[{ts}] Auto-Staging Countdown abgebrochen – Host wartet nun sicher auf manuelle Freigabe\n",
                )
                msg = "Auto-Staging abgebrochen – wartet auf [Jetzt Stagen] im Web-UI"
                conn.execute(
                    """
                    UPDATE hosts SET
                        ip_address = ?, stage_token = '', stage_token_expires_at = 0,
                        status = 'winpe_ready', progress_pct = 0, status_message = ?,
                        logs_text = ?, last_seen_at = ?
                    WHERE id = ?
                    """,
                    (client_ip, msg, new_logs, ts, host["id"]),
                )
                return f'set "STAGER_MODE=WAIT"\r\nset "STAGER_MSG={msg}"\r\n'

            new_status = "winpe_ready" if cur_status in {"discovered", "winpe_ready"} else cur_status
            msg = (
                "In WinPE bereit – wartet auf [Jetzt Stagen] im Web-UI"
                if new_status == "winpe_ready"
                else f"Status: {new_status} (nicht erneut scharfgeschaltet)"
            )
            conn.execute(
                """
                UPDATE hosts SET
                    ip_address = ?, stage_token = '', stage_token_expires_at = 0,
                    status = ?, status_message = ?, last_seen_at = ?
                WHERE id = ?
                """,
                (client_ip, new_status, msg, ts, host["id"]),
            )
            return f'set "STAGER_MODE=WAIT"\r\nset "STAGER_MSG={msg}"\r\n'

        # 3. Bekannter Host IST scharfgeschaltet (armed = 1) -> Profil & ISO pruefen und kurzlebigen Einmal-Token ausstellen
        p_row = (
            conn.execute("SELECT * FROM profiles WHERE id = ?", (host["profile_id"],)).fetchone()
            if host.get("profile_id")
            else conn.execute("SELECT * FROM profiles ORDER BY id ASC LIMIT 1").fetchone()
        )
        if not p_row:
            return 'set "STAGER_MODE=WAIT"\r\nset "STAGER_MSG=Kein Staging-Profil zugewiesen"\r\n'

        profile = dict(p_row)
        iso = resolve_iso_for_profile(conn, profile)
        if not iso:
            return 'set "STAGER_MODE=WAIT"\r\nset "STAGER_MSG=Kein extrahiertes Windows-ISO auf dem Server gefunden"\r\n'

        token = secrets.token_hex(24)
        exp = now_ts + STAGE_TOKEN_TTL_SEC
        hostname = sanitize_hostname(host.get("hostname", ""), norm_mac)
        conn.execute(
            """
            UPDATE hosts SET
                ip_address = ?,
                stage_token = ?,
                stage_token_expires_at = ?,
                status = 'armed',
                last_seen_at = ?
            WHERE id = ?
            """,
            (client_ip, token, exp, ts, host["id"]),
        )
        disk_id = max(0, int(profile.get("target_disk_id") or 0))
        return (
            'set "STAGER_MODE=INSTALL"\r\n'
            f'set "STAGER_HOSTNAME={hostname}"\r\n'
            f'set "STAGER_ISO_SLUG={iso["slug"]}"\r\n'
            f'set "STAGER_DISK_ID={disk_id}"\r\n'
            f'set "STAGER_TOKEN={token}"\r\n'
        )


@app.get("/api/boot/unattend.xml")
def boot_unattend_xml(mac: str = Query(...), token: str = Query(...)):
    try:
        norm_mac = normalize_mac(mac)
    except ValueError:
        raise HTTPException(status_code=400, detail="Ungueltige MAC")

    settings = get_settings()
    ts = now_str()
    now_ts = time.time()

    with get_conn() as conn:
        h_row = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm_mac,)).fetchone()
        if not h_row:
            raise HTTPException(status_code=404, detail="Host nicht registriert")
        host = dict(h_row)

        # Zwingend pruefen: Host muss aktiv scharfgeschaltet ODER im gueltigen default_profile-Countdown sein
        is_armed_ready = int(host.get("armed") or 0) == 1 and host.get("status") == "armed"
        is_countdown_ready = (
            host.get("status") == "countdown_pending"
            and settings.get("unknown_mac_mode") == "default_profile"
        )
        if not (is_armed_ready or is_countdown_ready):
            raise HTTPException(status_code=403, detail="Host ist nicht fuer den XML-Abruf freigegeben.")

        expected_tok = host.get("stage_token") or ""
        token_exp = float(host.get("stage_token_expires_at") or 0)
        if not expected_tok or not secrets.compare_digest(expected_tok, token or ""):
            raise HTTPException(status_code=403, detail="Ungueltiger Staging-Token")
        if token_exp < now_ts:
            conn.execute(
                "UPDATE hosts SET stage_token = '', stage_token_expires_at = 0 WHERE id = ?",
                (host["id"],),
            )
            raise HTTPException(status_code=403, detail="Staging-Token abgelaufen")

        p_row = (
            conn.execute("SELECT * FROM profiles WHERE id = ?", (host["profile_id"],)).fetchone()
            if host.get("profile_id")
            else conn.execute("SELECT * FROM profiles ORDER BY id ASC LIMIT 1").fetchone()
        )
        if not p_row:
            raise HTTPException(status_code=400, detail="Profil fehlt")
        profile = dict(p_row)
        iso = resolve_iso_for_profile(conn, profile)

        # Separater Fortschritts-Token fuer /api/boot/progress (kann KEIN unattend.xml abrufen!)
        progress_token = secrets.token_hex(24)
        progress_exp = now_ts + PROGRESS_TOKEN_TTL_SEC

        new_logs = append_host_log_text(
            host.get("logs_text", ""),
            f"[{ts}] autounattend.xml einmalig ausgeliefert -> Windows Setup gestartet (Profil: {profile['name']})\n",
        )

        # Atomarer Einmal-Abruf: stage_token sofort loeschen & armed = 0 setzen (kein zweiter Download moeglich!)
        cur = conn.execute(
            """
            UPDATE hosts SET
                armed = 0,
                stage_token = '',
                stage_token_expires_at = 0,
                progress_token = ?,
                progress_token_expires_at = ?,
                status = 'installing_os',
                progress_pct = 10,
                status_message = 'Windows Setup gestartet (Partitionierung & WIM-Installation)...',
                last_seen_at = ?,
                logs_text = ?
            WHERE id = ? AND stage_token = ?
            """,
            (progress_token, progress_exp, ts, new_logs, host["id"], expected_tok),
        )
        if cur.rowcount != 1:
            raise HTTPException(status_code=409, detail="Staging-Token wurde bereits verbraucht.")

        host_for_xml = {**host, "progress_token": progress_token}
        rmm_target = get_rmm_target(profile.get("rmm_target_id"))
        xml_str = build_autounattend_xml(
            host_for_xml, profile, settings, iso=iso, redact_secrets=False, rmm_target=rmm_target
        )

    return Response(content=xml_str.encode("utf-8"), media_type="application/xml; charset=utf-8")


@app.post("/api/boot/progress")
def boot_progress(payload: BootProgressPayload, request: Request):
    try:
        norm_mac = normalize_mac(payload.mac)
    except ValueError:
        raise HTTPException(status_code=400, detail="Ungueltige MAC")

    client_ip = request.client.host if request.client else ""
    ts = now_str()
    now_ts = time.time()

    with get_conn() as conn:
        h_row = conn.execute("SELECT * FROM hosts WHERE mac = ?", (norm_mac,)).fetchone()
        if not h_row:
            raise HTTPException(status_code=404, detail="Host unbekannt")
        host = dict(h_row)

        if host.get("status") not in {"installing_os", "provisioning_choco"}:
            raise HTTPException(status_code=403, detail="Host befindet sich nicht im aktiven Staging.")

        expected_tok = host.get("progress_token") or ""
        tok_exp = float(host.get("progress_token_expires_at") or 0)
        if not expected_tok or not secrets.compare_digest(expected_tok, payload.token or ""):
            raise HTTPException(status_code=403, detail="Progress-Token ungueltig")
        if tok_exp < now_ts:
            conn.execute(
                "UPDATE hosts SET progress_token = '', progress_token_expires_at = 0 WHERE id = ?",
                (host["id"],),
            )
            raise HTTPException(status_code=403, detail="Progress-Token abgelaufen")

        allowed_statuses = {"installing_os", "provisioning_choco", "completed", "failed"}
        st = payload.status if payload.status in allowed_statuses else "provisioning_choco"
        pct = max(0, min(100, int(payload.progress_pct)))
        msg = (payload.message or "").strip()[:400]
        new_logs = append_host_log_text(host.get("logs_text", ""), f"[{ts}] ({pct}%) {msg}\n")

        # Bei Abschluss oder Fehler Progress-Token sofort invalidieren
        clear_tok = st in {"completed", "failed"}
        conn.execute(
            """
            UPDATE hosts SET
                ip_address = CASE WHEN ? != '' THEN ? ELSE ip_address END,
                status = ?,
                progress_pct = ?,
                status_message = ?,
                progress_token = CASE WHEN ? THEN '' ELSE progress_token END,
                progress_token_expires_at = CASE WHEN ? THEN 0 ELSE progress_token_expires_at END,
                last_seen_at = ?,
                logs_text = ?
            WHERE id = ?
            """,
            (client_ip, client_ip, st, pct, msg, clear_tok, clear_tok, ts, new_logs, host["id"]),
        )
    return {"ok": True}
