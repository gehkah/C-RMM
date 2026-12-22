import json
import re
import ssl
from typing import Any, Dict, List, Optional

from app.db import DEFAULT_BASE_URL, get_conn, get_data_dir, get_rmm_target, list_rmm_targets, now_str

SAFE_PKG_ID_RE = re.compile(r"^[a-zA-Z0-9]+([a-zA-Z0-9.\-_]*[a-zA-Z0-9]+)?$")

# Offline-Basis-Eintraege, falls vor dem ersten Live-Sync Profile erstellt werden
FALLBACK_CORE_PACKAGES: List[Dict[str, Any]] = [
    {"id": "crmm-agent", "name": "RMM-Agent und Software-Kiosk", "version": "latest", "category": "00. RMM Core (Pflicht)",
     "description": "Pflichtpaket: Windows-Dienst des RMM und Kiosk fuer Benutzer.", "sizeMb": 0.1},
    {"id": "rustdesk-managed", "name": "RustDesk (Fernwartung)", "version": "latest", "category": "02. Remoting & Fernwartung",
     "description": "RustDesk, vorkonfiguriert fuer den Server dieser Installation.", "sizeMb": 26.0},
]

# Optional: eigene CA des RMM-Servers (Installationen mit --tls internal)
RMM_CA_FILE = get_data_dir() / "config" / "rmm-ca.crt"


def tls_context() -> ssl.SSLContext:
    context = ssl.create_default_context()
    if RMM_CA_FILE.is_file():
        context.load_verify_locations(cafile=str(RMM_CA_FILE))
    return context


def validate_package_ids(packages: List[str], enforce_kiosk: bool = True) -> List[str]:
    seen = set()
    cleaned: List[str] = []
    if enforce_kiosk:
        cleaned.append("crmm-agent")
        seen.add("crmm-agent")

    for raw in packages or []:
        pkg = (raw or "").strip()
        if not pkg:
            continue
        if not SAFE_PKG_ID_RE.match(pkg) or "--" in pkg:
            raise ValueError(f"Ungueltige Paket-ID: '{pkg}'")
        low = pkg.lower()
        if low not in seen:
            seen.add(low)
            cleaned.append(pkg)
    return cleaned


def ensure_seed_catalog(rmm_target_id: Optional[int] = None) -> None:
    target_ids: List[int] = []
    if rmm_target_id is not None:
        target_ids = [int(rmm_target_id)]
    else:
        targets = list_rmm_targets()
        target_ids = [int(t["id"]) for t in targets] if targets else [1]

    ts = now_str()
    with get_conn() as conn:
        for tid in target_ids:
            cnt = conn.execute(
                "SELECT COUNT(*) FROM catalog_cache WHERE rmm_target_id = ?",
                (tid,),
            ).fetchone()[0]
            if cnt == 0:
                for item in FALLBACK_CORE_PACKAGES:
                    conn.execute(
                        """
                        INSERT OR IGNORE INTO catalog_cache (rmm_target_id, id, name, version, category, description, size_mb, synced_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            tid,
                            item["id"],
                            item["name"],
                            item["version"],
                            item["category"],
                            item["description"],
                            float(item.get("sizeMb", 0.0)),
                            ts,
                        ),
                    )


async def sync_catalog_for_target(rmm_target_id: Optional[int] = None) -> Dict[str, Any]:
    import httpx

    target = get_rmm_target(rmm_target_id)
    tid = int(target["id"])
    target_name = str(target.get("name") or f"RMM #{tid}")
    base_url = str(target.get("choco_base_url") or DEFAULT_BASE_URL).rstrip("/")
    candidates = [
        f"{base_url}/catalog.json",
    ]
    last_err = ""
    raw_items: Optional[List[Dict[str, Any]]] = None
    used_url = ""

    # Strikte TLS-Zertifikatspruefung gegen System-CA-Bundle (wie CrmmAgent SslPolicyErrors.None)
    async with httpx.AsyncClient(timeout=25.0, verify=tls_context(), follow_redirects=True) as client:
        for url in candidates:
            try:
                resp = await client.get(url, headers={"User-Agent": "CRMM-WindowsStager"})
                if resp.status_code == 200:
                    text = resp.text.lstrip("\ufeff")
                    data = json.loads(text)
                    if isinstance(data, dict):
                        for k in ("packages", "items", "data", "catalog"):
                            if isinstance(data.get(k), list):
                                data = data[k]
                                break
                    if isinstance(data, list) and len(data) > 0:
                        raw_items = data
                        used_url = url
                        break
                    last_err = f"{url} lieferte leere oder ungueltige JSON-Liste"
                else:
                    last_err = f"{url} antwortete mit HTTP {resp.status_code}"
            except Exception as exc:
                last_err = f"{url}: {exc}"

    if not raw_items:
        ensure_seed_catalog(tid)
        return {
            "ok": False,
            "rmm_target_id": tid,
            "rmm_target_name": target_name,
            "base_url": base_url,
            "error": f"Live-Sync von {base_url} fehlgeschlagen ({last_err}). Lokaler Basis-Katalog bleibt aktiv.",
            "count": get_catalog_stats(tid)["total_packages"],
        }

    ts = now_str()
    rows_to_insert = []
    seen_ids = set()
    for entry in raw_items:
        if not isinstance(entry, dict):
            continue
        pkg_id = str(entry.get("id") or "").strip()
        if not pkg_id or not SAFE_PKG_ID_RE.match(pkg_id):
            continue
        low = pkg_id.lower()
        if low in seen_ids:
            continue
        seen_ids.add(low)
        cat = str(entry.get("category") or "41. Sonstige Tools & Utilities").strip()
        if low == "crmm-agent":
            cat = "00. RMM Core (Pflicht)"
        rows_to_insert.append(
            (
                tid,
                pkg_id,
                str(entry.get("name") or pkg_id).strip(),
                str(entry.get("version") or "latest").strip(),
                cat,
                str(entry.get("description") or "").strip(),
                float(entry.get("sizeMb") or 0.0),
                ts,
            )
        )

    if "crmm-agent" not in seen_ids:
        core = FALLBACK_CORE_PACKAGES[0]
        rows_to_insert.insert(
            0,
            (
                tid,
                core["id"],
                core["name"],
                core["version"],
                core["category"],
                core["description"],
                float(core["sizeMb"]),
                ts,
            ),
        )

    with get_conn() as conn:
        conn.execute("DELETE FROM catalog_cache WHERE rmm_target_id = ?", (tid,))
        conn.executemany(
            """
            INSERT INTO catalog_cache (rmm_target_id, id, name, version, category, description, size_mb, synced_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows_to_insert,
        )

    return {
        "ok": True,
        "rmm_target_id": tid,
        "rmm_target_name": target_name,
        "base_url": base_url,
        "source_url": used_url,
        "count": len(rows_to_insert),
        "synced_at": ts,
    }


async def sync_all_rmm_catalogs() -> Dict[str, Any]:
    targets = list_rmm_targets()
    results = []
    for t in targets:
        res = await sync_catalog_for_target(int(t["id"]))
        results.append(res)
    ok_results = [r for r in results if r.get("ok")]
    errors = [r.get("error", "") for r in results if not r.get("ok")]
    return {
        "ok": len(ok_results) > 0,
        "results": results,
        "count": sum(int(r.get("count") or 0) for r in ok_results),
        "error": " | ".join(errors) if errors else "",
    }


async def sync_catalog(rmm_target_id: Optional[int] = None) -> Dict[str, Any]:
    if rmm_target_id is not None:
        return await sync_catalog_for_target(rmm_target_id)
    return await sync_all_rmm_catalogs()


def search_catalog(
    query: str = "",
    category: str = "",
    limit: int = 250,
    rmm_target_id: Optional[int] = None,
) -> Dict[str, Any]:
    target = get_rmm_target(rmm_target_id)
    tid = int(target["id"])
    ensure_seed_catalog(tid)

    q = (query or "").strip().lower()
    cat = (category or "").strip()

    sql = (
        "SELECT id, name, version, category, description, size_mb, synced_at "
        "FROM catalog_cache WHERE rmm_target_id = ?"
    )
    params: List[Any] = [tid]

    if cat:
        sql += " AND category = ?"
        params.append(cat)

    if q:
        sql += " AND (LOWER(id) LIKE ? OR LOWER(name) LIKE ? OR LOWER(description) LIKE ?)"
        like = f"%{q}%"
        params.extend([like, like, like])

    sql += """
        ORDER BY
            CASE
                WHEN LOWER(id) = 'crmm-agent' THEN 0
                WHEN LOWER(id) = 'rustdesk-managed' THEN 1
                WHEN LOWER(id) = ? THEN 2
                ELSE 3
            END,
            category ASC,
            id ASC
        LIMIT ?
    """
    params.extend([q, max(1, min(limit, 1000))])

    with get_conn() as conn:
        items = [dict(r) for r in conn.execute(sql, params).fetchall()]
        cats = [
            dict(r)
            for r in conn.execute(
                "SELECT category, COUNT(*) AS count FROM catalog_cache WHERE rmm_target_id = ? GROUP BY category ORDER BY category ASC",
                (tid,),
            ).fetchall()
        ]
        meta = conn.execute(
            "SELECT COUNT(*) AS total, MAX(synced_at) AS last_sync FROM catalog_cache WHERE rmm_target_id = ?",
            (tid,),
        ).fetchone()

    return {
        "rmm_target_id": tid,
        "rmm_target_name": target.get("name", ""),
        "choco_base_url": target.get("choco_base_url", ""),
        "items": items,
        "categories": cats,
        "total_packages": meta["total"] if meta else 0,
        "last_sync": meta["last_sync"] if meta else "",
    }


def get_catalog_stats(rmm_target_id: Optional[int] = None) -> Dict[str, Any]:
    ensure_seed_catalog(rmm_target_id)
    target = get_rmm_target(rmm_target_id)
    tid = int(target["id"])
    with get_conn() as conn:
        meta = conn.execute(
            "SELECT COUNT(*) AS total, COUNT(DISTINCT category) AS categories, MAX(synced_at) AS last_sync "
            "FROM catalog_cache WHERE rmm_target_id = ?",
            (tid,),
        ).fetchone()
        per_target_rows = conn.execute(
            "SELECT rmm_target_id, COUNT(*) AS total, MAX(synced_at) AS last_sync "
            "FROM catalog_cache GROUP BY rmm_target_id"
        ).fetchall()
    by_target = {
        str(r["rmm_target_id"]): {"total_packages": r["total"], "last_sync": r["last_sync"] or ""}
        for r in per_target_rows
    }
    return {
        "rmm_target_id": tid,
        "rmm_target_name": target.get("name", ""),
        "total_packages": meta["total"] if meta else 0,
        "total_categories": meta["categories"] if meta else 0,
        "last_sync": meta["last_sync"] if meta else "",
        "by_target": by_target,
    }
