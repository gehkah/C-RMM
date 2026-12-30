#!/usr/bin/env python3
"""
ReleaseVault zero-dependency Python CLI helper (for AI agents & local folders).

Usage:
  python push_release.py diff --dir ./my-project --server https://rv.example.com --project my-project --token rvt_...
  python push_release.py push --dir ./my-project --server https://rv.example.com --project my-project --token rvt_... \
      --version v1.2.0 --summary "Fix login redirect" --note "## Changes\n- Fixed login redirect"
"""

import argparse
import fnmatch
import hashlib
import io
import json
import locale
import os
import re
import posixpath
import ssl
import subprocess
import sys
import tarfile
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

# Messages follow the language of the system: German or English
_LANG = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or (locale.getlocale()[0] or "")
GERMAN = _LANG.lower().startswith(("de", "german"))


def tr(de: str, en: str) -> str:
    return de if GERMAN else en


EMBEDDED_MANIFEST_NAME = ".releasevault-manifest.json"
DEFAULT_IGNORES = [
    ".git", ".git/**", ".svn", ".svn/**", ".hg", ".hg/**",
    "node_modules", "node_modules/**", "__pycache__", "__pycache__/**",
    ".DS_Store", "Thumbs.db", ".releasevault.json", EMBEDDED_MANIFEST_NAME,
    ".releasevault-backups", ".releasevault-backups/**", ".releasevault-state.json",
]

# These files stop an upload unless they are ignored (same list as in push_release.ps1)
SECRET_GUARD = ["*.key", "*.pfx", "*.p12", "*.pwd", "*.sqlite", "*.sqlite3", ".env", ".master.key"]


def file_mode(path: str, st: os.stat_result) -> int:
    if os.name != "nt":
        return st.st_mode & 0o777
    return 0o755 if path.endswith((".sh", ".py")) else 0o644  # Windows has no executable bit


def strip_root(path: str) -> str:
    """Removes a leading "./" or "/", never the dot of ".env"."""
    return re.sub(r"^(\./|/)+", "", path)


def load_ignore_file(path: str) -> list[str]:
    if not os.path.isfile(path):
        return []
    out = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or line.startswith("!"):
                continue
            line = strip_root(line)
            out.append(line)
            if line.endswith("/"):
                trimmed = line.rstrip("/")
                out.extend([trimmed, trimmed + "/**"])
    return out


def match_any(rel_path: str, patterns: list[str]) -> bool:
    rel = strip_root(rel_path.replace("\\", "/"))
    if not rel or rel == ".":
        return False
    segments = rel.split("/")
    for raw in patterns:
        p = strip_root(raw.strip().replace("\\", "/")).rstrip("/")
        if not p:
            continue
        if rel == p or rel.startswith(p + "/"):
            return True
        if p.endswith("/**"):
            prefix = p[:-3]
            if rel == prefix or rel.startswith(prefix + "/"):
                return True
        if fnmatch.fnmatch(rel, p):
            return True
        if "/" not in p and any(fnmatch.fnmatch(seg, p) for seg in segments):
            return True
    return False


def hash_file(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def compute_root_hash(files: list[dict]) -> str:
    h = hashlib.sha256()
    for f in sorted(files, key=lambda x: x["path"]):
        if f.get("is_symlink"):
            line = f"L:{f['path']}:{f['link_target']}:{f['sha256']}\n"
        else:
            line = f"F:{f['path']}:{f['size']}:{f['sha256']}\n"
        h.update(line.encode("utf-8"))
    return h.hexdigest()


def build_manifest(root_dir: str, extra_ignore: list[str], allow_secrets: bool = False) -> dict:
    abs_root = os.path.abspath(root_dir)
    patterns = list(DEFAULT_IGNORES)
    patterns.extend(load_ignore_file(os.path.join(abs_root, ".gitignore")))
    patterns.extend(load_ignore_file(os.path.join(abs_root, ".releasevaultignore")))
    patterns.extend(extra_ignore)

    files = []
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(abs_root):
        rel_dir = os.path.relpath(dirpath, abs_root).replace("\\", "/")
        if rel_dir == ".":
            rel_dir = ""
        # Prune ignored directories in-place
        dirnames[:] = sorted(
            d for d in dirnames
            if not match_any(posixpath.join(rel_dir, d) if rel_dir else d, patterns)
        )
        for fname in sorted(filenames):
            rel = posixpath.join(rel_dir, fname) if rel_dir else fname
            if match_any(rel, patterns):
                continue
            if not allow_secrets and match_any(rel, SECRET_GUARD):
                raise SystemExit(tr(f"SICHERHEITS-STOPP: '{rel}' ist nicht in .releasevaultignore ausgeschlossen.", f"SECURITY STOP: '{rel}' is not excluded in .releasevaultignore."))
            full = os.path.join(dirpath, fname)
            st = os.lstat(full)
            if os.path.islink(full):
                target = os.readlink(full)
                digest = hashlib.sha256(("symlink:" + target).encode("utf-8")).hexdigest()
                files.append({
                    "path": rel,
                    "size": len(target),
                    "sha256": digest,
                    "mode": file_mode(rel, st),
                    "is_symlink": True,
                    "link_target": target,
                })
            elif os.path.isfile(full):
                digest, size = hash_file(full)
                total_bytes += size
                files.append({
                    "path": rel,
                    "size": size,
                    "sha256": digest,
                    "mode": file_mode(rel, st),
                })

    files.sort(key=lambda x: x["path"])
    return {
        "schema_version": "1",
        "created_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "files": files,
        "total_files": len(files),
        "total_bytes": total_bytes,
        "root_hash": compute_root_hash(files),
    }


def create_tar_gz_bytes(root_dir: str, manifest: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        m_bytes = json.dumps(manifest, indent=2).encode("utf-8")
        mi = tarfile.TarInfo(name=EMBEDDED_MANIFEST_NAME)
        mi.size = len(m_bytes)
        mi.mode = 0o644
        mi.mtime = 0
        tar.addfile(mi, io.BytesIO(m_bytes))

        for entry in manifest["files"]:
            rel = entry["path"]
            full = os.path.join(root_dir, *rel.split("/"))
            ti = tarfile.TarInfo(name=rel)
            ti.mode = entry["mode"] or 0o644
            if entry.get("is_symlink"):
                ti.type = tarfile.SYMTYPE
                ti.linkname = entry["link_target"]
                tar.addfile(ti)
            else:
                ti.size = entry["size"]
                ti.mtime = int(os.path.getmtime(full))
                with open(full, "rb") as f:
                    tar.addfile(ti, f)
    return buf.getvalue()


def make_ssl_context(insecure: bool):
    if not insecure:
        return None
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def load_local_config(root_dir: str, server: str, project: str) -> tuple[str, str, list[str]]:
    cfg_path = os.path.join(root_dir, ".releasevault.json")
    cfg = {}
    if os.path.isfile(cfg_path):
        with open(cfg_path, "r", encoding="utf-8") as f:
            cfg = json.load(f)
    srv = (server or cfg.get("server_url") or os.environ.get("RV_SERVER_URL") or "").rstrip("/")
    proj = project or cfg.get("project") or ""
    extra_ignore = cfg.get("ignore") or []
    if not srv or not proj:
        raise SystemExit(tr("Fehler: --server und --project (oder .releasevault.json) erforderlich.", "Error: --server and --project (or .releasevault.json) required."))
    return srv, proj, extra_ignore


def encode_multipart(fields: dict[str, str], file_field: str, filename: str, file_bytes: bytes) -> tuple[bytes, str]:
    boundary = "----ReleaseVaultBoundary" + uuid.uuid4().hex
    parts = []
    for k, v in fields.items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
            f"{v}\r\n".encode("utf-8")
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
        f"Content-Type: application/gzip\r\n\r\n".encode("utf-8")
    )
    parts.append(file_bytes)
    parts.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def cmd_diff(args):
    srv, proj, extra_ignore = load_local_config(args.dir, args.server, args.project)
    token = args.token or os.environ.get("RV_TOKEN", "")
    if not token:
        raise SystemExit(tr("Fehler: --token oder RV_TOKEN erforderlich.", "Error: --token or RV_TOKEN required."))
    local_m = build_manifest(args.dir, extra_ignore, args.allow_secrets)

    req = urllib.request.Request(
        f"{srv}/api/v1/projects/{proj}/latest-manifest",
        headers={"Authorization": f"Bearer {token}", "X-RV-Lang": tr("de", "en")},
    )
    with urllib.request.urlopen(req, context=make_ssl_context(args.insecure)) as resp:
        data = json.loads(resp.read().decode("utf-8"))

    remote_m = data.get("manifest")
    old_map = {f["path"]: f for f in (remote_m.get("files", []) if remote_m else [])}
    new_map = {f["path"]: f for f in local_m["files"]}

    added = [p for p in new_map if p not in old_map]
    modified = [p for p in new_map if p in old_map and new_map[p]["sha256"] != old_map[p]["sha256"]]
    deleted = [p for p in old_map if p not in new_map]

    prev = data.get("version_tag") or "(erstes Release)"
    print(tr(f"Vergleich gegen {prev}: +{len(added)} neu, ~{len(modified)} geändert, -{len(deleted)} entfernt", f"Compared with {prev}: +{len(added)} new, ~{len(modified)} changed, -{len(deleted)} removed"))
    for p in sorted(added):
        print(f"  + {p}")
    for p in sorted(modified):
        print(f"  ~ {p}")
    for p in sorted(deleted):
        print(f"  - {p}")


def cmd_push(args):
    srv, proj, extra_ignore = load_local_config(args.dir, args.server, args.project)
    token = args.token or os.environ.get("RV_TOKEN", "")
    if not token:
        raise SystemExit(tr("Fehler: --token oder RV_TOKEN erforderlich.", "Error: --token or RV_TOKEN required."))

    note = args.note or ""
    if args.note_file:
        with open(args.note_file, "r", encoding="utf-8") as f:
            note = f.read()

    version = args.version or ("v" + datetime.now(timezone.utc).strftime("%Y.%m.%d-%H%M%S"))
    manifest = build_manifest(args.dir, extra_ignore, args.allow_secrets)
    archive_bytes = create_tar_gz_bytes(args.dir, manifest)
    archive_sha = hashlib.sha256(archive_bytes).hexdigest()

    git_commit = ""
    try:
        git_commit = subprocess.check_output(
            ["git", "-C", args.dir, "rev-parse", "--short=12", "HEAD"],
            stderr=subprocess.DEVNULL,
        ).decode("utf-8").strip()
    except Exception:
        pass

    print(tr(f"Paketiert: {manifest['total_files']} Dateien, {len(archive_bytes)/1024:.1f} KB (SHA-256: {archive_sha[:12]}...)", f"Packed: {manifest['total_files']} files, {len(archive_bytes)/1024:.1f} KB (SHA-256: {archive_sha[:12]}...)"))

    body, content_type = encode_multipart(
        {
            "version_tag": version,
            "change_summary": args.summary or "",
            "change_note": note,
            "source_type": "cli",
            "git_commit": git_commit,
        },
        "archive",
        f"{version}.tar.gz",
        archive_bytes,
    )

    req = urllib.request.Request(
        f"{srv}/api/v1/projects/{proj}/releases",
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bearer {token}",
            "X-RV-Lang": tr("de", "en"),
            "Content-Type": content_type,
        },
    )
    try:
        with urllib.request.urlopen(req, context=make_ssl_context(args.insecure)) as resp:
            res = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        raise SystemExit(tr(f"Upload fehlgeschlagen (HTTP {e.code}): {err_body}", f"Upload failed (HTTP {e.code}): {err_body}"))

    rel = res.get("release", {})
    print(tr(f"Entwurf erfolgreich erstellt: {rel.get('version_tag')} (ID: {rel.get('id')}, Status: {rel.get('status')})", f"Draft created: {rel.get('version_tag')} (ID: {rel.get('id')}, status: {rel.get('status')})"))
    print(tr(f"Review-URL: {res.get('review_url')}", f"Review URL: {res.get('review_url')}"))


def cmd_create(args):
    cfg_path = os.path.join(args.dir, ".releasevault.json")
    srv = (args.server or os.environ.get("RV_SERVER_URL") or "").rstrip("/")
    token = args.token or os.environ.get("RV_TOKEN", "")
    if not srv or not token:
        raise SystemExit(tr("Fehler: --server und --token (oder RV_SERVER_URL und RV_TOKEN) erforderlich.", "Error: --server and --token (or RV_SERVER_URL and RV_TOKEN) required."))
    if os.path.exists(cfg_path):
        raise SystemExit(tr(f"Der Ordner gehört bereits zu einem Projekt: {cfg_path}", f"The folder already belongs to a project: {cfg_path}"))
    req = urllib.request.Request(
        f"{srv}/api/v1/client/projects",
        data=json.dumps({"name": args.name, "slug": args.project, "project_type": args.type}).encode("utf-8"),
        method="POST",
        headers={"Authorization": f"Bearer {token}", "X-RV-Lang": tr("de", "en"), "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, context=make_ssl_context(args.insecure)) as resp:
            slug = json.loads(resp.read().decode("utf-8"))["project"]["slug"]
    except urllib.error.HTTPError as e:
        detail = e.read().decode('utf-8', errors='replace')
        raise SystemExit(tr(f"Anlegen fehlgeschlagen (HTTP {e.code}): {detail}", f"Creating failed (HTTP {e.code}): {detail}"))
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump({"server_url": srv, "project": slug}, f, indent=2)
    print(tr(f"Projekt angelegt: {srv}/projects/{slug}", f"Project created: {srv}/projects/{slug}"))


def main():
    p = argparse.ArgumentParser(description="ReleaseVault Python CLI Helper")
    sub = p.add_subparsers(dest="cmd", required=True)

    for name in ("create", "diff", "push"):
        sp = sub.add_parser(name)
        sp.add_argument("--dir", default=".", help=tr("Projektordner", "project folder"))
        sp.add_argument("--server", default="", help="ReleaseVault URL")
        sp.add_argument("--project", default="", help=tr("Projekt-Slug", "project slug"))
        sp.add_argument("--token", default="", help=tr("API-Token (oder RV_TOKEN)", "API token (or RV_TOKEN)"))
        sp.add_argument("--insecure", action="store_true", help=tr("Selbstsignierte Zertifikate erlauben", "allow self-signed certificates"))
        sp.add_argument("--allow-secrets", action="store_true", help=tr("Dateien wie .env oder *.key trotzdem hochladen", "upload files such as .env or *.key anyway"))
        if name == "create":
            sp.add_argument("--name", required=True, help=tr("Projektname", "project name"))
            sp.add_argument("--type", default="web", choices=["web", "scripts", "chocolatey", "docker", "dotnet", "iis", "config"])
        if name == "push":
            sp.add_argument("--version", default="", help=tr("Version-Tag (z. B. v1.0.0)", "version tag (e.g. v1.0.0)"))
            sp.add_argument("--summary", default="", help=tr("Kurze Zusammenfassung", "short summary"))
            sp.add_argument("--note", default="", help=tr("Change-Notiz (Markdown)", "change note (Markdown)"))
            sp.add_argument("--note-file", default="", help=tr("Pfad zur Markdown-Change-Notiz", "path to the Markdown change note"))

    args = p.parse_args()
    if args.cmd == "create":
        cmd_create(args)
    elif args.cmd == "diff":
        cmd_diff(args)
    else:
        cmd_push(args)


if __name__ == "__main__":
    main()
