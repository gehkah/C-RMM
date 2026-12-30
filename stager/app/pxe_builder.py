import json
import logging
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.db import (
    get_conn,
    get_data_dir,
    get_settings,
    now_str,
    update_settings,
    validate_setting_value,
)
from app.i18n import winpe_screen

logger = logging.getLogger("windowsstager.pxe")

SAFE_SMB_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
UNSAFE_CMD_CHARS_RE = re.compile(r'[\r\n\x00"&|<>!%^]')
WINPESHL_INI_CONTENT = (
    "[LaunchApps]\r\n"
    "%SYSTEMROOT%\\System32\\cmd.exe, /k X:\\Windows\\System32\\stager-boot.cmd\r\n"
)

_iso_scan_lock = threading.Lock()
_iso_scan_state: Dict[str, Any] = {
    "running": False,
    "last_error": "",
    "last_finished_at": "",
}


def slugify_iso(filename: str) -> str:
    stem = Path(filename).stem.lower()
    slug = re.sub(r"[^a-z0-9]+", "-", stem).strip("-")
    return slug or "win-iso"


def allocate_unique_slug(filename: str, existing_by_filename: Dict[str, str], used_slugs: set) -> str:
    if filename in existing_by_filename:
        return existing_by_filename[filename]
    base = slugify_iso(filename)
    candidate = base
    suffix = 2
    while candidate in used_slugs:
        candidate = f"{base}-{suffix}"
        suffix += 1
    used_slugs.add(candidate)
    return candidate


def guess_os_family(filename: str, editions: List[Dict[str, Any]]) -> str:
    combined = (filename + " " + json.dumps(editions)).lower()
    if "server" in combined or "2022" in combined or "2025" in combined:
        return "srv2022"
    return "win11"


def find_case_insensitive(root: Path, rel_parts: List[str]) -> Optional[Path]:
    cur = root
    for part in rel_parts:
        if not cur.is_dir():
            return None
        target = part.lower()
        match = next((c for c in cur.iterdir() if c.name.lower() == target), None)
        if match is None:
            return None
        cur = match
    return cur


def get_smb_credentials() -> Dict[str, str]:
    creds_path = get_data_dir() / "config" / "smb_credentials.json"
    if creds_path.exists():
        try:
            data = json.loads(creds_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return {
                    "username": str(data.get("username") or "stager").strip(),
                    "password": str(data.get("password") or "").strip(),
                }
        except Exception as exc:
            logger.warning("Konnte smb_credentials.json nicht lesen: %s", exc)
    return {"username": "stager", "password": "CHANGE_ON_CONTAINER_START"}


def _wimlib_env() -> Dict[str, str]:
    env = dict(os.environ)
    env["WIMLIB_IMAGEX_IGNORE_CASE"] = "1"
    return env


def _prepare_winpe_curl_files(boot_wim_path: Path, iso_root: Optional[Path], tmp_path: Path) -> List[str]:
    """
    Stellt sicher, dass curl.exe (und benoetigte System-DLLs) fuer WinPE verfuegbar sind:
      - Prueft boot.wim case-insensitiv (WIMLIB_IMAGEX_IGNORE_CASE=1)
      - Extrahiert bei Bedarf Microsoft-signiertes curl.exe direkt aus install.wim/install.esd
      - Stellt curl.exe zusaetzlich unter /data/smb/tools (Z:\\tools\\curl.exe) bereit
      - Liefert wimlib-update add-Kommandos fuer boot.wim zurueck
    """
    add_cmds: List[str] = []
    wenv = _wimlib_env()
    try:
        info_out = subprocess.run(
            ["wimlib-imagex", "info", str(boot_wim_path)],
            capture_output=True,
            text=True,
            env=wenv,
            check=False,
        ).stdout
        m = re.search(r"Image Count:\s*(\d+)", info_out)
        check_idx = m.group(1) if m else "1"

        dir_proc = subprocess.run(
            ["wimlib-imagex", "dir", str(boot_wim_path), check_idx, "--path=/Windows/System32"],
            capture_output=True,
            text=True,
            env=wenv,
            check=False,
        )
        existing_sys32 = {
            Path(line.strip().replace("\\", "/")).name.lower()
            for line in dir_proc.stdout.splitlines()
            if line.strip()
        }
        if "curl.exe" in existing_sys32:
            return []

        src_install_wim: Optional[Path] = None
        if iso_root and iso_root.is_dir():
            src_install_wim = find_case_insensitive(iso_root, ["sources", "install.wim"]) or find_case_insensitive(
                iso_root, ["sources", "install.esd"]
            )
        if not src_install_wim:
            smb_isos = get_data_dir() / "smb" / "isos"
            if smb_isos.is_dir():
                for cand in sorted(smb_isos.iterdir()):
                    if cand.is_dir():
                        found = find_case_insensitive(cand, ["sources", "install.wim"]) or find_case_insensitive(
                            cand, ["sources", "install.esd"]
                        )
                        if found and found.exists():
                            src_install_wim = found
                            break

        if not src_install_wim or not src_install_wim.exists():
            logger.warning("Kein install.wim/install.esd fuer curl.exe-Extraktion gefunden.")
            return []

        needed_bins = ["curl.exe"]
        for dll in ["wldap32.dll", "crypt32.dll", "sspicli.dll", "bcrypt.dll", "normaliz.dll"]:
            if dll not in existing_sys32:
                needed_bins.append(dll)

        curl_tmp = tmp_path / "curl_bins"
        curl_tmp.mkdir(parents=True, exist_ok=True)
        smb_tools_dir = get_data_dir() / "smb" / "tools"
        smb_tools_dir.mkdir(parents=True, exist_ok=True)

        for bin_name in needed_bins:
            ext_proc = subprocess.run(
                [
                    "wimlib-imagex",
                    "extract",
                    str(src_install_wim),
                    "1",
                    f"/Windows/System32/{bin_name}",
                    f"--dest-dir={curl_tmp}",
                    "--no-acls",
                ],
                capture_output=True,
                text=True,
                env=wenv,
                check=False,
            )
            extracted_bin = next(
                (p for p in curl_tmp.rglob("*") if p.is_file() and p.name.lower() == bin_name.lower()),
                None,
            )
            if ext_proc.returncode == 0 and extracted_bin and extracted_bin.exists():
                add_cmds.append(f"add '{extracted_bin}' '/Windows/System32/{bin_name}'\n")
                shutil.copy2(extracted_bin, smb_tools_dir / bin_name)
                logger.info("WinPE-Ergaenzung aus %s injiziert: /Windows/System32/%s", src_install_wim.name, bin_name)
            else:
                logger.warning(
                    "Konnte %s nicht aus %s extrahieren (rc=%s): %s",
                    bin_name,
                    src_install_wim,
                    ext_proc.returncode,
                    (ext_proc.stderr or "").strip(),
                )

        if os.name != "nt":
            subprocess.run(["chmod", "-R", "a+rX", str(smb_tools_dir)], check=False)
    except Exception as exc:
        logger.warning("Automatische curl.exe-Pruefung/Injektion fehlgeschlagen: %s", exc)
    return add_cmds


def build_winpe_stager_boot_cmd(settings: Dict[str, str]) -> str:
    """
    Erzeugt das schlanke, reine CMD-Boot-Skript fuer WinPE (Index 1 & 2 von boot.wim).
    Kommt komplett OHNE optionale WinPE-PowerShell-Pakete aus (nutzt ausschliesslich Bordmittel
    jeder originalen Windows 11 / Server 2022 boot.wim: wpeinit, ipconfig, getmac, curl.exe, net.exe, drvload.exe).
    """
    server_ip = validate_setting_value("server_ip", settings.get("server_ip", "127.0.0.1"))
    http_port = validate_setting_value("http_port", settings.get("http_port", "8080"))
    smb_creds = get_smb_credentials()
    smb_user = smb_creds.get("username", "stager")
    smb_pass = smb_creds.get("password", "")

    if not SAFE_SMB_USER_RE.match(smb_user):
        raise ValueError("Ungueltiger SMB-Benutzername in smb_credentials.json.")
    if UNSAFE_CMD_CHARS_RE.search(smb_pass):
        raise ValueError("SMB-Passwort enthaelt unzulaessige CMD-Zeichen.")

    lines = [
        "@echo off",
        "setlocal EnableDelayedExpansion",
        "title C'RMM WindowsStager - Secure-Boot PXE Provisioning",
        "color 1F",
        "cls",
        "echo ============================================================================",
        "echo   C'RMM WINDOWSSTAGER - SECURE-BOOT UEFI PXE ENVIRONMENT",
        f"echo   Provisioning-Server: http://{server_ip}:{http_port}  ^|  SMB: \\\\{server_ip}\\stager",
        "echo ============================================================================",
        "echo.",
        "echo [1/5] Initialisiere WinPE Netzwerk-Stack (wpeinit)...",
        "wpeinit.exe",
        "",
        ":: Optional: Falls bereits lokale WinPE-Netzwerktreiber im Image liegen",
        'if exist "X:\\drivers\\*.inf" (',
        '    for /r "X:\\drivers" %%F in (*.inf) do drvload.exe "%%F" >nul 2>&1',
        ")",
        "",
        "echo [2/5] Warte auf gueltige DHCP IPv4-Adresse - ohne APIPA 169.254.x.x...",
        "set /a NET_TRIES=0",
        ":WAIT_IP",
        "set /a NET_TRIES+=1",
        'set "GOT_IPV4="',
        'set "HOST_MAC="',
        'set "CUR_MAC="',
        'set "FALLBACK_MAC="',
        ":: 100% reine CMD-Bordmittel fuer maximale WinPE-Kompatibilitaet",
        'for /f "tokens=1,* delims=:" %%A in (\'ipconfig /all\') do (',
        '    set "K=%%A"',
        '    set "V=%%B"',
        "    if defined V (",
        '        set "VC=!V: =!"',
        '        if "!VC:~16,1!" neq "" if "!VC:~17,1!"=="" (',
        '            if "!VC:~2,1!!VC:~5,1!!VC:~8,1!!VC:~11,1!!VC:~14,1!"=="-----" (',
        '                set "CUR_MAC=!VC!"',
        '                if not defined FALLBACK_MAC set "FALLBACK_MAC=!VC!"',
        "            )",
        "        )",
        '        if not "!K:IPv4=!"=="!K!" if not "!VC:.=!"=="!VC!" (',
        '            if "!VC:169.254.=!"=="!VC!" if "!VC:127.0.0.=!"=="!VC!" (',
        '                set "GOT_IPV4=!VC!"',
        '                if not defined HOST_MAC if defined CUR_MAC set "HOST_MAC=!CUR_MAC!"',
        "            )",
        "        )",
        "    )",
        ")",
        "if defined GOT_IPV4 goto GOT_IP",
        "if !NET_TRIES! geq 25 (",
        "    color 4F",
        "    echo [FEHLER] Keine gueltige IPv4-Adresse via DHCP erhalten. Oeffne Diagnose-Shell...",
        "    cmd.exe /k",
        "    exit /b 1",
        ")",
        "ping -n 3 127.0.0.1 >nul",
        "goto WAIT_IP",
        "",
        ":GOT_IP",
        'if not defined HOST_MAC if defined FALLBACK_MAC set "HOST_MAC=!FALLBACK_MAC!"',
        'if not defined HOST_MAC set "HOST_MAC=00-00-00-00-00-00"',
        "echo       Aktive IPv4-Adresse : !GOT_IPV4!",
        "echo       Aktive MAC-Adresse  : !HOST_MAC!",
        "",
        "echo [3/5] Verbinde authentifizierten SMB3-Share - Win11 24H2 / Server 2022 kompatibel...",
        'net use Z: /delete /y >nul 2>&1',
        f'net use \\\\{server_ip}\\stager /delete /y >nul 2>&1',
        "set /a SMB_TRIES=0",
        ":WAIT_SMB",
        "set /a SMB_TRIES+=1",
        f'net use Z: \\\\{server_ip}\\stager "{smb_pass}" /user:WORKGROUP\\{smb_user} /persistent:no >nul 2>&1',
        "if exist Z:\\isos goto GOT_SMB",
        "if !SMB_TRIES! geq 10 (",
        "    color 4F",
        f"    echo [FEHLER] SMB3-Share \\\\{server_ip}\\stager konnte nicht verbunden werden.",
        f'    net use Z: \\\\{server_ip}\\stager "{smb_pass}" /user:WORKGROUP\\{smb_user} /persistent:no',
        "    cmd.exe /k",
        "    exit /b 1",
        ")",
        'net use Z: /delete /y >nul 2>&1',
        "ping -n 3 127.0.0.1 >nul",
        "goto WAIT_SMB",
        "",
        ":GOT_SMB",
        'if exist "Z:\\drivers\\winpe" (',
        "    echo       Lade Storage-/NIC-Treiber aus Z:\\drivers\\winpe - Intel VMD / VirtIO...",
        '    for /r "Z:\\drivers\\winpe" %%D in (*.inf) do drvload.exe "%%D" >nul 2>&1',
        ")",
        "",
        "echo [4/5] Kontaktiere WindowsStager API ^& pruefe Staging-Freigabe...",
        'set "CURL_BIN=curl.exe"',
        'if exist "X:\\Windows\\System32\\curl.exe" set "CURL_BIN=X:\\Windows\\System32\\curl.exe"',
        'if not exist "X:\\Windows\\System32\\curl.exe" if exist "Z:\\tools\\curl.exe" set "CURL_BIN=Z:\\tools\\curl.exe"',
        ":POLL_LOOP",
        'set "STAGER_MODE="',
        'set "STAGER_MSG="',
        'set "STAGER_HOSTNAME="',
        'set "STAGER_ISO_SLUG="',
        'set "STAGER_DISK_ID=0"',
        'set "STAGER_TOKEN="',
        'set "HAS_LOCAL_OS=0"',
        'for %%D in (C D E F G H W) do if exist "%%D:\\Windows\\System32\\winload.efi" set "HAS_LOCAL_OS=1"',
        'del /f /q "X:\\stager_action.cmd" >nul 2>&1',
        f'"!CURL_BIN!" -fsSL "http://{server_ip}:{http_port}/api/boot/checkin.cmd?mac=!HOST_MAC!&has_os=!HAS_LOCAL_OS!" -o "X:\\stager_action.cmd"',
        'if not exist "X:\\stager_action.cmd" (',
        f"    echo       Warte auf API http://{server_ip}:{http_port} ...",
        "    ping -n 6 127.0.0.1 >nul",
        "    goto POLL_LOOP",
        ")",
        'call "X:\\stager_action.cmd"',
        'if /I "!STAGER_MODE!"=="WAIT" (',
        "    cls",
        "    echo ============================================================================",
        "    echo   C'RMM WINDOWSSTAGER - WARTE AUF FREIGABE IM ADMIN WEB-UI",
        "    echo ============================================================================",
        "    echo.",
        "    echo   MAC-Adresse : !HOST_MAC!",
        "    echo   Status      : !STAGER_MSG!",
        f"    echo   Admin-UI    : https://{server_ip}",
        "    echo.",
        "    echo   Bitte dieses Geraet im Web-UI einem Profil zuweisen und auf",
        "    echo   [Jetzt Stagen / Freigeben] klicken. Automatische Pruefung alle 5 Sek...",
        "    ping -n 6 127.0.0.1 >nul",
        "    goto POLL_LOOP",
        ")",
        'if /I "!STAGER_MODE!"=="REBOOT_LOCAL" goto HANDLE_REBOOT_LOCAL',
        'if /I "!STAGER_MODE!"=="COUNTDOWN_INSTALL" (',
        "    echo       ACHTUNG: Automatische Standard-Profil-Installation !STAGER_HOSTNAME! startet in 15 Sekunden.",
        "    echo       Druecke STRG+C oder schalte das Geraet aus zum Abbrechen...",
        "    ping -n 16 127.0.0.1 >nul",
        ")",
        'if /I "!STAGER_MODE!"=="INSTALL" goto RUN_SETUP',
        'if /I "!STAGER_MODE!"=="COUNTDOWN_INSTALL" goto RUN_SETUP',
        "ping -n 6 127.0.0.1 >nul",
        "goto POLL_LOOP",
        "",
        ":HANDLE_REBOOT_LOCAL",
        "cls",
        "echo ============================================================================",
        "echo   C'RMM WINDOWSSTAGER - LOKALES SYSTEM WIRD GESTARTET",
        "echo ============================================================================",
        "echo.",
        "echo   MAC-Adresse : !HOST_MAC!",
        "echo   Hinweis     : Host ist nicht fuer Neuinstallation scharfgeschaltet.",
        f"echo   Admin-UI    : https://{server_ip}",
        "echo.",
        "echo   Starte in 10 Sek. von lokaler Festplatte neu...",
        "echo   Fuer erneutes Staging jetzt im Web-UI auf [Jetzt Stagen] klicken.",
        "ping -n 11 127.0.0.1 >nul",
        'del /f /q "X:\\stager_action.cmd" >nul 2>&1',
        f'"!CURL_BIN!" -fsSL "http://{server_ip}:{http_port}/api/boot/checkin.cmd?mac=!HOST_MAC!&has_os=!HAS_LOCAL_OS!" -o "X:\\stager_action.cmd"',
        'if exist "X:\\stager_action.cmd" call "X:\\stager_action.cmd"',
        'if /I "!STAGER_MODE!"=="INSTALL" goto RUN_SETUP',
        "wpeutil.exe reboot",
        "exit /b 0",
        "",
        ":RUN_SETUP",
        "echo [5/5] Lade dynamische autounattend.xml fuer Host !STAGER_HOSTNAME! - ISO: !STAGER_ISO_SLUG!...",
        'del /f /q "X:\\autounattend.xml" >nul 2>&1',
        f'"!CURL_BIN!" -fsSL "http://{server_ip}:{http_port}/api/boot/unattend.xml?mac=!HOST_MAC!&token=!STAGER_TOKEN!" -o "X:\\autounattend.xml"',
        'if not exist "X:\\autounattend.xml" (',
        "    color 4F",
        "    echo [FEHLER] autounattend.xml konnte nicht geladen werden - Token abgelaufen oder Host entschaerft.",
        "    ping -n 6 127.0.0.1 >nul",
        "    goto POLL_LOOP",
        ")",
        'if not exist "Z:\\isos\\!STAGER_ISO_SLUG!\\setup.exe" (',
        "    color 4F",
        "    echo [FEHLER] Original-ISO Z:\\isos\\!STAGER_ISO_SLUG!\\setup.exe nicht gefunden.",
        "    cmd.exe /k",
        "    exit /b 1",
        ")",
        'if not defined STAGER_DISK_ID set "STAGER_DISK_ID=0"',
        "echo       Bereinige Ziel-Datentraeger !STAGER_DISK_ID! gegen Upgrade-Dialog...",
        "(echo select disk !STAGER_DISK_ID! & echo clean & echo exit) > X:\\wipe_disk.txt",
        "diskpart.exe /s X:\\wipe_disk.txt >nul 2>&1",
        'del /f /q "X:\\wipe_disk.txt" >nul 2>&1',
        "echo       Starte originales Microsoft Windows Setup - Secure Boot aktiv...",
        'set "SETUP_BIN=Z:\\isos\\!STAGER_ISO_SLUG!\\setup.exe"',
        'if exist "Z:\\isos\\!STAGER_ISO_SLUG!\\sources\\setup.exe" set "SETUP_BIN=Z:\\isos\\!STAGER_ISO_SLUG!\\sources\\setup.exe"',
        'pushd "Z:\\isos\\!STAGER_ISO_SLUG!"',
        '"!SETUP_BIN!" /unattend:X:\\autounattend.xml',
        "set SETUP_EXIT=!errorlevel!",
        "popd",
        "if !SETUP_EXIT! neq 0 (",
        "    color 4F",
        "    echo [FEHLER] Windows Setup wurde mit Fehlercode !SETUP_EXIT! beendet. Oeffne Diagnose-Shell...",
        "    cmd.exe /k",
        ")",
        "exit /b 0",
    ]
    return winpe_screen("\r\n".join(lines) + "\r\n")


def parse_wim_editions(wim_path: Path) -> List[Dict[str, Any]]:
    if not shutil.which("wimlib-imagex") or not wim_path.exists():
        return []
    try:
        proc = subprocess.run(
            ["wimlib-imagex", "info", "--xml", str(wim_path)],
            capture_output=True,
            check=True,
        )
        raw_bytes = proc.stdout
        if raw_bytes.startswith(b"\xff\xfe"):
            xml_text = raw_bytes.decode("utf-16-le", errors="replace")
        elif raw_bytes.startswith(b"\xfe\xff"):
            xml_text = raw_bytes.decode("utf-16-be", errors="replace")
        else:
            xml_text = raw_bytes.decode("utf-8", errors="replace").lstrip("\ufeff")

        root = ET.fromstring(xml_text)
        editions = []
        for img in root.findall("IMAGE"):
            idx = int(img.attrib.get("INDEX", "1"))
            name = (img.findtext("DISPLAYNAME") or img.findtext("NAME") or f"Image {idx}").strip()
            desc = (img.findtext("DISPLAYDESCRIPTION") or img.findtext("DESCRIPTION") or "").strip()
            langs: List[str] = []
            default_lang = ""
            langs_node = img.find("WINDOWS/LANGUAGES")
            if langs_node is not None:
                default_lang = (langs_node.findtext("DEFAULT") or "").strip()
                for lnode in langs_node.findall("LANGUAGE"):
                    lt = (lnode.text or "").strip()
                    if lt and lt not in langs:
                        langs.append(lt)
            if not default_lang and langs:
                default_lang = langs[0]
            editions.append(
                {
                    "index": idx,
                    "name": name,
                    "description": desc,
                    "default_language": default_lang,
                    "languages": langs,
                }
            )
        return sorted(editions, key=lambda x: x["index"])
    except Exception as exc:
        logger.warning("WIM-Editionen konnten aus %s nicht gelesen werden: %s", wim_path, exc)
        return []


def optimize_bcd_tftp_settings(bcd_path: Path) -> None:
    """
    Optimiert optional die TFTP-Blockgroesse (1468 Bytes, VLAN/MTU-sicher) und WindowSize (4)
    im originalen Microsoft BCD-Hive ({ae5534e0-a924-466c-b836-758539a3ee3a} = {ramdiskoptions}) via python3-hivex.
    """
    try:
        import hivex  # type: ignore

        h = hivex.Hivex(str(bcd_path), write=True)
        root = h.root()
        objs = h.node_get_child(root, "Objects")
        if not objs:
            return
        ramdisk_guid = "{ae5534e0-a924-466c-b836-758539a3ee3a}"
        rd_node = None
        for child in h.node_children(objs):
            if h.node_name(child).lower() == ramdisk_guid:
                rd_node = child
                break
        if not rd_node:
            return
        elems = h.node_get_child(rd_node, "Elements")
        if not elems:
            elems = h.node_add_child(rd_node, "Elements")

        # 25000008 = RamdiskTftpBlockSize (REG_BINARY 8-byte little-endian QWORD = 1468)
        # 2500000a = RamdiskTftpWindowSize (REG_BINARY 8-byte little-endian QWORD = 4)
        for elem_hex, qword_val in [("25000008", 1468), ("2500000a", 4)]:
            el_node = h.node_get_child(elems, elem_hex)
            if not el_node:
                el_node = h.node_add_child(elems, elem_hex)
            h.node_set_value(
                el_node,
                {"key": "Element", "t": 3, "value": struct.pack("<Q", qword_val)},
            )
        h.commit(str(bcd_path))
    except Exception:
        # Selbst ohne hivex funktioniert die originale ISO-BCD sofort via Standard-TFTP!
        pass


def get_iso_scan_status() -> Dict[str, Any]:
    return dict(_iso_scan_state)


def scan_and_extract_isos() -> List[Dict[str, Any]]:
    with _iso_scan_lock:
        _iso_scan_state["running"] = True
        _iso_scan_state["last_error"] = ""
        errors: List[str] = []
        try:
            data_dir = get_data_dir()
            isos_dir = data_dir / "isos"
            smb_isos_dir = data_dir / "smb" / "isos"
            isos_dir.mkdir(parents=True, exist_ok=True)
            smb_isos_dir.mkdir(parents=True, exist_ok=True)

            found_files = sorted([p for p in isos_dir.iterdir() if p.is_file() and p.suffix.lower() == ".iso"])
            ts = now_str()

            with get_conn() as conn:
                existing_rows = conn.execute("SELECT filename, slug FROM isos").fetchall()
                existing_by_filename = {r["filename"]: r["slug"] for r in existing_rows}
                used_slugs = set(existing_by_filename.values())

                for iso_file in found_files:
                    try:
                        slug = allocate_unique_slug(iso_file.name, existing_by_filename, used_slugs)
                        existing_by_filename[iso_file.name] = slug
                        size_mb = round(iso_file.stat().st_size / (1024 * 1024), 1)
                        target_extract_dir = smb_isos_dir / slug

                        extracted = 0
                        has_boot_wim = 0
                        editions: List[Dict[str, Any]] = []

                        setup_exe = find_case_insensitive(target_extract_dir, ["setup.exe"])
                        if not setup_exe and shutil.which("7z"):
                            target_extract_dir.mkdir(parents=True, exist_ok=True)
                            subprocess.run(
                                ["7z", "x", "-y", f"-o{target_extract_dir}", str(iso_file)],
                                check=True,
                                capture_output=True,
                            )
                            subprocess.run(["chmod", "-R", "a+rX", str(target_extract_dir)], check=False)

                        boot_wim = find_case_insensitive(target_extract_dir, ["sources", "boot.wim"])
                        install_wim = find_case_insensitive(
                            target_extract_dir, ["sources", "install.wim"]
                        ) or find_case_insensitive(target_extract_dir, ["sources", "install.esd"])
                        if find_case_insensitive(target_extract_dir, ["setup.exe"]):
                            extracted = 1
                        if boot_wim and boot_wim.exists():
                            has_boot_wim = 1
                        if install_wim and install_wim.exists():
                            editions = parse_wim_editions(install_wim)

                        os_family = guess_os_family(iso_file.name, editions)

                        conn.execute(
                            """
                            INSERT INTO isos (filename, slug, os_family, size_mb, extracted, has_boot_wim, editions_json, created_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(filename) DO UPDATE SET
                                size_mb = excluded.size_mb,
                                extracted = excluded.extracted,
                                has_boot_wim = excluded.has_boot_wim,
                                editions_json = CASE WHEN excluded.editions_json != '[]' THEN excluded.editions_json ELSE isos.editions_json END,
                                os_family = excluded.os_family
                            """,
                            (
                                iso_file.name,
                                slug,
                                os_family,
                                size_mb,
                                extracted,
                                has_boot_wim,
                                json.dumps(editions, ensure_ascii=False),
                                ts,
                            ),
                        )
                    except Exception as exc:
                        logger.exception("Fehler beim Verarbeiten von ISO '%s': %s", iso_file.name, exc)
                        errors.append(f"{iso_file.name}: {exc}")

                rows = [dict(r) for r in conn.execute("SELECT * FROM isos ORDER BY id DESC").fetchall()]

            # Falls noch kein aktives WinPE-Basis-ISO gesetzt ist, erstes extrahiertes ISO automatisch fuer Secure-Boot PXE bauen
            settings = get_settings()
            if not settings.get("active_winpe_iso_id"):
                ready = next((r for r in rows if r["extracted"] == 1 and r["has_boot_wim"] == 1), None)
                if ready and shutil.which("wimlib-imagex"):
                    try:
                        build_secureboot_pxe_from_iso(int(ready["id"]))
                    except Exception as exc:
                        logger.exception("Automatischer Secure-Boot PXE Build fehlgeschlagen: %s", exc)
                        errors.append(f"PXE-Build: {exc}")

            if errors:
                _iso_scan_state["last_error"] = " | ".join(errors)
            return rows
        finally:
            _iso_scan_state["running"] = False
            _iso_scan_state["last_finished_at"] = now_str()


def start_background_iso_scan() -> None:
    def _runner() -> None:
        try:
            scan_and_extract_isos()
            refresh_boot_wim_script()
        except Exception as exc:
            logger.exception("Hintergrund-ISO-Scan fehlgeschlagen: %s", exc)
            _iso_scan_state["last_error"] = str(exc)

    t = threading.Thread(target=_runner, name="iso-scan-startup", daemon=True)
    t.start()


def build_secureboot_pxe_from_iso(iso_id: int) -> Dict[str, Any]:
    """
    Baut die 100% Microsoft-signierte Secure-Boot UEFI PXE Umgebung aus einem originalen Windows 11 / Server 2022 ISO:
      - Extrahiert Microsofts signierten UEFI-Bootmanager (\\Windows\\Boot\\EFI\\bootmgfw.efi) direkt aus boot.wim
      - Uebernimmt boot.sdi & BCD aus dem ISO (inkl. TFTP-Blocksize/WindowSize-Tuning)
      - Injiziert winpeshl.ini & stager-boot.cmd in eine Arbeitskopie von boot.wim (alle Microsoft-Binaries bleiben unberuehrt!)
    """
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM isos WHERE id = ?", (iso_id,)).fetchone()
        if not row:
            raise ValueError(f"ISO #{iso_id} nicht in Datenbank gefunden.")
        iso = dict(row)

    data_dir = get_data_dir()
    iso_root = data_dir / "smb" / "isos" / iso["slug"]
    tftp_dir = data_dir / "tftp"

    src_boot_wim = find_case_insensitive(iso_root, ["sources", "boot.wim"])
    src_boot_sdi = find_case_insensitive(iso_root, ["boot", "boot.sdi"])
    src_bcd = find_case_insensitive(iso_root, ["efi", "microsoft", "boot", "bcd"])

    if not src_boot_wim or not src_boot_sdi or not src_bcd:
        raise RuntimeError(
            f"ISO '{iso['filename']}' ist noch nicht extrahiert oder enthaelt keine gueltige UEFI-Struktur (boot.wim/boot.sdi/bcd)."
        )

    if not shutil.which("wimlib-imagex"):
        raise RuntimeError("wimlib-imagex ist nicht installiert (bitte im Linux/Docker-Container ausfuehren).")

    # Alle Zielordner komplett lowercase anlegen (kompatibel mit dnsmasq --tftp-lowercase)
    for sub in ["efi/boot", "efi/microsoft/boot/fonts", "boot/fonts", "sources"]:
        (tftp_dir / sub).mkdir(parents=True, exist_ok=True)

    # 1. Original Microsoft-signierten bootmgfw.efi aus boot.wim extrahieren -> efi/boot/bootx64.efi & boot/bootmgfw.efi
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        subprocess.run(
            [
                "wimlib-imagex",
                "extract",
                str(src_boot_wim),
                "1",
                "/Windows/Boot/EFI/bootmgfw.efi",
                f"--dest-dir={tmp_path}",
                "--no-acls",
            ],
            check=True,
            capture_output=True,
        )
        extracted_efi = find_case_insensitive(tmp_path, ["bootmgfw.efi"])
        if not extracted_efi or not extracted_efi.exists():
            raise RuntimeError("bootmgfw.efi konnte nicht aus boot.wim extrahiert werden.")

        shutil.copy2(extracted_efi, tftp_dir / "efi" / "boot" / "bootx64.efi")
        shutil.copy2(extracted_efi, tftp_dir / "boot" / "bootmgfw.efi")

        # 2. boot.sdi, Fonts & BCD kopieren + TFTP-Beschleunigung setzen
        shutil.copy2(src_boot_sdi, tftp_dir / "boot" / "boot.sdi")

        src_fonts = find_case_insensitive(iso_root, ["efi", "microsoft", "boot", "fonts"])
        if src_fonts and src_fonts.is_dir():
            for f in src_fonts.iterdir():
                if f.is_file():
                    shutil.copy2(f, tftp_dir / "efi" / "microsoft" / "boot" / "fonts" / f.name.lower())
                    shutil.copy2(f, tftp_dir / "boot" / "fonts" / f.name.lower())

        tmp_bcd = tmp_path / "bcd"
        shutil.copy2(src_bcd, tmp_bcd)
        optimize_bcd_tftp_settings(tmp_bcd)
        for bcd_dest in [
            tftp_dir / "boot" / "bcd",
            tftp_dir / "efi" / "microsoft" / "boot" / "bcd",
            tftp_dir / "efi" / "boot" / "bcd",
        ]:
            shutil.copy2(tmp_bcd, bcd_dest)

        # 3. Arbeitskopie von boot.wim nach /data/tftp/sources/boot.wim kopieren & stager-boot.cmd injizieren
        dst_boot_wim = tftp_dir / "sources" / "boot.wim"
        tmp_boot_wim = tmp_path / "boot.wim"
        shutil.copy2(src_boot_wim, tmp_boot_wim)

        settings = get_settings()
        stager_cmd_file = tmp_path / "stager-boot.cmd"
        winpeshl_file = tmp_path / "winpeshl.ini"

        stager_cmd_file.write_text(build_winpe_stager_boot_cmd(settings), encoding="ascii", errors="ignore")
        winpeshl_file.write_text(WINPESHL_INI_CONTENT, encoding="ascii")

        wenv = _wimlib_env()
        # Anzahl Images in boot.wim ermitteln (normalerweise Index 1 = WinPE, Index 2 = Windows Setup [Bootable])
        info_out = subprocess.run(
            ["wimlib-imagex", "info", str(tmp_boot_wim)],
            capture_output=True,
            text=True,
            env=wenv,
            check=True,
        ).stdout
        m = re.search(r"Image Count:\s*(\d+)", info_out)
        img_count = int(m.group(1)) if m else 2

        extra_add_cmds = _prepare_winpe_curl_files(tmp_boot_wim, iso_root, tmp_path)

        update_cmds = (
            f"add '{stager_cmd_file}' '/Windows/System32/stager-boot.cmd'\n"
            f"add '{winpeshl_file}' '/Windows/System32/winpeshl.ini'\n"
            + "".join(extra_add_cmds)
        )
        for idx in range(1, img_count + 1):
            subprocess.run(
                ["wimlib-imagex", "update", str(tmp_boot_wim), str(idx)],
                input=update_cmds,
                text=True,
                env=wenv,
                check=True,
                capture_output=True,
            )

        shutil.move(str(tmp_boot_wim), str(dst_boot_wim))

    subprocess.run(["chmod", "-R", "a+rX", str(tftp_dir)], check=False)
    update_settings({"active_winpe_iso_id": str(iso_id)})
    reload_dnsmasq_proxydhcp()

    return {
        "ok": True,
        "iso_id": iso_id,
        "iso_filename": iso["filename"],
        "boot_efi": str(tftp_dir / "efi" / "boot" / "bootx64.efi"),
        "boot_wim_mb": round((tftp_dir / "sources" / "boot.wim").stat().st_size / (1024 * 1024), 1),
    }


def refresh_boot_wim_script() -> bool:
    """Aktualisiert stager-boot.cmd, winpeshl.ini & ggf. curl.exe in einer bestehenden boot.wim."""
    dst_boot_wim = get_data_dir() / "tftp" / "sources" / "boot.wim"
    if not dst_boot_wim.exists() or not shutil.which("wimlib-imagex"):
        return False
    try:
        settings = get_settings()
        wenv = _wimlib_env()
        iso_root: Optional[Path] = None
        active_iso_id = settings.get("active_winpe_iso_id", "").strip()
        if active_iso_id.isdigit():
            with get_conn() as conn:
                row = conn.execute("SELECT slug FROM isos WHERE id = ?", (int(active_iso_id),)).fetchone()
                if row:
                    iso_root = get_data_dir() / "smb" / "isos" / row["slug"]

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            stager_cmd_file = tmp_path / "stager-boot.cmd"
            winpeshl_file = tmp_path / "winpeshl.ini"
            stager_cmd_file.write_text(build_winpe_stager_boot_cmd(settings), encoding="ascii", errors="ignore")
            winpeshl_file.write_text(WINPESHL_INI_CONTENT, encoding="ascii")
            info_out = subprocess.run(
                ["wimlib-imagex", "info", str(dst_boot_wim)],
                capture_output=True,
                text=True,
                env=wenv,
                check=True,
            ).stdout
            m = re.search(r"Image Count:\s*(\d+)", info_out)
            img_count = int(m.group(1)) if m else 2
            extra_add_cmds = _prepare_winpe_curl_files(dst_boot_wim, iso_root, tmp_path)
            update_cmd = (
                f"add '{stager_cmd_file}' '/Windows/System32/stager-boot.cmd'\n"
                f"add '{winpeshl_file}' '/Windows/System32/winpeshl.ini'\n"
                + "".join(extra_add_cmds)
            )
            for idx in range(1, img_count + 1):
                subprocess.run(
                    ["wimlib-imagex", "update", str(dst_boot_wim), str(idx)],
                    input=update_cmd,
                    text=True,
                    env=wenv,
                    check=True,
                    capture_output=True,
                )
        return True
    except Exception as exc:
        logger.warning("Aktualisierung von stager-boot.cmd in boot.wim fehlgeschlagen: %s", exc)
        return False


def generate_dnsmasq_config(settings: Optional[Dict[str, str]] = None) -> str:
    cfg = settings or get_settings()
    server_ip = validate_setting_value("server_ip", cfg.get("server_ip", "127.0.0.1"))
    iface = validate_setting_value("network_interface", cfg.get("network_interface", ""))
    proxydhcp_enabled = cfg.get("proxydhcp_enabled", "true").lower() == "true"
    tftp_root = get_data_dir() / "tftp"

    if proxydhcp_enabled:
        lines = [
            "# Automatisch generiert von C'RMM WindowsStager (100% UEFI Secure-Boot ProxyDHCP + TFTP)",
            "port=0",
            "log-dhcp",
            f"dhcp-range={server_ip},proxy",
            "enable-tftp",
            f"tftp-root={tftp_root}",
            "tftp-lowercase",
            "",
            "# UEFI x64 Erkennung (Arch 7 = EFI BC, Arch 9 = EFI x86-64, HTTPClient)",
            "dhcp-match=set:efi64,option:client-arch,7",
            "dhcp-match=set:efi64,option:client-arch,9",
            "dhcp-vendorclass=set:efihttp,HTTPClient:Arch:00016",
            "",
            "# Original Microsoft-signierter UEFI Boot Manager (bootmgfw.efi -> Secure Boot kompatibel!)",
            f'pxe-service=BC_EFI,"CRMM WindowsStager",efi/boot/bootx64.efi,{server_ip}',
            f'pxe-service=X86-64_EFI,"CRMM WindowsStager",efi/boot/bootx64.efi,{server_ip}',
            f"dhcp-boot=tag:efi64,efi/boot/bootx64.efi,windowsstager,{server_ip}",
        ]
    else:
        # TFTP-Only Modus: Option 66/67 wird extern am DHCP-Server gepflegt, TFTP (UDP 69) bleibt aktiv!
        lines = [
            "# Automatisch generiert von C'RMM WindowsStager (TFTP-Only Modus fuer externe DHCP Option 66/67)",
            "port=0",
            "enable-tftp",
            f"tftp-root={tftp_root}",
            "tftp-lowercase",
        ]
    if iface:
        lines.insert(2, f"interface={iface}")
        lines.insert(3, "bind-dynamic")
    return "\n".join(lines) + "\n"


_dnsmasq: Optional[subprocess.Popen] = None
_dnsmasq_lock = threading.Lock()


def reload_dnsmasq_proxydhcp() -> Dict[str, Any]:
    settings = get_settings()
    enabled = settings.get("proxydhcp_enabled", "true").lower() == "true"
    conf_dir = get_data_dir() / "config"
    conf_dir.mkdir(parents=True, exist_ok=True)
    conf_file = conf_dir / "dnsmasq-proxydhcp.conf"
    conf_file.write_text(generate_dnsmasq_config(settings), encoding="utf-8")

    if os.name == "nt" or not shutil.which("dnsmasq"):
        return {"running": False, "note": "dnsmasq nicht aktiv (Entwicklungs-/Windows-Umgebung)", "config": str(conf_file)}

    # Als ueberwachter Kindprozess: der alte muss beendet sein, bevor der neue die Ports oeffnet
    global _dnsmasq
    with _dnsmasq_lock:
        if _dnsmasq and _dnsmasq.poll() is None:
            _dnsmasq.terminate()
            try:
                _dnsmasq.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _dnsmasq.kill()
                _dnsmasq.wait()
        _dnsmasq = subprocess.Popen(["dnsmasq", "--keep-in-foreground", "--log-facility=-", f"--conf-file={conf_file}"])
        try:
            code = _dnsmasq.wait(timeout=0.7)
            logger.error("dnsmasq wurde mit Code %s beendet (Port belegt oder Einstellung ungueltig?)", code)
            return {"running": False, "error": f"dnsmasq wurde mit Code {code} beendet, siehe Container-Log", "config": str(conf_file)}
        except subprocess.TimeoutExpired:
            pass

    mode_note = "ProxyDHCP + TFTP aktiv" if enabled else "TFTP-Only aktiv (Option 66/67 extern am DHCP)"
    return {"running": True, "mode": mode_note, "config": str(conf_file)}


def get_system_health() -> Dict[str, Any]:
    data_dir = get_data_dir()
    tftp_dir = data_dir / "tftp"
    pxe_ready = (
        (tftp_dir / "efi" / "boot" / "bootx64.efi").exists()
        and (tftp_dir / "boot" / "bcd").exists()
        and (tftp_dir / "sources" / "boot.wim").exists()
    )

    dnsmasq_running = _dnsmasq is not None and _dnsmasq.poll() is None
    smbd_running = False
    if os.name != "nt" and shutil.which("pgrep"):
        smbd_running = subprocess.run(["pgrep", "-x", "smbd"], capture_output=True).returncode == 0

    drv_root = data_dir / "smb" / "drivers"
    driver_counts: Dict[str, int] = {}
    if drv_root.exists():
        for sub in ["winpe", "win11", "srv2022"]:
            p = drv_root / sub
            driver_counts[sub] = len(list(p.rglob("*.inf"))) if p.exists() else 0

    return {
        "secureboot_pxe_ready": pxe_ready,
        "dnsmasq_running": dnsmasq_running,
        "smbd_running": smbd_running,
        "driver_inf_counts": driver_counts,
        "server_ip": get_settings().get("server_ip", ""),
        "iso_scan": get_iso_scan_status(),
    }
