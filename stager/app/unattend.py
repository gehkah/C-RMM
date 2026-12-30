import base64
import gzip
import json
import re
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Optional, Tuple
from xml.sax.saxutils import escape as xml_escape

from app.choco_sync import RMM_CA_FILE, validate_package_ids
from app.db import extract_site_key_value, merge_settings_with_rmm_target
from app.enforce import ALWAYS_ON_PS1, BLOAT_PATTERNS, build_enforce_ps1
from app.i18n import stage_script

SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9\-]{0,14}$")
SAFE_SECRET_RE = re.compile(r"^[A-Za-z0-9\-]{16,128}$")
SAFE_SITEKEY_RE = re.compile(r"^[A-Za-z0-9ÄÖÜäöüß ._()&/:\-\*]{0,100}$")
SAFE_DOMAIN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.\-]{0,253}$")
UNSAFE_USER_CHARS_RE = re.compile(r'["/\\\[\]:;|=,+*?<>@%\x00-\x1f]')
SAFE_LANG_RE = re.compile(r"^[a-zA-Z]{2,3}-[a-zA-Z]{2,4}$")

REDACTED_PLACEHOLDER = "***REDACTED***"

# Harte Microsoft-Limits: Ein einziger zu langer Wert macht den GESAMTEN Durchgang ungueltig
# ("Antwortdatei ... fuer den Durchgang [specialize] konnte nicht analysiert oder verarbeitet werden").
MAX_RUNSYNC_PATH_LEN = 259
MAX_RUNSYNC_COMMANDS = 500
MAX_FIRSTLOGON_CMD_LEN = 1024
STAGING_DIR = "C:\\ProgramData\\CRMM\\Staging"
B64_CHUNK_SIZE = 180


def validate_unattend_limits(xml: str) -> None:
    """Bricht ab, bevor eine Antwortdatei ausgeliefert wird, die Windows Setup ablehnen wuerde."""
    ns = "{urn:schemas-microsoft-com:unattend}"
    root = ET.fromstring(xml.encode("utf-8"))
    for settings_node in root.findall(f"{ns}settings"):
        pass_name = settings_node.get("pass")
        cmds = settings_node.findall(f".//{ns}RunSynchronousCommand")
        if len(cmds) > MAX_RUNSYNC_COMMANDS:
            raise ValueError(
                f"unattend.xml [{pass_name}]: {len(cmds)} Kommandos (max. {MAX_RUNSYNC_COMMANDS}) - PostScript zu gross."
            )
        for cmd in cmds:
            length = len(cmd.findtext(f"{ns}Path") or "")
            if not 0 < length <= MAX_RUNSYNC_PATH_LEN:
                raise ValueError(
                    f"unattend.xml [{pass_name}]: Kommando {cmd.findtext(f'{ns}Order')} hat {length} Zeichen "
                    f"(max. {MAX_RUNSYNC_PATH_LEN})."
                )
        for node in settings_node.iter(f"{ns}CommandLine"):
            if len(node.text or "") > MAX_FIRSTLOGON_CMD_LEN:
                raise ValueError(f"unattend.xml [{pass_name}]: CommandLine laenger als {MAX_FIRSTLOGON_CMD_LEN} Zeichen.")


def sanitize_hostname(hostname: str, mac: str = "") -> str:
    raw = (hostname or "").strip().upper()
    raw = re.sub(r"[^A-Z0-9\-]", "-", raw).strip("-")
    if not raw:
        mac_tail = re.sub(r"[^0-9A-F]", "", (mac or "").upper())[-4:] or "0001"
        raw = f"STAGE-{mac_tail}"
    raw = raw[:15].rstrip("-")
    if not SAFE_HOSTNAME_RE.match(raw):
        return "STAGE-PC01"
    return raw


def ps_single_quote(val: str) -> str:
    """Sicheres Escaping fuer PowerShell Single-Quoted Strings ('...')."""
    return "'" + (val or "").replace("'", "''") + "'"


def resolve_ui_language(
    profile: Dict[str, Any],
    iso: Optional[Dict[str, Any]] = None,
) -> str:
    explicit = (profile.get("ui_language") or "").strip()
    if explicit and SAFE_LANG_RE.match(explicit):
        return explicit

    if iso:
        try:
            editions = json.loads(iso.get("editions_json") or "[]")
        except Exception:
            editions = []
        wim_index = max(1, int(profile.get("wim_index") or 1))
        matched = next((e for e in editions if int(e.get("index") or 0) == wim_index), None)
        if not matched and editions:
            matched = editions[0]
        if matched:
            iso_lang = (matched.get("default_language") or "").strip()
            if iso_lang and SAFE_LANG_RE.match(iso_lang):
                return iso_lang

    locale = (profile.get("locale") or "de-CH").strip().lower()
    if locale.startswith("en"):
        return "en-US"
    if locale.startswith("fr"):
        return "fr-FR"
    if locale.startswith("it"):
        return "it-IT"
    if locale.startswith("de"):
        return "de-DE"
    return "en-US"


def resolve_generic_install_key(
    profile: Dict[str, Any],
    iso: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Liefert den offiziellen generischen Microsoft-Installationsschluessel fuer das
    gewaehlte WIM-Image, damit Windows Setup im windowsPE-Pass niemals mit
    'Die Einstellung ProductKey kann nicht gelesen werden' abbricht.
    Die echte UEFI/BIOS OEM-Lizenz (OA3) wird beim FirstBoot automatisch uebernommen.
    """
    edition_name = ""
    if iso:
        try:
            editions = json.loads(iso.get("editions_json") or "[]")
        except Exception:
            editions = []
        wim_index = max(1, int(profile.get("wim_index") or 1))
        matched = next((e for e in editions if int(e.get("index") or 0) == wim_index), None)
        if not matched and editions:
            matched = editions[0]
        if matched:
            edition_name = (matched.get("name") or "").strip().lower()

    os_family = (profile.get("os_family") or "win11").strip().lower()

    if "server" in edition_name or os_family == "srv2022":
        if "datacenter" in edition_name:
            return "WX4NM-KYWYW-QJJR4-XV3QB-6VM33"
        return "VDYBN-27WPP-V4HQT-9VMD4-VMK7H"

    if "workstation" in edition_name:
        if edition_name.endswith(" n") or "workstations n" in edition_name:
            return "9FNHH-K3HBT-3W4TD-6383H-6XYWF"
        return "DXG7C-N36C4-C4HTG-X4T3X-2YV77"
    if "pro education" in edition_name:
        if edition_name.endswith(" n"):
            return "84NGF-MHBT6-FXBX8-QWJK7-DRR8H"
        return "8PTT6-RNW4C-6V7J2-C2D3X-MHBPB"
    if "education" in edition_name:
        if edition_name.endswith(" n"):
            return "2WH4N-8QGBV-H22JP-CT43Q-MDWWJ"
        return "YNMGQ-8RYV3-4PGQ3-C8XTP-7CFBY"
    if "enterprise" in edition_name:
        if edition_name.endswith(" n"):
            return "DPH2V-TTNVB-4X9Q3-TJR4H-KHJW4"
        return "XGVPP-NMH47-7TTHJ-W3FW7-8HV2C"
    if "home" in edition_name:
        if edition_name.endswith(" n"):
            return "4CPRK-NM3K3-X6XXQ-RXX86-WXCHW"
        return "YTMG3-N6DKC-DKB77-7M9GH-8HVX7"
    if "pro n" in edition_name or edition_name.endswith(" pro n"):
        return "MH37W-N47XK-V7XM9-C7227-GCQG9"

    # Standard: Windows 11 Pro (offizieller generischer Microsoft Retail-Installationskey)
    return "VK7JG-NPHTM-C97JM-9MPGT-3V66T"


def effective_admin_user(os_family: str, local_admin_user: str) -> str:
    """Server 2022 verwendet immer das eingebaute Administrator-Konto."""
    user = (local_admin_user or "").strip()
    if (os_family or "win11").strip().lower() == "srv2022" or not user:
        return "Administrator"
    return user


def resolve_autologon_profile_fields(
    payload: Any, existing: Optional[Dict[str, Any]] = None
) -> Tuple[int, str, str, str]:
    """Validiert die Auto-Logon-Felder und liefert (enabled, user, domain, password) fuer die Datenbank."""
    user = (payload.autologon_user or "").strip()
    domain = (payload.autologon_domain or "").strip()
    if not payload.autologon_enabled:
        # Deaktiviert: kein Passwort unnoetig aufbewahren
        return 0, user, domain, ""

    if domain:
        if not SAFE_DOMAIN_RE.match(domain):
            raise ValueError("Auto-Logon: Ungueltiger Domaenenname.")
        if (payload.join_mode or "").strip().lower() != "domain":
            raise ValueError("Auto-Logon: Ein Domaenenkonto setzt den Active-Directory-Domaenenbeitritt voraus.")
        if not user:
            raise ValueError("Auto-Logon: Fuer ein Domaenenkonto muss ein Benutzername angegeben werden.")
    if user:
        max_len = 64 if domain else 20
        if len(user) > max_len or UNSAFE_USER_CHARS_RE.search(user) or not user.strip(". "):
            raise ValueError(
                f"Auto-Logon: Ungueltiger Benutzername (max. {max_len} Zeichen, ohne Domaene und ohne Sonderzeichen)."
            )

    admin = effective_admin_user(payload.os_family, payload.local_admin_user or "localadmin")
    if not domain and (not user or user.lower() == admin.lower()):
        # Lokales Admin-Konto: dessen Passwort wird beim Erzeugen des Skripts verwendet
        return 1, "", "", ""

    password = payload.autologon_password or ""
    if password in ("", "__KEEP__"):
        same_account = bool(existing) and (
            (existing.get("autologon_user") or "").lower() == user.lower()
            and (existing.get("autologon_domain") or "").lower() == domain.lower()
        )
        password = (existing.get("autologon_password") or "") if same_account else ""
        if not password:
            raise ValueError("Auto-Logon: Fuer dieses Konto muss ein Passwort eingegeben werden.")
    return 1, user, domain, password


def ps_utf8_b64(val: str) -> str:
    """PowerShell-Ausdruck fuer beliebigen Text (auch typografische Anfuehrungszeichen, die PowerShell als ' wertet)."""
    b64 = base64.b64encode((val or "").encode("utf-8")).decode("ascii")
    return f"[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{b64}'))"


def build_poststage_ps1(
    host: Dict[str, Any],
    profile: Dict[str, Any],
    settings: Dict[str, str],
    redact_secrets: bool = False,
    rmm_target: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Erzeugt das vollautomatische FirstBoot-/Provisioning-Skript fuer Windows 11 & Server 2022:
      1. Sofortige Bereinigung von Panther-Unattend-Klartextdateien
      2. Netzwerk-Check & NTP-Zeitsynchronisation (zwingend fuer RMM-Let's Encrypt TLS)
      3. Gehaertete Verzeichnis- & Registry-ACLs (C:\\ProgramData\\CRMM & HKLM:\\SOFTWARE\\CRMM)
      4. X-Host-Secret Erzeugung (oder Uebernahme bei Re-Staging ohne 401-Konflikt!)
      5. Optional: eigene CA des RMM-Servers importieren
      6. Chocolatey, RMM-Agent und Fernwartung mit install-windows.ps1 des RMM-Servers
      7. RMM-Registrierung (inkl. X-Bootstrap-Token)
      8. Sequenzielle Installation aller gewaehlten Pakete mit Live-Fortschritt ans WindowsStager Web-UI
      9. Bereinigung von AutoLogon-Spuren, Staging-Ordner & Panther-XML in Erfolgs- UND Fehlerpfad
    """
    mac = host.get("mac", "")
    progress_token = host.get("progress_token") or host.get("stage_token") or ""
    hostname = sanitize_hostname(host.get("hostname", ""), mac)

    prof_pkgs = json.loads(profile.get("packages_json") or "[]")
    extra_pkgs = json.loads(host.get("extra_packages_json") or "[]")
    all_pkgs: List[str] = validate_package_ids([*prof_pkgs, *extra_pkgs], enforce_kiosk=True)

    # crmm-agent & rustdesk-managed zuerst, danach alle weiteren Applikationen
    priority_pkgs = ["crmm-agent"]
    if any(p.lower() == "rustdesk-managed" for p in all_pkgs):
        priority_pkgs.append("rustdesk-managed")
    app_pkgs = [p for p in all_pkgs if p.lower() not in {"crmm-agent", "rustdesk-managed"}]

    site_key = extract_site_key_value(host.get("site_key_override") or profile.get("site_key") or "")
    if not SAFE_SITEKEY_RE.match(site_key):
        site_key = ""

    preserved_secret = (host.get("preserved_host_secret") or "").strip()
    if preserved_secret and not SAFE_SECRET_RE.match(preserved_secret):
        preserved_secret = ""

    effective_settings = merge_settings_with_rmm_target(settings, rmm_target)
    server_ip = effective_settings.get("server_ip", "127.0.0.1").strip()
    http_port = effective_settings.get("http_port", "8080").strip()
    stager_base_url = f"http://{server_ip}:{http_port}"

    choco_base_url = effective_settings["choco_base_url"].strip().rstrip("/")
    repo_id = effective_settings.get("choco_repo_id", "crmm").strip() or "crmm"
    bootstrap_token = effective_settings.get("rmm_bootstrap_token", "").strip()
    rmm_ca = base64.b64encode(RMM_CA_FILE.read_bytes()).decode("ascii") if RMM_CA_FILE.is_file() else ""
    ntp_server = effective_settings.get("ntp_server", "pool.ntp.org").strip() or "pool.ntp.org"

    admin_user = effective_admin_user(profile.get("os_family") or "win11", profile.get("local_admin_user") or "localadmin")
    autologon_enabled = 1 if int(profile.get("autologon_enabled") or 0) == 1 else 0
    autologon_user = autologon_domain = autologon_password = ""
    autologon_is_admin = False
    if autologon_enabled:
        autologon_user = (profile.get("autologon_user") or "").strip() or admin_user
        autologon_domain = (profile.get("autologon_domain") or "").strip()
        autologon_is_admin = not autologon_domain and autologon_user.lower() == admin_user.lower()
        autologon_password = (
            profile.get("local_admin_password") if autologon_is_admin else profile.get("autologon_password")
        ) or ""

    if redact_secrets:
        if autologon_password:
            autologon_password = REDACTED_PLACEHOLDER
        if progress_token:
            progress_token = REDACTED_PLACEHOLDER
        if bootstrap_token:
            bootstrap_token = REDACTED_PLACEHOLDER
        if preserved_secret:
            preserved_secret = REDACTED_PLACEHOLDER

    install_win_updates = 1 if int(profile.get("install_windows_updates") or 0) == 1 else 0
    is_srv = (profile.get("os_family") or "win11").strip().lower() == "srv2022"
    default_win11_flag = 0 if is_srv else 1
    debloat_win11 = 1 if int(profile.get("debloat_win11", default_win11_flag) or 0) == 1 else 0
    classic_context_menu = 1 if int(profile.get("classic_context_menu", default_win11_flag) or 0) == 1 else 0
    taskbar_align_left = 1 if int(profile.get("taskbar_align_left", default_win11_flag) or 0) == 1 else 0
    taskbar_minimal_pins = 1 if int(profile.get("taskbar_minimal_pins", default_win11_flag) or 0) == 1 else 0
    always_on = 1 if int(profile.get("always_on") or 0) == 1 else 0
    custom_post_ps1 = (profile.get("custom_post_ps1") or "").strip()

    app_pkgs_ps_array = "@(" + ", ".join(ps_single_quote(p) for p in app_pkgs) + ")"
    has_rustdesk = "$true" if "rustdesk-managed" in [p.lower() for p in priority_pkgs] else "$false"

    bloat_patterns_ps = ",\n".join(f'            "{p}"' for p in BLOAT_PATTERNS)
    enforce_settings = 1 if int(profile.get("enforce_settings") or 0) == 1 and not is_srv else 0
    settings_b64 = ""
    if not is_srv and (debloat_win11 or classic_context_menu or taskbar_align_left or taskbar_minimal_pins or always_on):
        settings_b64 = base64.b64encode(
            gzip.compress(build_enforce_ps1(profile).encode("utf-8-sig"), mtime=0)
        ).decode("ascii")
    autologon_password_expr = (
        ps_single_quote(autologon_password) if redact_secrets else ps_utf8_b64(autologon_password)
    )

    script = f"""#Requires -RunAsAdministrator
<#
.SYNOPSIS
    C'RMM WindowsStager - Vollautomatisches FirstBoot & RMM-Server RMM-Provisioning
    Ziel-Host: {hostname} | MAC: {mac}
#>
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$StagerUrl       = {ps_single_quote(stager_base_url)}
$HostMac         = {ps_single_quote(mac)}
$ProgressToken   = {ps_single_quote(progress_token)}
$ChocoBaseUrl    = {ps_single_quote(choco_base_url)}
$RepoUrl         = "${{ChocoBaseUrl}}/chocolatey/v3/index.json"
$InstallUrl      = "${{ChocoBaseUrl}}/install-windows.ps1"
$RegisterUrl     = "${{ChocoBaseUrl}}/register.aspx"
$RepoId          = {ps_single_quote(repo_id)}
$SiteKey         = {ps_single_quote(site_key)}
$BootstrapToken  = {ps_single_quote(bootstrap_token)}
$PreservedSecret = {ps_single_quote(preserved_secret)}
$RmmCaB64        = '{rmm_ca}'
$NtpServer       = {ps_single_quote(ntp_server)}
$InstallRustDesk = {has_rustdesk}
$AppPackages        = {app_pkgs_ps_array}
$RunWinUpdates      = {install_win_updates}
$DebloatWin11       = {debloat_win11}
$ClassicContextMenu = {classic_context_menu}
$TaskbarAlignLeft   = {taskbar_align_left}
$TaskbarMinimalPins = {taskbar_minimal_pins}
$AlwaysOn           = {always_on}
$EnforceSettings    = {enforce_settings}
$SettingsScriptB64  = '{settings_b64}'
$AutoLogonEnabled   = {autologon_enabled}
$AutoLogonIsAdmin   = ${str(autologon_is_admin).lower()}
$AutoLogonUser      = {ps_utf8_b64(autologon_user)}
$AutoLogonDomain    = {ps_utf8_b64(autologon_domain)}
$AutoLogonPassword  = {autologon_password_expr}

try {{
    $Host.UI.RawUI.WindowTitle = "C'RMM WindowsStager - RMM & Paket-Provisioning ({hostname})"
    $Host.UI.RawUI.BackgroundColor = 'DarkBlue'
    $Host.UI.RawUI.ForegroundColor = 'White'
    Clear-Host
}} catch {{}}

$LogDir = "C:\\ProgramData\\CRMM"
if (-not (Test-Path $LogDir)) {{ New-Item -Path $LogDir -ItemType Directory -Force | Out-Null }}
$StageLog = Join-Path $LogDir "staging_provision.log"

function Write-StageLog([string]$Message, [string]$Status = "provisioning_choco", [int]$Pct = -1, [string]$Shown = "") {{
    $ts = Get-Date -Format "dd.MM.yyyy HH:mm:ss"
    $line = "[$ts] $Message"
    if ($Shown) {{ Write-Host "[$ts] $Shown" -ForegroundColor Cyan }} else {{ Write-Host $line -ForegroundColor Cyan }}
    try {{ Add-Content -Path $StageLog -Value $line -Encoding UTF8 }} catch {{}}
    if ($Pct -ge 0 -and $StagerUrl -and $ProgressToken) {{
        try {{
            $payload = @{{
                mac          = $HostMac
                token        = $ProgressToken
                status       = $Status
                progress_pct = $Pct
                message      = $Message
            }} | ConvertTo-Json -Compress
            Invoke-RestMethod -Uri "${{StagerUrl}}/api/boot/progress" -Method Post -Body ([System.Text.Encoding]::UTF8.GetBytes($payload)) -ContentType "application/json; charset=utf-8" -TimeoutSec 4 -ErrorAction SilentlyContinue | Out-Null
        }} catch {{}}
    }}
}}

function Clear-StagingAutoLogon {{
    try {{
        $wl = "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
        Set-ItemProperty -Path $wl -Name "AutoAdminLogon" -Value "0" -Force -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $wl -Name "DefaultPassword" -Force -ErrorAction SilentlyContinue
        Remove-ItemProperty -Path $wl -Name "AutoLogonCount" -Force -ErrorAction SilentlyContinue
    }} catch {{}}
}}

function Remove-StagingSecrets([switch]$IncludeStagingDir) {{
    $pantherDirs = @(
        "C:\\Windows\\Panther",
        "C:\\Windows\\Panther\\Unattend",
        "C:\\Windows\\System32\\Sysprep",
        "C:\\Windows\\System32\\Sysprep\\Panther"
    )
    foreach ($dir in $pantherDirs) {{
        if (Test-Path $dir) {{
            Get-ChildItem -Path $dir -Filter "*unattend*.xml" -File -ErrorAction SilentlyContinue | ForEach-Object {{
                try {{ Remove-Item -Path $_.FullName -Force -ErrorAction SilentlyContinue }} catch {{}}
            }}
        }}
    }}
    if ($IncludeStagingDir) {{
        $stagingDir = "C:\\ProgramData\\CRMM\\Staging"
        if (Test-Path $stagingDir) {{
            try {{ Remove-Item -Path $stagingDir -Recurse -Force -ErrorAction SilentlyContinue }} catch {{}}
        }}
    }}
}}

function Set-AutoLogonSecret([string]$Secret) {{
    # Passwort verschluesselt als LSA-Secret ablegen (wie Sysinternals Autologon), NICHT im Klartext in der Registry
    if (-not ("CrmmStager.Lsa" -as [type])) {{
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
namespace CrmmStager {{
    public static class Lsa {{
        [StructLayout(LayoutKind.Sequential)]
        struct UnicodeString {{ public ushort Length; public ushort MaximumLength; public IntPtr Buffer; }}
        [StructLayout(LayoutKind.Sequential)]
        struct ObjectAttributes {{
            public int Length; public IntPtr RootDirectory; public IntPtr ObjectName;
            public uint Attributes; public IntPtr SecurityDescriptor; public IntPtr SecurityQualityOfService;
        }}
        [DllImport("advapi32.dll")]
        static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes attributes, uint access, out IntPtr handle);
        [DllImport("advapi32.dll")]
        static extern uint LsaStorePrivateData(IntPtr handle, ref UnicodeString key, ref UnicodeString data);
        [DllImport("advapi32.dll")]
        static extern uint LsaClose(IntPtr handle);
        [DllImport("advapi32.dll")]
        static extern int LsaNtStatusToWinError(uint status);

        static UnicodeString Make(string text) {{
            UnicodeString s = new UnicodeString();
            s.Buffer = Marshal.StringToHGlobalUni(text);
            s.Length = (ushort)(text.Length * 2);
            s.MaximumLength = (ushort)(text.Length * 2 + 2);
            return s;
        }}
        static void Check(uint status) {{
            if (status != 0) throw new Win32Exception(LsaNtStatusToWinError(status));
        }}
        public static void Store(string name, string value) {{
            ObjectAttributes attributes = new ObjectAttributes();
            attributes.Length = Marshal.SizeOf(typeof(ObjectAttributes));
            IntPtr handle;
            Check(LsaOpenPolicy(IntPtr.Zero, ref attributes, 0x20, out handle)); // POLICY_CREATE_SECRET
            UnicodeString key = Make(name);
            UnicodeString data = Make(value);
            try {{ Check(LsaStorePrivateData(handle, ref key, ref data)); }}
            finally {{
                Marshal.ZeroFreeGlobalAllocUnicode(data.Buffer);
                Marshal.FreeHGlobal(key.Buffer);
                LsaClose(handle);
            }}
        }}
    }}
}}
'@ -ErrorAction Stop
    }}
    [CrmmStager.Lsa]::Store("DefaultPassword", $Secret)
}}

function Initialize-AutoLogonAccount {{
    # Lokales Konto vorbereiten (bei Bedarf als Standardbenutzer anlegen); Domaenenkonten bleiben unveraendert
    if ($AutoLogonDomain) {{ return }}
    $existingUser = Get-LocalUser -Name $AutoLogonUser -ErrorAction SilentlyContinue
    if (-not $AutoLogonIsAdmin) {{
        $securePwd = ConvertTo-SecureString -String $AutoLogonPassword -AsPlainText -Force
        if ($existingUser) {{
            Set-LocalUser -Name $AutoLogonUser -Password $securePwd -ErrorAction Stop
            Enable-LocalUser -Name $AutoLogonUser -ErrorAction Stop
        }} else {{
            New-LocalUser -Name $AutoLogonUser -Password $securePwd -AccountNeverExpires -Description "Auto-Logon (WindowsStager)" -ErrorAction Stop | Out-Null
            Add-LocalGroupMember -SID "S-1-5-32-545" -Member $AutoLogonUser -ErrorAction Stop
        }}
    }} elseif (-not $existingUser) {{
        throw "Lokales Konto '$AutoLogonUser' wurde nicht gefunden."
    }}
    # Sonst scheitert die Anmeldung nach Ablauf des Passworts (Windows-Standard: 42 Tage)
    Set-LocalUser -Name $AutoLogonUser -PasswordNeverExpires $true -ErrorAction Stop
}}

function Enable-PersistentAutoLogon {{
    $wl = "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
    $logonDomain = if ($AutoLogonDomain) {{ $AutoLogonDomain }} else {{ $env:COMPUTERNAME }}
    Remove-ItemProperty -Path $wl -Name "DefaultPassword" -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $wl -Name "AutoLogonCount" -Force -ErrorAction SilentlyContinue
    Set-ItemProperty -Path $wl -Name "DefaultUserName" -Type String -Value $AutoLogonUser -Force -ErrorAction Stop
    Set-ItemProperty -Path $wl -Name "DefaultDomainName" -Type String -Value $logonDomain -Force -ErrorAction Stop
    if ($AutoLogonDomain) {{
        # Domaenenkonto: beim Start auf das Netzwerk warten
        $wlPol = "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
        if (-not (Test-Path $wlPol)) {{ New-Item -Path $wlPol -Force | Out-Null }}
        Set-ItemProperty -Path $wlPol -Name "SyncForegroundPolicy" -Type DWord -Value 1 -Force -ErrorAction SilentlyContinue
    }}
    Set-ItemProperty -Path $wl -Name "AutoAdminLogon" -Type String -Value "1" -Force -ErrorAction Stop
}}

$stageSucceeded = $false
$autoLogonReady = $false

try {{
    # Klartext-Unattend-Dateien aus C:\\Windows\\Panther sofort nach FirstLogon-Start loeschen
    Remove-StagingSecrets

    Write-Host "==================================================================" -ForegroundColor Yellow
    Write-Host "  C'RMM WINDOWSSTAGER - AUTOMATISCHES SYSTEM-PROVISIONING" -ForegroundColor Yellow
    Write-Host "  Host: $env:COMPUTERNAME | Standort: $SiteKey | Repo: $ChocoBaseUrl" -ForegroundColor Yellow
    Write-Host "==================================================================" -ForegroundColor Yellow

    # 0. 24/7-Betrieb: Standby & Ruhezustand sofort abschalten (auch damit der PC waehrend des Stagings nicht einschlaeft)
    if ($AlwaysOn -eq 1) {{
        Write-StageLog "24/7-Betrieb: deaktiviere Standby, Ruhezustand & Modern Standby..." "provisioning_choco" 11
{ALWAYS_ON_PS1.strip()}
    }}

    # 1. TLS 1.2 / 1.3 aktivieren & Netzwerk-/NTP-Synchronisation fuer RMM-Zertifikatspruefung
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072
    try {{ [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 12288 }} catch {{}}

    Write-StageLog "Pruefe Netzwerkverbindung & synchronisiere Systemzeit via NTP ($NtpServer)..." "provisioning_choco" 12
    for ($netWait = 1; $netWait -le 30; $netWait++) {{
        $hasRoute = Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object {{ $_.IPv4DefaultGateway -ne $null }}
        if ($hasRoute) {{ break }}
        Start-Sleep -Seconds 3
    }}

    try {{
        Start-Service w32time -ErrorAction SilentlyContinue
        & w32tm.exe /config /manualpeerlist:"$NtpServer,0x9" /syncfromflags:manual /update | Out-Null
        & w32tm.exe /resync /force | Out-Null
    }} catch {{}}

    # 2. C:\\ProgramData\\CRMM & HKLM:\\SOFTWARE\\CRMM streng auf SYSTEM + Administratoren haerten
    Write-StageLog "Haerte NTFS- & Registry-ACLs fuer CRMM und initialisiere X-Host-Secret..." "provisioning_choco" 22
    try {{
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $admSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
        $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $prop    = [System.Security.AccessControl.PropagationFlags]::None
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
        Set-Acl -Path $LogDir -AclObject $acl -ErrorAction SilentlyContinue
    }} catch {{}}

    $regPath = "HKLM:\\SOFTWARE\\CRMM"
    if (-not (Test-Path $regPath)) {{ New-Item -Path $regPath -Force | Out-Null }}
    try {{
        $regAcl = Get-Acl -Path $regPath
        $regAcl.SetAccessRuleProtection($true, $false)
        foreach ($oldRule in @($regAcl.Access)) {{ [void]$regAcl.RemoveAccessRule($oldRule) }}
        $sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
        $admSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
        $regInh = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $regPrp = [System.Security.AccessControl.PropagationFlags]::None
        $regAcl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($sysSid, [System.Security.AccessControl.RegistryRights]::FullControl, $regInh, $regPrp, [System.Security.AccessControl.AccessControlType]::Allow)))
        $regAcl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule($admSid, [System.Security.AccessControl.RegistryRights]::FullControl, $regInh, $regPrp, [System.Security.AccessControl.AccessControlType]::Allow)))
        Set-Acl -Path $regPath -AclObject $regAcl -ErrorAction SilentlyContinue
    }} catch {{}}
    foreach ($oldProp in @("ServerEndpoint", "SourceRepo", "RepoId", "PipeName")) {{
        Remove-ItemProperty -Path $regPath -Name $oldProp -ErrorAction SilentlyContinue
    }}

    $hostSecret = (Get-ItemProperty -Path $regPath -Name "Secret" -ErrorAction SilentlyContinue).Secret
    if (-not [string]::IsNullOrWhiteSpace($PreservedSecret)) {{
        $hostSecret = $PreservedSecret.Trim()
        Set-ItemProperty -Path $regPath -Name "Secret" -Value $hostSecret -Force | Out-Null
        Write-StageLog "Bestehendes X-Host-Secret fuer Re-Staging uebernommen." "provisioning_choco" 25
    }} elseif ([string]::IsNullOrWhiteSpace($hostSecret)) {{
        $hostSecret = [guid]::NewGuid().ToString("N")
        Set-ItemProperty -Path $regPath -Name "Secret" -Value $hostSecret -Force | Out-Null
    }}

    # 3. Eigener CA des RMM-Servers vertrauen (nur bei Installationen mit --tls internal)
    if ($RmmCaB64) {{
        $ca = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,[Convert]::FromBase64String($RmmCaB64))
        $caStore = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
        $caStore.Open('ReadWrite'); $caStore.Add($ca); $caStore.Close()
    }}

    # 3b. Optional: Windows 11 Bloatware & vorinstalliertes Office 365 entfernen (vor Paketinstallation!)
    if ($DebloatWin11 -eq 1) {{
        Write-StageLog "Entferne Windows-Bloatware & vorinstallierte Office-365-Reste..." "provisioning_choco" 34
        $bloatPatterns = @(
{bloat_patterns_ps}
        )
        try {{
            $allAppx = Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue
            $allProv = Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue
            foreach ($pat in $bloatPatterns) {{
                $allAppx | Where-Object {{ $_.Name -like $pat }} | ForEach-Object {{
                    try {{ Remove-AppxPackage -Package $_.PackageFullName -AllUsers -ErrorAction SilentlyContinue | Out-Null }} catch {{}}
                }}
                $allProv | Where-Object {{ $_.DisplayName -like $pat }} | ForEach-Object {{
                    try {{ Remove-AppxProvisionedPackage -Online -PackageName $_.PackageName -ErrorAction SilentlyContinue | Out-Null }} catch {{}}
                }}
            }}
        }} catch {{}}

        # Vorinstalliertes Microsoft 365 / Office Click-to-Run still deinstallieren
        try {{
            $c2rExe = "C:\\Program Files\\Common Files\\Microsoft Shared\\ClickToRun\\OfficeClickToRun.exe"
            $c2rCfg = "HKLM:\\SOFTWARE\\Microsoft\\Office\\ClickToRun\\Configuration"
            if ((Test-Path $c2rExe) -and (Test-Path $c2rCfg)) {{
                $cfgProps = Get-ItemProperty -Path $c2rCfg -ErrorAction SilentlyContinue
                $relIds = @()
                if ($cfgProps.ProductReleaseIds) {{
                    $relIds = ($cfgProps.ProductReleaseIds -split ',') | ForEach-Object {{ $_.Trim() }} | Where-Object {{ $_ }}
                }}
                $culture = if ($cfgProps.ClientCulture) {{ $cfgProps.ClientCulture }} else {{ "de-de" }}
                foreach ($rid in $relIds) {{
                    $c2rArgs = "scenario=install scenariosubtype=ARP sourcetype=None productstoremove=$rid.16_${{culture}}_x-none culture=$culture version.16=16.0 DisplayLevel=False"
                    Start-Process -FilePath $c2rExe -ArgumentList $c2rArgs -Wait -NoNewWindow -ErrorAction SilentlyContinue
                }}
            }}
        }} catch {{}}

        # OneDrive deinstallieren (aktuelles Konto) - fuer neue Benutzer wird unten der Run-Eintrag im Default-Profil entfernt
        try {{
            Get-Process -Name "OneDrive", "OneDriveSetup" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            foreach ($odSetup in @("$env:SystemRoot\\System32\\OneDriveSetup.exe", "$env:SystemRoot\\SysWOW64\\OneDriveSetup.exe")) {{
                if (Test-Path $odSetup) {{
                    $odProc = Start-Process -FilePath $odSetup -ArgumentList "/uninstall" -PassThru -ErrorAction Stop
                    if (-not $odProc.WaitForExit(120000)) {{ Write-StageLog "Hinweis: OneDrive-Deinstallation dauert laenger als 2 Minuten." }}
                    break
                }}
            }}
            foreach ($odLnk in @(
                "C:\\Users\\Default\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\OneDrive.lnk",
                "$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\OneDrive.lnk"
            )) {{
                Remove-Item -Path $odLnk -Force -ErrorAction SilentlyContinue
            }}
        }} catch {{
            Write-StageLog "Hinweis bei OneDrive-Deinstallation: $($_.Exception.Message)"
        }}

        # Consumer-Auto-Downloads dauerhaft sperren
        try {{
            $ccPol = "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent"
            if (-not (Test-Path $ccPol)) {{ New-Item -Path $ccPol -Force | Out-Null }}
            Set-ItemProperty -Path $ccPol -Name "DisableWindowsConsumerFeatures" -Type DWord -Value 1 -Force -ErrorAction SilentlyContinue
            Set-ItemProperty -Path $ccPol -Name "DisableSoftLanding" -Type DWord -Value 1 -Force -ErrorAction SilentlyContinue
        }} catch {{}}
    }}

    # Vor der Agent-Installation anmelden: nur dieser Aufruf traegt das X-Bootstrap-Token, das die Quarantaene-Grenze (429) aufhebt
    Write-StageLog "Registriere Host '$env:COMPUTERNAME' an $RegisterUrl..." "provisioning_choco" 40
    $actText = [uri]::EscapeDataString("Client frisch gestaged via WindowsStager")
    $regFullUrl = "${{RegisterUrl}}?host=$([uri]::EscapeDataString($env:COMPUTERNAME))&action=$actText"
    if (-not [string]::IsNullOrWhiteSpace($SiteKey)) {{
        $regFullUrl += "&siteKey=$([uri]::EscapeDataString($SiteKey))"
    }}
    $regHeaders = @{{
        "User-Agent"    = "CRMM-WindowsStager"
        "X-Host-Secret" = $hostSecret
    }}
    if (-not [string]::IsNullOrWhiteSpace($BootstrapToken)) {{
        $regHeaders["X-Bootstrap-Token"] = $BootstrapToken
    }}
    try {{
        Invoke-RestMethod -Uri $regFullUrl -Method Get -Headers $regHeaders -TimeoutSec 20 | Out-Null
    }} catch {{
        Write-StageLog "Warnung bei Erst-Registrierung an register.aspx: $($_.Exception.Message)"
    }}

    # 4. Chocolatey, RMM-Agent und Fernwartung mit dem Installationsskript des RMM-Servers einrichten
    Write-StageLog "Installiere Chocolatey und RMM-Agent ab $ChocoBaseUrl..." "provisioning_choco" 42
    $chocoBin = "$env:ProgramData\\chocolatey\\bin\\choco.exe"
    $agentLog = Join-Path $LogDir "staging_agent.log"
    $wc = New-Object System.Net.WebClient
    $wc.Encoding = [System.Text.Encoding]::UTF8
    $installScript = $wc.DownloadString($InstallUrl).TrimStart([char]0xFEFF)
    & ([scriptblock]::Create($installScript)) *>&1 | Out-File -FilePath $agentLog -Encoding UTF8
    if (-not (Test-Path $chocoBin) -or -not (Get-Service -Name "CrmmAgent" -ErrorAction SilentlyContinue)) {{
        throw "Der RMM-Agent wurde nicht installiert, siehe $agentLog"
    }}
    Start-Service -Name "CrmmAgent" -ErrorAction SilentlyContinue
    if ($InstallRustDesk) {{
        & $chocoBin install rustdesk-managed -y --source="$RepoUrl" --ignore-detected-reboot | Out-Null
    }}

    # 6. Alle ausgewaehlten Softwarepakete aus crmm installieren
    $totalApps = $AppPackages.Count
    $failedPkgs = @()
    if ($totalApps -gt 0) {{
        for ($i = 0; $i -lt $totalApps; $i++) {{
            $pkg = $AppPackages[$i]
            $stepPct = 62 + [int]((($i + 1) / [double]$totalApps) * 28)
            Write-StageLog ("[{{0}}/{{1}}] Installiere Paket '{{2}}' aus {{3}}..." -f ($i + 1), $totalApps, $pkg, $RepoId) "provisioning_choco" $stepPct
            $pkgOut = @(& $chocoBin install $pkg -y --source="$RepoUrl" --ignore-detected-reboot 2>&1)
            $ec = $LASTEXITCODE
            if ($ec -ne 0 -and $ec -ne 3010 -and $ec -ne 1641) {{
                $failedPkgs += "$pkg (Exit $ec)"
                Write-StageLog "Warnung: Paket '$pkg' endete mit ExitCode $ec"
            }}
        }}
    }}

    # 7b. Windows 11 Desktop-Defaults (Klassisches Kontextmenue, Taskleiste links, Minimale Pins fuer alle neuen Benutzer)
    if ($ClassicContextMenu -eq 1 -or $TaskbarAlignLeft -eq 1 -or $DebloatWin11 -eq 1) {{
        Write-StageLog "Wende Windows 11 Desktop-Defaults an (Kontextmenue / Taskleiste / Default-User)..." "provisioning_choco" 94
        if ($TaskbarAlignLeft -eq 1) {{
            try {{
                $dshPol = "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Dsh"
                if (-not (Test-Path $dshPol)) {{ New-Item -Path $dshPol -Force | Out-Null }}
                Set-ItemProperty -Path $dshPol -Name "AllowNewsAndInterests" -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue

                $copPol = "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsCopilot"
                if (-not (Test-Path $copPol)) {{ New-Item -Path $copPol -Force | Out-Null }}
                Set-ItemProperty -Path $copPol -Name "TurnOffWindowsCopilot" -Type DWord -Value 1 -Force -ErrorAction SilentlyContinue
            }} catch {{}}
        }}

        $defaultNtUser = "C:\\Users\\Default\\NTUSER.DAT"
        $hiveLoaded = $false
        try {{
            if (Test-Path $defaultNtUser) {{
                & reg.exe load "HKU\\DefaultUserHive" "$defaultNtUser" 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) {{ $hiveLoaded = $true }}
            }}
            $userRoots = @("HKCU:")
            if ($hiveLoaded) {{ $userRoots += "Registry::HKEY_USERS\\DefaultUserHive" }}

            foreach ($uRoot in $userRoots) {{
                if ($ClassicContextMenu -eq 1 -and $uRoot -eq "HKCU:") {{
                    $clsidKey = "$uRoot\\Software\\Classes\\CLSID\\{{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}}\\InprocServer32"
                    if (-not (Test-Path $clsidKey)) {{ New-Item -Path $clsidKey -Force | Out-Null }}
                    Set-ItemProperty -Path $clsidKey -Name "(Default)" -Value "" -Force -ErrorAction SilentlyContinue
                }}
                if ($TaskbarAlignLeft -eq 1) {{
                    $expAdv = "$uRoot\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced"
                    if (-not (Test-Path $expAdv)) {{ New-Item -Path $expAdv -Force | Out-Null }}
                    Set-ItemProperty -Path $expAdv -Name "TaskbarAl" -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue
                    Set-ItemProperty -Path $expAdv -Name "ShowTaskViewButton" -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue
                    Set-ItemProperty -Path $expAdv -Name "TaskbarMn" -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue
                    Set-ItemProperty -Path $expAdv -Name "TaskbarDa" -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue
                    Set-ItemProperty -Path $expAdv -Name "ShowCopilotButton" -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue
                }}
                if ($DebloatWin11 -eq 1) {{
                    $runKey = "$uRoot\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
                    foreach ($odName in @("OneDriveSetup", "OneDrive")) {{
                        Remove-ItemProperty -Path $runKey -Name $odName -Force -ErrorAction SilentlyContinue
                    }}
                    $cdm = "$uRoot\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager"
                    if (-not (Test-Path $cdm)) {{ New-Item -Path $cdm -Force | Out-Null }}
                    foreach ($cdmName in @(
                        "ContentDeliveryAllowed",
                        "OemPreInstalledAppsEnabled",
                        "PreInstalledAppsEnabled",
                        "PreInstalledAppsEverEnabled",
                        "SilentInstalledAppsEnabled",
                        "SubscribedContent-338388Enabled",
                        "SubscribedContent-338389Enabled",
                        "SubscribedContent-353698Enabled",
                        "SystemPaneSuggestionsEnabled"
                    )) {{
                        Set-ItemProperty -Path $cdm -Name $cdmName -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue
                    }}
                }}
            }}
        }} catch {{
            Write-StageLog "Hinweis bei Default-User-Registry: $($_.Exception.Message)"
        }} finally {{
            if ($hiveLoaded) {{
                [gc]::Collect()
                Start-Sleep -Seconds 1
                & reg.exe unload "HKU\\DefaultUserHive" 2>&1 | Out-Null
            }}
        }}
    }}

    # 7c. Automatische UEFI/BIOS OEM-Lizenzaktivierung (OA3xOriginalProductKey)
    Write-StageLog "Pruefe UEFI/BIOS OEM-Lizenz (OA3) fuer automatische Aktivierung..." "provisioning_choco" 96
    try {{
        $oemKey = (Get-CimInstance -ClassName SoftwareLicensingService -ErrorAction SilentlyContinue).OA3xOriginalProductKey
        if (-not [string]::IsNullOrWhiteSpace($oemKey)) {{
            & cscript.exe //nologo "$env:SystemRoot\\System32\\slmgr.vbs" /ipk $oemKey 2>&1 | Out-Null
            Write-StageLog "UEFI/BIOS OEM-Lizenzschluessel automatisch uebernommen."
        }}
        & cscript.exe //nologo "$env:SystemRoot\\System32\\slmgr.vbs" /ato 2>&1 | Out-Null
    }} catch {{
        Write-StageLog "Hinweis bei OEM-Lizenzaktivierung: $($_.Exception.Message)"
    }}

    # 7. Optionales Benutzer-Nachskript aus dem Staging-Profil
    if ($RunWinUpdates -eq 1) {{
        Write-StageLog "Suche & installiere wichtige Windows-Updates..." "provisioning_choco" 93
        try {{
            & $chocoBin install pswindowsupdate -y --source="$RepoUrl" | Out-Null
            Import-Module PSWindowsUpdate -ErrorAction SilentlyContinue
            Get-WindowsUpdate -AcceptAll -Install -IgnoreReboot -IgnoreRebootRequired -Confirm:$false | Out-Null
        }} catch {{}}
    }}
"""

    if custom_post_ps1:
        script += f"""
    Write-StageLog "Fuehre benutzerdefiniertes Profil-PostScript aus..." "provisioning_choco" 95
    try {{
{custom_post_ps1}
    }} catch {{
        Write-StageLog "Warnung im benutzerdefinierten PostScript: $($_.Exception.Message)"
    }}
"""

    script += """
    # 8. Dienst neu starten fuer sofortigen Voll-Inventar-Heartbeat
    try {
        Restart-Service -Name "CrmmAgent" -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 4
    } catch {}

    # 8b. Richtlinien, Taskleisten-/Start-Pins & Kontextmenue fuer alle Benutzer; bei 'Erzwingen' zusaetzlich als SYSTEM-Aufgabe
    if ($SettingsScriptB64) {
        Write-StageLog "Wende Windows-Einstellungen fuer alle Benutzer an..." "provisioning_choco" 97
        try {
            $enfFile = "C:\\ProgramData\\CRMM\\Staging\\CRMM-Settings.ps1"
            $enfIn  = New-Object System.IO.MemoryStream(,[Convert]::FromBase64String($SettingsScriptB64))
            $enfGz  = New-Object System.IO.Compression.GZipStream($enfIn, [System.IO.Compression.CompressionMode]::Decompress)
            $enfOut = [System.IO.File]::Create($enfFile)
            try { $enfGz.CopyTo($enfOut) } finally { $enfOut.Close(); $enfGz.Close() }
            # SkipApps: Apps wurden vor der Paketinstallation bereits entfernt (per Choco gewaehlte Pakete bleiben erhalten)
            $enfMode = if ($EnforceSettings -eq 1) { "-Install" } else { "-SkipApps" }
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $enfFile $enfMode | Out-Null
            if ($EnforceSettings -eq 1 -and -not (Get-ScheduledTask -TaskName "CRMM-Settings" -ErrorAction SilentlyContinue)) { throw "Geplante Aufgabe wurde nicht angelegt." }
        } catch {
            $failedPkgs += "Windows-Einstellungen ($($_.Exception.Message))"
            Write-StageLog "Warnung: Einstellungen konnten nicht vollstaendig angewendet werden: $($_.Exception.Message)"
        }
    }

    # 9. Dauerhaftes Auto-Logon vorbereiten (wird erst nach der Staging-Bereinigung scharfgeschaltet)
    if ($AutoLogonEnabled -eq 1) {
        Write-StageLog "Richte automatische Anmeldung fuer '$AutoLogonUser' ein..." "provisioning_choco" 98
        try {
            Initialize-AutoLogonAccount
            Set-AutoLogonSecret $AutoLogonPassword
            $autoLogonReady = $true
        } catch {
            $failedPkgs += "Auto-Logon ($($_.Exception.Message))"
            Write-StageLog "Warnung: Auto-Logon konnte nicht eingerichtet werden: $($_.Exception.Message)"
        }
    }

    $stageSucceeded = $true
    if ($failedPkgs.Count -gt 0) {
        $warnSummary = "Staging abgeschlossen (Hinweis bei Einzelpaketen: " + ($failedPkgs -join ", ") + "). Bitte den Host im RMM-Dashboard freigeben!"
        Write-StageLog $warnSummary "completed" 100
    } else {
        Write-StageLog "Staging 100% erfolgreich! crmm-agent aktiv - neue Hosts bitte im RMM-Dashboard freigeben." "completed" 100
    }
} catch {
    $errMsg = "FEHLER beim Provisioning: " + $_.Exception.Message
    Write-StageLog $errMsg "failed" 99
    Write-Host "`n$errMsg" -ForegroundColor Red
    Write-Host "Logdatei liegt unter: $StageLog" -ForegroundColor Yellow
} finally {
    # Geheimnisse, AutoLogon & Panther-Unattend in Erfolgs- UND Fehlerpfad zwingend entfernen!
    Clear-StagingAutoLogon
    Remove-StagingSecrets -IncludeStagingDir
}

if ($stageSucceeded) {
    if ($autoLogonReady) {
        try { Enable-PersistentAutoLogon } catch { Write-StageLog "Warnung: Auto-Logon konnte nicht aktiviert werden: $($_.Exception.Message)" }
    }
    Start-Sleep -Seconds 5
    Restart-Computer -Force
} else {
    Write-Host "Sitzung wird aus Sicherheitsgruenden in 15 Sekunden abgemeldet..." -ForegroundColor Yellow
    Start-Sleep -Seconds 15
    try { & shutdown.exe /l /f } catch {}
    try { & rundll32.exe user32.dll,LockWorkStation } catch {}
}
"""
    return stage_script(script)


def build_autounattend_xml(
    host: Dict[str, Any],
    profile: Dict[str, Any],
    settings: Dict[str, str],
    iso: Optional[Dict[str, Any]] = None,
    redact_secrets: bool = False,
    rmm_target: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Generiert eine standardkonforme, XML-escapte autounattend.xml fuer originale
    Windows 11 (22H2/23H2/24H2) und Windows Server 2022 Images unter UEFI + Secure Boot.
    """
    mac = host.get("mac", "")
    hostname = sanitize_hostname(host.get("hostname", ""), mac)
    os_family = (profile.get("os_family") or "win11").strip().lower()
    wim_index = max(1, int(profile.get("wim_index") or 1))
    target_disk_id = max(0, int(profile.get("target_disk_id") or 0))
    bypass_hw = int(profile.get("bypass_win11_hw_checks") or 0) == 1

    locale = (profile.get("locale") or "de-CH").strip()
    keyboard = (profile.get("keyboard") or "0807:00000807").strip()
    timezone = (profile.get("timezone") or "W. Europe Standard Time").strip()
    ui_lang = resolve_ui_language(profile, iso)
    install_product_key = resolve_generic_install_key(profile, iso)

    driver_folder = re.sub(r"[^A-Za-z0-9._\-]", "", (profile.get("driver_folder") or "").strip())

    admin_user = effective_admin_user(os_family, profile.get("local_admin_user") or "localadmin")
    admin_pwd = profile.get("local_admin_password") or ""

    enable_rdp = int(profile.get("enable_rdp") or 0) == 1
    enable_icmp = int(profile.get("enable_icmp_ping") or 0) == 1

    join_mode = (profile.get("join_mode") or "workgroup").strip().lower()
    domain_name = (profile.get("domain_name") or "").strip()
    domain_ou = (profile.get("domain_ou") or "").strip()
    domain_user = (profile.get("domain_user") or "").strip()
    domain_pwd = profile.get("domain_password") or ""

    if redact_secrets:
        if admin_pwd:
            admin_pwd = REDACTED_PLACEHOLDER
        if domain_pwd:
            domain_pwd = REDACTED_PLACEHOLDER

    # PostStage-Skript als UTF-8 mit BOM (zwingend fuer Windows PowerShell 5.1 bei Umlauten in custom_post_ps1!) gzip-komprimiert in kurzen Base64-Chunks schreiben
    poststage_ps1 = build_poststage_ps1(
        host,
        profile,
        settings,
        redact_secrets=redact_secrets,
        rmm_target=rmm_target,
    )
    b64_full = base64.b64encode(gzip.compress(poststage_ps1.encode("utf-8-sig"), mtime=0)).decode("ascii")
    b64_chunks = [b64_full[i : i + B64_CHUNK_SIZE] for i in range(0, len(b64_full), B64_CHUNK_SIZE)]

    # 1. Optionale WinPE LabConfig-Freischaltung (standardmaessig AUS – Secure Boot bleibt echt aktiv!)
    winpe_runsync_xml = ""
    if bypass_hw and os_family == "win11":
        bypass_cmds = [
            'reg add "HKLM\\SYSTEM\\Setup\\LabConfig" /v BypassTPMCheck /t REG_DWORD /d 1 /f',
            'reg add "HKLM\\SYSTEM\\Setup\\LabConfig" /v BypassSecureBootCheck /t REG_DWORD /d 1 /f',
            'reg add "HKLM\\SYSTEM\\Setup\\LabConfig" /v BypassRAMCheck /t REG_DWORD /d 1 /f',
            'reg add "HKLM\\SYSTEM\\Setup\\LabConfig" /v BypassCPUCheck /t REG_DWORD /d 1 /f',
        ]
        items = []
        for idx, cmd in enumerate(bypass_cmds, start=1):
            items.append(
                f"""                <RunSynchronousCommand wcm:action="add">
                    <Order>{idx}</Order>
                    <Path>{xml_escape(cmd)}</Path>
                </RunSynchronousCommand>"""
            )
        winpe_runsync_xml = "\n            <RunSynchronous>\n" + "\n".join(items) + "\n            </RunSynchronous>"

    # 2. Treiber-Pfade aus dem bereits verbundenen SMB-Share Z:\drivers\...
    driver_dirs = ["Z:\\drivers\\winpe"]
    if driver_folder and driver_folder.lower() != "winpe":
        driver_dirs.append(f"Z:\\drivers\\{driver_folder}")
    path_creds = []
    for idx, dpath in enumerate(driver_dirs, start=1):
        path_creds.append(
            f"""                <PathAndCredentials wcm:action="add" wcm:keyValue="{idx}">
                    <Path>{xml_escape(dpath)}</Path>
                </PathAndCredentials>"""
        )
    driver_paths_xml = f"""        <component name="Microsoft-Windows-PnpCustomizationsWinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConnection/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
            <DriverPaths>
{chr(10).join(path_creds)}
            </DriverPaths>
        </component>"""

    # 3. Specialize RunSynchronous-Kommandos (Base64-Staging-Skript + OS-Tweaks + Firewall)
    # WICHTIG: Leerzeichen vor >> verhindert, dass cmd.exe eine Endziffer (0-9) im Base64-Chunk als Handle-Redirect frisst!
    # Jedes Kommando muss <= 259 Zeichen bleiben (MAX_RUNSYNC_PATH_LEN), daher kurze Chunks und 3 Decoder-Schritte.
    spec_cmds: List[str] = [
        f'cmd.exe /c "if not exist {STAGING_DIR} mkdir {STAGING_DIR}"',
        f'cmd.exe /c "break > {STAGING_DIR}\\stage.b64"',
    ]
    for ch in b64_chunks:
        spec_cmds.append(f'cmd.exe /c "echo {ch} >> {STAGING_DIR}\\stage.b64"')

    # FromBase64String ignoriert Leerzeichen und Zeilenumbrueche
    spec_cmds.append(
        f"powershell.exe -NoProfile -Command \"$d='{STAGING_DIR}\\';"
        "[IO.File]::WriteAllBytes($d+'stage.gz',[Convert]::FromBase64String([IO.File]::ReadAllText($d+'stage.b64')))\""
    )
    # Enum-Cast zwingend: ohne ihn ist der Konstruktor in PowerShell 5.1 mehrdeutig (0 = Decompress)
    spec_cmds.append(
        f"powershell.exe -NoProfile -Command \"$d='{STAGING_DIR}\\';"
        "$o=[IO.File]::Create($d+'Invoke-Stage.ps1');"
        "[IO.Compression.GZipStream]::new([IO.File]::OpenRead($d+'stage.gz'),[IO.Compression.CompressionMode]0).CopyTo($o);$o.Close()\""
    )
    spec_cmds.append(f'cmd.exe /c "del /f /q {STAGING_DIR}\\stage.b64 {STAGING_DIR}\\stage.gz"')

    if enable_icmp:
        spec_cmds.append(
            'netsh advfirewall firewall add rule name="CRMM-ICMPv4-Echo" protocol=icmpv4:8,any dir=in action=allow'
        )
    if enable_rdp:
        spec_cmds.append(
            'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server" /v fDenyTSConnections /t REG_DWORD /d 0 /f'
        )
        spec_cmds.append(
            'powershell.exe -NoProfile -Command "Enable-NetFirewallRule -DisplayGroup \'*Remote*\' -ErrorAction SilentlyContinue"'
        )

    if os_family == "srv2022":
        spec_cmds.append(
            'reg add "HKLM\\SOFTWARE\\Microsoft\\ServerManager" /v DoNotOpenServerManagerAtLogon /t REG_DWORD /d 1 /f'
        )
        spec_cmds.append(
            'reg add "HKLM\\SOFTWARE\\Microsoft\\ServerManager" /v DoNotPopWACConsoleAtSMLaunch /t REG_DWORD /d 1 /f'
        )
    else:
        spec_cmds.append(
            'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\CloudContent" /v DisableWindowsConsumerFeatures /t REG_DWORD /d 1 /f'
        )
        spec_cmds.append(
            'reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\OOBE" /v DisablePrivacyExperience /t REG_DWORD /d 1 /f'
        )

    spec_runsync_items = []
    for idx, cmd in enumerate(spec_cmds, start=1):
        spec_runsync_items.append(
            f"""                <RunSynchronousCommand wcm:action="add">
                    <Order>{idx}</Order>
                    <Path>{xml_escape(cmd)}</Path>
                </RunSynchronousCommand>"""
        )

    # 4. Optionale AD-Domain-Join Komponente
    join_xml = ""
    if join_mode == "domain" and domain_name and domain_user and domain_pwd:
        ou_xml = f"\n                <MachineObjectOU>{xml_escape(domain_ou)}</MachineObjectOU>" if domain_ou else ""
        join_xml = f"""        <component name="Microsoft-Windows-UnattendedJoin" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConnection/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
            <Identification>
                <Credentials>
                    <Domain>{xml_escape(domain_name)}</Domain>
                    <Password>{xml_escape(domain_pwd)}</Password>
                    <Username>{xml_escape(domain_user)}</Username>
                </Credentials>
                <JoinDomain>{xml_escape(domain_name)}</JoinDomain>{ou_xml}
            </Identification>
        </component>"""

    # 5. Benutzerkonto & einmaliger AutoLogon fuer FirstLogonCommands
    # Hinweis Microsoft-Doku: <Group> muss in unattend.xml sprachneutral auf Englisch ('Administrators') stehen!
    if admin_user.lower() == "administrator":
        user_accounts_xml = f"""            <UserAccounts>
                <AdministratorPassword>
                    <Value>{xml_escape(admin_pwd)}</Value>
                    <PlainText>true</PlainText>
                </AdministratorPassword>
            </UserAccounts>"""
    else:
        user_accounts_xml = f"""            <UserAccounts>
                <LocalAccounts>
                    <LocalAccount wcm:action="add">
                        <Password>
                            <Value>{xml_escape(admin_pwd)}</Value>
                            <PlainText>true</PlainText>
                        </Password>
                        <Description>Lokaler Administrator</Description>
                        <DisplayName>{xml_escape(admin_user)}</DisplayName>
                        <Group>Administrators</Group>
                        <Name>{xml_escape(admin_user)}</Name>
                    </LocalAccount>
                </LocalAccounts>
            </UserAccounts>"""

    xml = f"""<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
    <settings pass="windowsPE">
        <component name="Microsoft-Windows-International-Core-WinPE" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConnection/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
            <SetupUILanguage>
                <UILanguage>{xml_escape(ui_lang)}</UILanguage>
            </SetupUILanguage>
            <InputLocale>{xml_escape(keyboard)}</InputLocale>
            <SystemLocale>{xml_escape(locale)}</SystemLocale>
            <UILanguage>{xml_escape(ui_lang)}</UILanguage>
            <UILanguageFallback>en-US</UILanguageFallback>
            <UserLocale>{xml_escape(locale)}</UserLocale>
        </component>
{driver_paths_xml}
        <component name="Microsoft-Windows-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConnection/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">{winpe_runsync_xml}
            <DiskConfiguration>
                <WillShowUI>OnError</WillShowUI>
                <Disk wcm:action="add">
                    <DiskID>{target_disk_id}</DiskID>
                    <WillWipeDisk>true</WillWipeDisk>
                    <CreatePartitions>
                        <CreatePartition wcm:action="add">
                            <Order>1</Order>
                            <Type>EFI</Type>
                            <Size>260</Size>
                        </CreatePartition>
                        <CreatePartition wcm:action="add">
                            <Order>2</Order>
                            <Type>MSR</Type>
                            <Size>16</Size>
                        </CreatePartition>
                        <CreatePartition wcm:action="add">
                            <Order>3</Order>
                            <Type>Primary</Type>
                            <Extend>true</Extend>
                        </CreatePartition>
                    </CreatePartitions>
                    <ModifyPartitions>
                        <ModifyPartition wcm:action="add">
                            <Order>1</Order>
                            <PartitionID>1</PartitionID>
                            <Label>System</Label>
                            <Format>FAT32</Format>
                        </ModifyPartition>
                        <ModifyPartition wcm:action="add">
                            <Order>2</Order>
                            <PartitionID>3</PartitionID>
                            <Label>Windows</Label>
                            <Letter>C</Letter>
                            <Format>NTFS</Format>
                        </ModifyPartition>
                    </ModifyPartitions>
                </Disk>
            </DiskConfiguration>
            <ImageInstall>
                <OSImage>
                    <InstallFrom>
                        <MetaData wcm:action="add">
                            <Key>/IMAGE/INDEX</Key>
                            <Value>{wim_index}</Value>
                        </MetaData>
                    </InstallFrom>
                    <InstallTo>
                        <DiskID>{target_disk_id}</DiskID>
                        <PartitionID>3</PartitionID>
                    </InstallTo>
                    <WillShowUI>OnError</WillShowUI>
                </OSImage>
            </ImageInstall>
            <UserData>
                <AcceptEula>true</AcceptEula>
                <FullName>WindowsStager</FullName>
                <Organization>IT</Organization>
                <ProductKey>
                    <Key>{xml_escape(install_product_key)}</Key>
                    <WillShowUI>OnError</WillShowUI>
                </ProductKey>
            </UserData>
        </component>
    </settings>
    <settings pass="specialize">
        <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConnection/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
            <ComputerName>{xml_escape(hostname)}</ComputerName>
            <TimeZone>{xml_escape(timezone)}</TimeZone>
        </component>
        <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConnection/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
            <InputLocale>{xml_escape(keyboard)}</InputLocale>
            <SystemLocale>{xml_escape(locale)}</SystemLocale>
            <UILanguage>{xml_escape(ui_lang)}</UILanguage>
            <UILanguageFallback>en-US</UILanguageFallback>
            <UserLocale>{xml_escape(locale)}</UserLocale>
        </component>
{join_xml}
        <component name="Microsoft-Windows-Deployment" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConnection/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
            <RunSynchronous>
{chr(10).join(spec_runsync_items)}
            </RunSynchronous>
        </component>
    </settings>
    <settings pass="oobeSystem">
        <component name="Microsoft-Windows-International-Core" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConnection/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
            <InputLocale>{xml_escape(keyboard)}</InputLocale>
            <SystemLocale>{xml_escape(locale)}</SystemLocale>
            <UILanguage>{xml_escape(ui_lang)}</UILanguage>
            <UILanguageFallback>en-US</UILanguageFallback>
            <UserLocale>{xml_escape(locale)}</UserLocale>
        </component>
        <component name="Microsoft-Windows-Shell-Setup" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" xmlns:wcm="http://schemas.microsoft.com/WMIConnection/2002/State" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
            <OOBE>
                <HideEULAPage>true</HideEULAPage>
                <HideLocalAccountScreen>true</HideLocalAccountScreen>
                <HideOEMRegistrationScreen>true</HideOEMRegistrationScreen>
                <HideOnlineAccountScreens>true</HideOnlineAccountScreens>
                <HideWirelessSetupInOOBE>true</HideWirelessSetupInOOBE>
                <ProtectYourPC>3</ProtectYourPC>
            </OOBE>
{user_accounts_xml}
            <AutoLogon>
                <Password>
                    <Value>{xml_escape(admin_pwd)}</Value>
                    <PlainText>true</PlainText>
                </Password>
                <Enabled>true</Enabled>
                <LogonCount>1</LogonCount>
                <Username>{xml_escape(admin_user)}</Username>
            </AutoLogon>
            <FirstLogonCommands>
                <SynchronousCommand wcm:action="add">
                    <Order>1</Order>
                    <Description>C'RMM WindowsStager RMM &amp; Chocolatey Provisioning</Description>
                    <CommandLine>powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\\ProgramData\\CRMM\\Staging\\Invoke-Stage.ps1"</CommandLine>
                    <RequiresUserInput>false</RequiresUserInput>
                </SynchronousCommand>
            </FirstLogonCommands>
        </component>
    </settings>
</unattend>
"""
    validate_unattend_limits(xml)
    return xml
