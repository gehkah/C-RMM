"""English texts for everything that the server writes itself.

Messages are written and stored in German. The web interface translates them in the language chosen there
(MESSAGES, see static/i18n.js). WinPE screen, setup window on the target device and container log have no user
who could choose, they follow STAGER_LANG (en or de).
"""
import logging
import os
import re
from typing import Dict

# Errors, states and log entries. {0} {1} ... are values.
MESSAGES: Dict[str, str] = {
    "Scharfgeschaltet – bereit fuer naechsten PXE-Boot / WinPE-Abruf": "Armed – ready for the next PXE boot / WinPE poll",
    "Scharfgeschaltet – bereit fuer PXE-Boot": "Armed – ready for PXE boot",
    "Erfasst (nicht scharfgeschaltet)": "Added (not armed)",
    "Staging-Freigabe zurueckgezogen (gesichert)": "Staging approval withdrawn (safe)",
    "Freigegeben! WinPE startet Installation beim naechsten Poll (<= 5 Sek.)...": "Approved! WinPE starts the installation with the next poll (<= 5 s)...",
    "Admin-Freigabe fuer Staging ({0})": "Approved for staging by the administrator ({0})",
    "In WinPE bereit (Secure Boot) – wartet auf Freigabe im Web-UI": "Ready in WinPE (Secure Boot) – waiting for approval in the web UI",
    "In WinPE bereit – wartet auf [Jetzt Stagen] im Web-UI": "Ready in WinPE – waiting for [Stage now] in the web UI",
    "Vorheriges Windows Setup abgebrochen – in WinPE bereit fuer [Jetzt Stagen]": "Previous Windows Setup aborted – ready in WinPE for [Stage now]",
    "Auto-Staging abgebrochen – wartet auf [Jetzt Stagen] im Web-UI": "Auto staging aborted – waiting for [Stage now] in the web UI",
    "Status: {0} (nicht erneut scharfgeschaltet)": "State: {0} (not armed again)",
    "Neu erkannt ({0}) - Warte auf Freigabe im Web-UI": "New device ({0}) - waiting for approval in the web UI",
    "Neues PXE-Geraet ({0}) in WinPE erkannt": "New PXE device ({0}) detected in WinPE",
    "WinPE Check-in ohne lokales Windows nach abgebrochenem Setup – automatisch auf winpe_ready zurueckgesetzt": "WinPE check-in without local Windows after an aborted setup – automatically reset to winpe_ready",
    "WinPE Auto-Staging Countdown mit Default-Profil '{0}'": "WinPE auto staging countdown with standard profile '{0}'",
    "Auto-Staging Countdown abgebrochen – Host wartet nun sicher auf manuelle Freigabe": "Auto staging countdown aborted – the host now waits safely for manual approval",
    "autounattend.xml einmalig ausgeliefert -> Windows Setup gestartet (Profil: {0})": "autounattend.xml delivered once -> Windows Setup started (profile: {0})",
    "Windows Setup gestartet (Partitionierung & WIM-Installation)...": "Windows Setup started (partitions & WIM installation)...",
    "[... aeltere Eintraege gekuerzt ...]": "[... older entries removed ...]",
    "Ungueltige MAC-Adresse": "Invalid MAC address",
    "Bitte erneut versuchen": "Please try again",
    "Kein Staging-Profil zugewiesen": "No staging profile assigned",
    "Kein extrahiertes Windows-ISO auf dem Server gefunden": "No extracted Windows ISO found on the server",
    "RMM-Agent und Fernwartung, weitere Pakete nach Bedarf": "RMM agent and remote support, further packages as needed",
    "Server mit RDP, Ping, RMM-Agent und Fernwartung": "Server with RDP, ping, RMM agent and remote support",
    "RMM-Agent und Fernwartung": "RMM agent and remote support",
    "Browser, Archivierung, Editor und PDF": "Browser, archiving, editor and PDF",
    "Diagnose- und Verwaltungs-Werkzeuge": "Diagnostic and administration tools",
    "RMM-Agent und Software-Kiosk": "RMM agent and software kiosk",
    "Pflichtpaket: Windows-Dienst des RMM und Kiosk fuer Benutzer.": "Mandatory package: Windows service of the RMM and kiosk for users.",
    "RustDesk, vorkonfiguriert fuer den Server dieser Installation.": "RustDesk, preconfigured for the server of this installation.",
    # Errors
    "STAGER_ADMIN_PASSWORD ist nicht gesetzt – Admin-Zugriff ist aus Sicherheitsgruenden gesperrt.": "STAGER_ADMIN_PASSWORD is not set – administrator access is blocked for security reasons.",
    "Authentifizierung erforderlich (WindowsStager Admin)": "Authentication required (WindowsStager administrator)",
    "CSRF-Schutz: Ungueltiger Origin-Header.": "CSRF protection: invalid Origin header.",
    "CSRF-Schutz: X-Requested-With Header erforderlich.": "CSRF protection: X-Requested-With header required.",
    "Upload ueberschreitet das maximale Limit ({0} MB).": "The upload exceeds the maximum size ({0} MB).",
    "ZIP enthaelt zu viele Eintraege (Limit: {0}).": "The ZIP contains too many entries (limit: {0}).",
    "ZIP enthaelt zu viele Dateien (Limit: {0}).": "The ZIP contains too many files (limit: {0}).",
    "Entpackte Treiber-Groesse ueberschreitet das Limit ({0} MB).": "The unpacked drivers exceed the size limit ({0} MB).",
    "Ungueltiges ZIP-Archiv.": "Invalid ZIP archive.",
    "CrmmPxeBoot.exe ist nicht hinterlegt.": "CrmmPxeBoot.exe is not available.",
    "RMM-Name darf nicht leer sein.": "The RMM name must not be empty.",
    "Ein RMM-Ziel mit dem Namen '{0}' existiert bereits.": "An RMM target named '{0}' already exists.",
    "RMM-Ziel nicht gefunden.": "RMM target not found.",
    "Mindestens ein RMM-Ziel muss erhalten bleiben.": "At least one RMM target must remain.",
    "Bundle-Name darf nicht leer sein.": "The bundle name must not be empty.",
    "Profilname darf nicht leer sein.": "The profile name must not be empty.",
    "Lokales Admin-Passwort muss fuer ein neues Profil gesetzt werden.": "A new profile needs a local administrator password.",
    "Ein Profil mit dem Namen '{0}' existiert bereits.": "A profile named '{0}' already exists.",
    "Profil nicht gefunden.": "Profile not found.",
    "Mindestens ein Staging-Profil muss erhalten bleiben.": "At least one staging profile must remain.",
    "Host nicht gefunden.": "Host not found.",
    "Kein Staging-Profil vorhanden.": "There is no staging profile.",
    "Nur originale .iso-Dateien sind erlaubt.": "Only original .iso files are allowed.",
    "ISO nicht gefunden.": "ISO not found.",
    "Ungueltiger Treiber-Ordner (erlaubt: winpe, win11, srv2022).": "Invalid driver folder (allowed: winpe, win11, srv2022).",
    "Nur .zip, .inf, .sys oder .cat Dateien sind erlaubt.": "Only .zip, .inf, .sys or .cat files are allowed.",
    "Ungueltiger Dateiname.": "Invalid file name.",
    "Ungueltige Paket-ID: '{0}'": "Invalid package ID: '{0}'",
    "Ungueltige MAC-Adresse: '{0}' (erwartet: 12 Hex-Zeichen)": "Invalid MAC address: '{0}' (expected: 12 hex characters)",
    "Einstellung '{0}' enthaelt unzulaessige Steuerzeichen oder Zeilenumbrueche.": "Setting '{0}' contains control characters or line breaks that are not allowed.",
    "Ungueltige IPv4-Adresse fuer server_ip: '{0}'": "Invalid IPv4 address for server_ip: '{0}'",
    "Ungueltiger Port fuer http_port: '{0}'": "Invalid port for http_port: '{0}'",
    "http_port muss zwischen 1 und 65535 liegen.": "http_port must be between 1 and 65535.",
    "Ungueltiger Interface-Name (erlaubt: 1-15 Zeichen [A-Za-z0-9._-], z.B. eth0 oder ens18).": "Invalid interface name (allowed: 1-15 characters [A-Za-z0-9._-], e.g. eth0 or ens18).",
    "proxydhcp_enabled muss 'true' oder 'false' sein.": "proxydhcp_enabled must be 'true' or 'false'.",
    "unknown_mac_mode muss 'quarantine' oder 'default_profile' sein.": "unknown_mac_mode must be 'quarantine' or 'default_profile'.",
    "default_profile_id muss eine positive Ganzzahl sein.": "default_profile_id must be a positive integer.",
    "default_profile_id muss >= 1 sein.": "default_profile_id must be >= 1.",
    "Ungueltiges Hostname-Muster (erlaubt: Buchstaben, Ziffern, '-', '{MAC4}').": "Invalid host name pattern (allowed: letters, digits, '-', '{MAC4}').",
    "Ungueltige choco_base_url (erwartet https://... oder http://... ohne Leerzeichen).": "Invalid choco_base_url (expected https://... or http://... without spaces).",
    "Ungueltige choco_repo_id (erlaubt: [A-Za-z0-9._-], max. 64 Zeichen).": "Invalid choco_repo_id (allowed: [A-Za-z0-9._-], max. 64 characters).",
    "Ungueltiger rmm_bootstrap_token (erlaubt: [A-Za-z0-9._-], max. 128 Zeichen).": "Invalid rmm_bootstrap_token (allowed: [A-Za-z0-9._-], max. 128 characters).",
    "Ungueltiger ntp_server (erwartet Hostname oder IP).": "Invalid ntp_server (expected a host name or an IP address).",
    "Ungueltige known_site_keys: {0}": "Invalid known_site_keys: {0}",
    "known_site_keys muss eine JSON-Liste sein.": "known_site_keys must be a JSON list.",
    "active_winpe_iso_id muss leer oder eine Ganzzahl sein.": "active_winpe_iso_id must be empty or an integer.",
    "Live-Sync von {0} fehlgeschlagen ({1}). Lokaler Basis-Katalog bleibt aktiv.": "Live sync of {0} failed ({1}). The local basic catalogue stays active.",
    "{0} lieferte leere oder ungueltige JSON-Liste": "{0} returned an empty or invalid JSON list",
    "{0} antwortete mit HTTP {1}": "{0} replied with HTTP {1}",
    "Ungueltiger SMB-Benutzername in smb_credentials.json.": "Invalid SMB user name in smb_credentials.json.",
    "SMB-Passwort enthaelt unzulaessige CMD-Zeichen.": "The SMB password contains CMD characters that are not allowed.",
    "ISO #{0} nicht in Datenbank gefunden.": "ISO #{0} not found in the database.",
    "ISO '{0}' ist noch nicht extrahiert oder enthaelt keine gueltige UEFI-Struktur (boot.wim/boot.sdi/bcd).": "ISO '{0}' is not extracted yet or does not contain a valid UEFI structure (boot.wim/boot.sdi/bcd).",
    "wimlib-imagex ist nicht installiert (bitte im Linux/Docker-Container ausfuehren).": "wimlib-imagex is not installed (please run this in the Linux/Docker container).",
    "bootmgfw.efi konnte nicht aus boot.wim extrahiert werden.": "bootmgfw.efi could not be extracted from boot.wim.",
    "dnsmasq nicht aktiv (Entwicklungs-/Windows-Umgebung)": "dnsmasq not active (development/Windows environment)",
    "dnsmasq wurde mit Code {0} beendet, siehe Container-Log": "dnsmasq exited with code {0}, see the container log",
    "unattend.xml [{0}]: {1} Kommandos (max. {2}) - PostScript zu gross.": "unattend.xml [{0}]: {1} commands (max. {2}) - PostScript too large.",
    "unattend.xml [{0}]: Kommando {1} hat {2} Zeichen (max. {3}).": "unattend.xml [{0}]: command {1} has {2} characters (max. {3}).",
    "unattend.xml [{0}]: CommandLine laenger als {1} Zeichen.": "unattend.xml [{0}]: CommandLine longer than {1} characters.",
    "Auto-Logon: Ungueltiger Domaenenname.": "Auto logon: invalid domain name.",
    "Auto-Logon: Ein Domaenenkonto setzt den Active-Directory-Domaenenbeitritt voraus.": "Auto logon: a domain account requires joining the Active Directory domain.",
    "Auto-Logon: Fuer ein Domaenenkonto muss ein Benutzername angegeben werden.": "Auto logon: a domain account needs a user name.",
    "Auto-Logon: Ungueltiger Benutzername (max. {0} Zeichen, ohne Domaene und ohne Sonderzeichen).": "Auto logon: invalid user name (max. {0} characters, without domain and special characters).",
    "Auto-Logon: Fuer dieses Konto muss ein Passwort eingegeben werden.": "Auto logon: this account needs a password.",
    # Exceptions inside the setup script
    "Lokales Konto '{0}' wurde nicht gefunden.": "Local account '{0}' was not found.",
    "Der RMM-Agent wurde nicht installiert, siehe {0}": "The RMM agent was not installed, see {0}",
    "Geplante Aufgabe wurde nicht angelegt.": "The scheduled task was not created.",
}

# Messages of the setup script on the target device (Write-StageLog in unattend.py), with PowerShell variables
_ERR = "$($_.Exception.Message)"
STAGE: Dict[str, str] = {
    "24/7-Betrieb: deaktiviere Standby, Ruhezustand & Modern Standby...": "24/7 operation: switching off standby, hibernation & modern standby...",
    "Pruefe Netzwerkverbindung & synchronisiere Systemzeit via NTP ($NtpServer)...": "Checking the network connection & synchronising the system time via NTP ($NtpServer)...",
    "Haerte NTFS- & Registry-ACLs fuer CRMM und initialisiere X-Host-Secret...": "Hardening NTFS & registry ACLs for CRMM and initialising X-Host-Secret...",
    "Bestehendes X-Host-Secret fuer Re-Staging uebernommen.": "Existing X-Host-Secret taken over for re-staging.",
    "Entferne Windows-Bloatware & vorinstallierte Office-365-Reste...": "Removing Windows bloatware & preinstalled Office 365 leftovers...",
    "Hinweis: OneDrive-Deinstallation dauert laenger als 2 Minuten.": "Note: uninstalling OneDrive takes longer than 2 minutes.",
    f"Hinweis bei OneDrive-Deinstallation: {_ERR}": f"Note while uninstalling OneDrive: {_ERR}",
    "Registriere Host '$env:COMPUTERNAME' an $RegisterUrl...": "Registering host '$env:COMPUTERNAME' at $RegisterUrl...",
    f"Warnung bei Erst-Registrierung an register.aspx: {_ERR}": f"Warning during the first registration at register.aspx: {_ERR}",
    "Installiere Chocolatey und RMM-Agent ab $ChocoBaseUrl...": "Installing Chocolatey and RMM agent from $ChocoBaseUrl...",
    "[{0}/{1}] Installiere Paket '{2}' aus {3}...": "[{0}/{1}] Installing package '{2}' from {3}...",
    "Warnung: Paket '$pkg' endete mit ExitCode $ec": "Warning: package '$pkg' ended with exit code $ec",
    "Wende Windows 11 Desktop-Defaults an (Kontextmenue / Taskleiste / Default-User)...": "Applying Windows 11 desktop defaults (context menu / taskbar / default user)...",
    f"Hinweis bei Default-User-Registry: {_ERR}": f"Note on the default user registry: {_ERR}",
    "Pruefe UEFI/BIOS OEM-Lizenz (OA3) fuer automatische Aktivierung...": "Checking the UEFI/BIOS OEM licence (OA3) for automatic activation...",
    "UEFI/BIOS OEM-Lizenzschluessel automatisch uebernommen.": "UEFI/BIOS OEM licence key taken over automatically.",
    f"Hinweis bei OEM-Lizenzaktivierung: {_ERR}": f"Note on the OEM licence activation: {_ERR}",
    "Suche & installiere wichtige Windows-Updates...": "Searching for & installing important Windows updates...",
    "Fuehre benutzerdefiniertes Profil-PostScript aus...": "Running the custom PostScript of the profile...",
    f"Warnung im benutzerdefinierten PostScript: {_ERR}": f"Warning in the custom PostScript: {_ERR}",
    "Wende Windows-Einstellungen fuer alle Benutzer an...": "Applying Windows settings for all users...",
    f"Warnung: Einstellungen konnten nicht vollstaendig angewendet werden: {_ERR}": f"Warning: the settings could not be applied completely: {_ERR}",
    "Richte automatische Anmeldung fuer '$AutoLogonUser' ein...": "Setting up automatic logon for '$AutoLogonUser'...",
    f"Warnung: Auto-Logon konnte nicht eingerichtet werden: {_ERR}": f"Warning: auto logon could not be set up: {_ERR}",
    f"Warnung: Auto-Logon konnte nicht aktiviert werden: {_ERR}": f"Warning: auto logon could not be activated: {_ERR}",
    "Staging 100% erfolgreich! crmm-agent aktiv - neue Hosts bitte im RMM-Dashboard freigeben.": "Staging 100% successful! crmm-agent active - please approve new hosts in the RMM dashboard.",
}
# Other output of the script: only shown on the target device or put together from several parts
_STAGE_CODE: Dict[str, str] = {
    "AUTOMATISCHES SYSTEM-PROVISIONING": "AUTOMATIC SYSTEM PROVISIONING",
    "| Standort: $SiteKey |": "| Location: $SiteKey |",
    'Write-StageLog $warnSummary ': 'Write-StageLog -Shown ("Staging finished (note on single packages: " + ($failedPkgs -join ", ") + "). Please approve the host in the RMM dashboard!") $warnSummary ',
    'Write-StageLog $errMsg ': 'Write-StageLog -Shown ("ERROR during provisioning: " + $_.Exception.Message) $errMsg ',
    'Write-Host "`n$errMsg"': 'Write-Host ("`nERROR during provisioning: " + $_.Exception.Message)',
    "Logdatei liegt unter: $StageLog": "Log file: $StageLog",
    "Sitzung wird aus Sicherheitsgruenden in 15 Sekunden abgemeldet...": "For security reasons the session is logged off in 15 seconds...",
}
_STAGE_STORED: Dict[str, str] = {
    "FEHLER beim Provisioning: {0}": "ERROR during provisioning: {0}",
    "Staging abgeschlossen (Hinweis bei Einzelpaketen: {0}). Bitte den Host im RMM-Dashboard freigeben!": "Staging finished (note on single packages: {0}). Please approve the host in the RMM dashboard!",
}

# Lines of the WinPE screen (stager-boot.cmd). No closing brackets here: they would end an if block of CMD.
_WINPE: Dict[str, str] = {
    "Initialisiere WinPE Netzwerk-Stack (wpeinit)...": "Initialising the WinPE network stack (wpeinit)...",
    "Warte auf gueltige DHCP IPv4-Adresse - ohne APIPA 169.254.x.x...": "Waiting for a valid DHCP IPv4 address - without APIPA 169.254.x.x...",
    "[FEHLER] Keine gueltige IPv4-Adresse via DHCP erhalten. Oeffne Diagnose-Shell...": "[ERROR] No valid IPv4 address received via DHCP. Opening a diagnostic shell...",
    "Aktive IPv4-Adresse :": "Active IPv4 address :",
    "Aktive MAC-Adresse  :": "Active MAC address  :",
    "Verbinde authentifizierten SMB3-Share - Win11 24H2 / Server 2022 kompatibel...": "Connecting the authenticated SMB3 share - compatible with Win11 24H2 / Server 2022...",
    "[FEHLER] SMB3-Share": "[ERROR] The SMB3 share",
    "\\stager konnte nicht verbunden werden.": "\\stager could not be connected.",
    "Lade Storage-/NIC-Treiber aus": "Loading storage/NIC drivers from",
    "Kontaktiere WindowsStager API ^& pruefe Staging-Freigabe...": "Contacting the WindowsStager API ^& checking the staging approval...",
    "Warte auf API": "Waiting for API",
    "WARTE AUF FREIGABE IM ADMIN WEB-UI": "WAITING FOR APPROVAL IN THE ADMIN WEB UI",
    "MAC-Adresse :": "MAC address :",
    "Status      :": "State       :",
    "Admin-UI    :": "Admin UI    :",
    "Bitte dieses Geraet im Web-UI einem Profil zuweisen und auf": "Please assign a profile to this device in the web UI and click",
    "[Jetzt Stagen / Freigeben] klicken. Automatische Pruefung alle 5 Sek...": "[Stage now]. Checked automatically every 5 s...",
    "ACHTUNG: Automatische Standard-Profil-Installation !STAGER_HOSTNAME! startet in 15 Sekunden.": "ATTENTION: automatic installation of the standard profile !STAGER_HOSTNAME! starts in 15 seconds.",
    "Druecke STRG+C oder schalte das Geraet aus zum Abbrechen...": "Press CTRL+C or switch the device off to abort...",
    "LOKALES SYSTEM WIRD GESTARTET": "STARTING THE LOCAL SYSTEM",
    "Hinweis     : Host ist nicht fuer Neuinstallation scharfgeschaltet.": "Note        : the host is not armed for a new installation.",
    "Starte in 10 Sek. von lokaler Festplatte neu...": "Restarting from the local disk in 10 s...",
    "Fuer erneutes Staging jetzt im Web-UI auf [Jetzt Stagen] klicken.": "To stage it again, click [Stage now] in the web UI now.",
    "Lade dynamische autounattend.xml fuer Host": "Loading dynamic autounattend.xml for host",
    "[FEHLER] autounattend.xml konnte nicht geladen werden - Token abgelaufen oder Host entschaerft.": "[ERROR] autounattend.xml could not be loaded - token expired or host disarmed.",
    "[FEHLER] Original-ISO": "[ERROR] Original ISO",
    "\\setup.exe nicht gefunden.": "\\setup.exe not found.",
    "Bereinige Ziel-Datentraeger !STAGER_DISK_ID! gegen Upgrade-Dialog...": "Cleaning target disk !STAGER_DISK_ID! to avoid the upgrade dialog...",
    "Starte originales Microsoft Windows Setup - Secure Boot aktiv...": "Starting the original Microsoft Windows Setup - Secure Boot active...",
    "[FEHLER] Windows Setup wurde mit Fehlercode !SETUP_EXIT! beendet. Oeffne Diagnose-Shell...": "[ERROR] Windows Setup ended with error code !SETUP_EXIT!. Opening a diagnostic shell...",
}

# Container log, with the placeholders of the logging module
_LOG: Dict[str, str] = {
    "STAGER_ADMIN_PASSWORD ist leer! Alle Admin-Endpunkte bleiben gesperrt, bis ein Passwort gesetzt wird.": "STAGER_ADMIN_PASSWORD is empty! All administrator endpoints stay blocked until a password is set.",
    "ProxyDHCP-Reload beim Start fehlgeschlagen: %s": "Reloading ProxyDHCP at start failed: %s",
    "Automatischer Initial-Katalog-Sync (%s): %s": "Automatic first catalogue sync (%s): %s",
    "Automatischer Initial-Katalog-Sync fehlgeschlagen: %s": "Automatic first catalogue sync failed: %s",
    "Ungueltige STAGER_SERVER_IP in Umgebungsvariable ignoriert: %r": "Invalid STAGER_SERVER_IP in the environment ignored: %r",
    "STAGER_SERVER_IP='%s' ist keine gueltige IPv4-Adresse.": "STAGER_SERVER_IP='%s' is not a valid IPv4 address.",
    "RMM_BASE_URL ungueltig: %s": "RMM_BASE_URL invalid: %s",
    "CHOCO_REPO_ID ungueltig: %s": "CHOCO_REPO_ID invalid: %s",
    "Initiale Profil-Passwoerter wurden in %s gespeichert (bitte im Web-UI aendern und Datei loeschen).": "The initial profile passwords were stored in %s (please change them in the web UI and delete the file).",
    "Konnte initial_profile_passwords.txt nicht schreiben: %s": "Could not write initial_profile_passwords.txt: %s",
    "Konnte smb_credentials.json nicht lesen: %s": "Could not read smb_credentials.json: %s",
    "Kein install.wim/install.esd fuer curl.exe-Extraktion gefunden.": "No install.wim/install.esd found to extract curl.exe from.",
    "WinPE-Ergaenzung aus %s injiziert: /Windows/System32/%s": "WinPE addition from %s injected: /Windows/System32/%s",
    "Konnte %s nicht aus %s extrahieren (rc=%s): %s": "Could not extract %s from %s (rc=%s): %s",
    "Automatische curl.exe-Pruefung/Injektion fehlgeschlagen: %s": "Automatic check/injection of curl.exe failed: %s",
    "WIM-Editionen konnten aus %s nicht gelesen werden: %s": "Could not read the WIM editions from %s: %s",
    "Fehler beim Verarbeiten von ISO '%s': %s": "Error while processing ISO '%s': %s",
    "Automatischer Secure-Boot PXE Build fehlgeschlagen: %s": "Automatic Secure Boot PXE build failed: %s",
    "Hintergrund-ISO-Scan fehlgeschlagen: %s": "Background ISO scan failed: %s",
    "Aktualisierung von stager-boot.cmd in boot.wim fehlgeschlagen: %s": "Updating stager-boot.cmd in boot.wim failed: %s",
    "dnsmasq wurde mit Code %s beendet (Port belegt oder Einstellung ungueltig?)": "dnsmasq exited with code %s (port in use or setting invalid?)",
}


def german() -> bool:
    return os.environ.get("STAGER_LANG", "en").strip().lower().startswith("de")


def web_messages() -> Dict[str, str]:
    """All messages the web interface may get, with numbered placeholders."""
    result = {**MESSAGES, **_STAGE_STORED}
    for de, en in STAGE.items():
        variables = list(dict.fromkeys(re.findall(r"\$\(.*?\)(?=$|[^)])|\$[A-Za-z:]*[A-Za-z]", de)))
        for number, name in enumerate(variables):
            de, en = de.replace(name, "{%d}" % number), en.replace(name, "{%d}" % number)
        result[de] = en
    return result


def winpe_screen(script: str) -> str:
    if german():
        return script
    for de, en in sorted(_WINPE.items(), key=lambda item: -len(item[0])):
        script = script.replace(de, en)
    return script


_patterns = [
    (re.compile("(.+?)".join(re.escape(part) for part in re.split(r"\{\d\}", de)) + r"\Z"), en)
    for de, en in MESSAGES.items()
]


def checkin(answer: str) -> str:
    """Answer for WinPE: the message is shown on the screen of the target device."""
    if german():
        return answer

    def translate(match: re.Match) -> str:
        for pattern, en in _patterns:
            found = pattern.match(match[2])
            if found:
                return match[1] + re.sub(r"\{(\d)\}", lambda m: found[int(m[1]) + 1], en) + '"'
        return match[0]

    return re.sub(r'(set "STAGER_MSG=)([^"\r\n]*)"', translate, answer)


def stage_script(script: str) -> str:
    """The window on the target device shows English texts, the server still gets the German originals."""
    if german():
        return script
    for de, en in STAGE.items():
        script = script.replace(f'Write-StageLog "{de}"', f'Write-StageLog -Shown "{en}" "{de}"')
        script = re.sub(
            r'Write-StageLog \("' + re.escape(de) + r'" -f (.*)\) "provisioning_choco"',
            lambda m: f'Write-StageLog -Shown ("{en}" -f {m[1]}) ("{de}" -f {m[1]}) "provisioning_choco"',
            script,
        )
    for de, en in _STAGE_CODE.items():
        script = script.replace(de, en)
    return script


class LogLanguage(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str) and not german():
            record.msg = _LOG.get(record.msg, record.msg)
        return True
