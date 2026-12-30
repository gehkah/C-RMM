// English version of the web interface. The page is written in German; the text is translated when it is displayed.
// Keys are the German texts as they appear on the screen, {0} {1} ... are values. The language is kept under the same
// name as in the C'RMM dashboard. Texts of the server come from app/i18n.py (static-messages.js).
(function () {
    const KEY = "rmm_ui_lang";
    let lang = "en";
    try { if (localStorage.getItem(KEY) === "de") lang = "de"; } catch {}
    document.documentElement.lang = lang;
    window.toggleLang = function () {
        try { localStorage.setItem(KEY, lang === "de" ? "en" : "de"); } catch {}
        location.reload();
    };
    document.addEventListener("DOMContentLoaded", () => {
        document.getElementById("btn-lang").textContent = lang === "de" ? "🌐 EN" : "🌐 DE";
    });
    if (lang === "de") return;

    const EN = {
        "1-Klick Windows UEFI-PXE-Starter (Kurzlink ohne Login auf Ziel-PC: /pxe)": "1-click Windows UEFI PXE starter (short link without login on the target PC: /pxe)",
        "🔎 Paket suchen (z.B. pdf24, firefox, wireguard, sysinternals)...": "🔎 Search packages (e.g. pdf24, firefox, wireguard, sysinternals)...",
        "leer = alle (z.B. eth0 / ens18)": "empty = all (e.g. eth0 / ens18)",
        "Eigenen SiteKey eingeben...": "Enter your own SiteKey...",
        "z.B. keepassxc greenshot": "e.g. keepassxc greenshot",
        "Leer lassen bei Neugerät (oder Secret aus HKLM\\SOFTWARE\\CRMM eintragen gegen 401-Konflikt)": "Leave empty for a new device (or enter the secret from HKLM\\SOFTWARE\\CRMM to avoid the 401 conflict)",
        "z.B. Win11 Pro – Arbeitsplatz": "e.g. Win11 Pro – workstation",
        "Kurze Beschreibung des Einsatzzwecks": "Short description of the purpose",
        "Neues Passwort setzen (oder leer lassen zum Behalten)": "Set a new password (or leave empty to keep it)",
        "z.B. empfang": "e.g. reception",
        "nur bei AD-Domänenbeitritt": "only when joining an AD domain",
        "Domain-Join Passwort eingeben": "Enter the domain join password",
        "🔎 Paket im Katalog suchen & anklicken zum Hinzufügen/Entfernen...": "🔎 Search packages in the catalogue & click to add/remove...",
        "# Beispiel: powercfg -change -standby-timeout-ac 0": "# Example: powercfg -change -standby-timeout-ac 0",
        "z.B. rmm.example.com": "e.g. rmm.example.com",
        "Optional: 32-stelliger Hex-HMAC-Token (leer lassen zum Behalten)": "Optional: 32-digit hex HMAC token (leave empty to keep it)",
        "Hauptsitz | 203.0.113.10\nFiliale Nord | SITE-002": "Head office | 203.0.113.10\nBranch North | SITE-002",
        "z.B. Büro Standard": "e.g. office standard",
        "Kurze Beschreibung": "Short description",
        "100 % UEFI Secure-Boot PXE (Microsoft bootmgfw.efi) · Windows 11 & Server 2022 · Anbindung an C'RMM": "100 % UEFI Secure Boot PXE (Microsoft bootmgfw.efi) · Windows 11 & Server 2022 · connected to C'RMM",
        "🛡️ Secure-Boot PXE: Prüfe...": "🛡️ Secure Boot PXE: checking...",
        "📦 Katalog: -- Pakete": "📦 Catalogue: -- packages",
        "🔄 Choco-Sync": "🔄 Choco sync",
        "⚡ PXE-Tool (.exe)": "⚡ PXE tool (.exe)",
        "📡 Live-Staging & Zielgeräte": "📡 Live staging & target devices",
        "📋 Staging-Profile (Win11 & Server 2022)": "📋 Staging profiles (Win11 & Server 2022)",
        "📦 Paket-Katalog & Bundles": "📦 Package catalogue & bundles",
        "💿 Original-ISOs, Secure-Boot & Treiber": "💿 Original ISOs, Secure Boot & drivers",
        "⚙️ ProxyDHCP & RMM Einstellungen": "⚙️ ProxyDHCP & RMM settings",
        "⚡ Neues PXE-Gerät wartet in WinPE (Secure Boot aktiv)!": "⚡ New PXE device is waiting in WinPE (Secure Boot active)!",
        "Ein Gerät hat per PXE gebootet und wartet sicher auf deine Profil-Zuweisung & Freigabe.": "A device booted over PXE and is safely waiting for your profile assignment & approval.",
        "Jetzt zuweisen & Stagen": "Assign & stage now",
        "📡 Zielgeräte & Live-Staging-Monitor (MAC-Zuweisung)": "📡 Target devices & live staging monitor (assignment by MAC)",
        "Geräte können vorab per MAC erfasst oder einfach per PXE gebootet und hier mit 1 Klick freigegeben werden. Nach dem Start von Windows Setup wird die Freigabe automatisch entschärft (kein Endlos-Bootloop).": "Devices can be added by MAC in advance, or simply boot them over PXE and approve them here with one click. The approval is withdrawn automatically once Windows Setup has started (no endless boot loop).",
        "🔄 Aktualisieren": "🔄 Refresh",
        "+ Gerät per MAC vorab erfassen": "+ Add device by MAC in advance",
        "MAC-Adresse / IP": "MAC address / IP",
        "Ziel-Hostname": "Target host name",
        "Standort (SiteKey)": "Location (SiteKey)",
        "Staging-Profil": "Staging profile",
        "Status & Live-Fortschritt": "Status & live progress",
        "Zuletzt gesehen": "Last seen",
        "Aktionen": "Actions",
        "Lade Geräte...": "Loading devices...",
        "📋 Staging-Profile (unattend.xml + Pakete)": "📋 Staging profiles (unattend.xml + packages)",
        "Jedes Profil kombiniert Windows 11 / Server 2022 Einstellungen (Partitionierung, Sprache de-CH, Domäne/LocalAdmin) direkt mit deinen Paketen aus RMM-Server.": "Each profile combines Windows 11 / Server 2022 settings (partitions, language, domain/local admin) with your packages from the RMM server.",
        "ist als RMM-Anker immer fest integriert. Initiale Zufallspasswörter der Standard-Profile liegen unter": "is always included as the RMM anchor. The initial random passwords of the standard profiles are stored in",
        "– bitte durch eigene Passwörter ersetzen.": "– please replace them with your own passwords.",
        "+ Neues Staging-Profil": "+ New staging profile",
        "🎁 Software-Bundles (Schnellauswahl für Profile & Hosts)": "🎁 Software bundles (quick selection for profiles & hosts)",
        "Wiederkehrende Paketgruppen für 1-Klick-Zuweisung beim Erstellen von Staging-Profilen.": "Recurring groups of packages for assignment with one click when creating staging profiles.",
        "+ Neues Bundle erstellen": "+ Create new bundle",
        "📦 Paket-Katalog": "📦 Package catalogue",
        "Durchsuche alle Pakete aus dem Paket-Feed des RMM-Servers.": "Search all packages in the package feed of the RMM server.",
        "🔄 Katalog synchronisieren": "🔄 Synchronise catalogue",
        "Alle Kategorien": "All categories",
        "💿 Originale Windows 11 & Windows Server 2022 ISOs": "💿 Original Windows 11 & Windows Server 2022 ISOs",
        "Lege unveränderte Microsoft-ISOs direkt unter": "Put unmodified Microsoft ISOs directly into",
        "auf dem Linux-Host ab (oder lade sie hier hoch). WindowsStager extrahiert automatisch Microsofts signierten": "on the Linux host (or upload them here). WindowsStager automatically extracts the",
        "für echten UEFI Secure Boot!": "signed by Microsoft for real UEFI Secure Boot!",
        "⬆️ ISO hochladen": "⬆️ Upload ISO",
        "🔍 ./data/isos scannen & entpacken": "🔍 Scan & extract ./data/isos",
        "ISO-Dateiname": "ISO file name",
        "Typ": "Type",
        "Grösse": "Size",
        "Erkannte WIM-Editionen (Index)": "Detected WIM editions (index)",
        "Secure-Boot PXE Status": "Secure Boot PXE status",
        "🧩 Out-of-Box Treiberpakete (Intel VMD / RST, VirtIO, LAN)": "🧩 Out-of-box driver packages (Intel VMD / RST, VirtIO, LAN)",
        "Lade ZIP-Archive mit entpackten": "Upload ZIP archives with unpacked",
        "-Treibern hoch. Treiber in": "drivers. Drivers in",
        "werden sofort beim PXE-Start per": "are loaded at PXE start with",
        "geladen (damit NVMe-RAID/VMD & VirtIO-Disks sichtbar sind) und zusätzlich in Windows injiziert.": "(so that NVMe RAID/VMD & VirtIO disks are visible) and are also injected into Windows.",
        "Ziel-Treiberordner": "Target driver folder",
        "winpe (WinPE Boot + Storage/NIC wie Intel VMD & VirtIO)": "winpe (WinPE boot + storage/NIC such as Intel VMD & VirtIO)",
        "win11 (Windows 11 Gerätespezifische Treiber)": "win11 (device-specific Windows 11 drivers)",
        "srv2022 (Windows Server 2022 Treiber)": "srv2022 (Windows Server 2022 drivers)",
        "⬆️ Treiber-ZIP oder .inf hochladen": "⬆️ Upload driver ZIP or .inf",
        "🎯 RMM-Server": "🎯 RMM server",
        "Konfiguriere Repo-URL, Source-ID (": "Configure the repo URL, the source ID (",
        "sowie die Standort-Liste (": "and the list of locations (",
        ") für das Dropdown in Profilen & Zielgeräten.": ") for the drop-down list in profiles & target devices.",
        "🔄 Katalog syncen": "🔄 Sync catalogue",
        "+ Weiteres RMM-Ziel": "+ Add another RMM target",
        "⚙️ Netzwerk, ProxyDHCP & Staging-Grundeinstellungen": "⚙️ Network, ProxyDHCP & basic staging settings",
        "Zentrale Parameter für ProxyDHCP (bestehender DHCP bleibt unangetastet), Auto-Staging und NTP-Zeitsynchronisation.": "Central settings for ProxyDHCP (the existing DHCP stays untouched), auto staging and NTP time synchronisation.",
        "💾 Einstellungen speichern & Dienste neu laden": "💾 Save settings & reload services",
        "WindowsStager Server-IP (LAN IPv4)": "WindowsStager server IP (LAN IPv4)",
        "Wird in ProxyDHCP, SMB3-Share (": "Used in ProxyDHCP, the SMB3 share (",
        ") und WinPE-Checkin verwendet.": ") and the WinPE check-in.",
        "Web-UI & Boot-API Port (Read-Only)": "Web UI & boot API port (read-only)",
        "Wird über": "Controlled by",
        "gesteuert (Container-Neustart erforderlich).": "(container restart required).",
        "Netzwerk-Interface (optional)": "Network interface (optional)",
        "ProxyDHCP Modus (dnsmasq)": "ProxyDHCP mode (dnsmasq)",
        "Aktiv (wie iVentoy – bestehender DHCP bleibt unverändert)": "Active (like iVentoy – the existing DHCP stays unchanged)",
        "Deaktiviert (TFTP-Only – Option 66/67 extern am DHCP)": "Off (TFTP only – option 66/67 set on the external DHCP)",
        "Verhalten bei unbekannten PXE-Geräten (MAC)": "Behaviour for unknown PXE devices (MAC)",
        "🛡️ Sicher in WinPE warten bis Freigabe im Web-UI (Empfohlen)": "🛡️ Wait safely in WinPE until approved in the web UI (recommended)",
        "⚡ Automatisch mit Standard-Profil stagen (15 Sek. Countdown)": "⚡ Stage automatically with the standard profile (15 s countdown)",
        "Sicherheitshinweis:": "Security note:",
        "nur in einem isolierten Staging-VLAN verwenden – unbekannte MACs erhalten sonst automatisch ein Staging-Token.": "should only be used in an isolated staging VLAN – otherwise unknown MACs receive a staging token automatically.",
        "Standard-Profil (für Vorbelegung / Auto-Staging)": "Standard profile (for defaults / auto staging)",
        "Auto-Hostname Muster": "Automatic host name pattern",
        "wird durch die letzten 4 MAC-Zeichen ersetzt (max. 15 Zeichen).": "is replaced with the last 4 characters of the MAC (max. 15 characters).",
        "NTP Zeitserver (wichtig für Let's Encrypt TLS!)": "NTP time server (important for Let's Encrypt TLS!)",
        "📡 Zielgerät konfigurieren & Stagen": "📡 Configure & stage target device",
        "MAC-Adresse *": "MAC address *",
        "Ziel-Hostname (ComputerName, max. 15 Zeichen) *": "Target host name (ComputerName, max. 15 characters) *",
        "Staging-Profil *": "Staging profile *",
        "Standort-Override (SiteKey je RMM, optional)": "Location override (SiteKey per RMM, optional)",
        "Zusätzliche Einzelpakete aus dem Feed für diesen Host (leerzeichen- oder kommagetrennt)": "Additional packages from the feed for this host (separated by spaces or commas)",
        "🔑 Re-Staging eines bestehenden RMM-Hosts: Vorhandenes": "🔑 Re-staging an existing RMM host: keep the existing",
        "beibehalten (optional)": "(optional)",
        "Hinterlegtes X-Host-Secret entfernen": "Remove the stored X-Host-Secret",
        "Wichtig: Ist derselbe Hostname bereits im RMM registriert, lehnt": "Important: if the same host name is already registered in the RMM,",
        "ein neues Zufalls-Secret mit": "rejects a new random secret with",
        "ab – ausser der alte Eintrag wird im RMM gelöscht oder sein bestehendes Secret hier übergeben.": "– unless the old entry is deleted in the RMM or its existing secret is entered here.",
        "⚡ Sofort für PXE-Installation scharfschalten (löscht Ziel-Disk beim nächsten WinPE-Poll!)": "⚡ Arm for PXE installation immediately (erases the target disk with the next WinPE poll!)",
        "Abbrechen": "Cancel",
        "💾 Speichern": "💾 Save",
        "📋 Staging-Profil bearbeiten": "📋 Edit staging profile",
        "Profil-Name *": "Profile name *",
        "Betriebssystem-Familie": "Operating system family",
        "🎯 RMM-Ziel (Paketquelle & Registrierung) *": "🎯 RMM target (package source & registration) *",
        "Standort (": "Location (",
        "des gewählten RMM)": "of the selected RMM)",
        "Beschreibung": "Description",
        "Original-ISO Zuordnung": "Assigned original ISO",
        "Automatisch passendes extrahiertes ISO wählen": "Choose a matching extracted ISO automatically",
        "WIM Image-Index (Edition)": "WIM image index (edition)",
        "Typisch: Win11 Pro (DE) = Index 5 (oder 6 bei EN), Server 2022 Std Desktop = Index 2": "Typical: Win11 Pro (DE) = index 5 (or 6 for EN), Server 2022 Std Desktop = index 2",
        "Editions-Bezeichnung": "Edition name",
        "Sprache & Format (Locale)": "Language & format (locale)",
        "Deutsch (Schweiz) – de-CH": "German (Switzerland) – de-CH",
        "Deutsch (Deutschland) – de-DE": "German (Germany) – de-DE",
        "Französisch (Schweiz) – fr-CH": "French (Switzerland) – fr-CH",
        "Italienisch (Schweiz) – it-CH": "Italian (Switzerland) – it-CH",
        "Englisch (USA) – en-US": "English (USA) – en-US",
        "ISO-Anzeigesprache (Setup UILanguage)": "ISO display language (Setup UILanguage)",
        "Automatisch (aus ISO-WIM / Locale erkennen)": "Automatic (detect from ISO WIM / locale)",
        "Deutsch (de-DE)": "German (de-DE)",
        "Englisch (en-US)": "English (en-US)",
        "Französisch (fr-FR)": "French (fr-FR)",
        "Italienisch (it-IT)": "Italian (it-IT)",
        "Tastaturlayout": "Keyboard layout",
        "Schweiz (Deutsch) – 0807:00000807": "Switzerland (German) – 0807:00000807",
        "Schweiz (Französisch) – 100c:0000100c": "Switzerland (French) – 100c:0000100c",
        "Deutschland – 0407:00000407": "Germany – 0407:00000407",
        "Ziel-Datenträger (DiskID für UEFI-GPT Wipe)": "Target disk (DiskID for the UEFI GPT wipe)",
        "Treiber-Unterordner (": "Driver subfolder (",
        "Lokaler Admin-Benutzer": "Local administrator user",
        "Lokales Admin-Passwort *": "Local administrator password *",
        "Domänen- / Arbeitsgruppen-Modus": "Domain / workgroup mode",
        "Arbeitsgruppe (WORKGROUP – 100 % Outbound-RMM)": "Workgroup (WORKGROUP – 100 % outbound RMM)",
        "Active Directory Domänenbeitritt": "Join an Active Directory domain",
        "Optionen": "Options",
        "Remote Desktop (RDP) aktivieren": "Enable Remote Desktop (RDP)",
        "ICMP Ping in Firewall erlauben": "Allow ICMP ping in the firewall",
        "⚡ 24/7-Betrieb: Standby, Ruhezustand & Modern Standby deaktivieren": "⚡ 24/7 operation: switch off standby, hibernation & modern standby",
        "(auch Netzschalter, Standby-Taste & Zuklappen ohne Funktion)": "(power button, standby key & closing the lid do nothing either)",
        "Windows-Updates beim Staging installieren": "Install Windows updates during staging",
        "Win11 CPU/TPM-Check für ältere Test-VMs umgehen": "Skip the Win11 CPU/TPM check for older test VMs",
        "🧹 Windows 11 Bereinigung & Desktop-Defaults (gilt auch für alle neuen Benutzerprofile)": "🧹 Windows 11 clean-up & desktop defaults (also for all new user profiles)",
        "🧹 Bloatware, Teams, OneDrive & vorinstalliertes Office 365 entfernen": "🧹 Remove bloatware, Teams, OneDrive & preinstalled Office 365",
        "🖱️ Klassisches Kontextmenü (Windows 10 Stil) aktivieren": "🖱️ Enable the classic context menu (Windows 10 style)",
        "(ab Windows-Update 11/2026 evtl. wirkungslos)": "(may have no effect from the Windows update 11/2026 on)",
        "⬅️ Taskleiste linksbündig (ohne Widgets/Copilot/Chat)": "⬅️ Taskbar aligned left (without widgets/Copilot/chat)",
        "📌 Taskleiste minimal: nur Datei-Explorer + Browser anheften": "📌 Minimal taskbar: pin File Explorer + browser only",
        "🔒 Einstellungen erzwingen: bei jedem Start & jeder Anmeldung erneut anwenden (entfernt auch nachinstalliertes Teams/Outlook (neu))": "🔒 Enforce settings: apply again at every start & every logon (also removes Teams/Outlook (new) installed later)",
        "🔑 Auto-Logon: Konto nach jedem Neustart automatisch anmelden": "🔑 Auto logon: log this account on automatically after every restart",
        "Benutzer (leer = lokaler Admin-Benutzer von oben)": "User (empty = local administrator user from above)",
        "Passwort (nur für anderes Konto nötig)": "Password (only needed for a different account)",
        "Domäne (leer = lokales Konto)": "Domain (empty = local account)",
        "Ein noch nicht vorhandenes lokales Konto wird als Standardbenutzer angelegt. ⚠️ Wer den PC einschaltet, ist ohne Passwort angemeldet – möglichst kein Admin-Konto verwenden.": "A local account that does not exist yet is created as a standard user. ⚠️ Whoever switches the PC on is logged on without a password – avoid using an administrator account.",
        "AD-Domäne (FQDN)": "AD domain (FQDN)",
        "Ziel-OU (optional)": "Target OU (optional)",
        "Join-Benutzer": "Join user",
        "Join-Passwort": "Join password",
        "Gespeichertes Join-Passwort entfernen": "Remove the stored join password",
        "📦 Ausgewählte Pakete aus dem Feed (": "📦 Selected packages from the feed (",
        "Alle 41 Kategorien": "All 41 categories",
        "Optionales eigenes PowerShell Post-Install-Snippet (läuft am Ende von FirstBoot als Admin)": "Optional PowerShell post-install snippet of your own (runs as administrator at the end of the first boot)",
        "💾 Profil speichern": "💾 Save profile",
        "👁️ Konfigurations-Vorschau & Live-Staging-Log": "👁️ Configuration preview & live staging log",
        "📜 Live-Log": "📜 Live log",
        "📋 In Zwischenablage kopieren": "📋 Copy to clipboard",
        "🎯 RMM-Ziel konfigurieren": "🎯 Configure RMM target",
        "Anzeigename *": "Display name *",
        "RMM & Repo Basis-URL *": "RMM & repo base URL *",
        "Exklusive Chocolatey Source-ID *": "Exclusive Chocolatey source ID *",
        "Optionaler": "Optional",
        "aus": "from",
        "Gespeicherten Bootstrap-Token entfernen": "Remove the stored bootstrap token",
        "Standorte /": "Locations /",
        "für das Dropdown (Format:": "for the drop-down list (format:",
        "Name | SiteKey": "Name | SiteKey",
        ", einer pro Zeile)": ", one per line)",
        "Der Name vor": "The name before",
        "wird im Dropdown angezeigt, der Wert dahinter (z. B. Kunden-IP oder": "is shown in the drop-down list, the value after it (e.g. customer IP or",
        ") wird als": ") is sent as",
        "gesendet.": ".",
        "⭐ Als Standard-RMM für neue Profile & Dashboard-Link festlegen": "⭐ Use as standard RMM for new profiles & the dashboard link",
        "💾 RMM-Ziel speichern": "💾 Save RMM target",
        "🎁 Software-Bundle speichern": "🎁 Save software bundle",
        "Bundle-Name *": "Bundle name *",
        "Paket-IDs aus dem Feed (leerzeichen- oder kommagetrennt) *": "Package IDs from the feed (separated by spaces or commas) *",
        "💾 Bundle speichern": "💾 Save bundle",
        "— Standort aus Profil übernehmen —": "— Take the location from the profile —",
        "— Kein Standort gewählt —": "— No location selected —",
        "✏️ Eigener / anderer Standort...": "✏️ Own / other location...",
        "⏳ ISO-Scan / Entpacken läuft...": "⏳ ISO scan / extraction is running...",
        "🛡️ Secure-Boot PXE: Bereit": "🛡️ Secure Boot PXE: ready",
        "🛡️ Secure-Boot PXE: Bitte ISO aktivieren": "🛡️ Secure Boot PXE: please activate an ISO",
        "📦 {0}: {1} Pakete": "📦 {0}: {1} packages",
        "{0} Gerät(e) in WinPE bereit – wähle ein Profil (Win11 / Server 2022) und klicke auf [⚡ Jetzt Stagen].": "{0} device(s) ready in WinPE – choose a profile (Win11 / Server 2022) and click [⚡ Stage now].",
        "⏳ In WinPE bereit": "⏳ Ready in WinPE",
        "⏱️ Auto-Countdown": "⏱️ Auto countdown",
        "🎯 Scharfgeschaltet": "🎯 Armed",
        "✅ Abgeschlossen": "✅ Finished",
        "❌ Fehler": "❌ Error",
        "💤 Erfasst": "💤 Added",
        "Noch keine Zielgeräte erfasst. Starte einen PC/Server per UEFI PXE (Secure Boot AN) oder klicke oben auf": "No target devices yet. Boot a PC/server over UEFI PXE (Secure Boot ON) or click above on",
        "🛑 Entschärfen": "🛑 Disarm",
        "⚡ Jetzt Stagen": "⚡ Stage now",
        "Bestehendes X-Host-Secret hinterlegt (Re-Staging)": "Existing X-Host-Secret stored (re-staging)",
        "autounattend.xml, PowerShell & Live-Logs": "autounattend.xml, PowerShell & live logs",
        "noch keine IP": "no IP yet",
        "Standard-Profil": "Standard profile",
        "📡 Zielgerät bearbeiten ({0})": "📡 Edit target device ({0})",
        "📡 Zielgerät per MAC vorab erfassen": "📡 Add target device by MAC in advance",
        "•••••••• (Secret hinterlegt – leer lassen zum Behalten oder neues eingeben)": "•••••••• (secret stored – leave empty to keep it or enter a new one)",
        "Zielgerät gespeichert!": "Target device saved!",
        "⚡ Gerät freigegeben! WinPE startet das Setup automatisch.": "⚡ Device approved! WinPE starts the setup automatically.",
        "🛑 Staging-Freigabe gestoppt.": "🛑 Staging approval stopped.",
        "Dieses Zielgerät wirklich aus der Staging-Liste entfernen?": "Really remove this target device from the staging list?",
        "Noch keine Live-Logeinträge vorhanden.": "No live log entries yet.",
        "👁️ Vorschau & Logs: {0} ({1})": "👁️ Preview & logs: {0} ({1})",
        "📋 In Zwischenablage kopiert!": "📋 Copied to clipboard!",
        "Integrierte": "Integrated",
        "Pakete ({0}):": "packages ({0}):",
        "✏️ Bearbeiten & Pakete wählen": "✏️ Edit & choose packages",
        "🖱️ Classic Menü": "🖱️ Classic menu",
        "⬅️ Taskleiste links": "⬅️ Taskbar left",
        "🔒 Erzwungen": "🔒 Enforced",
        "🔑 Auto-Logon: {0}{1}": "🔑 Auto logon: {0}{1}",
        "Verfügbare Editionen im ISO:": "Editions available in the ISO:",
        "Pflicht-Agent für RMM": "Mandatory agent for RMM",
        "🔒 crmm-agent (Pflicht)": "🔒 crmm-agent (mandatory)",
        "Klicken zum Entfernen": "Click to remove",
        "Bundle \"{0}\" hinzugefügt!": "Bundle \"{0}\" added!",
        "📋 Profil bearbeiten: {0}": "📋 Edit profile: {0}",
        "📋 Neues Staging-Profil erstellen": "📋 Create new staging profile",
        "•••••••• (bereits gesetzt – leer lassen zum Behalten)": "•••••••• (already set – leave empty to keep it)",
        "Starkes lokales Admin-Passwort eingeben *": "Enter a strong local administrator password *",
        "Passwort des Auto-Logon-Kontos": "Password of the auto logon account",
        "Staging-Profil gespeichert!": "Staging profile saved!",
        "Staging-Profil wirklich löschen?": "Really delete this staging profile?",
        "Alle Kategorien ({0})": "All categories ({0})",
        "🔄 Synchronisiere Paket-Kataloge aller konfigurierten RMM-Ziele...": "🔄 Synchronising the package catalogues of all configured RMM targets...",
        "Pakete": "packages",
        "Fehler": "Error",
        "✅ Sync abgeschlossen ({0})": "✅ Sync finished ({0})",
        "✅ {0} Pakete erfolgreich synchronisiert!": "✅ {0} packages synchronised successfully!",
        "Software-Bundle gespeichert!": "Software bundle saved!",
        "Keine ISOs in": "No ISOs found in",
        "gefunden. Kopiere originale Windows 11 / Server 2022 ISOs in den Ordner und klicke auf": ". Copy original Windows 11 / Server 2022 ISOs into the folder and click",
        "ISOs scannen & entpacken": "Scan & extract ISOs",
        "Extrahiert": "Extracted",
        "Noch nicht extrahiert": "Not extracted yet",
        "🛡️ Secure-Boot PXE bauen": "🛡️ Build Secure Boot PXE",
        "🛡️ Aktives Secure-Boot PXE Image": "🛡️ Active Secure Boot PXE image",
        "Bereit als OS-Quelle via SMB3": "Ready as OS source over SMB3",
        "🔍 Scanne & entpacke ISOs in ./data/isos (kann beim ersten Mal 1-2 Min. dauern)...": "🔍 Scanning & extracting ISOs in ./data/isos (the first time can take 1-2 min.)...",
        "✅ ISO-Scan abgeschlossen!": "✅ ISO scan finished!",
        "🛡️ Extrahiere Microsoft bootmgfw.efi & baue Secure-Boot WinPE...": "🛡️ Extracting Microsoft bootmgfw.efi & building Secure Boot WinPE...",
        "✅ Secure-Boot PXE aktiv ({0}, boot.wim: {1} MB)!": "✅ Secure Boot PXE active ({0}, boot.wim: {1} MB)!",
        "⬆️ Lade ISO '{0}' hoch & entpacke...": "⬆️ Uploading & extracting ISO '{0}'...",
        "ISO-Upload fehlgeschlagen (HTTP {0})": "ISO upload failed (HTTP {0})",
        "✅ ISO erfolgreich hochgeladen & registriert!": "✅ ISO uploaded & registered successfully!",
        "ISO und entpackten SMB-Ordner wirklich löschen?": "Really delete the ISO and the extracted SMB folder?",
        "🚀 winpe (Boot-kritische Storage/NIC-Treiber: Intel VMD, VirtIO)": "🚀 winpe (boot-critical storage/NIC drivers: Intel VMD, VirtIO)",
        "💻 win11 (Windows 11 Out-of-Box Treiber)": "💻 win11 (Windows 11 out-of-box drivers)",
        "🖥️ srv2022 (Windows Server 2022 Treiber)": "🖥️ srv2022 (Windows Server 2022 drivers)",
        "Noch keine Treiber hinterlegt.": "No drivers stored yet.",
        "⬆️ Lade Treiber nach '{0}' hoch...": "⬆️ Uploading drivers to '{0}'...",
        "Treiber-Upload fehlgeschlagen (HTTP {0})": "Driver upload failed (HTTP {0})",
        "✅ Treiber erfolgreich entpackt!": "✅ Drivers unpacked successfully!",
        "+{0} weitere": "+{0} more",
        "📦 {0} Pakete": "📦 {0} packages",
        "Standorte im Dropdown ({0}):": "Locations in the drop-down list ({0}):",
        "↗ RMM öffnen": "↗ Open RMM",
        "✏️ Bearbeiten": "✏️ Edit",
        "⭐ Standard": "⭐ Standard",
        "🔑 Bootstrap-Token gesetzt": "🔑 Bootstrap token set",
        "🔓 Kein Bootstrap-Token": "🔓 No bootstrap token",
        "Keine Standorte hinterlegt": "No locations stored",
        "🎯 RMM-Ziel bearbeiten: {0}": "🎯 Edit RMM target: {0}",
        "🎯 Neues RMM-Ziel hinzufügen": "🎯 Add new RMM target",
        "•••••••• (Bootstrap-Token gesetzt – leer lassen zum Behalten)": "•••••••• (bootstrap token set – leave empty to keep it)",
        "✅ RMM-Ziel gespeichert!": "✅ RMM target saved!",
        "Dieses RMM-Ziel wirklich löschen?": "Really delete this RMM target?",
        "RMM-Ziel entfernt.": "RMM target removed.",
        "🔄 Synchronisiere Katalog von {0}...": "🔄 Synchronising catalogue of {0}...",
        "✅ {0} Pakete von {1} geladen!": "✅ {0} packages loaded from {1}!",
        "✅ Einstellungen gespeichert & ProxyDHCP aktualisiert!": "✅ Settings saved & ProxyDHCP updated!",
        "an": "to",
        "Quelle: {0} · {1} Pakete · Letzter Sync: {2}": "Source: {0} · {1} packages · last sync: {2}",
        "Typisch: Win11 Pro = Index 6 (oder 1), Server 2022 Std Desktop = Index 2": "Typical: Win11 Pro = index 6 (or 1), Server 2022 Std Desktop = index 2",
        "-Dateien gefunden:": " files found:"
    };
    Object.assign(EN, window.STAGER_MESSAGES);

    const norm = s => s.replace(/\s+/g, " ").trim();
    const patterns = Object.keys(EN).filter(k => /\{\d+\}/.test(k)).map(k => {
        const order = [];
        const source = norm(k).split(/(\{\d+\})/).map(part => {
            const m = part.match(/^\{(\d+)\}$/);
            if (!m) return part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
            order.push(+m[1]);
            return "(.*?)";
        }).join("");
        return { key: k, order, re: new RegExp("^" + source + "$"), size: k.replace(/\{\d+\}/g, "").length };
    }).sort((a, b) => b.size - a.size);   // specific texts first

    function translate(text, depth = 0) {
        const t = norm(text);
        if (!t || depth > 3) return text;
        if (Object.hasOwn(EN, t)) return EN[t];
        // Icon in front of an error, time and progress in front of a log line
        const lead = t.match(/^(⚠️ |❌ |\[[\d.: ]+\] (?:\(\d+%\) )?)(.+)$/u);
        if (lead) return lead[1] + translate(lead[2], depth);
        for (const p of patterns) {
            const m = t.match(p.re);
            if (!m) continue;
            const values = [];
            p.order.forEach((n, i) => { values[n] = translate(m[i + 1], depth + 1); });
            return EN[p.key].replace(/\{(\d+)\}/g, (_, n) => values[+n]);
        }
        return text;
    }

    function textNode(n) {
        const old = n.nodeValue;
        if (!/[A-Za-z]/.test(old) || /^(SCRIPT|STYLE|TEXTAREA)$/.test(n.parentNode?.nodeName)) return;
        let now;
        if (n.parentNode?.id === "preview-content") now = old.split("\n").map(l => translate(l)).join("\n");
        else {
            now = translate(old);
            if (now !== old) {
                const first = /^[.,)]/.test(now) ? "" : old.match(/^\s*/)[0];
                now = first + now + old.match(/\s*$/)[0];
            }
        }
        if (now !== old) n.nodeValue = now;
    }
    const ATTR = ["title", "placeholder", "aria-label"];
    function attributes(el) {
        for (const a of ATTR) {
            const old = el.getAttribute(a);
            if (!old) continue;
            const now = translate(old);
            if (now !== old) el.setAttribute(a, now);
        }
    }
    function tree(root) {
        if (root.nodeType === 3) return textNode(root);
        if (root.nodeType !== 1) return;
        attributes(root);
        root.querySelectorAll("[title],[placeholder],[aria-label]").forEach(attributes);
        const walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
        const nodes = [];
        while (walk.nextNode()) nodes.push(walk.currentNode);
        nodes.forEach(textNode);
    }
    new MutationObserver(changes => changes.forEach(c => {
        if (c.type === "childList") c.addedNodes.forEach(tree);
        else if (c.type === "attributes") attributes(c.target);
        else textNode(c.target);
    })).observe(document.documentElement, { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ATTR });
    tree(document.documentElement);

    const ask = window.confirm.bind(window);
    window.confirm = text => ask(translate(String(text)));
})();
