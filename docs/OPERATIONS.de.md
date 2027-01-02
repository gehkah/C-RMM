# Betriebsanleitung

[English](OPERATIONS.md)

Nachschlagewerk für Befehle und Einstellungen. Einrichtung und Bedienung des Dashboards: [Admin-Handbuch](ADMIN.de.md).

Alle Befehle im Installationsordner als root ausführen. `./rmmctl` ohne Argumente zeigt die Übersicht.

## Tägliche Aufgaben

| Aufgabe | Befehl oder Ort |
| --- | --- |
| Zustand prüfen | `./rmmctl status`, `./rmmctl logs [DIENST]` |
| Neue Geräte freigeben | Dashboard, Quarantäne-Bereich |
| Community-Paket in den internen Feed holen | Dashboard, **📦 Paket-Import** |
| Neuen RustDesk-Client bereitstellen | `./rmmctl rustdesk-client` |
| Community-Paket samt Installationsprogramm holen | `./rmmctl package ID --offline` |
| Stand des täglichen Paket-Durchlaufs | `./rmmctl packages` |
| Agent in einer Windows-Domäne verteilen | `./rmmctl ad-rollout` |
| Gesperrte Adressen zeigen, freigeben | `./rmmctl bans`, `./rmmctl unban ADRESSE` |
| Eigenes Paket veröffentlichen, siehe [Eigene Pakete](#eigene-pakete) | Dashboard, **📦 Paket-Import**, oder `./rmmctl push paket.1.0.0.nupkg` |
| Alte Paketversionen löschen | automatisch mit `KEEP_VERSIONS`, sofort mit `./rmmctl prune [ANZAHL] [--dry-run]` |
| Login anlegen, Passwort ändern, entfernen | `./rmmctl user add NAME E-MAIL`, `user password NAME`, `user remove NAME` |

## Community-Pakete

**Härtung für SYSTEM.** Jedes importierte Paket wird vor der Aufnahme in den Feed angepasst, damit Installation und Upgrade unbeaufsichtigt als SYSTEM funktionieren:

- `tools/chocolateyBeforeModify.ps1` kommt dazu. Chocolatey führt es vor jedem Upgrade und jeder Deinstallation aus. Es stoppt Updater-Dienste und Prozesse, die Dateien des Programms offen halten, beendet Programme aus dessen Installationsordner und wartet, bis keine andere Windows-Installer-Installation mehr läuft (MSI 1618/1603). Ein Skript des Pakets selbst läuft danach. Der Agent (`CrmmAgent`, `CrmmKiosk`) und RustDesk werden nie gestoppt.
- `chocolateyInstall.ps1` ruft dieses Skript ebenfalls auf. Chocolatey führt beim Upgrade das Skript des installierten, älteren Pakets aus; ohne diesen Aufruf würde der Schutz erst ab dem zweiten Upgrade greifen.
- Exit-Codes 3010 und 1641 (Neustart nötig) gelten als Erfolg. Chrome und Edge: Das Enterprise-MSI wird auch installiert, wenn sich der Browser schon selbst aktualisiert hat.
- In der Paketbeschreibung: `<license>` wird entfernt, `vcredist2015` wird zu `vcredist140`, `dotnet4.0` entfällt, und feste Versionsbereiche von Abhängigkeiten werden zu Mindestversionen.

Chocolatey selbst bleibt unverändert. `PACKAGE_HARDENING=false` schaltet die Härtung ab.

**Täglicher Durchlauf.** Gleich nach der Installation und danach täglich ab 03:00 Uhr (`PACKAGE_REFRESH_HOUR`) macht der Worker Folgendes:

1. Er liest die `TOP_PACKAGES` meistgeladenen Pakete des Community-Repositorys (0 = aus).
2. Er nimmt die eigene Liste `data/package-lists/include.txt` dazu.
3. Er importiert, was fehlt, und aktualisiert, was veraltet ist, jeweils mit den Abhängigkeiten.

Früher importierte Pakete prüft er ebenfalls. Mit leerem `PACKAGE_REFRESH_HOUR` wird nichts aktualisiert, nur Fehlendes importiert. Übersprungen werden Pakete aus `data/package-lists/blacklist.txt` und IDs mit `unofficial`, `deprecated` oder `retired`. Ein fehlgeschlagenes Paket wird täglich erneut versucht, nach 5 Versuchen wöchentlich; der Grund steht im Paket-Import-Fenster. Danach prüft der Worker, ob jedes Paket im Feed (auch eigene) alle Abhängigkeiten in passender Version vorfindet, und importiert fehlende. Beide Listen enthalten eine ID pro Zeile, `#` leitet einen Kommentar ein, und Änderungen gelten ohne Neustart.

Der Durchlauf läuft neben dem Dashboard und den Anforderungen aus dem Dashboard. Wird er unterbrochen, macht er dort weiter, wo er aufgehört hat. Auf die Geräte kommt eine neue Version durch einen Auftrag, eine Standort-Vorgabe „aktuell halten“ oder spätestens durch die wöchentliche Aufgabe auf den Windows-Clients ([freitags um 12:00 Uhr](ADMIN.de.md#windows-clients-aktualisieren-sich-freitags-selbst)). `./rmmctl packages` zeigt Fortschritt, Pausen und fehlgeschlagene Pakete. Wird länger als 36 Stunden kein Durchlauf fertig, erscheint oben im Dashboard eine Warnung.

**Drosselung.** Das Community-Repository sperrt Adressen, die zu viele Anfragen schicken. Deshalb haben alle Anfragen Abstand:

| Variable | Standard | Bedeutung |
| --- | --- | --- |
| `CHOCO_API_DELAY_MS` | 600 | Mindestens so lange zwischen zwei Anfragen |
| `CHOCO_BATCH_DELAY_MS` | 1200 | Zusätzlich nach jedem Paket des täglichen Durchlaufs |
| `CHOCO_NUPKG_DELAY_SEC` | 6 | Zusätzlich vor jedem Paket-Download |
| `CHOCO_INSTALLER_DELAY_SEC` | 3 | Vor jedem Download beim Hersteller (Offline-Pakete) |
| `CHOCO_BLOCK_PAUSE_MIN` | 60 | Pause nach einer Sperre |

Nach HTTP 429 wartet der Server 65 Sekunden, dann 180 Sekunden, oder länger, wenn das Repository es verlangt. Antwortet es danach immer noch mit 429 oder 403, pausieren alle Importe für `CHOCO_BLOCK_PAUSE_MIN` Minuten, damit die Sperre nicht länger wird. Anforderungen aus dem Dashboard bleiben in der Warteschlange und starten nach der Pause.

**Platz und Zeit einplanen.** Als Anhaltspunkt: Die 3000 meistgeladenen Pakete dauerten mit diesen Werten beim ersten Durchlauf etwa 12 Stunden, und 5000 Pakete als Offline-Pakete brauchen etwa 300 GB. Alte Versionen löscht der Worker, siehe unten.

**Alte Versionen.** Mit `KEEP_VERSIONS=2` in der `.env` bleiben je Paket die zwei neuesten Versionen im Feed, auch bei eigenen Paketen. Ältere löscht der Worker alle 6 Stunden, aber nie während eines Durchlaufs. 0 behält alles. Ältere Versionen bleiben, solange ein anderes Paket genau sie braucht oder ein offener Auftrag sie verlangt. `./rmmctl prune 2 --dry-run` zeigt nur an, was gelöscht würde, `./rmmctl prune 2` löscht sofort.

## Eigene Pakete

Eigene `.nupkg`-Pakete (Fachanwendungen, Lizenzsoftware, Skripte) kommen über das Dashboard (**📦 Paket-Import** → **Eigene Pakete hochladen**, bis 2 GB pro Datei) oder mit `rmmctl push` in den internen Feed. Danach erscheinen sie im Katalog des Dashboards und lassen sich wie jedes andere Paket verteilen.

1. Paket auf einem Windows-Rechner bauen: `choco new meinpaket` erzeugt eine Vorlage, `choco pack` im Paketordner das `.nupkg`.
2. Im Dashboard hochladen, der Worker veröffentlicht das Paket kurz danach. Oder die Datei auf die VM kopieren, z. B. `scp meinpaket.1.0.0.nupkg DEINUSER@VM:/tmp/`.
3. Nur ohne Dashboard: auf der VM im Ordner `/opt/crmm` veröffentlichen:

```bash
sudo ./rmmctl push /tmp/meinpaket.1.0.0.nupkg
sudo ./rmmctl push --harden /tmp/meinpaket.1.0.0.nupkg   # mit chocolateyBeforeModify.ps1 wie bei Community-Paketen
sudo ./rmmctl push /tmp/pakete/*.nupkg                    # mehrere auf einmal
```

| Gut zu wissen | |
| --- | --- |
| Neue Version | Jede Version lässt sich nur einmal veröffentlichen. Für eine Änderung die Version in der `.nuspec` erhöhen, dann aktualisieren die Clients sie wie jedes andere Paket |
| Version entfernen | `sudo ./rmmctl delete meinpaket 1.0.0`, z. B. nach einem Fehler. Danach lässt sich dieselbe Version neu veröffentlichen |
| Gleiche ID wie ein Community-Paket | Erlaubt. Ein eigenes Paket wird nie durch das Community-Paket ersetzt, weder vom täglichen Durchlauf noch als Abhängigkeit. Wird die letzte Version entfernt, darf der Import die ID wieder übernehmen |
| `--harden` | Fügt dieselben Änderungen ein wie bei importierten Paketen: `chocolateyBeforeModify.ps1`, Exit-Codes 3010/1641, Abhängigkeits-Korrekturen. Ein eigenes `chocolateyBeforeModify.ps1` im Paket bleibt erhalten und läuft danach |
| Direkt von Windows aus pushen | Mit `choco push` nicht möglich, der Feed nimmt von aussen nur Lesezugriffe an. Stattdessen im Dashboard hochladen (Anmeldung mit zweitem Faktor) |
| Keine Geheimnisse ins Paket | Der Feed ist ohne Anmeldung lesbar, damit die Clients ihn nutzen können. Lizenzschlüssel und Passwörter gehören nicht in Pakete |

## Offline-Pakete

Viele Community-Pakete laden das eigentliche Programm bei der Installation vom Hersteller. Jeder Client braucht dafür Internet. Als Offline-Paket steckt das Installationsprogramm im Paket selbst, der Client holt alles vom eigenen Server.

```bash
./rmmctl package 7zip --offline     # ein Paket umwandeln, bricht mit Begründung ab, wenn es nicht geht
./rmmctl package 7zip --online      # wieder unverändert übernehmen
./rmmctl package chocolatey         # Chocolatey selbst, damit auch die Erstinstallation ohne Internet geht
```

Mit `OFFLINE_PACKAGES=true` in `.env` (oder `--offline-packages` bei der Installation) geschieht das bei jedem Import. Geht es bei einem Paket nicht, wird es unverändert übernommen; den Grund zeigt `./rmmctl logs worker`.

- Das Skript des Pakets wird nur gelesen, nie ausgeführt. Jede Datei muss zu einer Prüfsumme passen, die im Paket steht. Der Client prüft sie noch einmal.
- Nicht umwandelbar sind Pakete, deren Download-Adresse erst auf dem Client entsteht (z. B. je nach Sprache), und Pakete ohne Prüfsumme.
- Höchstens 2000 MB pro Datei (`OFFLINE_MAX_MB`). Platz auf der VM einplanen: Pakete bleiben im Feed, bis `KEEP_VERSIONS` ältere Versionen entfernt.
- **Lizenz:** Viele Hersteller erlauben das Weitergeben ihrer Installationsprogramme nicht. Der Feed ist ohne Anmeldung lesbar. Vor dem Einsatz für Kunden die Bedingungen des jeweiligen Programms prüfen.

## AD-Rollout

Verteilt den Agenten über PowerShell-Remoting (WinRM) an alle Windows-Geräte einer Domäne. `./rmmctl ad-rollout` zeigt die fertigen Befehle mit Token. Auszuführen auf einem Domänencontroller oder Verwaltungsserver mit dem Modul `ActiveDirectory`, als Konto mit Administratorrechten auf den Zielgeräten.

**Voraussetzung:** WinRM ist auf den Zielgeräten erreichbar. Auf Servern ist das Standard, auf Windows 10/11 per Gruppenrichtlinie einschalten: *Windows-Remoteverwaltung (WinRM) → WinRM-Dienst → Remoteserververwaltung über WinRM zulassen*, den Dienst *WinRM* auf automatisch stellen und in der Firewall die vordefinierte Regel *Windows-Remoteverwaltung* für das Domänenprofil erlauben. Bei eigener Zertifizierungsstelle (`--tls internal`) das Stammzertifikat ebenfalls per Richtlinie verteilen.

| Option | Wirkung |
| --- | --- |
| `-WhatIf` | Zeigt nur die betroffenen Geräte |
| `-SearchBase "OU=..."` | Nur diese Organisationseinheit |
| `-IncludeServers`, `-ServersOnly` | Server zusätzlich oder ausschliesslich (Standard: nur Clients) |
| `-ComputerName PC1,PC2` | Einzelne Geräte, ohne AD-Abfrage |
| `-InactiveDays 60` | Überspringt Geräte, die sich länger nicht angemeldet haben |
| `-Force` | Auch Geräte, auf denen der Agent schon läuft |
| `-InstallTask -TaskCredential (Get-Credential)` | Stündliche Aufgabe, bis alle Geräte versorgt sind, auch neue |

Ein Lauf bearbeitet höchstens 50 Geräte, weil der Server höchstens 60 wartende Geräte aufnimmt. Danach im Dashboard freigeben und erneut starten. Nicht erreichbare Geräte kommen beim nächsten Lauf wieder dran. Protokoll und Zustand liegen in `C:\ProgramData\CRMM-Rollout`, lesbar nur für Administratoren. Der Agent entfernt andere Chocolatey-Quellen auf dem Gerät.

## Schutz nach aussen

Nur Port 443 ist offen. CrowdSec liest das Zugriffsprotokoll des vordersten Proxys und sperrt Angreifer für 4 Stunden. Seine Web Application Firewall weist bekannte Angriffsmuster sofort ab.

| Was | Verhalten |
| --- | --- |
| Suchen nach Schwachstellen, bekannte Exploits | Sperre der Adresse |
| Mehr als 8 falsche Passwörter oder Codes | Sperre der Adresse, dazu sperrt Authelia das Konto für 15 Minuten |
| Paketabfragen, nicht freigegebene Agenten | Führen nie zu einer Sperre, damit kein Kundennetz ausfällt |
| CrowdSec fällt aus | Das RMM läuft weiter, bestehende Sperren bleiben aktiv |

```bash
./rmmctl bans                    # gesperrte und freigestellte Adressen
./rmmctl unban 203.0.113.7
./rmmctl ban 203.0.113.7 72h
./rmmctl allow 203.0.113.0/29    # eigenes Büro: nie sperren, auch nicht prüfen
```

**Am besten gleich nach der Installation die eigene Büroadresse mit `allow` eintragen.** Wer sich aussperrt, kommt über SSH aus dem Verwaltungsnetz weiter.

**CrowdSec-Community:** Standardmässig bezieht CrowdSec eine gemeinsame Sperrliste und meldet dafür Angreifer (Adresse, Art und Zeitpunkt des Angriffs) an CrowdSec in Frankreich. In der Datenschutzerklärung erwähnen oder mit `CROWDSEC_OFFLINE=true` in `.env` abschalten.

**IPv6:** Port 443 lauscht nur auf IPv4. Docker würde sonst alle IPv6-Clients unter einer einzigen internen Adresse zeigen. Keine AAAA-Einträge setzen.

**Protokolle:** Das Zugriffsprotokoll des eingebauten Proxys enthält Client-Adressen und wird nach 7 Tagen gelöscht, lange Werte in Adressen werden vorher entfernt. NPMplus protokolliert vollständige Adressen unter `data/npmplus/nginx/logs`.

### Proxy-Variante wechseln

Backup erstellen, in `.env` die Zeilen anpassen und `./install.sh` ausführen. Die Namen bleiben gleich, die Agenten merken nichts davon.

| Variable | `caddy` | `npmplus` | `external` |
| --- | --- | --- | --- |
| `EDGE` | `caddy` | `npmplus` | `external` |
| `PROXY_PUBLISH` | `0.0.0.0:443:443` | `127.0.0.1:8080:80` | `0.0.0.0:8080:80` |
| `SITE_SCHEME` | leer | `http://` | `http://` |
| `TRUSTED_PROXY` | leer | `172.30.250.3/32` | Adresse des Proxys |
| `CADDY_TLS` | leer oder `"tls internal"` | leer | leer |
| `COMPOSE_PROFILES` | ohne `npmplus` | zusätzlich `npmplus` | ohne `npmplus` |

## Sicherung und Wiederherstellung

```bash
./rmmctl backup /mnt/backup      # hält die Dienste für die Dauer der Sicherung an
./rmmctl restore ARCHIV.tar.gz   # nur in eine leere Installation
```

Täglich um 02:00 Uhr: `0 2 * * * root cd /opt/crmm && ./rmmctl backup /mnt/backup` in `/etc/cron.d/crmm`. Alte Archive werden nicht gelöscht.

`./rmmctl backup --no-feed` lässt den internen Paket-Feed weg, der oft den grössten Teil ausmacht. Nach einer Wiederherstellung ist der Feed dann leer: Community-Pakete neu importieren, eigene Pakete (`.nupkg`) mit `./rmmctl push` wieder veröffentlichen. Eigene Pakete deshalb getrennt aufbewahren.

**Das Archiv enthält alle Geheimnisse**, auch den Schlüssel der verschlüsselten Datenbankfelder. Verschlüsselt und getrennt vom Server aufbewahren. Die Wiederherstellung mindestens halbjährlich auf einer Test-VM üben.

## Updates

```bash
./rmmctl backup && ./rmmctl update
```

Ändert sich der Quellcode des Windows-Agenten, baut `agent-builder` eine neue Paketversion und legt sie in den Feed. Verteilung im Dashboard mit **Kiosk / Agent aktualisieren**, zuerst auf einem Pilotgerät. Das Betriebssystem der VM separat aktuell halten.

## Konfiguration

Einstellungen stehen in `.env`. Nach einer Änderung `docker compose up -d` ausführen.

| Variable | Bedeutung |
| --- | --- |
| `RMM_BRAND_NAME`, `TZ` | Anzeigename, Zeitzone |
| `DASHBOARD_INTERVAL` | Sekunden zwischen zwei Dashboard-Läufen (Standard 60) |
| `NVD_API_KEY` | Optionaler NIST-Schlüssel für schnellere CVE-Abfragen |
| `EDGE`, `PROXY_PUBLISH`, `SITE_SCHEME`, `TRUSTED_PROXY`, `CROWDSEC_*` | Vorderster Proxy und Schutz, siehe „Schutz nach aussen“ |
| `JOB_WAIT_DAYS` | Tage, die ein Auftrag für Pakete, Updates oder Scans auf ein ausgeschaltetes Gerät wartet (1 bis 60, Standard 14) |
| `OFFLINE_PACKAGES`, `OFFLINE_MAX_MB`, `PACKAGE_REFRESH_HOUR`, `PACKAGE_HARDENING`, `TOP_PACKAGES`, `KEEP_VERSIONS`, `CHOCO_*` | Import von Community-Paketen, siehe [Community-Pakete](#community-pakete) |
| `COMPOSE_PROFILES`, `REMOTE_*`, `RMM_RUSTDESK_*` | Fernwartung, siehe unten. Leer = aus |
| `REMOTE_TICKET_KEY` | Schlüssel der Verbindungs-Tickets |
| `ZABBIX_TOKEN` | Token für Zabbix-Alarme |
| `RMM_SOURCE_URL` | Link zum Quellcode im Dashboard. Pflicht, wenn andere eine veränderte Version benutzen (AGPL) |

SMTP für Benachrichtigungen wird im Dashboard unter **Standorte** eingestellt. Ist dort der automatische Versand aktiv, gehen nach jedem Passwortwechsel von RustDesk die neuen Zugangsdaten an die beim Gerät hinterlegte Adresse, sonst an die des Standorts. Ohne Adresse wird nichts verschickt. Die Anmeldung (Authelia) hat eine eigene Konfiguration in `config/authelia.yml`.

Ein Domainwechsel betrifft jeden Agenten, weil die Adresse im Agenten steht. Alte Domain weiterlaufen lassen, bis alle Geräte neu installiert sind.

### Zabbix

Webhook per POST an `https://rmm.example.com/register.aspx?zabbix=1` mit dem Header `X-Zabbix-Token` und JSON-Feldern `event_id`, `event_name`, `event_nseverity`, `event_severity`, `event_time`, `event_value`, `host_name`, `host_ip`, `site`.

### CVE-Scanner

`./rmmctl cve-login` zeigt Login und Adresse. Die Oberfläche ist nur über einen Tunnel erreichbar: `ssh -L 8443:127.0.0.1:8443 root@VM`. Anbindung von Hypervisoren, Firewalls und KeePassXC: [cve-scanner/README.de.md](../cve-scanner/README.de.md).

### Proxmox und community-scripts

Container mit dem Tag `community-script` lassen sich aus dem Dashboard aktualisieren. Vorher entsteht immer ein vzdump-Backup. Ausgeführt werden nur Skripte von GitHub aus der Organisation `community-scripts`. Fehlt `/usr/bin/update` oder zeigt es auf eine fremde oder stillgelegte Quelle, erscheint am Container **Reparieren**. Den vorgeschlagenen App-Namen prüfen und bestätigen: Der Agent legt die offizielle Datei neu an und behält die alte als `/root/update.<Zeit>.bak`. Ein Update startet dabei nicht. Eine gültige Datei wird nie ersetzt. „Version unbekannt“ ist normal bei Apps, deren Skript mehrere Quellen, APT oder feste Versionen verwendet.

**Linux-VMs ohne eigenen Agenten:** Bei laufenden Linux-VMs mit aktivem QEMU-Guest-Agent (VM-Option *QEMU Guest Agent* und Paket `qemu-guest-agent` in der VM) findet der Proxmox-Agent Docker-Stacks, Containernamen und offene APT-Updates über `qm guest exec`. In der VM muss nichts installiert werden. Stack-Updates und APT-Upgrades starten im Proxmox-Cockpit; vor einem APT-Upgrade entsteht immer ein vzdump-Backup. VMs mit eigenem C'RMM-Agenten werden nur mit ihrem Geräteeintrag verknüpft und dort verwaltet. Docker-Aufträge eines Hosts laufen nacheinander, höchstens 15 warten in der Warteschlange.

### Fernwartung (RustDesk)

Ein Klick auf das RustDesk-Symbol eines Geräts öffnet dessen Bildschirm im Browser. Auf dem eigenen PC muss nichts installiert sein. Das geht auch mit Servern ohne Bildschirm, sofern dort RustDesk läuft. ID und Passwort gehen in einem verschlüsselten Einmal-Ticket weiter, das 3 Minuten und nur für die eigene Anmeldung gilt.

- Menü unten links: Vollbild, Zwischenablage, Bildschirmtastatur, Sitzung beenden.
- Jede angemeldete Person hat eine eigene, getrennte Sitzung von etwa 300 MB. Die Speichergrenze von 3 GB (`REMOTE_MEMORY` in `.env`) reicht für rund zehn gleichzeitig, möglich sind höchstens 20. Ohne Browserfenster endet sie nach 15 Minuten (`REMOTE_IDLE_MINUTES` in `.env`).
- Tastaturlayout: `REMOTE_KEYBOARD` in `.env`, z. B. `de`, `us`, `ch` oder `ch:fr`. Es sollte zum eigenen PC passen.
- Grenzen: kein Ton. Mit RustDesk übertragene Dateien landen nur in der Sitzung auf dem Server und werden mit ihr gelöscht.

**RustDesk-Client für die Geräte bauen**

```bash
./rmmctl rustdesk-client          # neueste Version
./rmmctl rustdesk-client 1.5.5    # bestimmte Version
```

Das Werkzeug lädt den offiziellen Client von GitHub, prüft die Prüfsumme, trägt Server und Schlüssel ein und legt ihn als Paket `rustdesk-managed` in den Feed. Bei der Installation geschieht das einmal automatisch, danach nur noch auf Befehl. Windows-Geräte im Dashboard aktualisieren, zuerst ein Pilotgerät. Linux-Agenten übernehmen die Version innerhalb einer Stunde, sofern keine Sitzung läuft. Für Windows gilt immer die höchste Version im Feed; eine ältere wird nur genommen, wenn keine neuere im Feed liegt.

**Nur Port 443:** RustDesk verbindet sich über `wss://remote.example.com/ws/...` durch den Proxy. Alle Bilddaten laufen dadurch über den Server, direkte Verbindungen zwischen zwei Geräten gibt es nicht. RustDesk verschlüsselt sie zusätzlich selbst. Wer einen installierten RustDesk-Client zum Steuern verwendet, schaltet darin unter *Netzwerk* **WebSocket verwenden** ein und trägt als API-Server `https://remote.example.com` ein. Für direkte Verbindungen `--rustdesk-direct` bei der Installation (oder `RUSTDESK_BIND=0.0.0.0` und `RMM_RUSTDESK_WEBSOCKET=N`); dann müssen zusätzlich 21115–21117 TCP und 21116 UDP offen sein.

**Server:** `hbbs` und `hbbr` laufen auf derselben VM. Nachträglich einschalten: in `.env` `COMPOSE_PROFILES=rustdesk`, `REMOTE_DOMAIN` und `RMM_RUSTDESK_HOST` auf `remote.example.com` und `RMM_RUSTDESK_WEB_URL` auf `https://remote.example.com` setzen, dazu `RMM_RUSTDESK_WEBSOCKET=Y`, `RMM_RUSTDESK_KEY` leer lassen, dann `./install.sh` ausführen.

**Vorhandener RustDesk-Server:** `COMPOSE_PROFILES=remote-web`, dazu `RMM_RUSTDESK_HOST` und `RMM_RUSTDESK_KEY` des vorhandenen Servers sowie `REMOTE_DOMAIN` und `RMM_RUSTDESK_WEB_URL` für den Browser-Client. Ist dieser Server nur über Port 443 erreichbar, zusätzlich `RMM_RUSTDESK_WEBSOCKET=Y`, sonst `N`. Dann `docker compose up -d --build`.

### Windows-Agent auf dem Client

| Was | Ort |
| --- | --- |
| Programme | `C:\Program Files\CRMM` (`CrmmAgent.exe`, `CrmmKiosk.exe`) |
| Daten und Protokolle, nur für Administratoren | `C:\ProgramData\CRMM` |
| Einstellungen und Geheimnis | `HKLM\SOFTWARE\CRMM` |
| Dienst, Paket, geplante Aufgabe | `CrmmAgent`, `crmm-agent`, `CRMM-WeeklyUpgrade` (nur Clients) |
| Hilfe-Knopf (optional) | Paket `crmm-desktop-help`, Aufgabe `CRMM-DesktopHelp`, `C:\Program Files\CRMM Desktop Help` |
| Katalog-Zwischenspeicher des Kiosks | `%LocalAppData%\CRMM` |

### Terminal

Linux-, Proxmox- und Synology-Geräte haben im Dashboard ein Terminal mit `root`-Rechten direkt im Browser. Die Verbindung baut der Agent auf, auf dem Gerät ist kein Port offen. Öffnen und Schliessen stehen in der Historie. Für Windows gibt es kein Terminal, dort die Fernwartung verwenden.

### Android-App

Die App ist auf deutsch eingestellten Telefonen deutsch, sonst englisch; umstellen lässt sie sich in der App unter **Terminal & App**. `./rmmctl android` baut die App neu, danach geschieht das bei jedem `./rmmctl update` automatisch, falls sich etwas geändert hat. Der Signaturschlüssel liegt im Volume `android_keys` und ist im Backup enthalten. **Geht er verloren, muss die App auf jedem Telefon neu installiert werden.**

### C'RMM Vault

`sudo ./rmmctl releasevault` schaltet das Modul ein, danach ist es unter `https://rmm.example.com/rv/` und im Dashboard über **📦 Vault** erreichbar. Es versioniert eigene Projekte, zeigt Diff und Change-Notiz und bringt einen Stand per **Commit** auf ein Zielsystem. Die Oberfläche startet englisch und lässt sich auf Deutsch umstellen. Anleitung: [Handbuch](../releasevault/HANDBUCH.md), auch in der Oberfläche.

- Die Anmeldung läuft über Authelia. Neue Konten erhalten die Rolle aus `RV_DEFAULT_ROLE` in `.env` (Standard `admin`; möglich sind `viewer`, `editor`, `releaser`).
- Zielsysteme brauchen einen eigenen Agenten, den Befehl zeigt die Oberfläche unter *Agents & Binaries*.
- Mails des RMM, des Vaults und des CVE-Scanners sind englisch. Für deutsche Mails `MAIL_LANG=de` in `.env` setzen und `docker compose up -d` ausführen.
- `RV_SECRET_KEY` nie ändern, sonst sind gespeicherte Zugangsdaten verloren.
- Mit dem mitgelieferten NPMplus ist nichts weiter nötig: Der Befehl nimmt nur die Upload-Adresse von dessen Web-Firewall aus (`data/npmplus/custom_nginx/server_proxy.conf`).
- Ein eigener Proxy (`EDGE=external`) muss WebSockets durchlassen und Uploads bis 1 GB erlauben.

### Logo

Eigenes Logo: `webroot/logo.svg`, `webroot/favicon.ico` und `webroot/icon-*.png` ersetzen, für die Anmeldeseite `config/authelia-assets/`. Danach `docker compose up -d --build`.

## Geheimnisse erneuern

| Geheimnis | Vorgehen |
| --- | --- |
| Login-Passwort | `./rmmctl user password NAME` |
| Cloudflare-Token (`npmplus`) | Bei Cloudflare neu erstellen, `./rmmctl npmplus-setup`, danach das alte löschen |
| Passwort von NPMplus | In der Oberfläche ändern und in `.env` als `NPMPLUS_ADMIN_PASSWORD` eintragen |
| `FEED_API_KEY`, `CVE_API_TOKEN`, `ZABBIX_TOKEN`, `REMOTE_TICKET_KEY` | In `.env` ersetzen, `docker compose up -d` |
| Passwort des CVE-Scanners | In der Oberfläche des Scanners ändern |
| Verlorener zweiter Faktor | `docker compose exec authelia authelia storage user totp delete NAME --config /config/configuration.yml` |
| Gerät kompromittiert | Im Dashboard entfernen oder sperren, Gerät neu aufsetzen und neu verbinden |
| `App_Data/rmm_master.key` | **Nicht löschen.** Ohne ihn sind die verschlüsselten Felder verloren |

## Sicherheit im Betrieb

- Wer sich am Dashboard anmeldet, kann auf allen Geräten Programme mit Systemrechten ausführen. Logins sparsam vergeben. Das gilt auch für Fernwartung und Terminal.
- SSH auf der VM nur mit Schlüssel und nur aus dem Verwaltungsnetz erlauben.
- Einen weiteren Reverse Proxy nur mit `EDGE=external` davorstellen. Sonst sehen alle Geräte wie eine Adresse aus, und eine Sperre trifft alle.
- Der interne Feed ist ohne Anmeldung lesbar, damit Clients ihn nutzen können. Keine Lizenzschlüssel oder Passwörter in Pakete legen.

## Deinstallation

`docker compose down -v` löscht Dienste **und alle Daten**. Agent auf Windows: `choco uninstall crmm-agent`. Linux: Installationsbefehl mit `| sudo bash -s -- --uninstall`.
