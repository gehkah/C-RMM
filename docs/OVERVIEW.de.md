# C'RMM im Überblick

[English](OVERVIEW.md)

C'RMM verwaltet Windows, Linux, Proxmox VE, Hyper-V und Synology von einem Dashboard aus. Alles läuft auf einer eigenen Linux-VM: Dashboard, Paket-Repository, Fernwartung und CVE-Scanner. Es gibt keinen Cloud-Dienst und keine Lizenz pro Gerät.

![Dashboard mit Standorten, Geräten und einem neuen Gerät, das auf Freigabe wartet](images/dashboard.png)

*Alle gezeigten Geräte, Adressen und Werte sind erfundene Demodaten.*

## Für wen es gedacht ist

| Passt gut | Passt nicht |
| --- | --- |
| IT-Dienstleister und interne IT mit mehreren Standorten | Betrieb ohne jemanden, der Linux und Docker pflegt |
| Umgebungen mit Windows, Linux und Proxmox gemischt | Hochverfügbarkeit: Es gibt genau einen Server |
| Wer Daten und Fernwartung im eigenen Haus behalten will | Rollen mit eingeschränkten Rechten: Jeder Login darf alles |

**Pre-Release:** Zuerst mit wenigen Testgeräten ausprobieren. Was noch nicht auf echten Geräten geprüft ist, steht in der [README](../README.md#limits-of-this-release).

## Was es kann

| Bereich | Funktionen |
| --- | --- |
| **Software** | Pakete installieren, aktualisieren und entfernen, einzeln, pro Standort oder für alle Geräte. Pflicht-Software pro Standort, die sich auf neuen Geräten selbst installiert |
| **Paket-Repository** | Eigener Chocolatey-Feed. Importiert auf Wunsch die meistgeladenen Community-Pakete samt Abhängigkeiten, hält sie aktuell und passt sie für die unbeaufsichtigte Installation an. Eigene `.nupkg`-Dateien per Upload |
| **System-Updates** | Windows Update, APT und Synology-Pakete suchen und installieren, Neustarts auslösen |
| **Sicherheit** | CVE-Scan der installierten Software mit Bewertung nach CVSS, EPSS und CISA KEV. Betroffene Pakete mit einem Klick aktualisieren. Defender-Status |
| **Proxmox VE** | VMs und Container steuern, migrieren und sichern, Node evakuieren, geordneter Wartungs-Neustart. Updates für community-scripts-Container und Docker-Stacks in Gästen |
| **Hyper-V** | VMs steuern, Checkpoints, geordneter Wartungs-Neustart |
| **Docker** | Compose-Stacks anzeigen und aktualisieren. Wichtige Stacks lassen sich als kritisch markieren oder sperren |
| **Fernwartung** | Bildschirm im Browser über den eigenen RustDesk-Server, `root`-Terminal für Linux, Proxmox und Synology |
| **Für Anwender** | Knopf auf dem Windows-Desktop, um Remote-Hilfe anzufordern |
| **Vor Ort** | Software-Kiosk auf Windows-Geräten: Techniker installieren Pakete und Windows-Updates direkt am PC, geschützt mit Passwort |
| **Unterwegs** | Mobile Ansicht, optionale Android-App mit Bereitschaftsmodus |
| **Neue PCs** | Optionaler [WindowsStager](STAGER.de.md): Windows 11 und Server 2022 unbeaufsichtigt über das Netzwerk installieren |

| CVE-Cockpit | Proxmox-Cockpit | Docker-Cockpit |
| --- | --- | --- |
| [![CVE-Cockpit](images/cve-cockpit.png)](images/cve-cockpit.png) | [![Proxmox-Cockpit](images/proxmox-cockpit.png)](images/proxmox-cockpit.png) | [![Docker-Cockpit](images/docker-cockpit.png)](images/docker-cockpit.png) |

## So ist es aufgebaut

```mermaid
flowchart LR
    A[Admin im Browser] -->|443| P
    C[Windows, Linux, Proxmox, Synology] -->|443| P
    subgraph VM[Eine Linux-VM mit Docker]
        P[Proxy + CrowdSec]
        P --> L[Authelia: Anmeldung mit zweitem Faktor]
        P --> R[rmm: Dashboard, Aufträge, Agenten]
        P --> F[feed: Paket-Repository]
        P --> W[RustDesk: Fernwartung]
        K[worker: Dashboard erzeugen, Pakete importieren] --> F
        R --- K
        R --> S[cve-scanner]
    end
    K -->|Import| I[Community-Repository]
```

- **Die Agenten bauen die Verbindung auf.** Auf den Geräten muss kein Port offen sein, auf der VM nur 443.
- **Neue Geräte kommen in Quarantäne** und nehmen erst nach der Freigabe Aufträge an.
- **Der Windows-Agent wird auf deiner VM gebaut**, fest auf deine Domain eingestellt.

Das Sicherheitsmodell mit seinen Grenzen steht in [SECURITY.md](../SECURITY.md).

## Was du brauchst

- [ ] **Eine VM** mit Debian 12/13 oder Ubuntu 22.04/24.04, kein LXC-Container
- [ ] **Eine Domain** mit drei Namen auf die IP der VM, z. B. `rmm.`, `auth.` und `remote.example.com`
- [ ] **Port 443 (TCP)** zur VM offen, SSH nur aus dem eigenen Verwaltungsnetz
- [ ] **Internetzugriff** der VM für Docker-Images, CVE-Daten und Pakete
- [ ] **Eine Authenticator-App** für den zweiten Faktor
- [ ] **Einen Ort für Backups** ausserhalb der VM
- [ ] **Ein Testgerät** je Betriebssystem, das du verwalten willst

Ohne öffentliche Domain geht es im Testnetz mit eigener Zertifizierungsstelle (`--tls internal`).

**Wie gross muss die VM sein?**

| Einsatz | Kerne | RAM | Platte |
| --- | --- | --- | --- |
| Mindestens | 2 | 4 GB | 30 GB |
| Pro gleichzeitiger Fernwartung im Browser | | + 300 MB | |
| Pro 1000 Offline-Pakete im Feed | | | + 60 GB |

Zur Höchstzahl der Geräte gibt es noch keine Messwerte. Klein anfangen und Last und Plattenplatz beobachten.

## Der Weg zum fertigen System

1. **[Installieren](INSTALL.de.md):** Dateien holen und `install.sh` starten. Das Skript installiert Docker, erzeugt die Geheimnisse, baut alles und zeigt den ersten Login.
2. **[Einrichten](ADMIN.de.md#teil-1-ersteinrichtung):** Zugang absichern, Standorte anlegen, erstes Gerät verbinden.
3. **[Bedienen](ADMIN.de.md#teil-2-bedienung):** Software verteilen, Updates, Sicherheitslücken, Fernwartung.
4. **[Betreiben](OPERATIONS.de.md):** Backups, Updates und alle Einstellungen im Detail.
