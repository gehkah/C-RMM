# Admin-Handbuch: einrichten und bedienen

[English](ADMIN.md)

Voraussetzung: Die [Installation](INSTALL.de.md) ist durch und du bist am Dashboard angemeldet. Befehle laufen als root im Ordner `/opt/crmm`. Das Dashboard startet auf Englisch, **EN ▸ DE** oben schaltet um.

## Teil 1: Ersteinrichtung

Die Reihenfolge ist wichtig: Wer Standorte und Kiosk-Passwort vor den Geräten anlegt, muss später nichts nachziehen.

### 1. Eigenen Zugang absichern

```bash
sudo ./rmmctl allow 203.0.113.0/29               # eigene Büroadresse: wird nie gesperrt
sudo ./rmmctl user add anna anna@example.com     # eigener Login für jede Person, zeigt das Passwort
sudo ./rmmctl backup /mnt/backup                 # erstes Backup
```

- **Jeder Login darf alles**, auch Programme mit Systemrechten auf allen Geräten starten. Nur vergeben, wo es nötig ist, und keine Logins teilen: Die Historie zeigt, wer was ausgelöst hat.
- Tägliches Backup als Cronjob einrichten, siehe [Sicherung](OPERATIONS.de.md#sicherung-und-wiederherstellung). Das Archiv enthält alle Geheimnisse.

### 2. Standorte anlegen

**📍 Standorte** → *Neuen Standort anlegen*. Ein Standort ist z. B. ein Kunde oder eine Filiale. Neue Geräte werden in dieser Reihenfolge zugeordnet:

| Rang | Regel | Beispiel |
| --- | --- | --- |
| 1 | Am Gerät von Hand festgelegt | |
| 2 | Hostname beginnt mit einem Präfix, das längste gewinnt | `MUC-` |
| 3 | Hostname enthält einen Text | `GW` |
| 4 | Öffentliche IP-Adresse, auch mit Platzhalter | `198.51.100.*` |

Im selben Formular den **Auto-CVE-Scan** einstellen, z. B. wöchentlich. Standard ist *Aus*.

### 3. Kiosk-Passwort setzen

**🔑 Kiosk-Passwort**. Der Kiosk ist das Programm auf den Windows-Geräten, mit dem ein Techniker vor Ort Pakete und Windows-Updates installiert. Ohne Passwort bleibt der geschützte Bereich gesperrt.

### 4. Paket-Repository füllen

**📦 Paket-Import**. Es gibt drei Wege, sie lassen sich kombinieren:

| Weg | Wann |
| --- | --- |
| Paket suchen und importieren | Du brauchst nur bestimmte Programme. Guter Anfang |
| *Meistgeladene Pakete* auf z. B. 500 setzen und den Durchlauf starten | Du willst eine breite Auswahl, die sich selbst aktuell hält. Dauert Stunden und braucht Platz |
| Eigene `.nupkg` hochladen | Fachanwendungen und interne Software |

Das Fenster darf zu, der Import läuft auf dem Server weiter. Nur während des Hochladens eigener Pakete muss der Browser-Tab offen bleiben.

### 5. Erstes Gerät verbinden

1. **⚙️ Standort-Generator** öffnen, Standort und System wählen, Befehl kopieren. Alternativ zeigt ihn `sudo ./rmmctl enroll`.
2. Befehl auf dem **Testgerät** als Administrator oder root ausführen.
3. Das Gerät erscheint in der **Quarantäne**. Name und Adresse prüfen, dann **✅ Freigeben**. Unbekannte Geräte mit **🚫 Ablehnen & Sperren** abweisen.
4. Ein kleines Paket installieren und prüfen, ob der Auftrag erfolgreich endet.

Danach die übrigen Geräte anbinden. Für eine ganze Windows-Domäne gibt es den [AD-Rollout](OPERATIONS.de.md#ad-rollout).

### 6. Pflicht-Software festlegen

Am Standort **📌 Abhängigkeiten** öffnen, Paket und Zielgruppe wählen, z. B. nur Windows-Clients:

- **Pflicht-Installation:** Das Paket muss vorhanden sein.
- **Installieren + immer aktuell halten:** Neue Versionen im Repository werden zusätzlich von selbst verteilt.

Die Regel gilt für alle Geräte des Standorts, auch für später freigegebene. Wird sie gelöscht, bleibt das Paket installiert.

### 7. Optional

| Was | Wo |
| --- | --- |
| E-Mail-Versand | **📍 Standorte** → *SMTP / Mail-Versand* |
| Android-App | `sudo ./rmmctl android --accept-sdk-license` |
| Eigene Projekte versionieren und ausrollen | `sudo ./rmmctl releasevault`, siehe [Betriebsanleitung](OPERATIONS.de.md#crmm-vault) |
| Zabbix-Alarme | [Betriebsanleitung](OPERATIONS.de.md#zabbix) |
| Server, Firewalls und Hypervisoren scannen | [CVE-Scanner](../cve-scanner/README.de.md) |

Zum Schluss den [Abnahmetest](INSTALL.de.md#7-abnahmetest) durchgehen.

## Teil 2: Bedienung

### Das Dashboard lesen

| Bereich | Inhalt |
| --- | --- |
| Kopfzeile | Sprache, mobile Ansicht, CVE-Cockpit, Statistiken |
| Quarantäne | Neue Geräte, die auf Freigabe warten |
| Remote-Hilfe-Anfragen | Anwender, die Hilfe angefordert haben |
| Werkzeugleiste | Aktionen für **alle** Geräte |
| Standortblock | Aktionen für **einen Standort** und dessen Patch-Stand |
| Gerätekarte | Zustand und Aktionen für **ein Gerät** |
| Flotten-Feed | Laufende Aufträge, Updates und Historie |

> **Vor jedem Klick prüfen, wo die Schaltfläche steht.** Dieselbe Aktion wirkt in der Werkzeugleiste auf alle Geräte, im Standortblock auf einen Standort und auf der Karte auf ein Gerät.

### So laufen Aufträge

Eine Aktion erzeugt einen Auftrag. Der Agent holt ihn ab, führt ihn aus und meldet das Ergebnis in den Flotten-Feed. Ist das Gerät ausgeschaltet, wartet der Auftrag:

| Auftrag | Wartet auf das Gerät |
| --- | --- |
| Pakete, Windows- und APT-Updates, CVE-Scan | 14 Tage (`JOB_WAIT_DAYS` in der `.env`) |
| Neustart | 2 bis 4 Stunden |
| Proxmox, Hyper-V, Docker, Synology-Upgrades | 4 bis 8 Stunden |

Neustarts und Eingriffe an VMs verfallen absichtlich schnell, damit sie nicht Tage später zur falschen Zeit laufen.

- **Abgeschaltet mitten im Auftrag:** Meldet sich das Gerät nicht mehr, startet der Server Paket- und Update-Aufträge nach 1 bis 2 Stunden ein zweites Mal.
- **Übersicht:** Die Anzeige der offenen Aufträge oben im Dashboard anklicken, oder **📜 Historie** → **⏳ Offene Aufträge**. Noch nicht abgeholte Aufträge lassen sich dort abbrechen.
- **Mehrere Geräte:** Die Schaltflächen für alle Geräte und für einen Standort treffen nur eingeschaltete Geräte. Im **⚙️ Standort-Generator** gibt es dafür *Auch ausgeschaltete Geräte*.
- **Auf Dauer:** Pflicht-Software am Standort gilt auch für Geräte, die erst später dazukommen.

### Updates sperren

Für Geräte und Standorte, an denen nichts verändert werden darf: **🔓 Updates sperren** auf der Gerätekarte, am Standort oder in der Standortverwaltung. Ein Grund ist Pflicht, ein Enddatum möglich. Der genannte Tag zählt noch mit.

- **Gerät:** *Wie Standort*, *Gesperrt* oder *Ausdrücklich frei*. Die Einstellung am Gerät geht vor.
- **Gesperrt sind** Pakete installieren, aktualisieren und entfernen, Windows-, APT- und DSM-Updates, Docker- und Gast-Updates, Pflicht-Software, der Kiosk und die Aktualisierung am Freitag. Auch der Agent selbst wird nicht aktualisiert.
- **Weiter möglich sind** Inventar, Update-Suche, CVE-Scan, Fernwartung und Neustart.
- **Wartende Aufträge** werden zurückgehalten und nach dem Aufheben ausgeführt, wenn sie bis dahin nicht verfallen sind. Was schon läuft, wird nicht abgebrochen.
- **Ausnahmen für einzelne Aufträge gibt es nicht.** Zum Aktualisieren die Sperre aufheben. Setzen und Aufheben stehen mit Name in der Historie.
- **Nicht betroffen** sind Updates, die das Gerät selbst startet: Windows Update, `unattended-upgrades`, die Automatik von DSM.
- **Zuerst den Agenten aktualisieren:** Kiosk und Freitags-Aktualisierung beachten die Sperre ab Windows-Agent 3.3. Der Dialog nennt Geräte mit älterem Agenten.

### Häufige Aufgaben

| Ich möchte … | So geht es |
| --- | --- |
| ein Programm auf einem Gerät installieren | Gerätekarte → Paket suchen → in die Warteschlange → installieren |
| ein Programm an einem ganzen Standort | Standort → **📌 Abhängigkeiten** |
| alle Programme aktualisieren | **🚀 Upgrade All** auf der Karte oder am Standort, für alle Geräte in der Werkzeugleiste |
| Windows-Updates einspielen | Erst *Nach Updates suchen*, dann *Updates installieren*. Der Neustart ist ein eigener Schritt |
| Linux oder Synology aktualisieren | *Updates (Linux / APT)* oder *Updates (Synology)* |
| Bildschirm eines Geräts sehen | **🖥️ RustDesk** auf der Karte |
| eine Root-Konsole öffnen | **>_ Terminal** auf der Karte (Linux, Proxmox, Synology) |
| VMs steuern oder migrieren | **🟧 Proxmox & VMs** auf der Karte des Hosts |
| Updates auf einem Gerät oder Standort verhindern | **🔓 Updates sperren** auf der Karte oder am Standort |
| Docker-Stacks aktualisieren | **Docker** auf der Karte. Wichtige Stacks vorher als kritisch markieren oder sperren |
| ein Gerät einem anderen Standort zuordnen | *Standort* auf der Karte |
| ein neu aufgesetztes Gerät wieder verbinden | *Standort* auf der Karte → *Secret zurücksetzen*, nach dem nächsten Heartbeat in der Quarantäne neu freigeben |

### Windows-Clients aktualisieren sich freitags selbst

Der Agent richtet auf Windows-Clients die Aufgabe `CRMM-WeeklyUpgrade` ein. Sie läuft **freitags um 12:00 Uhr** (Ortszeit des Geräts) und bringt alle Chocolatey-Pakete auf die neueste Version aus deinem Repository, auch den Agenten. War das Gerät aus, holt es den Termin nach dem Einschalten nach.

- **Windows-Server sind ausgenommen.** Dort startest du Updates selbst, z. B. mit **🚀 Upgrade All** auf der Karte.
- **Programme können dabei geschlossen werden**, wenn sie gerade ein Update bekommen. Zehn Minuten vorher erscheint deshalb eine Meldung mit der Bitte, die Arbeit zu speichern. Sie kommt nur, wenn es Updates gibt, und auch bei nachgeholten Terminen.
- Was du importierst oder hochlädst, kommt so auf alle Clients, die das Paket haben. Neue Versionen vorher auf einem Testgerät prüfen.
- Ein Paket auf einem Gerät festhalten: dort `choco pin add -n PAKET` ausführen.

### Falsche Prüfsumme bei Chrome und TeamViewer

Diese Hersteller tauschen das Installationsprogramm unter derselben Adresse aus. Die Prüfsumme im Paket passt dann nicht mehr (`hashes do not match`). Der Agent prüft in diesem Fall die digitale Signatur der heruntergeladenen Datei und installiert sie nur, wenn sie gültig ist und vom erwarteten Hersteller stammt. Im Protokoll steht das unter `[SIGNATUR]`.

Weitere Pakete trägst du in `agents/windows/tools/choco-vendor-signed.ps1` bei `$publishers` ein und baust den Agenten neu (`docker compose up -d --build agent-builder`). Den Namen des Herstellers zeigt `Get-AuthenticodeSignature DATEI` hinter `CN=`.

### Hilfe-Knopf für Anwender

Das Paket `crmm-desktop-help` zeigt unten rechts auf dem Windows-Desktop Computername, Benutzer, IP-Adresse, RustDesk-ID und den Knopf **Remote-Hilfe anfordern**. Es entsteht bei der Installation automatisch und liegt im Repository.

1. Agent auf den Geräten auf Version 3.2 oder neuer bringen.
2. `crmm-desktop-help` installieren, am einfachsten als Pflicht-Software am Standort.
3. Eine Anfrage erscheint oben im Dashboard mit dem Kommentar des Anwenders. **🖥️ RustDesk** verbindet, **Erledigt** schliesst sie. Der Anwender sieht beides auf dem Knopf.

### Sicherheitslücken schliessen

1. **🛡️ CVE-Cockpit** öffnen. Ohne automatischen Scan zuerst **🔍 Online-Hosts jetzt scannen**.
2. Mit **CISA KEV** beginnen: Diese Lücken werden bereits ausgenutzt. Danach *Kritisch*.
3. **Patchen** aktualisiert das betroffene Paket. Fehlt es im Repository, holt der Server es zuerst.
4. *Manuell* bedeutet: Dafür gibt es kein passendes Paket, von Hand aktualisieren.

### Proxmox-Wartung

1. Im Proxmox-Cockpit prüfen, ob Cluster und Backups in Ordnung sind.
2. Im Cluster: **🚀 Node evakuieren** verschiebt die laufenden Gäste auf einen anderen Node.
3. Updates des Hosts installieren.
4. **Geordneter Wartungs-Neustart** fährt verbleibende Gäste in der richtigen Reihenfolge herunter und startet den Host neu.

## Teil 3: Regelmässige Aufgaben

| Rhythmus | Aufgabe |
| --- | --- |
| Täglich | Quarantäne, Hilfe-Anfragen und fehlgeschlagene Aufträge ansehen |
| Wöchentlich | CVE-Cockpit: KEV und kritische Lücken. `sudo ./rmmctl packages`: fehlgeschlagene Importe |
| Monatlich | Windows-Updates erst auf Testgeräten, dann überall. Betriebssystem der VM aktualisieren. `sudo ./rmmctl backup && sudo ./rmmctl update`. Freien Platz mit `df -h` prüfen |
| Halbjährlich | Wiederherstellung auf einer Test-VM üben. Logins durchgehen und nicht mehr benötigte entfernen |

## Wenn etwas nicht geht

| Problem | Erster Schritt |
| --- | --- |
| Dashboard nicht erreichbar oder 403 | Per SSH auf die VM: `sudo ./rmmctl status`, dann `sudo ./rmmctl bans` |
| Gerät ist offline | Läuft der Dienst `CrmmAgent` (Windows)? Erreicht das Gerät `https://rmm.example.com`? |
| Auftrag fehlgeschlagen | Auftrag in der Historie öffnen, das Protokoll nennt den Grund |
| Paket fehlt im Katalog | **📦 Paket-Import** → *fehlgeschlagen* zeigt den Grund |
| Web-Terminal bricht beim Update des Servers ab | Normal, es läuft über den Dienst, der neu startet. Updates der VM über SSH ausführen |

Weitere Fälle: [Fehlersuche](INSTALL.de.md#fehlersuche). Alle Einstellungen: [Betriebsanleitung](OPERATIONS.de.md).
