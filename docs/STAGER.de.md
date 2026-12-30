# WindowsStager (optional)

[English](STAGER.md)

Installiert Windows 11 und Windows Server 2022 über das Netzwerk (PXE), auch mit aktivem Secure Boot. Danach richtet er den RMM-Agenten, RustDesk und die gewählten Pakete ein. Das fertige Gerät erscheint im Dashboard in der Quarantäne.

Die Oberfläche startet englisch; die Schaltfläche **🌐** oben schaltet auf Deutsch um.

## 1. Voraussetzungen

| Was | Anforderung |
| --- | --- |
| VM | **Eigene** VM mit Debian 12/13 oder Ubuntu 22.04/24.04, 2 Kerne, 4 GB RAM, 60 GB Platte |
| Netz | Im selben LAN-Segment (VLAN) wie die PCs, feste IP-Adresse. Nicht auf der VM des RMM installieren |
| Ports im LAN | UDP 67, 69, 4011 · TCP 443, 445, 8080 |
| DHCP | Der vorhandene DHCP-Server bleibt unverändert. Der Stager ergänzt nur die Angaben zum Netzwerkstart (ProxyDHCP) |
| Windows | Original-ISO von Microsoft und gültige Lizenzen. Nichts davon ist enthalten |
| RMM | Läuft bereits und ist von den PCs aus per HTTPS erreichbar |

Der Stager gehört nur ins interne Netz. Nie aus dem Internet erreichbar machen.

## 2. Installieren

Den Ordner `stager` auf die VM kopieren, z. B. nach `/opt/stager`, dann:

```bash
cd /opt/stager && chmod +x install.sh
sudo ./install.sh --rmm-url https://rmm.example.com
```

Läuft das RMM mit eigener Zertifizierungsstelle (`--tls internal`), auf dem RMM-Server `./rmmctl ca > rmm-ca.crt` ausführen, die Datei auf die Stager-VM kopieren und `--rmm-ca rmm-ca.crt` anhängen. Frisch installierte PCs vertrauen ihr dann automatisch.

Das Skript installiert Docker, baut alles und zeigt am Ende Adresse und Passwort. Die Verwaltung läuft nur über HTTPS, mit eigenem Zertifikat: Der Browser warnt beim ersten Aufruf einmal.

## 3. Einrichten

1. **Windows-ISO** nach `data/isos` kopieren (z. B. mit `scp`) und in der Oberfläche unter *ISOs & Treiber* einlesen.
2. **Bootstrap-Token** eintragen: Im RMM zeigt `./rmmctl enroll` die Befehle, der Wert hinter `X-Bootstrap-Token:` ist der Token. In der Oberfläche beim RMM-Server speichern. Ohne Token nimmt das RMM nur wenige neue Geräte pro Standort an.
3. **Profil** anpassen: Edition, Sprache, Zeitzone, lokales Administrator-Passwort, Pakete. Der Katalog kommt aus dem Feed des RMM. `crmm-agent` ist immer dabei.
4. `data/config/initial_profile_passwords.txt` enthält die Start-Passwörter der beiden Musterprofile. Eigene setzen und die Datei löschen.
5. **Treiber** für WinPE (Netzwerk, Speicher) bei Bedarf als ZIP hochladen. Die Dateien `.inf`, `.sys` und `.cat` gehören hinein, keine Setup-Programme.

## 4. Einen PC installieren

> **Die Installation löscht die Festplatte des PCs vollständig.**

1. PC über das Netzwerk starten (meist F12, *IPv4 PXE*). Auf einem laufenden Windows geht es auch mit dem Hilfsprogramm unter `https://STAGER-IP/pxe`.
2. Der PC meldet sich und wartet. Ohne Freigabe passiert nichts.
3. In der Oberfläche Name und Profil wählen und den PC **freigeben**.
4. Windows, Agent, RustDesk und Pakete werden installiert. Der Fortschritt steht in der Oberfläche.
5. Im RMM-Dashboard das neue Gerät in der Quarantäne freigeben.

**Gleicher Name wie bisher?** Das RMM lehnt ein bekanntes Gerät mit neuem Geheimnis ab. Entweder das alte Gerät im Dashboard entfernen oder vorher den Wert `Secret` aus `HKLM\SOFTWARE\CRMM` beim Host eintragen.

## 5. Betrieb

| Aufgabe | Befehl (im Ordner `/opt/stager`) |
| --- | --- |
| Zustand | `docker compose ps` |
| Protokoll | `docker compose logs -f stager` |
| Update | Neue Dateien darüberkopieren, dann `./install.sh` |
| Sicherung | `docker compose stop`, Ordner `data` (ohne `isos`, `smb`, `tftp`) und `.env` sichern, `docker compose start` |
| Passwort ändern | `STAGER_ADMIN_PASSWORD` in `.env`, dann `docker compose up -d` |
| Sprache der Installationsbildschirme | `STAGER_LANG=de` oder `en` in `.env`, `docker compose up -d`, danach die ISO erneut für PXE aktivieren |
| Adresse geändert | `STAGER_SERVER_IP` in `.env`, `docker compose up -d`, danach die ISO erneut für PXE aktivieren |

## 6. Sicherheit

- Im LAN laufen Startdateien und die Antwortdatei unverschlüsselt, denn WinPE kennt noch kein Zertifikat. Die Antwortdatei enthält das lokale Administrator-Passwort, ist mit einem Einmal-Token geschützt und nach einem Abruf gesperrt. Trotzdem möglichst ein eigenes VLAN für die Installation verwenden.
- Das Passwort der Dateifreigabe steckt im Startabbild und ist kein Geheimnis. Die Freigabe ist nur lesbar und enthält ISO-Inhalte und Treiber.
- `data/` und `.env` enthalten Passwörter. Nicht weitergeben.

## 7. Fehlersuche

| Symptom | Ursache und Abhilfe |
| --- | --- |
| PC findet keinen Netzwerkstart | Anderes VLAN, oder DHCP-Snooping/Portsicherheit blockiert. Den Port der Stager-VM am Switch als vertrauenswürdig setzen |
| Im DHCP-Server stehen Optionen 66/67 | Entfernen, oder ProxyDHCP in den Einstellungen ausschalten |
| *ProxyDHCP* ist rot | `docker compose logs stager`: Meist belegt ein anderer Dienst UDP 67 oder 69 |
| PC startet, hat aber kein Netz | Netzwerktreiber für WinPE fehlt, siehe Schritt 3.5 |
| Katalog bleibt bei 2 Paketen | Feed enthält noch nicht mehr, oder die Verbindung zum RMM scheitert (Protokoll prüfen) |
| Gerät erscheint nicht im Dashboard | `C:\ProgramData\CRMM\staging_provision.log` und `staging_agent.log` auf dem PC ansehen |
