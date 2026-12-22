# Installationsanleitung

[English](INSTALL.md)

## 1. Voraussetzungen

| Was | Anforderung |
| --- | --- |
| VM | Debian 12/13 oder Ubuntu 22.04/24.04, 2 Kerne, 4 GB RAM, 30 GB Platte (mit `--top-packages` deutlich mehr: etwa 60 GB pro 1000 Offline-Pakete einplanen). Pro gleichzeitiger Fernwartung im Browser etwa 300 MB RAM zusätzlich |
| DNS | Drei Namen mit derselben übergeordneten Domain, z. B. `rmm.example.com`, `auth.example.com` und `remote.example.com` (Fernwartung), alle auf die IP der VM |
| Ports eingehend | **Nur 443 (TCP)**, auch für die Fernwartung. SSH (22) nur aus dem eigenen Verwaltungsnetz |
| Zugriff ins Internet | Für Docker-Images, CVE-Daten und Community-Pakete |

Keine reine Container-Umgebung (LXC) verwenden, sondern eine echte VM.

## 2. Dateien auf die VM bringen

```bash
sudo apt-get update && sudo apt-get install -y git
sudo git clone https://github.com/gehkah/C-RMM.git /opt/crmm
cd /opt/crmm
```

Vor der Veröffentlichung den Ordner stattdessen kopieren, z. B. mit `scp -r github_prerelease root@VM:/opt/crmm`. Danach einmal `chmod +x install.sh rmmctl`.

## 3. Wer nimmt Port 443 entgegen?

Alle Dienste laufen in einem internen Docker-Netz. Von aussen ist nur der vorderste Proxy erreichbar. Dafür gibt es drei Varianten, die Auswahl trifft `--edge`:

| | `caddy` (Standard) | `npmplus` | `external` |
| --- | --- | --- | --- |
| Geeignet für | Eine VM nur für das RMM | Weitere eigene Webdienste hinter demselben Proxy, Verwaltung per Weboberfläche | Es gibt bereits einen Reverse Proxy auf einem anderen Gerät |
| Zertifikat | Let's Encrypt direkt über Port 443, ohne Zutun | Let's Encrypt über das DNS von Cloudflare (API-Token), als Wildcard | Macht der vorhandene Proxy |
| VM aus dem Internet erreichbar | Nötig | Nicht nötig, auch rein intern möglich | Nein |
| CrowdSec mit Firewall | Ja | Ja | Ja, zusätzlich zu dem des vorhandenen Proxys |

Die Regeln für Anmeldung, Paket-Feed und Agenten sind in allen Varianten gleich.

## 4. Installieren

### Variante `caddy`

```bash
sudo ./install.sh --rmm-domain rmm.example.com --auth-domain auth.example.com --email admin@example.com
```

Im Testnetz ohne öffentliche Domain mit eigener Zertifizierungsstelle:

```bash
sudo ./install.sh --rmm-domain rmm.lab.example --auth-domain auth.lab.example --email admin@lab.example --tls internal
```

### Variante `npmplus` mit Cloudflare

**Domain zu Cloudflare umziehen** (entfällt, wenn sie schon dort liegt; das Gratis-Angebot genügt):

1. Beim bisherigen Anbieter alle DNS-Einträge notieren, vor allem MX, SPF, DKIM und DMARC. Ist DNSSEC aktiv, dort ausschalten und einen Tag warten, sonst ist die Domain nach dem Wechsel nicht erreichbar.
2. Im Cloudflare-Dashboard die Domain hinzufügen und die gefundenen Einträge mit der Liste vergleichen. Fehlende ergänzen.
3. Beim Registrar die beiden Nameserver eintragen, die Cloudflare nennt. Die Umstellung dauert Minuten bis einen Tag.
4. A-Einträge für `rmm`, `auth` und `remote` auf die IP der VM anlegen, Proxy-Status **„Nur DNS“ (graue Wolke)**. Mit der orangen Wolke läuft aller Verkehr über Cloudflare: CrowdSec sieht dann nur noch Cloudflare-Adressen und würde diese sperren.

**API-Token anlegen:** Profil → API-Token → Vorlage **„Zone-DNS bearbeiten“**, unter Zonenressourcen nur diese Domain wählen. Nicht den globalen API-Schlüssel verwenden. Das Token wird nur einmal angezeigt.

```bash
sudo ./install.sh --edge npmplus --rmm-domain rmm.example.com --auth-domain auth.example.com --email admin@example.com
```

Das Skript fragt das Token verdeckt ab. Ohne Bildschirmabfrage: `--cloudflare-token-file DATEI`. Es richtet NPMplus mit den drei Hosts, dem Zertifikat `*.example.com` und CrowdSec selbst ein. Das Token liegt danach nur in NPMplus, weil es für die Erneuerung gebraucht wird.

Oberfläche von NPMplus: `sudo ./rmmctl npmplus` zeigt Adresse und Anmeldung. Sie ist nur über einen SSH-Tunnel erreichbar. Weitere eigene Hosts lassen sich dort anlegen. Die drei Hosts des RMM nicht von Hand ändern, insbesondere keine `ssl_*`-Zeilen unter „Advanced“ eintragen; `sudo ./rmmctl npmplus-setup` stellt sie wieder her.

### Variante `external`

```bash
sudo ./install.sh --edge external --trusted-proxy 10.0.0.5 --rmm-domain rmm.example.com --auth-domain auth.example.com --email admin@example.com
```

`--trusted-proxy` ist die interne Adresse des vorhandenen Proxys. Nur er darf sich verbinden, alle anderen werden abgewiesen. Im Proxy für alle drei Namen einen Host anlegen:

| Einstellung | Wert |
| --- | --- |
| Ziel | `http://IP-der-VM:8080` (änderbar mit `--listen`) |
| Host-Header | unverändert weitergeben |
| `X-Forwarded-For` | **nur** die echte Client-Adresse, einen mitgeschickten Wert überschreiben |
| `X-Forwarded-Proto` | `https` |
| WebSocket | ein |
| Antworten puffern | aus, sonst landen grosse Pakete erst auf der Platte |
| Eigene Anmeldung (Authelia usw.) | aus, sie ist schon enthalten |
| CrowdSec-AppSec oder andere WAF | für `/chocolatey` aus |

Bei NPMplus zusätzlich `NGINX_TRUST_SMALL_CURVES=true` und `NGINX_TRUST_RSA_PKCS1=true` setzen, sonst können Windows 10 sowie Server 2016 und 2019 keine Verbindung aufbauen.

### Für alle Varianten

Ohne Optionen fragt das Skript alles ab. `./install.sh --help` zeigt weitere Optionen, etwa `--brand` für den angezeigten Namen und `--remote-domain` für den Namen der Fernwartung (Standard: `remote.` vor der gemeinsamen Domain). `--keyboard ch` legt das Tastaturlayout der Fernwartung im Browser fest, `--no-remote` lässt die Fernwartung weg, `--offline-packages` holt Installationsprogramme in den eigenen Feed ([Betriebsanleitung](OPERATIONS.de.md#offline-pakete)), `--top-packages 3000` holt die 3000 meistgeladenen Community-Pakete und hält sie aktuell ([Community-Pakete](OPERATIONS.de.md#community-pakete)), `--no-community` schaltet den Austausch mit CrowdSec ab.

Das Skript installiert Docker, erzeugt alle Geheimnisse, baut die Images und startet die Dienste. Am Ende zeigt es Adresse, Benutzername und **einmalig** das Passwort.

Im Testnetz ohne DNS-Server gehören alle drei Namen in die `hosts`-Datei von Admin-PC und Clients. Das Stammzertifikat aus `sudo ./rmmctl ca` muss auf jedem Gerät vertraut werden, **bevor** der Agent installiert wird:

- Windows: als `rmm-ca.crt` speichern, dann `certutil -addstore Root rmm-ca.crt`
- Debian/Ubuntu: nach `/usr/local/share/ca-certificates/rmm-ca.crt` kopieren, dann `update-ca-certificates`

## 5. Erste Anmeldung

1. `https://rmm.example.com` öffnen und mit Benutzername und Passwort anmelden.
2. Beim Registrieren des zweiten Faktors verlangt die Seite einen Einmalcode. Auf der VM anzeigen: `sudo ./rmmctl otp`
3. QR-Code mit einer Authenticator-App scannen.

Das Dashboard erscheint. Es ist leer, bis der erste Client freigegeben ist. Es startet auf Englisch; die Schaltfläche **EN ▸ DE** oben schaltet auf Deutsch um, die Wahl bleibt im Browser gespeichert. Hell oder dunkel richtet sich nach der Einstellung deines Geräts; die Schaltfläche ☀️/🌙 daneben schaltet um.

## 6. Clients verbinden

Alle Agenten werden bei der Installation automatisch für die eigene Domain gebaut. `sudo ./rmmctl enroll` zeigt die fertigen Befehle für Windows, Linux/Proxmox und Synology. Dieselben Befehle stehen im Dashboard unter **Standort-Generator**, dort auch mit fester Standortzuordnung und für LXC-Container.

Jedes neue Gerät steht zuerst in Quarantäne. Im Dashboard **freigeben**, erst dann nimmt es Aufträge an.

Der Installationsbefehl für Windows richtet auch RustDesk ein. Auf Linux-Geräten geschieht das per Schaltfläche im Dashboard.

Für Windows vorher im Dashboard unter **Kiosk-Passwort** ein Passwort setzen. Bis dahin bleibt der geschützte Bereich im Kiosk gesperrt.

**Viele Windows-Geräte einer Domäne auf einmal:** `sudo ./rmmctl ad-rollout`, siehe [Betriebsanleitung](OPERATIONS.de.md#ad-rollout).

**Synology über das Paket-Zentrum:** Im Standort-Generator die `.spk` für DSM 7 oder DSM 5/6 herunterladen und manuell installieren. Auf DSM 7 danach einmal im Aufgabenplaner als `root` ausführen: `/var/packages/crmm/target/bin/enable-root.sh`. Ohne diesen Schritt meldet das NAS nur seinen Zustand und installiert keine Updates.

**Android-App (optional):**

```bash
sudo ./rmmctl android --accept-sdk-license
```

Der Bau lädt das Android SDK von Google. Vorher die [Lizenz](https://developer.android.com/studio/terms) lesen. Danach im Dashboard auf **Android App** klicken und den QR-Code scannen. Die App funktioniert nur mit einem Zertifikat, dem das Telefon vertraut, also am einfachsten mit Let's Encrypt.

**Neue PCs über das Netzwerk installieren (optional):** siehe [WindowsStager](STAGER.de.md).

## 7. Abnahmetest

| Schritt | Erwartung |
| --- | --- |
| `sudo ./rmmctl status` | Alle Dienste `Up`, nur `agent-builder` (und `android-builder`) ist `Exited (0)` |
| Von aussen einen Portscan auf die VM | Nur 443 offen |
| `sudo ./rmmctl bans` | Antwort ohne Fehler, die eigene Adresse steht nicht darin |
| Dashboard im privaten Browserfenster öffnen | Weiterleitung zur Anmeldung |
| `https://rmm.example.com/App_Data/rmm.db` | 404 |
| Einen Linux- und einen Windows-Client verbinden und freigeben | Beide erscheinen nach etwa einer Minute als online |
| Auf jedem Client ein kleines Paket installieren | Auftrag endet erfolgreich und steht in der Historie |
| Beim Windows-Client auf das RustDesk-Symbol klicken | Nach einigen Sekunden erscheint sein Bildschirm im Browser, ohne Passwortabfrage |
| Beim Linux-Client das Terminal öffnen | Eingabezeile als `root` |
| Synology-Paket installieren, falls ein NAS vorhanden ist | NAS erscheint in der Quarantäne |
| Android-App bauen und anmelden (optional) | App zeigt die Geräte |
| Im CVE-Cockpit die Verbindung testen | „Verbindung erfolgreich“ |
| `sudo ./rmmctl backup`, dann auf einer leeren VM `restore` | Anmeldung und Geräte sind wieder da |
| VM neu starten | Alle Dienste kommen von selbst zurück |

**Weiter geht es im [Admin-Handbuch](ADMIN.de.md):** Ersteinrichtung und Bedienung.

## Fehlersuche

| Symptom | Ursache und Abhilfe |
| --- | --- |
| Zertifikatsfehler im Browser | `caddy`: DNS oder Port 443 nicht erreichbar, `sudo ./rmmctl logs proxy`. `npmplus`: `sudo ./rmmctl npmplus-setup` mit gültigem Token wiederholen |
| „NPMplus does not answer“ | Beim ersten Start registriert sich NPMplus bei Let's Encrypt und wartet, wenn das nicht geht. Internetzugriff der VM prüfen, `sudo ./rmmctl logs npmplus`, dann `sudo docker compose restart npmplus` und `sudo ./rmmctl npmplus-setup` |
| Seite antwortet mit 403, oder plötzlich geht nichts mehr | Adresse gesperrt: `sudo ./rmmctl bans`, dann `unban ADRESSE` und für das eigene Büro `allow ADRESSE` |
| Alle Geräte haben dieselbe IP | Der vorhandene Proxy gibt `X-Forwarded-For` nicht richtig weiter |
| „The dashboard is being generated“ bleibt stehen | `sudo ./rmmctl logs worker` |
| `crmm-agent` wird nicht gefunden | `sudo ./rmmctl logs agent-builder`, danach `sudo docker compose up -d agent-builder` |
| Installation meldet überlappendes Netz | In `.env` `DOCKER_NET_PREFIX` ändern, z. B. `172.31.99` (bei `npmplus` auch `TRUSTED_PROXY`, im Beispiel `172.31.99.3/32`), dann `sudo docker compose down` und `sudo ./install.sh` |
| Client erhält 404 beim Download | Bootstrap-Token falsch oder veraltet, Befehl mit `rmmctl enroll` neu holen |
| Fernwartung: „RustDesk-Client antwortet nicht“ oder schwarzes Bild | `sudo ./rmmctl logs remote-web`, Sitzung im Menü unten links beenden und neu öffnen |
| Fernwartung: Gerät nicht erreichbar | RustDesk auf dem Gerät aktualisieren. `https://remote.example.com` muss vom Gerät aus erreichbar sein |
| Anmeldung nach Fehlversuchen gesperrt | 15 Minuten warten |
