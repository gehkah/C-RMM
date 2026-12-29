# C'RMM Vault

Eigene Projekte versionieren, dokumentieren und mit einem Klick auf Zielsysteme bringen.

## 1. Der Ablauf

1. **Projekt anlegen**, im Browser oder mit `push_release.ps1 create`.
2. **Entwurf hochladen** mit Version, Kurzfassung und Change-Notiz. Auf dem Zielsystem ändert sich noch nichts.
3. **Diff prüfen** im Browser.
4. **Commit auf Ziel** klicken. Der Agent setzt den Stand sofort um, das Log läuft live mit.
5. Bei Bedarf **Restore** auf eine frühere Version.

## 2. Einmalig einrichten

Unter „Benutzer & API-Tokens“ ein Token mit Rolle **Schreiben (Editor)** erstellen. Damit lassen sich Projekte anlegen und Entwürfe hochladen, aber nichts live schalten. Dann in PowerShell 7:

```powershell
.\push_release.ps1 save-token -Server "https://rmm.example.com/rv"
```

Das Skript fragt nach dem Token. Es wird mit DPAPI verschlüsselt gespeichert, für jeden Server getrennt.

## 3. Projekt anlegen und hochladen

```powershell
.\push_release.ps1 create -Dir C:\Projekte\Website -Server "https://rmm.example.com/rv" -Name "Website" -Type web
.\push_release.ps1 diff   -Dir C:\Projekte\Website
.\push_release.ps1 push   -Dir C:\Projekte\Website -Version "v1.0.0" -Summary "Erster Stand" -NoteFile .\notiz.md
```

`create` legt im Ordner die Datei `.releasevault.json` an. Sie merkt sich Server und Projekt.

Was nicht hochgeladen werden soll, gehört in `.releasevaultignore` (Schreibweise wie `.gitignore`). Was in `.gitignore` steht, bleibt ebenfalls draussen. Dateien wie `.env`, `*.key` und `*.pfx` brechen den Upload ab, solange sie nicht ausgeschlossen sind.

### Projekt holen und weiterbearbeiten

```powershell
.\push_release.ps1 projects -Server "https://rmm.example.com/rv"
.\push_release.ps1 pull     -Server "https://rmm.example.com/rv" -Project website -Dir C:\Projekte\Website
.\push_release.ps1 versions -Dir C:\Projekte\Website
.\push_release.ps1 pull     -Dir C:\Projekte\Website -Version v1.0.0
```

Ohne `-Version` kommt die neueste Version, auch wenn sie noch ein Entwurf ist. `-Version live` holt den Stand, der auf dem Zielsystem läuft.

- Dateien, die es in der geholten Version nicht mehr gibt, werden entfernt.
- Was nur lokal geändert ist, bleibt. Wurde dieselbe Datei auch im Vault geändert, gewinnt der Vault, deine Fassung liegt dann unter `.releasevault-backups`.
- `push` bricht ab, wenn inzwischen eine neuere Version hochgeladen wurde. Zuerst `pull`, dann erneut hochladen.

Unter Linux lädt `push_release.py` Projekte hoch (`create`, `diff`, `push`). Das Token kommt dort aus der Variable `RV_TOKEN`.

## 4. Zielsystem anbinden

1. Unter „Agents & Binaries“ einen Agent anlegen und den angezeigten Befehl auf dem Zielsystem ausführen.
2. Im Projekt unter „Zielsysteme“ ein Ziel anlegen: Agent, Zielordner und Strategie wählen.

| Strategie | Geeignet für | Verhalten |
| --- | --- | --- |
| `symlink` | Webseiten, Apps | Jede Version in eigenem Ordner, `current` wird umgeschaltet. Der Webserver muss auf `<Zielordner>/current` zeigen |
| `mirror_snapshot` | feste Pfade, Skripte, Konfiguration | Sichert den Ordner und gleicht ihn dann genau an. **Dateien, die nicht im Release sind, werden gelöscht**, ausser unter „geschützte Pfade“ |
| `docker_compose` | Docker-Stacks | Prüft die Compose-Datei und startet den Stack neu |

Mit einem Healthcheck erkennt der Agent, ob die neue Version läuft. Wenn nicht, stellt er die vorherige wieder her. Beim allerersten Rollout mit `symlink` oder `docker_compose` gibt es noch keine vorherige Version.

Der Agent muss beim Commit online sein.

Unter Windows brauchen `symlink` und `docker_compose` den Agent ab Version 1.1.8. `current` fehlt dort beim Umschalten für einen kurzen Moment.

### Name des Docker-Stacks

Bei `docker_compose` bekommt jedes neue Ziel einen eigenen Stack-Namen (`rv-<Ordner>-<Kennung>`), sodass sich mehrere Projekte auf einem Host nicht in die Quere kommen. Der Name steht im Log und auf dem Zielsystem in `.releasevault-compose-name`. Wer einen eigenen möchte, setzt `name: website` in der Compose-Datei.

- Ziele, die mit einem älteren Agent als 1.1.8 oder einem älteren Server (SSH) ausgerollt wurden, heissen `current` und behalten diesen Namen, weil ein Stack unter neuem Namen mit leeren Volumes beginnt.
- Läuft unter demselben Namen noch ein anderer Stack, bricht der Rollout ab, bevor etwas geändert wird. Dann einem der Projekte einen eigenen `name:` geben. Bestehende Volumes lassen sich weiterverwenden, indem man sie in der Compose-Datei mit `external: true` und ihrem bisherigen Namen (z. B. `name: current_data`) einträgt. Vorher eine Sicherung machen.
- Beim Wechsel des Namens läuft der alte Stack weiter, bis man ihn von Hand beendet.

## 5. Rollen

| Rolle | Darf |
| --- | --- |
| Viewer | ansehen und herunterladen |
| Editor | Projekte anlegen, Entwürfe hochladen |
| Releaser | Commit und Restore |
| Admin | Zielsysteme, Hooks, Agents, Benutzer, Tokens |

Die Anmeldung läuft über das Login von C'RMM mit zweitem Faktor. Beim ersten Zugriff entsteht das Konto automatisch, standardmässig als Admin, weil jeder C'RMM-Login ohnehin alle Geräte steuern kann. Zum Aussperren ein Konto **deaktivieren**, ein gelöschtes würde neu angelegt.

## 6. Sicherheit

- Hooks und Rollouts laufen mit den Rechten des Agents, also meist als root oder SYSTEM.
- Für die KI genügt ein Editor-Token. Releaser-Tokens können ohne Browser live schalten. Die Option „Web-2FA“ am Zielsystem verhindert das.
- Hinterlegte Git- und SSH-Zugangsdaten sind mit `RV_SECRET_KEY` verschlüsselt. Der Schlüssel steht in `.env` und im Backup.
