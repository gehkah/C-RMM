package mailer

import (
	"os"
	"strings"
)

// The mail templates are written in German. RV_MAIL_LANG=de keeps them, everything else sends English mails.
// Only templates pass through tr, never inserted values such as names or change notes.
func tr(template string) string {
	if german() {
		return template
	}
	return english.Replace(template)
}

func german() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("RV_MAIL_LANG")), "de")
}

// plural returns the ending for more than one: "Projekt(e)", "project(s)"
func plural(n int, de string) string {
	if n == 1 {
		return ""
	}
	if german() {
		return de
	}
	return "s"
}

// Longer texts come first: the replacer takes the first match at a position
var english = strings.NewReplacer(
	"Tipp für Antigravity: Sobald dir ein Projekt freigeschaltet wurde, kannst du im Projekt direkt auf 'Antigravity-Workspace (.zip)' klicken und sofort lokal loslegen.", "Tip for Antigravity: as soon as a project is shared with you, click 'Workspace (.zip)' in the project and start working locally.",
	"Es wurde ein neuer Versionsstand hochgeladen. Produktive Zielsysteme bleiben unverändert, bis ein Berechtigter den Stand per <strong>„Commit“</strong> freigibt.", "A new version was uploaded. Production target systems stay unchanged until an authorised person approves it with <strong>“Commit”</strong>.",
	"Klicke im Projekt einfach auf <strong>„Workspace (.zip)“</strong>. Das Archiv enthält den kompletten aktuellen Projektstand inklusive fertiger", "Simply click <strong>“Workspace (.zip)”</strong> in the project. The archive contains the complete current project including a ready-made",
	"2. Entpacke den Ordner lokal – '.releasevault.json', '.releasevaultignore' und 'ANTIGRAVITY_START.md' sind bereits fertig vorkonfiguriert!", "2. Unpack the folder locally – '.releasevault.json', '.releasevaultignore' and 'ANTIGRAVITY_START.md' are already set up!",
	"Hier ist die gebündelte Zusammenfassung aller produktiven Commits, Paket-Updates und aktuellen Entwürfe aus dem letzten Intervall:", "This is the bundled summary of all production commits, package updates and current drafts of the last interval:",
	"Bitte ändere dein Passwort direkt nach dem ersten Login über den Button <strong>„Passwort ändern“</strong> in der Seitenleiste.", "Please change your password right after the first login with the button <strong>“Password”</strong> in the sidebar.",
	"(Bitte direkt nach dem ersten Login oben links über 'Passwort ändern' aktualisieren!)", "(Please change it right after the first login with 'Password' in the sidebar!)",
	"3. Öffne den Ordner in Antigravity, um Änderungen als geprüfte Entwürfe einzureichen.", "3. Open the folder in Antigravity to submit changes as checked drafts.",
	"Auf dem Zielsystem <strong>%s</strong> wurde ein <strong>%s</strong> durchgeführt.", "A <strong>%[2]s</strong> was carried out on the target system <strong>%[1]s</strong>.",
	"Editor (Lesen, Workspace laden & KI-/Entwürfe einreichen)", "Editor (read, download workspace & submit drafts)",
	"Gebündelte Zusammenfassung (keine E-Mail bei Inaktivität)", "Bundled summary (no e-mail without activity)",
	"diese Test-E-Mail bestätigt, dass der SMTP-Versand von ", "this test e-mail confirms that sending e-mail over SMTP from ",
	"Releaser (Lesen, Schreiben, Commit & 1-Klick-Restore)", "Releaser (read, write, commit & 1-click restore)",
	"Diese Test-Nachricht wurde erfolgreich von deiner ", "This test message was sent by your ",
	"Sichere Versionierung, Review & 1-Klick-Rollback", "Safe versioning, review & 1-click rollback",
	" und klicke oben rechts auf 'Workspace (.zip)'.", " and click 'Workspace (.zip)' at the top right.",
	"So arbeitest du lokal mit Antigravity weiter:", "How to continue locally with Antigravity:",
	"Antigravity-Workspace (.zip) herunterladen ↓", "Download Antigravity workspace (.zip) ↓",
	"%s hat dir Zugriff auf folgende Projekte in ", "%s gave you access to the following projects in ",
	"</strong> hat dich für folgende Projekte in ", "</strong> gave you access to the following projects in ",
	"Viewer (Lesen & Projektstand herunterladen)", "Viewer (read & download projects)",
	"Neue Projekt-Berechtigungen freigeschaltet", "New project permissions",
	"-Instanz (<strong>%s</strong>) versendet.", " instance (<strong>%s</strong>).",
	"Projekt-Benachrichtigung für Beteiligte", "Project notification",
	"Team-Zugriff & Antigravity-Integration", "Team access & Antigravity integration",
	" (%s) erfolgreich eingerichtet wurde.", " (%s) was set up successfully.",
	"</strong> hat dein Benutzerkonto auf ", "</strong> set up your user account on ",
	"%s – Entwurf %s bereit zur Prüfung", "%s – draft %s ready for review",
	"(%s hat dein Konto aktualisiert)", "(%s updated your account)",
	"Projekt-Freigabe (%d Projekt%s)", "Project access (%d project%s)",
	" Änderungs-Zusammenfassung (%s)", " change summary (%s)",
	"Commit- & Rollback-Überwachung", "Commit & rollback monitoring",
	"E-Mail-Versand funktioniert!", "Sending e-mail works!",
	"Antigravity-Workspace (.zip)", "Antigravity workspace (.zip)",
	"Direktstart mit Antigravity:", "Quick start with Antigravity:",
	"Neuer Entwurf %s für %s (%s)", "New draft %s for %s (%s)",
	"Administrator (Vollzugriff)", "Administrator (full access)",
	"Verlauf & Protokoll ansehen", "View history & log",
	"Produktive Rollouts/Pakete:", "Production rollouts/packages:",
	"Automatische Systemprüfung", "Automatic system check",
	" und Kurzanleitung (<code>", " and a short guide (<code>",
	"... und %d weitere Dateien", "... and %d more files",
	"Neuer Release-Entwurf in ", "New release draft in ",
	"Automatisch zurückgerollt", "rolled back automatically",
	"Datei-Änderungen (netto):", "File changes (net):",
	"1. Öffne das Projekt in ", "1. Open the project in ",
	"… und %d weitere Datei%s", "… and %d more file%s",
	"Änderungs-Übersicht (%s)", "Change overview (%s)",
	"Test-E-Mail erfolgreich", "Test e-mail successful",
	"%d Projekt%s geändert%s", "%d project%s changed%s",
	" ins Repository gepusht", " pushed to the repository",
	" wurde zurückgesetzt", " was reset",
	"Paket %s v%s gepusht", "Package %s v%s pushed",
	"alle im Diff ansehen", "view all in the diff",
	" wurde eingerichtet", " was set up",
	"Temporäres Passwort", "Temporary password",
	"(%d Dateien gesamt)", "(%d files in total)",
	"Geänderte Projekte:", "Changed projects:",
	"Dein Passwort in ", "Your password in ",
	"Review & Freigabe", "Review & approval",
	"%s abgeschlossen:", "%s finished:",
	" Dashboard öffnen", " dashboard",
	"Initial-Passwort", "Initial password",
	"Projekt öffnen →", "Open project →",
	"Projekt-Freigabe", "Project access",
	"Erfolgreich LIVE", "successfully LIVE",
	"%d Entwurf offen", "%d open draft(s)",
	"Dein Zugang zu ", "Your access to ",
	"&amp; freigeben", "&amp; approve",
	"1-Klick-Restore", "1-click restore",
	"Offene Entwürfe", "Open drafts",
	"Passwort-Reset", "Password reset",
	" eingerichtet.", ".",
	"Fehlgeschlagen", "failed",
	"Fehlermeldung:", "Error message:",
	"Live-Protokoll", "live log",
	"Notiz / Grund:", "Note / reason:",
	"Ausgelöst von", "Triggered by",
	"Globale Rolle", "Global role",
	"Berechtigung:", "Permission:",
	"  Projekt: %s", "  Project: %s",
	"Projekt     :", "Project     :",
	"Eingereicht :", "Submitted   :",
	"Kurzfassung :", "Summary     :",
	"Datei-Diff  :", "File diff   :",
	"Change-Notiz:", "Change note:",
	"Neuer Entwurf", "New draft",
	"ENTWURF OFFEN", "OPEN DRAFT",
	"Benutzername", "User name",
	"-> Rolle: %s", "-> Role: %s",
	" berechtigt:", ":",
	"Kurzfassung:", "Summary:",
	"Projekt    :", "Project    :",
	"Zielsystem :", "Target     :",
	"Ausgelöst  :", "Triggered  :",
	"Grund      :", "Reason     :",
	"Zeitstempel", "Timestamp",
	"Neues Konto", "New account",
	"Deine Rolle", "Your role",
	"Projekt in ", "Open project in ",
	"%d geändert", "%d changed",
	"%d entfernt", "%d removed",
	"Änderungen:", "Changes:",
	"Diff prüfen", "Review diff",
	"& freigeben", "& approve",
	"Zielsystem:", "Target system:",
	"Datei-Diff:", "File diff:",
	"Jetzt bei ", "Sign in to ",
	">Projekte<", ">Projects<",
	"Zeitpunkt", "Time",
	"Login-URL", "Login URL",
	" anmelden", " now",
	" erteilt:", ":",
	">Öffnen →", ">Open →",
	"Projekt:", "Project:",
	"Ziel %s:", "Target %s:",
	"Fehler:", "Error:",
	"(von %s", "(by %s",
	"Hallo ", "Hello ",
	"Hallo,", "Hello,",
	"%d neu", "%d new",
	"Autor:", "Author:",
	"FEHLER", "ERROR",
	" öffnen", "",
	" Uhr", "",
)
