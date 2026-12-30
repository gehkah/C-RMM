package mailer

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"html"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/releasevault/releasevault/pkg/brand"
	"github.com/releasevault/releasevault/server/internal/db"
)

type Message struct {
	To       []string
	Subject  string
	TextBody string
	HTMLBody string
}

// Send dispatches an email over SMTP supporting "none" (port 25 internal relay),
// "starttls" (port 587/25), and "tls" (implicit SMTPS port 465).
func Send(cfg *db.SMTPSettings, msg Message) error {
	if cfg == nil || !cfg.Enabled {
		return fmt.Errorf("E-Mail-Versand ist nicht aktiviert")
	}
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return fmt.Errorf("SMTP-Host fehlt")
	}
	fromAddr := strings.TrimSpace(cfg.FromAddress)
	if fromAddr == "" {
		return fmt.Errorf("Absender-Adresse fehlt")
	}
	// Deduplicate and sanitize recipients
	recipients := []string{}
	seen := map[string]bool{}
	for _, raw := range msg.To {
		clean := strings.TrimSpace(raw)
		if clean == "" || strings.ContainsAny(clean, "\r\n") {
			continue
		}
		addr, err := mail.ParseAddress(clean)
		if err != nil {
			continue
		}
		low := strings.ToLower(addr.Address)
		if !seen[low] {
			seen[low] = true
			recipients = append(recipients, addr.Address)
		}
	}
	if len(recipients) == 0 {
		return nil
	}

	rawBytes, envelopeFrom, err := buildMIME(cfg.FromName, fromAddr, recipients, msg.Subject, msg.TextBody, msg.HTMLBody)
	if err != nil {
		return err
	}

	port := cfg.Port
	if port <= 0 {
		port = 587
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	tlsCfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.InsecureSkipVerify, //nolint:gosec // explicit admin toggle for internal LAN relays
	}

	dialer := &net.Dialer{Timeout: 12 * time.Second}
	var c *smtp.Client

	switch strings.ToLower(strings.TrimSpace(cfg.TLSMode)) {
	case "tls":
		conn, err := tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
		if err != nil {
			return fmt.Errorf("SMTPS-Verbindung zu %s fehlgeschlagen: %w", addr, err)
		}
		_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
		c, err = smtp.NewClient(conn, host)
		if err != nil {
			conn.Close()
			return fmt.Errorf("SMTP-Client fehlgeschlagen: %w", err)
		}
	case "none":
		conn, err := dialer.Dial("tcp", addr)
		if err != nil {
			return fmt.Errorf("SMTP-Verbindung zu %s fehlgeschlagen: %w", addr, err)
		}
		_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
		c, err = smtp.NewClient(conn, host)
		if err != nil {
			conn.Close()
			return fmt.Errorf("SMTP-Client fehlgeschlagen: %w", err)
		}
	default: // "starttls"
		conn, err := dialer.Dial("tcp", addr)
		if err != nil {
			return fmt.Errorf("SMTP-Verbindung zu %s fehlgeschlagen: %w", addr, err)
		}
		_ = conn.SetDeadline(time.Now().Add(25 * time.Second))
		c, err = smtp.NewClient(conn, host)
		if err != nil {
			conn.Close()
			return fmt.Errorf("SMTP-Client fehlgeschlagen: %w", err)
		}
		if ok, _ := c.Extension("STARTTLS"); !ok {
			c.Close()
			return fmt.Errorf("Server %s unterstützt kein STARTTLS (für internes Relay ohne TLS bitte Modus 'Kein TLS' wählen)", addr)
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			c.Close()
			return fmt.Errorf("STARTTLS-Handshake fehlgeschlagen: %w", err)
		}
	}
	defer c.Close()

	if strings.TrimSpace(cfg.Username) != "" {
		auth := smtp.PlainAuth("", strings.TrimSpace(cfg.Username), cfg.Password, host)
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("SMTP-Authentifizierung fehlgeschlagen: %w", err)
		}
	}

	if err := c.Mail(envelopeFrom); err != nil {
		return fmt.Errorf("MAIL FROM abgelehnt: %w", err)
	}
	for _, rcpt := range recipients {
		if err := c.Rcpt(rcpt); err != nil {
			return fmt.Errorf("RCPT TO <%s> abgelehnt: %w", rcpt, err)
		}
	}
	wc, err := c.Data()
	if err != nil {
		return fmt.Errorf("DATA fehlgeschlagen: %w", err)
	}
	if _, err := wc.Write(rawBytes); err != nil {
		wc.Close()
		return err
	}
	if err := wc.Close(); err != nil {
		return err
	}
	_ = c.Quit()
	return nil
}

func buildMIME(fromName, fromAddress string, to []string, subject, textBody, htmlBody string) ([]byte, string, error) {
	parsedFrom, err := mail.ParseAddress(fromAddress)
	if err != nil {
		return nil, "", fmt.Errorf("ungültige Absender-Adresse %q: %w", fromAddress, err)
	}
	fromHeader := mail.Address{Name: strings.TrimSpace(fromName), Address: parsedFrom.Address}

	boundaryBytes := make([]byte, 12)
	_, _ = rand.Read(boundaryBytes)
	boundary := "rv_" + hex.EncodeToString(boundaryBytes)

	msgIDBytes := make([]byte, 8)
	_, _ = rand.Read(msgIDBytes)
	domain := "releasevault.local"
	if at := strings.LastIndex(parsedFrom.Address, "@"); at > 0 && at+1 < len(parsedFrom.Address) {
		domain = parsedFrom.Address[at+1:]
	}
	msgID := fmt.Sprintf("<%d.%s@%s>", time.Now().UnixNano(), hex.EncodeToString(msgIDBytes), domain)

	cleanSubject := strings.ReplaceAll(strings.ReplaceAll(subject, "\r", ""), "\n", " ")

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "From: %s\r\n", fromHeader.String())
	if len(to) == 1 {
		fmt.Fprintf(&buf, "To: <%s>\r\n", to[0])
	} else {
		fmt.Fprintf(&buf, "To: <%s>\r\n", parsedFrom.Address)
	}
	fmt.Fprintf(&buf, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", cleanSubject))
	fmt.Fprintf(&buf, "Date: %s\r\n", time.Now().Format(time.RFC1123Z))
	fmt.Fprintf(&buf, "Message-ID: %s\r\n", msgID)
	fmt.Fprintf(&buf, "MIME-Version: 1.0\r\n")
	fmt.Fprintf(&buf, "Auto-Submitted: auto-generated\r\n")
	fmt.Fprintf(&buf, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", boundary)

	// Part 1: Plain text
	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	fmt.Fprintf(&buf, "Content-Type: text/plain; charset=UTF-8\r\n")
	fmt.Fprintf(&buf, "Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	qpText := quotedprintable.NewWriter(&buf)
	_, _ = qpText.Write([]byte(textBody))
	_ = qpText.Close()
	fmt.Fprintf(&buf, "\r\n")

	// Part 2: HTML
	fmt.Fprintf(&buf, "--%s\r\n", boundary)
	fmt.Fprintf(&buf, "Content-Type: text/html; charset=UTF-8\r\n")
	fmt.Fprintf(&buf, "Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	qpHTML := quotedprintable.NewWriter(&buf)
	_, _ = qpHTML.Write([]byte(htmlBody))
	_ = qpHTML.Close()
	fmt.Fprintf(&buf, "\r\n--%s--\r\n", boundary)

	return buf.Bytes(), parsedFrom.Address, nil
}

func wrapCardHTML(badge, badgeColor, title, introHTML, detailsHTML, buttonLabel, buttonURL, footerNote string) string {
	btnBlock := ""
	if buttonLabel != "" && buttonURL != "" {
		btnBlock = fmt.Sprintf(`
      <div style="margin:24px 0 8px 0;">
        <a href="%s" style="display:inline-block;background:#2f6bff;color:#ffffff;text-decoration:none;font-weight:600;font-size:14px;padding:11px 20px;border-radius:8px;">%s</a>
      </div>`, html.EscapeString(buttonURL), html.EscapeString(buttonLabel))
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="de"><body style="margin:0;padding:24px;background:#080d1a;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#e2e8f0;">
  <div style="max-width:620px;margin:0 auto;background:#121d35;border:1px solid #2f4169;border-top:4px solid #38e1ff;border-radius:12px;overflow:hidden;">
    <div style="padding:18px 24px;background:#080d1a;border-bottom:1px solid #2f4169;display:flex;align-items:center;justify-content:space-between;">
      <span style="font-weight:700;font-size:16px;color:#f8fafc;">`+brand.HTML()+`</span>
      <span style="background:%s;color:#ffffff;font-size:11px;font-weight:700;padding:4px 10px;border-radius:999px;text-transform:uppercase;">%s</span>
    </div>
    <div style="padding:24px;">
      <h2 style="margin:0 0 12px 0;font-size:19px;color:#ffffff;">%s</h2>
      <div style="font-size:14px;line-height:1.6;color:#cbd5e1;">%s</div>
      %s
      %s
    </div>
    <div style="padding:14px 24px;background:#080d1a;border-top:1px solid #2f4169;font-size:12px;color:#94a3b8;">
      %s
    </div>
  </div>
</body></html>`,
		badgeColor,
		html.EscapeString(badge),
		html.EscapeString(title),
		introHTML,
		detailsHTML,
		btnBlock,
		html.EscapeString(footerNote),
	)
}

func roleLabelDE(role string) string {
	switch role {
	case "admin":
		return tr("Administrator (Vollzugriff)")
	case "releaser":
		return tr("Releaser (Lesen, Schreiben, Commit & 1-Klick-Restore)")
	case "editor":
		return tr("Editor (Lesen, Workspace laden & KI-/Entwürfe einreichen)")
	case "viewer":
		return tr("Viewer (Lesen & Projektstand herunterladen)")
	default:
		return role
	}
}

// BuildTestMessage builds a test email verifying SMTP settings.
func BuildTestMessage(to, publicURL, triggeredBy string) Message {
	subject := "[" + brand.Name() + tr("] Test-E-Mail erfolgreich")
	text := fmt.Sprintf(tr("Hallo,\n\ndiese Test-E-Mail bestätigt, dass der SMTP-Versand von ")+brand.Name()+tr(" (%s) erfolgreich eingerichtet wurde.\nAusgelöst von: %s\nZeitpunkt: %s\n"),
		publicURL, triggeredBy, time.Now().Format("02.01.2006 15:04:05"))
	htmlBody := wrapCardHTML(
		"SMTP OK", "#059669",
		tr("E-Mail-Versand funktioniert!"),
		fmt.Sprintf(tr("Diese Test-Nachricht wurde erfolgreich von deiner ")+brand.HTML()+tr("-Instanz (<strong>%s</strong>) versendet."), html.EscapeString(publicURL)),
		fmt.Sprintf(tr(`<div style="margin-top:16px;padding:12px 14px;background:#080d1a;border-radius:8px;font-family:monospace;font-size:12px;color:#94a3b8;">Ausgelöst von: %s<br/>Zeitstempel: %s</div>`),
			html.EscapeString(triggeredBy), time.Now().Format("02.01.2006 15:04:05")),
		brand.Name()+tr(" öffnen"), publicURL,
		tr("Automatische Systemprüfung • ")+brand.Name()+" Control Plane",
	)
	return Message{To: []string{to}, Subject: subject, TextBody: text, HTMLBody: htmlBody}
}

// BuildWelcomeUserMessage builds a welcome/credentials email for a newly created user or password reset.
func BuildWelcomeUserMessage(u *db.User, initialPassword, publicURL, actorName string, isReset bool) Message {
	actionTitle := tr("Dein Zugang zu ") + brand.Name() + tr(" wurde eingerichtet")
	badge := tr("Neues Konto")
	if isReset {
		actionTitle = tr("Dein Passwort in ") + brand.Name() + tr(" wurde zurückgesetzt")
		badge = tr("Passwort-Reset")
	}
	pwLineText := ""
	pwRowHTML := ""
	if initialPassword != "" {
		pwLineText = fmt.Sprintf(tr("Temporäres Passwort: %s\n(Bitte direkt nach dem ersten Login oben links über 'Passwort ändern' aktualisieren!)\n"), initialPassword)
		pwRowHTML = fmt.Sprintf(tr(`<tr><td style="padding:6px 0;color:#94a3b8;">Initial-Passwort:</td><td style="padding:6px 0;font-family:monospace;color:#fb923c;font-weight:600;">%s</td></tr>`), html.EscapeString(initialPassword))
	}

	text := fmt.Sprintf(tr("Hallo %s,\n\n%s (%s hat dein Konto aktualisiert).\n\nURL: %s\nBenutzername: %s\nGlobale Rolle: %s\n%s\nTipp für Antigravity: Sobald dir ein Projekt freigeschaltet wurde, kannst du im Projekt direkt auf 'Antigravity-Workspace (.zip)' klicken und sofort lokal loslegen.\n"),
		u.DisplayName, actionTitle, actorName, publicURL, u.Username, roleLabelDE(u.Role), pwLineText)

	details := fmt.Sprintf(tr(`
      <table style="width:100%%;margin-top:16px;padding:14px;background:#080d1a;border-radius:8px;font-size:13px;border-collapse:collapse;">
        <tr><td style="padding:6px 0;color:#94a3b8;width:150px;">Login-URL:</td><td style="padding:6px 0;color:#f8fafc;"><a href="%s" style="color:#38e1ff;">%s</a></td></tr>
        <tr><td style="padding:6px 0;color:#94a3b8;">Benutzername:</td><td style="padding:6px 0;font-family:monospace;color:#f8fafc;">%s</td></tr>
        %s
        <tr><td style="padding:6px 0;color:#94a3b8;">Berechtigung:</td><td style="padding:6px 0;color:#f8fafc;">%s</td></tr>
      </table>
      <p style="margin-top:14px;font-size:13px;color:#94a3b8;">Bitte ändere dein Passwort direkt nach dem ersten Login über den Button <strong>„Passwort ändern“</strong> in der Seitenleiste.</p>`),
		html.EscapeString(publicURL), html.EscapeString(publicURL),
		html.EscapeString(u.Username),
		pwRowHTML,
		html.EscapeString(roleLabelDE(u.Role)),
	)

	htmlBody := wrapCardHTML(
		badge, "#2f6bff",
		actionTitle,
		fmt.Sprintf(tr("Hallo <strong>%s</strong>, <strong>%s</strong> hat dein Benutzerkonto auf ")+brand.HTML()+tr(" eingerichtet."), html.EscapeString(u.DisplayName), html.EscapeString(actorName)),
		details,
		tr("Jetzt bei ")+brand.Name()+tr(" anmelden"), publicURL,
		brand.Name()+tr(" • Sichere Versionierung, Review & 1-Klick-Rollback"),
	)
	return Message{To: []string{u.Email}, Subject: "[" + brand.Name() + "] " + actionTitle, TextBody: text, HTMLBody: htmlBody}
}

type GrantedProjectItem struct {
	Name string
	Slug string
	Role string
}

// BuildProjectAccessMessage notifies a user when they are granted access to one or more projects,
// including direct instructions & links to download the ready-to-use Antigravity workspace (.zip).
func BuildProjectAccessMessage(u *db.User, items []GrantedProjectItem, publicURL, actorName string) Message {
	var textLines []string
	var rowsHTML strings.Builder
	firstURL := publicURL
	for i, it := range items {
		projURL := fmt.Sprintf("%s/projects/%s", strings.TrimRight(publicURL, "/"), it.Slug)
		zipURL := fmt.Sprintf("%s/api/v1/projects/%s/workspace.zip", strings.TrimRight(publicURL, "/"), it.Slug)
		if i == 0 {
			firstURL = projURL
		}
		textLines = append(textLines, fmt.Sprintf(tr("- %s (/%s) -> Rolle: %s\n  Projekt: %s\n  Antigravity-Workspace (.zip): %s"), it.Name, it.Slug, roleLabelDE(it.Role), projURL, zipURL))
		fmt.Fprintf(&rowsHTML, tr(`
        <div style="padding:12px 14px;margin-top:10px;background:#080d1a;border:1px solid #2f4169;border-radius:8px;">
          <div style="font-weight:600;color:#f8fafc;font-size:14px;">%s <span style="font-family:monospace;font-size:12px;color:#94a3b8;">/%s</span></div>
          <div style="font-size:12px;color:#cbd5e1;margin-top:4px;">Deine Rolle: <strong>%s</strong></div>
          <div style="margin-top:8px;font-size:12px;">
            <a href="%s" style="color:#38e1ff;margin-right:14px;">Projekt öffnen →</a>
            <a href="%s" style="color:#34d399;">Antigravity-Workspace (.zip) herunterladen ↓</a>
          </div>
        </div>`),
			html.EscapeString(it.Name), html.EscapeString(it.Slug),
			html.EscapeString(roleLabelDE(it.Role)),
			html.EscapeString(projURL), html.EscapeString(zipURL),
		)
	}

	subject := fmt.Sprintf("["+brand.Name()+tr("] Projekt-Freigabe (%d Projekt%s)"), len(items), plural(len(items), "e"))
	text := fmt.Sprintf(tr("Hallo %s,\n\n%s hat dir Zugriff auf folgende Projekte in ")+brand.Name()+tr(" erteilt:\n\n%s\n\nSo arbeitest du lokal mit Antigravity weiter:\n1. Öffne das Projekt in ")+brand.Name()+tr(" und klicke oben rechts auf 'Workspace (.zip)'.\n2. Entpacke den Ordner lokal – '.releasevault.json', '.releasevaultignore' und 'ANTIGRAVITY_START.md' sind bereits fertig vorkonfiguriert!\n3. Öffne den Ordner in Antigravity, um Änderungen als geprüfte Entwürfe einzureichen.\n"),
		u.DisplayName, actorName, strings.Join(textLines, "\n\n"))

	details := fmt.Sprintf(tr(`%s
      <div style="margin-top:16px;padding:12px 14px;background:#0b1b3d;border:1px solid #2f6bff;border-radius:8px;font-size:12.5px;color:#dffaff;">
        <strong>Direktstart mit Antigravity:</strong> Klicke im Projekt einfach auf <strong>„Workspace (.zip)“</strong>. Das Archiv enthält den kompletten aktuellen Projektstand inklusive fertiger <code>.releasevault.json</code> und Kurzanleitung (<code>ANTIGRAVITY_START.md</code>).
      </div>`), rowsHTML.String())

	htmlBody := wrapCardHTML(
		tr("Projekt-Freigabe"), "#2f6bff",
		tr("Neue Projekt-Berechtigungen freigeschaltet"),
		fmt.Sprintf(tr("Hallo <strong>%s</strong>, <strong>%s</strong> hat dich für folgende Projekte in ")+brand.HTML()+tr(" berechtigt:"), html.EscapeString(u.DisplayName), html.EscapeString(actorName)),
		details,
		tr("Projekt in ")+brand.Name()+tr(" öffnen"), firstURL,
		brand.Name()+tr(" • Team-Zugriff & Antigravity-Integration"),
	)
	return Message{To: []string{u.Email}, Subject: subject, TextBody: text, HTMLBody: htmlBody}
}

// BuildReleaseCreatedMessage notifies project stakeholders about a new uploaded draft/release.
func BuildReleaseCreatedMessage(to []string, proj *db.Project, rel *db.Release, added, modified, deleted int, publicURL string) Message {
	reviewURL := fmt.Sprintf("%s/projects/%s?release=%s", strings.TrimRight(publicURL, "/"), proj.Slug, rel.ID)
	subject := fmt.Sprintf("["+brand.Name()+tr("] Neuer Entwurf %s für %s (%s)"), rel.VersionTag, proj.Name, rel.AuthorName)

	notePreview := strings.TrimSpace(rel.ChangeNote)
	if len(notePreview) > 900 {
		notePreview = notePreview[:900] + "\n..."
	}

	text := fmt.Sprintf(tr("Neuer Release-Entwurf in ")+brand.Name()+tr(":\n\nProjekt     : %s (/%s)\nVersion     : %s\nEingereicht : %s (%s)\nKurzfassung : %s\nDatei-Diff  : +%d neu, ~%d geändert, -%d entfernt (%d Dateien gesamt)\n\nReview & Freigabe (Commit):\n%s\n\nChange-Notiz:\n%s\n"),
		proj.Name, proj.Slug, rel.VersionTag, rel.AuthorName, rel.SourceType, rel.ChangeSummary, added, modified, deleted, rel.TotalFiles, reviewURL, notePreview)

	noteBlock := ""
	if notePreview != "" {
		noteBlock = fmt.Sprintf(`<pre style="margin-top:12px;padding:12px;background:#080d1a;border:1px solid #2f4169;border-radius:8px;white-space:pre-wrap;font-family:monospace;font-size:12px;color:#cbd5e1;">%s</pre>`, html.EscapeString(notePreview))
	}

	details := fmt.Sprintf(tr(`
      <table style="width:100%%;margin-top:14px;padding:12px 14px;background:#080d1a;border-radius:8px;font-size:13px;border-collapse:collapse;">
        <tr><td style="padding:5px 0;color:#94a3b8;width:130px;">Projekt:</td><td style="padding:5px 0;color:#f8fafc;font-weight:600;">%s <span style="font-family:monospace;color:#94a3b8;">(/%s)</span></td></tr>
        <tr><td style="padding:5px 0;color:#94a3b8;">Version:</td><td style="padding:5px 0;font-family:monospace;color:#7cebff;font-weight:700;">%s</td></tr>
        <tr><td style="padding:5px 0;color:#94a3b8;">Autor:</td><td style="padding:5px 0;color:#f8fafc;">%s (%s)</td></tr>
        <tr><td style="padding:5px 0;color:#94a3b8;">Kurzfassung:</td><td style="padding:5px 0;color:#f8fafc;">%s</td></tr>
        <tr><td style="padding:5px 0;color:#94a3b8;">Änderungen:</td><td style="padding:5px 0;font-family:monospace;"><span style="color:#34d399;">+%d neu</span> &bull; <span style="color:#fb923c;">~%d geändert</span> &bull; <span style="color:#f87171;">-%d entfernt</span></td></tr>
      </table>%s`),
		html.EscapeString(proj.Name), html.EscapeString(proj.Slug),
		html.EscapeString(rel.VersionTag),
		html.EscapeString(rel.AuthorName), html.EscapeString(rel.SourceType),
		html.EscapeString(rel.ChangeSummary),
		added, modified, deleted,
		noteBlock,
	)

	htmlBody := wrapCardHTML(
		tr("Neuer Entwurf"), "#1f54d8",
		fmt.Sprintf(tr("%s – Entwurf %s bereit zur Prüfung"), proj.Name, rel.VersionTag),
		tr("Es wurde ein neuer Versionsstand hochgeladen. Produktive Zielsysteme bleiben unverändert, bis ein Berechtigter den Stand per <strong>„Commit“</strong> freigibt."),
		details,
		tr("Diff prüfen & freigeben"), reviewURL,
		brand.Name()+tr(" • Projekt-Benachrichtigung für Beteiligte"),
	)
	return Message{To: to, Subject: subject, TextBody: text, HTMLBody: htmlBody}
}

// BuildDeploymentResultMessage notifies project stakeholders when a Commit (deploy), Restore, or Auto-Rollback finishes.
func BuildDeploymentResultMessage(to []string, proj *db.Project, dep *db.Deployment, publicURL string) Message {
	projURL := fmt.Sprintf("%s/projects/%s", strings.TrimRight(publicURL, "/"), proj.Slug)
	actionLabel := "Commit (Rollout)"
	if dep.Action == "restore" {
		actionLabel = tr("1-Klick-Restore")
	}

	statusLabel := dep.Status
	badgeColor := "#2f6bff"
	switch dep.Status {
	case "active":
		statusLabel = tr("Erfolgreich LIVE")
		badgeColor = "#059669"
	case "rolled_back":
		statusLabel = tr("Automatisch zurückgerollt")
		badgeColor = "#ea580c"
	case "failed":
		statusLabel = tr("Fehlgeschlagen")
		badgeColor = "#dc2626"
	}

	subject := fmt.Sprintf("["+brand.Name()+"] %s %s: %s → %s (%s)", actionLabel, statusLabel, proj.Name, dep.VersionTag, dep.TargetName)

	errLine := ""
	errBlockHTML := ""
	if strings.TrimSpace(dep.ErrorMessage) != "" {
		errLine = fmt.Sprintf(tr("\nFehlermeldung: %s\n"), dep.ErrorMessage)
		errBlockHTML = fmt.Sprintf(tr(`<div style="margin-top:12px;padding:12px;background:#450a0a;border:1px solid #b91c1c;border-radius:8px;font-family:monospace;font-size:12px;color:#fecaca;"><strong>Fehler:</strong> %s</div>`), html.EscapeString(dep.ErrorMessage))
	}

	verTransition := dep.VersionTag
	if dep.PreviousVersionTag != "" {
		verTransition = dep.PreviousVersionTag + " → " + dep.VersionTag
	}

	text := fmt.Sprintf(tr("%s abgeschlossen:\n\nProjekt    : %s (/%s)\nZielsystem : %s\nVersion    : %s\nStatus     : %s\nAusgelöst  : %s\nGrund      : %s%s\nDetails & Live-Protokoll:\n%s\n"),
		actionLabel, proj.Name, proj.Slug, dep.TargetName, verTransition, statusLabel, dep.TriggeredByName, dep.Reason, errLine, projURL)

	details := fmt.Sprintf(tr(`
      <table style="width:100%%;margin-top:14px;padding:12px 14px;background:#080d1a;border-radius:8px;font-size:13px;border-collapse:collapse;">
        <tr><td style="padding:5px 0;color:#94a3b8;width:130px;">Projekt:</td><td style="padding:5px 0;color:#f8fafc;font-weight:600;">%s</td></tr>
        <tr><td style="padding:5px 0;color:#94a3b8;">Zielsystem:</td><td style="padding:5px 0;color:#f8fafc;">%s</td></tr>
        <tr><td style="padding:5px 0;color:#94a3b8;">Version:</td><td style="padding:5px 0;font-family:monospace;color:#34d399;font-weight:700;">%s</td></tr>
        <tr><td style="padding:5px 0;color:#94a3b8;">Status:</td><td style="padding:5px 0;color:#f8fafc;font-weight:600;">%s</td></tr>
        <tr><td style="padding:5px 0;color:#94a3b8;">Ausgelöst von:</td><td style="padding:5px 0;color:#f8fafc;">%s</td></tr>
        <tr><td style="padding:5px 0;color:#94a3b8;">Notiz / Grund:</td><td style="padding:5px 0;color:#cbd5e1;">%s</td></tr>
      </table>%s`),
		html.EscapeString(proj.Name),
		html.EscapeString(dep.TargetName),
		html.EscapeString(verTransition),
		html.EscapeString(statusLabel),
		html.EscapeString(dep.TriggeredByName),
		html.EscapeString(orDash(dep.Reason)),
		errBlockHTML,
	)

	htmlBody := wrapCardHTML(
		statusLabel, badgeColor,
		fmt.Sprintf("%s: %s (%s)", actionLabel, proj.Name, dep.VersionTag),
		fmt.Sprintf(tr("Auf dem Zielsystem <strong>%s</strong> wurde ein <strong>%s</strong> durchgeführt."), html.EscapeString(dep.TargetName), html.EscapeString(actionLabel)),
		details,
		tr("Verlauf & Protokoll ansehen"), projURL,
		brand.Name()+tr(" • Commit- & Rollback-Überwachung"),
	)
	return Message{To: to, Subject: subject, TextBody: text, HTMLBody: htmlBody}
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "–"
	}
	return s
}

// BuildDigestSummaryMessage renders a structured multi-project summary email (HTML + plain text)
// grouping productive rollouts, Chocolatey pushes, latest open drafts, change notes, and net file diffs.
func BuildDigestSummaryMessage(to []string, act *db.DigestActivity, publicURL string) Message {
	baseURL := strings.TrimRight(publicURL, "/")
	loc := time.Local
	sinceLocal := act.Since.In(loc)
	untilLocal := act.Until.In(loc)

	windowLabel := fmt.Sprintf(tr("%s – %s Uhr (%s)"),
		sinceLocal.Format("15:04"),
		untilLocal.Format("15:04"),
		untilLocal.Format("02.01.2006"),
	)
	if sinceLocal.Format("2006-01-02") != untilLocal.Format("2006-01-02") {
		windowLabel = fmt.Sprintf(tr("%s – %s Uhr"),
			sinceLocal.Format("02.01. 15:04"),
			untilLocal.Format("02.01.2006 15:04"),
		)
	}

	totalRollouts := 0
	totalOpenDrafts := 0
	for _, p := range act.Projects {
		totalRollouts += len(p.Deployments) + len(p.ChocoPushes)
		if p.PendingDraft != nil {
			totalOpenDrafts++
		}
	}

	var subjParts []string
	if totalRollouts > 0 {
		subjParts = append(subjParts, fmt.Sprintf("%d Rollout%s", totalRollouts, plural(totalRollouts, "s")))
	}
	if totalOpenDrafts > 0 {
		subjParts = append(subjParts, fmt.Sprintf(tr("%d Entwurf offen"), totalOpenDrafts))
	}
	detailSuffix := ""
	if len(subjParts) > 0 {
		detailSuffix = " (" + strings.Join(subjParts, ", ") + ")"
	}
	subject := fmt.Sprintf("["+brand.Name()+tr("] Summary %s–%s: %d Projekt%s geändert%s"),
		sinceLocal.Format("15:04"),
		untilLocal.Format("15:04"),
		len(act.Projects),
		plural(len(act.Projects), "e"),
		detailSuffix,
	)

	var textBuf strings.Builder
	fmt.Fprintf(&textBuf, brand.Name()+tr(" Änderungs-Zusammenfassung (%s)\n"), windowLabel)
	fmt.Fprintf(&textBuf, tr("Geänderte Projekte: %d | Produktive Rollouts/Pakete: %d | Offene Entwürfe: %d\n"),
		len(act.Projects), totalRollouts, totalOpenDrafts)
	fmt.Fprintf(&textBuf, "========================================================================\n\n")

	var cardsHTML strings.Builder
	// KPI Overview Bar
	fmt.Fprintf(&cardsHTML, tr(`
      <div style="display:flex;gap:10px;margin-top:16px;margin-bottom:18px;flex-wrap:wrap;">
        <div style="flex:1;min-width:130px;padding:10px 12px;background:#080d1a;border:1px solid #2f4169;border-radius:8px;">
          <div style="font-size:11px;color:#94a3b8;text-transform:uppercase;">Projekte</div>
          <div style="font-size:18px;font-weight:700;color:#f8fafc;margin-top:2px;">%d</div>
        </div>
        <div style="flex:1;min-width:130px;padding:10px 12px;background:#080d1a;border:1px solid #2f4169;border-radius:8px;">
          <div style="font-size:11px;color:#94a3b8;text-transform:uppercase;">Rollouts &amp; Choco</div>
          <div style="font-size:18px;font-weight:700;color:#34d399;margin-top:2px;">%d</div>
        </div>
        <div style="flex:1;min-width:130px;padding:10px 12px;background:#080d1a;border:1px solid #2f4169;border-radius:8px;">
          <div style="font-size:11px;color:#94a3b8;text-transform:uppercase;">Offene Entwürfe</div>
          <div style="font-size:18px;font-weight:700;color:#38e1ff;margin-top:2px;">%d</div>
        </div>
      </div>`),
		len(act.Projects), totalRollouts, totalOpenDrafts,
	)

	for _, item := range act.Projects {
		projURL := fmt.Sprintf("%s/projects/%s", baseURL, item.Project.Slug)
		fmt.Fprintf(&textBuf, "■ %s (/%s) – %s\n", item.Project.Name, item.Project.Slug, projURL)

		fmt.Fprintf(&cardsHTML, tr(`
      <div style="margin-top:16px;background:#080d1a;border:1px solid #2f4169;border-radius:10px;overflow:hidden;">
        <div style="padding:12px 16px;background:#111827;border-bottom:1px solid #2f4169;display:flex;align-items:center;justify-content:space-between;">
          <div>
            <span style="font-weight:700;font-size:15px;color:#ffffff;">%s</span>
            <span style="font-family:monospace;font-size:12px;color:#94a3b8;margin-left:6px;">/%s</span>
          </div>
          <a href="%s" style="font-size:12px;color:#38e1ff;text-decoration:none;font-weight:600;">Öffnen →</a>
        </div>
        <div style="padding:14px 16px;font-size:13px;color:#cbd5e1;">`),
			html.EscapeString(item.Project.Name),
			html.EscapeString(item.Project.Slug),
			html.EscapeString(projURL),
		)

		// 1. Deployments & Chocolatey Pushes
		if len(item.Deployments) > 0 || len(item.ChocoPushes) > 0 {
			fmt.Fprintf(&cardsHTML, `<div style="margin-bottom:10px;">`)
			for _, d := range item.Deployments {
				verTrans := d.VersionTag
				if d.PreviousVersionTag != "" && d.PreviousVersionTag != d.VersionTag {
					verTrans = d.PreviousVersionTag + " → " + d.VersionTag
				}
				badgeBg := "#059669"
				badgeTxt := "LIVE"
				if d.Status == "rolled_back" {
					badgeBg = "#ea580c"
					badgeTxt = "ROLLBACK"
				} else if d.Status == "failed" {
					badgeBg = "#dc2626"
					badgeTxt = tr("FEHLER")
				}
				reasonSuffix := ""
				if strings.TrimSpace(d.Reason) != "" {
					reasonSuffix = " – " + strings.TrimSpace(d.Reason)
				}
				fmt.Fprintf(&textBuf, tr("  [%s] Ziel %s: %s (von %s)%s\n"), badgeTxt, d.TargetName, verTrans, d.TriggeredByName, reasonSuffix)
				fmt.Fprintf(&cardsHTML, tr(`
            <div style="margin-bottom:6px;line-height:1.5;">
              <span style="display:inline-block;background:%s;color:#ffffff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:4px;margin-right:6px;">%s</span>
              <strong style="color:#f8fafc;">%s:</strong>
              <span style="font-family:monospace;color:#34d399;font-weight:600;">%s</span>
              <span style="font-size:11.5px;color:#94a3b8;"> (von %s%s)</span>
            </div>`),
					badgeBg, badgeTxt,
					html.EscapeString(d.TargetName),
					html.EscapeString(verTrans),
					html.EscapeString(d.TriggeredByName),
					html.EscapeString(reasonSuffix),
				)
			}
			for _, cp := range item.ChocoPushes {
				actor := cp.ChocoPushedBy
				if actor == "" {
					actor = cp.AuthorName
				}
				fmt.Fprintf(&textBuf, tr("  [CHOCO] Paket %s v%s gepusht (von %s)\n"), cp.ChocoPackageID, cp.ChocoPackageVersion, actor)
				fmt.Fprintf(&cardsHTML, tr(`
            <div style="margin-bottom:6px;line-height:1.5;">
              <span style="display:inline-block;background:#ea580c;color:#ffffff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:4px;margin-right:6px;">CHOCO</span>
              <span style="font-family:monospace;color:#fdba74;font-weight:600;">%s %s</span>
              <span style="font-size:11.5px;color:#94a3b8;"> ins Repository gepusht (von %s)</span>
            </div>`),
					html.EscapeString(cp.ChocoPackageID),
					html.EscapeString(cp.ChocoPackageVersion),
					html.EscapeString(actor),
				)
			}
			fmt.Fprintf(&cardsHTML, `</div>`)
		}

		// 2. Published Release Summaries & Change Notes
		if len(item.PublishedReleases) > 0 {
			fmt.Fprintf(&cardsHTML, `<div style="margin-bottom:10px;padding-top:4px;border-top:1px solid #121d35;">`)
			for _, r := range item.PublishedReleases {
				noteSnippet := compactChangeNote(r.ChangeNote, r.ChangeSummary)
				fmt.Fprintf(&textBuf, "  • Version %s (%s): %s\n", r.VersionTag, r.AuthorName, r.ChangeSummary)
				if noteSnippet != "" {
					fmt.Fprintf(&textBuf, "    Details: %s\n", strings.ReplaceAll(noteSnippet, "\n", " | "))
				}
				noteHTML := ""
				if noteSnippet != "" {
					noteHTML = fmt.Sprintf(`<div style="margin-top:4px;padding:7px 10px;background:#121d35;border-radius:6px;white-space:pre-wrap;font-family:monospace;font-size:11.5px;color:#cbd5e1;">%s</div>`, html.EscapeString(noteSnippet))
				}
				fmt.Fprintf(&cardsHTML, `
            <div style="margin-top:6px;">
              <span style="font-family:monospace;color:#7cebff;font-weight:700;">%s</span>
              <span style="color:#f8fafc;"> — %s</span>
              <span style="font-size:11.5px;color:#94a3b8;"> (%s)</span>
              %s
            </div>`,
					html.EscapeString(r.VersionTag),
					html.EscapeString(r.ChangeSummary),
					html.EscapeString(r.AuthorName),
					noteHTML,
				)
			}
			fmt.Fprintf(&cardsHTML, `</div>`)
		}

		// 3. Latest Open Draft awaiting review/commit
		if item.PendingDraft != nil {
			d := item.PendingDraft
			reviewURL := fmt.Sprintf("%s/projects/%s?release=%s", baseURL, item.Project.Slug, d.ID)
			noteSnippet := compactChangeNote(d.ChangeNote, d.ChangeSummary)
			fmt.Fprintf(&textBuf, tr("  [ENTWURF OFFEN] %s (%s): %s\n    Review & Freigabe: %s\n"), d.VersionTag, d.AuthorName, d.ChangeSummary, reviewURL)
			if noteSnippet != "" {
				fmt.Fprintf(&textBuf, "    Details: %s\n", strings.ReplaceAll(noteSnippet, "\n", " | "))
			}
			noteHTML := ""
			if noteSnippet != "" {
				noteHTML = fmt.Sprintf(`<div style="margin-top:6px;white-space:pre-wrap;font-family:monospace;font-size:11.5px;color:#cbd5e1;">%s</div>`, html.EscapeString(noteSnippet))
			}
			fmt.Fprintf(&cardsHTML, tr(`
          <div style="margin-top:8px;margin-bottom:10px;padding:10px 12px;background:#0c4a6e;border:1px solid #1f54d8;border-radius:8px;">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;">
              <div>
                <span style="display:inline-block;background:#1f54d8;color:#ffffff;font-size:10px;font-weight:700;padding:2px 7px;border-radius:4px;margin-right:6px;">ENTWURF OFFEN</span>
                <span style="font-family:monospace;color:#e0f2fe;font-weight:700;">%s</span>
                <span style="color:#f0f9ff;"> — %s</span>
                <span style="font-size:11.5px;color:#bae6fd;"> (%s)</span>
              </div>
              <a href="%s" style="font-size:12px;color:#7dd3fc;font-weight:600;text-decoration:underline;">Diff prüfen &amp; freigeben →</a>
            </div>
            %s
          </div>`),
				html.EscapeString(d.VersionTag),
				html.EscapeString(d.ChangeSummary),
				html.EscapeString(d.AuthorName),
				html.EscapeString(reviewURL),
				noteHTML,
			)
		}

		// 4. Net File Changes (+added / ~modified / -deleted + concrete paths)
		totalChangedFiles := len(item.AddedFiles) + len(item.ModifiedFiles) + len(item.DeletedFiles)
		if totalChangedFiles > 0 {
			fmt.Fprintf(&textBuf, tr("  Datei-Änderungen (netto): +%d neu, ~%d geändert, -%d entfernt\n"),
				len(item.AddedFiles), len(item.ModifiedFiles), len(item.DeletedFiles))

			type fileLine struct {
				prefix string
				color  string
				path   string
			}
			var lines []fileLine
			for _, p := range item.AddedFiles {
				lines = append(lines, fileLine{"+", "#34d399", p})
			}
			for _, p := range item.ModifiedFiles {
				lines = append(lines, fileLine{"~", "#fb923c", p})
			}
			for _, p := range item.DeletedFiles {
				lines = append(lines, fileLine{"-", "#f87171", p})
			}

			const maxPreviewFiles = 12
			shown := lines
			extra := 0
			if len(lines) > maxPreviewFiles {
				shown = lines[:maxPreviewFiles]
				extra = len(lines) - maxPreviewFiles
			}

			var fileListHTML strings.Builder
			for _, fl := range shown {
				fmt.Fprintf(&textBuf, "    %s %s\n", fl.prefix, fl.path)
				fmt.Fprintf(&fileListHTML, `<div style="color:%s;">%s %s</div>`,
					fl.color, html.EscapeString(fl.prefix), html.EscapeString(fl.path))
			}
			if extra > 0 {
				fmt.Fprintf(&textBuf, tr("    ... und %d weitere Dateien\n"), extra)
				fmt.Fprintf(&fileListHTML, tr(`<div style="color:#94a3b8;margin-top:2px;">… und %d weitere Datei%s (<a href="%s" style="color:#38e1ff;">alle im Diff ansehen</a>)</div>`),
					extra, plural(extra, "en"), html.EscapeString(projURL))
			}

			fmt.Fprintf(&cardsHTML, tr(`
          <div style="margin-top:8px;padding:9px 11px;background:#020617;border:1px solid #121d35;border-radius:6px;">
            <div style="font-size:11.5px;margin-bottom:5px;font-family:monospace;">
              <span style="color:#94a3b8;">Datei-Diff:</span>
              <span style="color:#34d399;margin-left:6px;">+%d neu</span> &bull;
              <span style="color:#fb923c;">~%d geändert</span> &bull;
              <span style="color:#f87171;">-%d entfernt</span>
            </div>
            <div style="font-family:monospace;font-size:11.5px;line-height:1.45;">%s</div>
          </div>`),
				len(item.AddedFiles), len(item.ModifiedFiles), len(item.DeletedFiles),
				fileListHTML.String(),
			)
		}

		fmt.Fprintf(&textBuf, "\n")
		fmt.Fprintf(&cardsHTML, `</div></div>`)
	}

	htmlBody := wrapCardHTML(
		"4h-Summary", "#2f6bff",
		fmt.Sprintf(tr("Änderungs-Übersicht (%s)"), windowLabel),
		tr("Hier ist die gebündelte Zusammenfassung aller produktiven Commits, Paket-Updates und aktuellen Entwürfe aus dem letzten Intervall:"),
		cardsHTML.String(),
		brand.Name()+tr(" Dashboard öffnen"), baseURL,
		brand.Name()+tr(" • Gebündelte Zusammenfassung (keine E-Mail bei Inaktivität)"),
	)

	return Message{
		To:       to,
		Subject:  subject,
		TextBody: textBuf.String(),
		HTMLBody: htmlBody,
	}
}

func compactChangeNote(note, summary string) string {
	n := strings.TrimSpace(note)
	if n == "" || strings.EqualFold(n, strings.TrimSpace(summary)) {
		return ""
	}
	var kept []string
	for _, rawLine := range strings.Split(n, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		kept = append(kept, line)
		if len(kept) >= 5 {
			break
		}
	}
	joined := strings.Join(kept, "\n")
	if len(joined) > 420 {
		joined = joined[:420] + "…"
	}
	return joined
}
