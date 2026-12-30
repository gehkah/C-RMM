package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/releasevault/releasevault/pkg/archive"
	"github.com/releasevault/releasevault/server/internal/db"
	"github.com/releasevault/releasevault/server/internal/mailer"
)

// --- SMTP Settings Handlers (Admin only) ---

func (s *Server) handleGetSMTPSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.Store.GetSMTPSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"smtp": cfg})
}

func (s *Server) handleSaveSMTPSettings(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	var req struct {
		Enabled                 bool   `json:"enabled"`
		Host                    string `json:"host"`
		Port                    int    `json:"port"`
		TLSMode                 string `json:"tls_mode"`
		InsecureSkipVerify      bool   `json:"insecure_skip_verify"`
		Username                string `json:"username"`
		Password                string `json:"password"`
		UpdatePassword          bool   `json:"update_password"`
		FromAddress             string `json:"from_address"`
		FromName                string `json:"from_name"`
		DeliveryMode            string `json:"delivery_mode"`
		DigestIntervalHours     int    `json:"digest_interval_hours"`
		ImmediateAlertOnFailure *bool  `json:"immediate_alert_on_failure"`
		NotifyWelcomeUser       bool   `json:"notify_welcome_user"`
		NotifyProjectAccess     bool   `json:"notify_project_access"`
		NotifyReleaseCreated    bool   `json:"notify_release_created"`
		NotifyDeploymentResult  bool   `json:"notify_deployment_result"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	immFail := true
	if req.ImmediateAlertOnFailure != nil {
		immFail = *req.ImmediateAlertOnFailure
	}
	in := &db.SMTPSettings{
		Enabled:                 req.Enabled,
		Host:                    req.Host,
		Port:                    req.Port,
		TLSMode:                 req.TLSMode,
		InsecureSkipVerify:      req.InsecureSkipVerify,
		Username:                req.Username,
		FromAddress:             req.FromAddress,
		FromName:                req.FromName,
		DeliveryMode:            req.DeliveryMode,
		DigestIntervalHours:     req.DigestIntervalHours,
		ImmediateAlertOnFailure: immFail,
		NotifyWelcomeUser:       req.NotifyWelcomeUser,
		NotifyProjectAccess:     req.NotifyProjectAccess,
		NotifyReleaseCreated:    req.NotifyReleaseCreated,
		NotifyDeploymentResult:  req.NotifyDeploymentResult,
	}
	saved, err := s.Store.SaveSMTPSettings(in, req.Password, req.UpdatePassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "settings.smtp_updated", "system_settings", "smtp_config",
		fmt.Sprintf("enabled=%v host=%s:%d tls=%s mode=%s interval=%dh insecure_skip_verify=%v",
			saved.Enabled, saved.Host, saved.Port, saved.TLSMode, saved.DeliveryMode, saved.DigestIntervalHours, saved.InsecureSkipVerify), clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"smtp": saved})
}

func (s *Server) handleTestSMTPSettings(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	var req struct {
		ToEmail string `json:"to_email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	to := strings.TrimSpace(req.ToEmail)
	if to == "" && p.User != nil {
		to = strings.TrimSpace(p.User.Email)
	}
	if to == "" || !strings.Contains(to, "@") {
		writeError(w, http.StatusBadRequest, "Bitte eine gültige Empfänger-E-Mail-Adresse angeben")
		return
	}
	cfg, err := s.Store.GetSMTPSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	// Allow testing even before toggling 'Enabled', as long as Host & FromAddress are filled
	testCfg := *cfg
	testCfg.Enabled = true
	pubURL := s.effectivePublicURL(r)
	msg := mailer.BuildTestMessage(to, pubURL, p.ActorName)
	if err := mailer.Send(&testCfg, msg); err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "settings.smtp_tested", "system_settings", "smtp_config", "to="+to, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent", "to": to})
}

// --- Antigravity Workspace (.zip) Download Handlers ---

func (s *Server) handleDownloadReleaseWorkspaceZip(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	rel, err := s.Store.GetReleaseByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Release nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, rel.ProjectID, db.RoleViewer) {
		writeError(w, http.StatusForbidden, "Kein Zugriff auf dieses Projekt")
		return
	}
	proj, err := s.Store.GetProjectByID(rel.ProjectID)
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	s.serveWorkspaceZip(w, r, proj, rel)
}

func (s *Server) handleDownloadProjectWorkspaceZip(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	proj, err := s.Store.GetProjectBySlug(r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, proj.ID, db.RoleViewer) {
		writeError(w, http.StatusForbidden, "Kein Zugriff auf dieses Projekt")
		return
	}

	var rel *db.Release
	if relID := strings.TrimSpace(r.URL.Query().Get("release_id")); relID != "" {
		rel, err = s.Store.GetReleaseByID(relID)
		if err != nil || rel.ProjectID != proj.ID {
			writeError(w, http.StatusNotFound, "Angeforderte Version nicht gefunden")
			return
		}
	} else {
		rel, err = s.Store.GetPreferredProjectRelease(proj.ID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeError(w, http.StatusNotFound, "Dieses Projekt enthält noch keine herunterladbare Version")
				return
			}
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.serveWorkspaceZip(w, r, proj, rel)
}

func (s *Server) serveWorkspaceZip(w http.ResponseWriter, r *http.Request, proj *db.Project, rel *db.Release) {
	if rel.Status == "archived" || !s.Artifacts.Exists(rel.ArchiveFilename) {
		writeError(w, http.StatusNotFound, "Das Archiv dieser Version wurde bereits zur Speicherfreigabe bereinigt")
		return
	}
	filename := fmt.Sprintf("%s-%s-workspace.zip", proj.Slug, rel.VersionTag)
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w.Header().Set("X-ReleaseVault-Version", rel.VersionTag)
	w.Header().Set("X-ReleaseVault-SHA256", rel.ArchiveSHA256)

	err := s.Artifacts.StreamWorkspaceZip(w, rel.ArchiveFilename, archive.WorkspaceMeta{
		ProjectName: proj.Name,
		ProjectSlug: proj.Slug,
		VersionTag:  rel.VersionTag,
		PublicURL:   s.effectivePublicURL(r),
		German:      germanWanted(r),
	})
	if err != nil {
		log.Printf("[workspace-zip] Fehler beim Streamen für %s@%s: %v", proj.Slug, rel.VersionTag, err)
	}
}

// --- Async Email Notification Dispatchers ---

func (s *Server) notifyWelcomeUserAsync(u *db.User, initialPassword, publicURL, actorName string, isReset bool) {
	if u == nil || !strings.Contains(u.Email, "@") {
		return
	}
	uCopy := *u
	go func() {
		cfg, err := s.Store.GetSMTPSettings()
		if err != nil || !cfg.Enabled || !cfg.NotifyWelcomeUser {
			return
		}
		msg := mailer.BuildWelcomeUserMessage(&uCopy, initialPassword, publicURL, actorName, isReset)
		if err := mailer.Send(cfg, msg); err != nil {
			log.Printf("[mailer] Willkommens-Mail an %s fehlgeschlagen: %v", uCopy.Email, err)
		}
	}()
}

func (s *Server) notifyProjectAccessAsync(u *db.User, items []mailer.GrantedProjectItem, publicURL, actorName string) {
	if u == nil || !strings.Contains(u.Email, "@") || len(items) == 0 {
		return
	}
	uCopy := *u
	itemsCopy := append([]mailer.GrantedProjectItem(nil), items...)
	go func() {
		cfg, err := s.Store.GetSMTPSettings()
		if err != nil || !cfg.Enabled || !cfg.NotifyProjectAccess {
			return
		}
		msg := mailer.BuildProjectAccessMessage(&uCopy, itemsCopy, publicURL, actorName)
		if err := mailer.Send(cfg, msg); err != nil {
			log.Printf("[mailer] Projekt-Freigabe-Mail an %s fehlgeschlagen: %v", uCopy.Email, err)
		}
	}()
}

func (s *Server) notifyReleaseCreatedAsync(proj *db.Project, rel *db.Release, added, modified, deleted int, publicURL string) {
	if proj == nil || rel == nil {
		return
	}
	projCopy := *proj
	relCopy := *rel
	go func() {
		cfg, err := s.Store.GetSMTPSettings()
		if err != nil || !cfg.Enabled || !cfg.NotifyReleaseCreated {
			return
		}
		// In digest mode (default), drafts are bundled into the 4-hour summary email instead of spamming immediately.
		if cfg.DeliveryMode != "instant" {
			return
		}
		users, err := s.Store.ListProjectRecipients(projCopy.ID)
		if err != nil || len(users) == 0 {
			return
		}
		emails := make([]string, 0, len(users))
		for _, u := range users {
			emails = append(emails, u.Email)
		}
		msg := mailer.BuildReleaseCreatedMessage(emails, &projCopy, &relCopy, added, modified, deleted, publicURL)
		if err := mailer.Send(cfg, msg); err != nil {
			log.Printf("[mailer] Release-Benachrichtigung für %s@%s fehlgeschlagen: %v", projCopy.Slug, relCopy.VersionTag, err)
		}
	}()
}

func (s *Server) notifyDeploymentResultAsync(depID string) {
	go func() {
		cfg, err := s.Store.GetSMTPSettings()
		if err != nil || !cfg.Enabled || !cfg.NotifyDeploymentResult {
			return
		}
		dep, err := s.Store.GetDeploymentByID(depID)
		if err != nil {
			return
		}
		// In digest mode (default), successful rollouts ("active") are bundled into the 4h summary,
		// while failures ("failed") and auto-rollbacks ("rolled_back") still trigger an immediate alert if enabled.
		if cfg.DeliveryMode != "instant" {
			isFailureOrRollback := dep.Status == "failed" || dep.Status == "rolled_back"
			if !isFailureOrRollback || !cfg.ImmediateAlertOnFailure {
				return
			}
		}
		proj, err := s.Store.GetProjectByID(dep.ProjectID)
		if err != nil {
			return
		}
		users, err := s.Store.ListProjectRecipients(proj.ID)
		if err != nil || len(users) == 0 {
			return
		}
		emails := make([]string, 0, len(users))
		for _, u := range users {
			emails = append(emails, u.Email)
		}
		pubURL := s.backgroundPublicURL()
		msg := mailer.BuildDeploymentResultMessage(emails, proj, dep, pubURL)
		if err := mailer.Send(cfg, msg); err != nil {
			log.Printf("[mailer] Deployment-Benachrichtigung (%s) fehlgeschlagen: %v", depID, err)
		}
	}()
}

// CurrentDigestSlotStart returns the start of the current fixed local-time slot
// (for intervalHours=4: 00:00, 04:00, 08:00, 12:00, 16:00, 20:00 in time.Local).
func CurrentDigestSlotStart(now time.Time, intervalHours int) time.Time {
	if intervalHours <= 0 || intervalHours > 24 {
		intervalHours = 4
	}
	loc := now.In(time.Local)
	slotHour := (loc.Hour() / intervalHours) * intervalHours
	return time.Date(loc.Year(), loc.Month(), loc.Day(), slotHour, 0, 0, 0, loc.Location()).UTC()
}

func (s *Server) runDigestSchedulerLoop() {
	// Initialize digest_last_sent_at on first upgrade so we don't send historical releases from weeks ago
	if last, err := s.Store.GetDigestLastSentAt(); err == nil && last == nil {
		cfg, _ := s.Store.GetSMTPSettings()
		hours := 4
		if cfg != nil && cfg.DigestIntervalHours > 0 {
			hours = cfg.DigestIntervalHours
		}
		_ = s.Store.SetDigestLastSentAt(CurrentDigestSlotStart(time.Now(), hours))
	}

	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for now := range ticker.C {
		s.CheckAndSendScheduledDigest(now)
	}
}

// CheckAndSendScheduledDigest checks whether a fixed interval boundary (e.g. 08:00, 12:00, 16:00, 20:00)
// has been crossed since digest_last_sent_at and dispatches per-recipient summaries if changes occurred.
func (s *Server) CheckAndSendScheduledDigest(now time.Time) {
	cfg, err := s.Store.GetSMTPSettings()
	if err != nil || !cfg.Enabled || cfg.DeliveryMode == "instant" {
		return
	}
	slotStart := CurrentDigestSlotStart(now, cfg.DigestIntervalHours)
	lastSent, err := s.Store.GetDigestLastSentAt()
	if err != nil {
		return
	}
	if lastSent == nil {
		_ = s.Store.SetDigestLastSentAt(slotStart)
		return
	}
	if !slotStart.After(*lastSent) {
		return
	}
	_, _, err = s.DispatchDigestWindow(*lastSent, slotStart, s.backgroundPublicURL())
	if err != nil {
		log.Printf("[mailer] 4h-Summary-Versand fehlgeschlagen: %v", err)
	}
}

// DispatchDigestWindow collects changes in (since, until], sends RBAC-filtered summary emails
// (sending nothing if no changes occurred), and advances digest_last_sent_at to until.
func (s *Server) DispatchDigestWindow(since, until time.Time, publicURL string) (sentRecipients int, changedProjects int, err error) {
	s.digestMu.Lock()
	defer s.digestMu.Unlock()

	cfg, err := s.Store.GetSMTPSettings()
	if err != nil {
		return 0, 0, err
	}
	if !cfg.Enabled {
		return 0, 0, errors.New("E-Mail-Versand ist in den SMTP-Einstellungen nicht aktiviert")
	}

	act, err := s.Store.CollectDigestActivity(since, until, cfg.NotifyReleaseCreated, cfg.NotifyDeploymentResult)
	if err != nil {
		return 0, 0, err
	}
	if len(act.Projects) == 0 {
		// Nothing happened in this window -> advance watermark silently without sending any email!
		_ = s.Store.SetDigestLastSentAt(until)
		return 0, 0, nil
	}

	users, err := s.Store.ListUsers()
	if err != nil {
		return 0, len(act.Projects), err
	}

	type recipientGroup struct {
		emails   []string
		projects []db.DigestProjectActivity
	}
	groups := map[string]*recipientGroup{}
	var groupOrder []string

	for _, u := range users {
		email := strings.TrimSpace(u.Email)
		if !u.IsActive || email == "" || !strings.Contains(email, "@") {
			continue
		}
		var visible []db.DigestProjectActivity
		var keyParts []string
		for _, pa := range act.Projects {
			if db.RoleRank(s.Store.ResolveUserProjectRole(&u, pa.Project.ID)) >= db.RoleRank(db.RoleViewer) {
				visible = append(visible, pa)
				keyParts = append(keyParts, pa.Project.ID)
			}
		}
		if len(visible) == 0 {
			continue
		}
		key := strings.Join(keyParts, ",")
		g, ok := groups[key]
		if !ok {
			g = &recipientGroup{projects: visible}
			groups[key] = g
			groupOrder = append(groupOrder, key)
		}
		g.emails = append(g.emails, email)
	}

	var firstSendErr error
	for _, key := range groupOrder {
		g := groups[key]
		subAct := &db.DigestActivity{
			Since:    act.Since,
			Until:    act.Until,
			Projects: g.projects,
		}
		msg := mailer.BuildDigestSummaryMessage(g.emails, subAct, publicURL)
		if sErr := mailer.Send(cfg, msg); sErr != nil {
			if firstSendErr == nil {
				firstSendErr = sErr
			}
		} else {
			sentRecipients += len(g.emails)
		}
	}

	if firstSendErr != nil && sentRecipients == 0 {
		return 0, len(act.Projects), firstSendErr
	}

	_ = s.Store.SetDigestLastSentAt(until)
	return sentRecipients, len(act.Projects), firstSendErr
}

func (s *Server) handleSendDigestNow(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	cfg, err := s.Store.GetSMTPSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now().UTC()
	var since time.Time
	if last, _ := s.Store.GetDigestLastSentAt(); last != nil && last.Before(now) {
		since = *last
	} else {
		hours := cfg.DigestIntervalHours
		if hours <= 0 {
			hours = 4
		}
		since = now.Add(-time.Duration(hours) * time.Hour)
	}

	rcpts, projs, err := s.DispatchDigestWindow(since, now, s.effectivePublicURL(r))
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	if projs == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":           "no_changes",
			"changed_projects": 0,
			"sent_recipients":  0,
			"message":          "Keine neuen Änderungen seit der letzten Summary vorhanden – es wurde keine E-Mail versendet.",
		})
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "settings.digest_sent_manual", "system_settings", "smtp_config",
		fmt.Sprintf("projects=%d recipients=%d", projs, rcpts), clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "sent",
		"changed_projects": projs,
		"sent_recipients":  rcpts,
		"message":          fmt.Sprintf("Summary-Mail (%d geänderte Projekte) erfolgreich an %d Empfänger versendet.", projs, rcpts),
	})
}
