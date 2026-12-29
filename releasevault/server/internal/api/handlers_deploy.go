package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/releasevault/releasevault/pkg/protocol"
	"github.com/releasevault/releasevault/server/internal/db"
	"github.com/releasevault/releasevault/server/internal/sshrunner"
)

func (s *Server) handleTriggerDeploy(w http.ResponseWriter, r *http.Request) {
	s.triggerTargetAction(w, r, "deploy")
}

func (s *Server) handleTriggerRestore(w http.ResponseWriter, r *http.Request) {
	s.triggerTargetAction(w, r, "restore")
}

func (s *Server) triggerTargetAction(w http.ResponseWriter, r *http.Request, action string) {
	p := getPrincipal(r)
	target, err := s.Store.GetTargetByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Zielsystem nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, target.ProjectID, db.RoleReleaser) {
		writeError(w, http.StatusForbidden, "Veröffentlichungsrechte (releaser+) erforderlich für Commit/Restore")
		return
	}
	if target.RequireWeb2FA && p.ActorType != "user" {
		s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "target."+action+".blocked_2fa", "target", target.ID,
			fmt.Sprintf("target=%s require_web_2fa=true blocked non-interactive token", target.Name), clientIP(r))
		writeError(w, http.StatusForbidden, "Dieses Zielsystem erfordert eine interaktive 2FA-Freigabe im Web-Browser (kein Direkt-Commit per API-/Tray-Token erlaubt)")
		return
	}
	proj, err := s.Store.GetProjectByID(target.ProjectID)
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}

	var req struct {
		ReleaseID            string `json:"release_id"`
		Reason               string `json:"reason"`
		UsePreSnapshotBackup string `json:"use_pre_snapshot_backup"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	rel, err := s.Store.GetReleaseByID(req.ReleaseID)
	if err != nil || rel.ProjectID != proj.ID {
		writeError(w, http.StatusNotFound, "Release nicht gefunden")
		return
	}
	if rel.Status == "archived" || !s.Artifacts.Exists(rel.ArchiveFilename) {
		writeError(w, http.StatusConflict, "Das Archiv dieser Version wurde bereits zur Speicherfreigabe bereinigt und steht nicht mehr für Deployments zur Verfügung")
		return
	}

	if target.ConnectionType == "agent" {
		if target.AgentID == nil || *target.AgentID == "" {
			writeError(w, http.StatusBadRequest, "Diesem Ziel ist kein Agent zugewiesen")
			return
		}
		if !s.Hub.IsOnline(*target.AgentID) {
			writeError(w, http.StatusConflict, "Der zugewiesene Agent ist aktuell offline")
			return
		}
	}

	dep := &db.Deployment{
		ID:                uuid.NewString(),
		ProjectID:         proj.ID,
		TargetID:          target.ID,
		ReleaseID:         rel.ID,
		PreviousReleaseID: target.ActiveReleaseID,
		Action:            action,
		Reason:            strings.TrimSpace(req.Reason),
		Status:            "running",
		TriggeredByName:   p.ActorName,
		LogsText:          fmt.Sprintf("[%s] [INFO] %s gestartet von %s für %s → Ziel '%s' (%s)\n", time.Now().UTC().Format("15:04:05"), strings.ToUpper(action), p.ActorName, rel.VersionTag, target.Name, target.Strategy),
	}
	if err := s.Store.CreateDeployment(dep); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "target."+action, "deployment", dep.ID,
		fmt.Sprintf("project=%s target=%s version=%s reason=%s", proj.Slug, target.Name, rel.VersionTag, dep.Reason), clientIP(r))

	if target.ConnectionType == "ssh" {
		// Execute asynchronously via SSH runner and stream logs through the same Hub
		go func() {
			logf := func(level, msg string) {
				s.OnDeployLog(protocol.LogChunkPayload{
					DeploymentID: dep.ID,
					Timestamp:    time.Now().UTC(),
					Level:        level,
					Message:      msg,
				})
			}
			saveFP := func(fp string) error {
				return s.Store.SetTargetSSHHostFingerprint(target.ID, fp)
			}
			res := sshrunner.Execute(target, rel, s.Artifacts.Path(rel.ArchiveFilename), action, logf, saveFP)
			res.DeploymentID = dep.ID
			s.OnDeployResult(res)
		}()
	} else {
		cmd := protocol.DeployCommandPayload{
			DeploymentID:  dep.ID,
			Action:        action,
			ProjectSlug:   proj.Slug,
			TargetID:      target.ID,
			ReleaseID:     rel.ID,
			VersionTag:    rel.VersionTag,
			ArchivePath:   "/api/v1/agent/artifacts/" + rel.ID,
			ArchiveSHA256: rel.ArchiveSHA256,
			Config: protocol.TargetConfig{
				Strategy:               target.Strategy,
				DeployRoot:             target.DeployRoot,
				SharedPaths:            target.SharedPaths,
				ProtectedPaths:         target.ProtectedPaths,
				PreSwitchCmd:           target.PreSwitchCmd,
				PostSwitchCmd:          target.PostSwitchCmd,
				HealthcheckType:        target.HealthcheckType,
				HealthcheckTarget:      target.HealthcheckTarget,
				HealthcheckTimeout:     target.HealthcheckTimeout,
				HealthcheckRetries:     target.HealthcheckRetries,
				HealthcheckInsecureTLS: target.HealthcheckInsecureTLS,
				AutoRollback:           target.AutoRollback,
				KeepReleases:           target.KeepReleases,
				ComposeFile:            target.ComposeFile,
				UsePreSnapshotBackup:   req.UsePreSnapshotBackup,
			},
		}
		if err := s.Hub.SendDeployCommand(*target.AgentID, cmd); err != nil {
			_ = s.Store.CompleteDeployment(dep.ID, "failed", nil, "", nil, err.Error(), 0)
			writeError(w, http.StatusConflict, "Befehl konnte nicht an Agent gesendet werden: "+err.Error())
			return
		}
	}

	fullDep, _ := s.Store.GetDeploymentByID(dep.ID)
	writeJSON(w, http.StatusAccepted, map[string]any{"deployment": fullDep})
}

func (s *Server) handleListDeployments(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	proj, err := s.Store.GetProjectBySlug(r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, proj.ID, db.RoleViewer) {
		writeError(w, http.StatusForbidden, "Kein Zugriff")
		return
	}
	deps, err := s.Store.ListDeploymentsByProject(proj.ID, 50)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deployments": deps})
}

func (s *Server) handleGetDeployment(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	dep, err := s.Store.GetDeploymentByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Deployment nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, dep.ProjectID, db.RoleViewer) {
		writeError(w, http.StatusForbidden, "Kein Zugriff")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deployment": dep})
}

func (s *Server) handleStreamDeploymentLogs(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	dep, err := s.Store.GetDeploymentByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Deployment nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, dep.ProjectID, db.RoleViewer) {
		writeError(w, http.StatusForbidden, "Kein Zugriff")
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "Streaming nicht unterstützt")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // Important for Nginx Proxy Manager!

	// Send existing logs first
	for _, line := range strings.Split(strings.TrimRight(dep.LogsText, "\n"), "\n") {
		if line != "" {
			data, _ := json.Marshal(map[string]any{"type": "log", "line": line})
			fmt.Fprintf(w, "data: %s\n\n", data)
		}
	}
	flusher.Flush()

	if dep.Status != "running" && dep.Status != "pending" {
		data, _ := json.Marshal(map[string]any{"type": "done", "status": dep.Status})
		fmt.Fprintf(w, "data: %s\n\n", data)
		flusher.Flush()
		return
	}

	ch, cancel := s.Hub.SubscribeLogs(dep.ID)
	defer cancel()

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case ev := <-ch:
			data, _ := json.Marshal(ev)
			fmt.Fprintf(w, "data: %s\n\n", data)
			flusher.Flush()
			if ev.Done {
				return
			}
		case <-ticker.C:
			fmt.Fprintf(w, ": ping\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

// --- Agent WebSocket & Artifact Endpoint ---

func (s *Server) authenticateAgentRequest(r *http.Request) (*db.Agent, error) {
	raw := ""
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		raw = strings.TrimSpace(authz[7:])
	}
	if raw == "" {
		raw = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	if raw == "" {
		return nil, fmt.Errorf("missing agent token")
	}
	return s.Store.AuthenticateAgent(raw)
}

func (s *Server) handleAgentWS(w http.ResponseWriter, r *http.Request) {
	agent, err := s.authenticateAgentRequest(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Ungültiges Agent-Token")
		return
	}
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	s.Hub.RegisterAgent(agent.ID, conn)
}

func (s *Server) handleAgentDownloadArtifact(w http.ResponseWriter, r *http.Request) {
	agent, err := s.authenticateAgentRequest(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "Ungültiges Agent-Token")
		return
	}
	rel, err := s.Store.GetReleaseByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Release nicht gefunden")
		return
	}
	allowed, err := s.Store.CanAgentAccessRelease(agent.ID, rel.ID)
	if err != nil || !allowed {
		s.Store.AddAudit("agent", agent.ID, "Agent/"+agent.Name, "agent.unauthorized_artifact_access", "release", rel.ID, "cross-project artifact download blocked", clientIP(r))
		writeError(w, http.StatusForbidden, "Dieser Agent ist nicht für das Projekt dieses Releases freigegeben")
		return
	}
	if rel.Status == "archived" || !s.Artifacts.Exists(rel.ArchiveFilename) {
		writeError(w, http.StatusNotFound, "Release-Archiv nicht mehr auf dem Server vorhanden")
		return
	}
	w.Header().Set("X-ReleaseVault-SHA256", rel.ArchiveSHA256)
	http.ServeFile(w, r, s.Artifacts.Path(rel.ArchiveFilename))
}
