package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/releasevault/releasevault/pkg/manifest"
	"github.com/releasevault/releasevault/server/internal/db"
	"github.com/releasevault/releasevault/server/internal/gitimport"
)

// --- Projects ---

func (s *Server) handleListProjects(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	all, err := s.Store.ListProjects()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := []db.Project{}
	for _, proj := range all {
		role := p.EffectiveProjectRole(s.Store, proj.ID)
		if db.RoleRank(role) >= db.RoleRank(db.RoleViewer) {
			proj.EffectiveRole = role
			out = append(out, proj)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"projects": out})
}

func (s *Server) handleCreateProject(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	var req struct {
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Description string `json:"description"`
		ProjectType string `json:"project_type"`
		GitRepoURL  string `json:"git_repo_url"`
		GitBranch   string `json:"git_branch"`
		GitToken    string `json:"git_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "Projektname erforderlich")
		return
	}
	if strings.TrimSpace(req.GitRepoURL) != "" {
		if err := gitimport.ValidateRepoURL(req.GitRepoURL); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := gitimport.ValidateBranch(req.GitBranch); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	proj := &db.Project{
		Slug:        req.Slug,
		Name:        strings.TrimSpace(req.Name),
		Description: req.Description,
		ProjectType: req.ProjectType,
		GitRepoURL:  strings.TrimSpace(req.GitRepoURL),
		GitBranch:   strings.TrimSpace(req.GitBranch),
		GitToken:    req.GitToken,
		CreatedBy:   p.ActorName,
	}
	if err := s.Store.CreateProject(proj); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// If creator is restricted to assigned projects, automatically grant them their role on the new project
	if p.User != nil && p.User.RestrictToAssignedProjects && p.User.Role != db.RoleAdmin {
		existing, _ := s.Store.GetUserPermissions(p.User.ID)
		perms := map[string]string{proj.ID: p.User.Role}
		for _, ep := range existing {
			perms[ep.ProjectID] = ep.Role
		}
		_ = s.Store.SetUserPermissions(p.User.ID, perms)
	}
	proj.EffectiveRole = p.EffectiveProjectRole(s.Store, proj.ID)
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "project.created", "project", proj.Slug, proj.Name, clientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{"project": proj})
}

func (s *Server) handleGetProject(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	proj, err := s.Store.GetProjectBySlug(r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	eff := p.EffectiveProjectRole(s.Store, proj.ID)
	if db.RoleRank(eff) < db.RoleRank(db.RoleViewer) {
		writeError(w, http.StatusForbidden, "Kein Zugriff auf dieses Projekt")
		return
	}
	proj.EffectiveRole = eff
	targets, _ := s.Store.ListTargetsByProject(proj.ID)
	online := s.Hub.OnlineAgentIDs()
	for i := range targets {
		if targets[i].AgentID != nil {
			targets[i].AgentOnline = online[*targets[i].AgentID]
		}
	}
	releases, _ := s.Store.ListReleases(proj.ID)
	deployments, _ := s.Store.ListDeploymentsByProject(proj.ID, 30)
	protMap, _ := s.Store.ProtectedReleaseIDs(proj.ID)
	protIDs := make([]string, 0, len(protMap))
	for id := range protMap {
		protIDs = append(protIDs, id)
	}
	chocoCfg, _ := s.Store.GetChocoRepoSettings()
	chocoReady := chocoCfg != nil && chocoCfg.Enabled && chocoCfg.RepoURL != "" && chocoCfg.HasAPIKey
	chocoRepoURL := ""
	if chocoCfg != nil {
		chocoRepoURL = chocoCfg.RepoURL
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"project":               proj,
		"targets":               targets,
		"releases":              releases,
		"deployments":           deployments,
		"protected_release_ids": protIDs,
		"public_url":            s.effectivePublicURL(r),
		"choco_repo_configured": chocoReady,
		"choco_repo_url":        chocoRepoURL,
	})
}

func (s *Server) handleUpdateProject(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	proj, err := s.Store.GetProjectBySlug(r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, proj.ID, db.RoleEditor) {
		writeError(w, http.StatusForbidden, "Schreibrechte (editor+) für dieses Projekt erforderlich")
		return
	}
	var req struct {
		Name           string `json:"name"`
		Description    string `json:"description"`
		ProjectType    string `json:"project_type"`
		GitRepoURL     string `json:"git_repo_url"`
		GitBranch      string `json:"git_branch"`
		GitToken       string `json:"git_token"`
		UpdateGitToken bool   `json:"update_git_token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	req.GitRepoURL = strings.TrimSpace(req.GitRepoURL)
	req.GitBranch = strings.TrimSpace(req.GitBranch)
	if req.GitRepoURL != "" {
		if err := gitimport.ValidateRepoURL(req.GitRepoURL); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := gitimport.ValidateBranch(req.GitBranch); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated, err := s.Store.UpdateProject(proj.ID, req.Name, req.Description, req.ProjectType, req.GitRepoURL, req.GitBranch, req.GitToken, req.UpdateGitToken)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated.EffectiveRole = p.EffectiveProjectRole(s.Store, updated.ID)
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "project.updated", "project", updated.Slug, "", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"project": updated})
}

func (s *Server) handleDeleteProject(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	proj, err := s.Store.GetProjectBySlug(r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	if err := s.Store.DeleteProject(proj.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = s.Artifacts.DeleteProjectDir(proj.Slug)
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "project.deleted", "project", proj.Slug, "", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- Targets ---

func (s *Server) handleListTargets(w http.ResponseWriter, r *http.Request) {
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
	targets, err := s.Store.ListTargetsByProject(proj.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	online := s.Hub.OnlineAgentIDs()
	for i := range targets {
		if targets[i].AgentID != nil {
			targets[i].AgentOnline = online[*targets[i].AgentID]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"targets": targets})
}

func validateOptionalSSHFingerprint(fp string) (string, error) {
	trimmed := strings.TrimSpace(fp)
	if trimmed == "" {
		return "", nil
	}
	if !strings.HasPrefix(trimmed, "SHA256:") || len(trimmed) < 16 || strings.ContainsAny(trimmed, " \t\r\n") {
		return "", errors.New("ungültiger SSH-Host-Key-Fingerprint (erwartet Format 'SHA256:...')")
	}
	return trimmed, nil
}

func (s *Server) handleCreateTarget(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	proj, err := s.Store.GetProjectBySlug(r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, proj.ID, db.RoleAdmin) {
		writeError(w, http.StatusForbidden, "Administratorrechte (admin) erforderlich zum Anlegen von Zielsystemen & Hooks")
		return
	}
	var req struct {
		Name                   string   `json:"name"`
		Environment            string   `json:"environment"`
		ConnectionType         string   `json:"connection_type"`
		AgentID                *string  `json:"agent_id"`
		SSHHost                string   `json:"ssh_host"`
		SSHPort                int      `json:"ssh_port"`
		SSHUser                string   `json:"ssh_user"`
		SSHAuthType            string   `json:"ssh_auth_type"`
		SSHSecret              string   `json:"ssh_secret"`
		SSHHostFingerprint     string   `json:"ssh_host_fingerprint"`
		Strategy               string   `json:"strategy"`
		DeployRoot             string   `json:"deploy_root"`
		SharedPaths            []string `json:"shared_paths"`
		ProtectedPaths         []string `json:"protected_paths"`
		PreSwitchCmd           string   `json:"pre_switch_cmd"`
		PostSwitchCmd          string   `json:"post_switch_cmd"`
		HealthcheckType        string   `json:"healthcheck_type"`
		HealthcheckTarget      string   `json:"healthcheck_target"`
		HealthcheckTimeout     int      `json:"healthcheck_timeout"`
		HealthcheckRetries     int      `json:"healthcheck_retries"`
		HealthcheckInsecureTLS bool     `json:"healthcheck_insecure_tls"`
		AutoRollback           bool     `json:"auto_rollback"`
		RequireWeb2FA          bool     `json:"require_web_2fa"`
		KeepReleases           int      `json:"keep_releases"`
		ComposeFile            string   `json:"compose_file"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" || strings.TrimSpace(req.DeployRoot) == "" {
		writeError(w, http.StatusBadRequest, "Ziel-Name und Deploy-Pfad sind erforderlich")
		return
	}
	fp, err := validateOptionalSSHFingerprint(req.SSHHostFingerprint)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.AgentID != nil && strings.TrimSpace(*req.AgentID) == "" {
		req.AgentID = nil
	}
	t := &db.Target{
		ProjectID:              proj.ID,
		Name:                   strings.TrimSpace(req.Name),
		Environment:            req.Environment,
		ConnectionType:         req.ConnectionType,
		AgentID:                req.AgentID,
		SSHHost:                strings.TrimSpace(req.SSHHost),
		SSHPort:                req.SSHPort,
		SSHUser:                req.SSHUser,
		SSHAuthType:            req.SSHAuthType,
		SSHSecret:              req.SSHSecret,
		SSHHostFingerprint:     fp,
		Strategy:               req.Strategy,
		DeployRoot:             strings.TrimSpace(req.DeployRoot),
		SharedPaths:            req.SharedPaths,
		ProtectedPaths:         req.ProtectedPaths,
		PreSwitchCmd:           req.PreSwitchCmd,
		PostSwitchCmd:          req.PostSwitchCmd,
		HealthcheckType:        req.HealthcheckType,
		HealthcheckTarget:      req.HealthcheckTarget,
		HealthcheckTimeout:     req.HealthcheckTimeout,
		HealthcheckRetries:     req.HealthcheckRetries,
		HealthcheckInsecureTLS: req.HealthcheckInsecureTLS,
		AutoRollback:           req.AutoRollback,
		RequireWeb2FA:          req.RequireWeb2FA,
		KeepReleases:           req.KeepReleases,
		ComposeFile:            req.ComposeFile,
	}
	if err := s.Store.CreateTarget(t); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	auditDetails, _ := json.Marshal(map[string]any{
		"target":                   proj.Slug + "/" + t.Name,
		"deploy_root":              t.DeployRoot,
		"pre_switch_cmd":           t.PreSwitchCmd,
		"post_switch_cmd":          t.PostSwitchCmd,
		"ssh_host_fingerprint":     t.SSHHostFingerprint,
		"healthcheck_insecure_tls": t.HealthcheckInsecureTLS,
	})
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "target.created", "target", t.ID, string(auditDetails), clientIP(r))
	created, _ := s.Store.GetTargetByID(t.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"target": created})
}

func (s *Server) handleUpdateTarget(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	existing, err := s.Store.GetTargetByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Ziel nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, existing.ProjectID, db.RoleAdmin) {
		writeError(w, http.StatusForbidden, "Administratorrechte (admin) erforderlich zum Bearbeiten von Zielsystemen & Hooks")
		return
	}
	var req struct {
		Name                   string   `json:"name"`
		Environment            string   `json:"environment"`
		ConnectionType         string   `json:"connection_type"`
		AgentID                *string  `json:"agent_id"`
		SSHHost                string   `json:"ssh_host"`
		SSHPort                int      `json:"ssh_port"`
		SSHUser                string   `json:"ssh_user"`
		SSHAuthType            string   `json:"ssh_auth_type"`
		SSHSecret              string   `json:"ssh_secret"`
		UpdateSSHSecret        bool     `json:"update_ssh_secret"`
		SSHHostFingerprint     *string  `json:"ssh_host_fingerprint"`
		Strategy               string   `json:"strategy"`
		DeployRoot             string   `json:"deploy_root"`
		SharedPaths            []string `json:"shared_paths"`
		ProtectedPaths         []string `json:"protected_paths"`
		PreSwitchCmd           string   `json:"pre_switch_cmd"`
		PostSwitchCmd          string   `json:"post_switch_cmd"`
		HealthcheckType        string   `json:"healthcheck_type"`
		HealthcheckTarget      string   `json:"healthcheck_target"`
		HealthcheckTimeout     int      `json:"healthcheck_timeout"`
		HealthcheckRetries     int      `json:"healthcheck_retries"`
		HealthcheckInsecureTLS bool     `json:"healthcheck_insecure_tls"`
		AutoRollback           bool     `json:"auto_rollback"`
		RequireWeb2FA          bool     `json:"require_web_2fa"`
		KeepReleases           int      `json:"keep_releases"`
		ComposeFile            string   `json:"compose_file"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	if req.AgentID != nil && strings.TrimSpace(*req.AgentID) == "" {
		req.AgentID = nil
	}
	oldPre := existing.PreSwitchCmd
	oldPost := existing.PostSwitchCmd
	oldRoot := existing.DeployRoot
	oldInsecureTLS := existing.HealthcheckInsecureTLS

	sshHostChanged := strings.TrimSpace(existing.SSHHost) != strings.TrimSpace(req.SSHHost) ||
		(req.SSHPort > 0 && existing.SSHPort != req.SSHPort)

	if req.SSHHostFingerprint != nil {
		fp, err := validateOptionalSSHFingerprint(*req.SSHHostFingerprint)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		existing.SSHHostFingerprint = fp
	} else if sshHostChanged {
		existing.SSHHostFingerprint = ""
	}

	existing.Name = strings.TrimSpace(req.Name)
	existing.Environment = req.Environment
	existing.ConnectionType = req.ConnectionType
	existing.AgentID = req.AgentID
	existing.SSHHost = strings.TrimSpace(req.SSHHost)
	existing.SSHPort = req.SSHPort
	existing.SSHUser = req.SSHUser
	existing.SSHAuthType = req.SSHAuthType
	if req.UpdateSSHSecret {
		existing.SSHSecret = req.SSHSecret
	}
	existing.Strategy = req.Strategy
	existing.DeployRoot = strings.TrimSpace(req.DeployRoot)
	existing.SharedPaths = req.SharedPaths
	existing.ProtectedPaths = req.ProtectedPaths
	existing.PreSwitchCmd = req.PreSwitchCmd
	existing.PostSwitchCmd = req.PostSwitchCmd
	existing.HealthcheckType = req.HealthcheckType
	existing.HealthcheckTarget = req.HealthcheckTarget
	existing.HealthcheckTimeout = req.HealthcheckTimeout
	existing.HealthcheckRetries = req.HealthcheckRetries
	existing.HealthcheckInsecureTLS = req.HealthcheckInsecureTLS
	existing.AutoRollback = req.AutoRollback
	existing.RequireWeb2FA = req.RequireWeb2FA
	existing.KeepReleases = req.KeepReleases
	existing.ComposeFile = req.ComposeFile

	if err := s.Store.UpdateTarget(existing, req.UpdateSSHSecret); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	changes := map[string]any{"name": existing.Name}
	if oldPre != existing.PreSwitchCmd {
		changes["pre_switch_cmd"] = map[string]string{"old": oldPre, "new": existing.PreSwitchCmd}
	}
	if oldPost != existing.PostSwitchCmd {
		changes["post_switch_cmd"] = map[string]string{"old": oldPost, "new": existing.PostSwitchCmd}
	}
	if oldRoot != existing.DeployRoot {
		changes["deploy_root"] = map[string]string{"old": oldRoot, "new": existing.DeployRoot}
	}
	if oldInsecureTLS != existing.HealthcheckInsecureTLS {
		changes["healthcheck_insecure_tls"] = map[string]bool{"old": oldInsecureTLS, "new": existing.HealthcheckInsecureTLS}
	}
	changeBytes, _ := json.Marshal(changes)
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "target.updated", "target", existing.ID, string(changeBytes), clientIP(r))
	updated, _ := s.Store.GetTargetByID(existing.ID)
	writeJSON(w, http.StatusOK, map[string]any{"target": updated})
}

func (s *Server) handleDeleteTarget(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	existing, err := s.Store.GetTargetByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Ziel nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, existing.ProjectID, db.RoleAdmin) {
		writeError(w, http.StatusForbidden, "Administratorrechte (admin) erforderlich zum Löschen von Zielsystemen")
		return
	}
	if err := s.Store.DeleteTarget(existing.ID); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "target.deleted", "target", existing.ID, existing.Name, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleResetTargetSSHKey(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	existing, err := s.Store.GetTargetByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Ziel nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, existing.ProjectID, db.RoleAdmin) {
		writeError(w, http.StatusForbidden, "Administratorrechte (admin) erforderlich zum Zurücksetzen von SSH-Host-Keys")
		return
	}
	if err := s.Store.SetTargetSSHHostFingerprint(existing.ID, ""); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "target.ssh_key_reset", "target", existing.ID, existing.Name, clientIP(r))
	updated, _ := s.Store.GetTargetByID(existing.ID)
	writeJSON(w, http.StatusOK, map[string]any{"target": updated})
}

// --- Releases & Diffs ---

func (s *Server) handleListReleases(w http.ResponseWriter, r *http.Request) {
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
	releases, err := s.Store.ListReleases(proj.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"releases": releases})
}

func (s *Server) handleLatestManifest(w http.ResponseWriter, r *http.Request) {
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
	rel, err := s.Store.GetLatestRelease(proj.ID)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"release": nil, "manifest": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"release_id":  rel.ID,
		"version_tag": rel.VersionTag,
		"manifest":    rel.ManifestJSON,
	})
}

func (s *Server) handleUploadRelease(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	proj, err := s.Store.GetProjectBySlug(r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, proj.ID, db.RoleEditor) {
		writeError(w, http.StatusForbidden, "Schreibrechte (editor+) erforderlich um neue Versionen einzureichen")
		return
	}

	if s.uploadSem != nil {
		select {
		case s.uploadSem <- struct{}{}:
			defer func() { <-s.uploadSem }()
		default:
			writeError(w, http.StatusTooManyRequests, "Zu viele parallele Release-Uploads aktiv – bitte kurz warten und erneut versuchen")
			return
		}
	}

	maxUploadMB := maxUploadLimitMB()
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadMB<<20) // default up to 1 GB upload (supports embedded Chocolatey .msi/.exe installers)
	if err := r.ParseMultipartForm(32 << 20); err != nil {   // buffer 32 MB in RAM, spill larger archives cleanly to temp disk
		writeError(w, http.StatusBadRequest, fmt.Sprintf("Multipart-Upload fehlgeschlagen (max. %d MB): %v", maxUploadMB, err))
		return
	}
	file, _, err := r.FormFile("archive")
	if err != nil {
		writeError(w, http.StatusBadRequest, "Feld 'archive' (.tar.gz) fehlt")
		return
	}
	defer file.Close()

	versionTag := strings.TrimSpace(r.FormValue("version_tag"))
	if versionTag == "" {
		versionTag = "v" + time.Now().UTC().Format("2006.01.02-150405")
	}
	changeSummary := strings.TrimSpace(r.FormValue("change_summary"))
	changeNote := r.FormValue("change_note")
	sourceType := strings.TrimSpace(r.FormValue("source_type"))
	if sourceType == "" {
		if p.ActorType == "api_token" {
			sourceType = "cli"
		} else {
			sourceType = "upload"
		}
	}
	gitCommit := strings.TrimSpace(r.FormValue("git_commit"))

	releaseID := uuid.NewString()
	relFile, sha, size, m, err := s.Artifacts.SaveArchive(proj.Slug, releaseID, file)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	// Compute diff summary against previous release
	var prevManifest *manifest.Manifest
	if prev, err := s.Store.GetLatestRelease(proj.ID); err == nil {
		prevManifest, _ = manifest.ParseJSON(prev.ManifestJSON)
	}
	diffSummary := manifest.Diff(prevManifest, m)
	diffBytes, _ := json.Marshal(diffSummary)
	manifestBytes, _ := json.Marshal(m)

	if changeSummary == "" {
		changeSummary = fmt.Sprintf("+%d neu, ~%d geändert, -%d entfernt", len(diffSummary.Added), len(diffSummary.Modified), len(diffSummary.Deleted))
	}

	authorType := "user"
	if p.ActorType == "api_token" {
		authorType = "ai_token"
	}

	rel := &db.Release{
		ID:              releaseID,
		ProjectID:       proj.ID,
		VersionTag:      versionTag,
		Status:          "draft",
		ChangeSummary:   changeSummary,
		ChangeNote:      changeNote,
		AuthorName:      p.ActorName,
		AuthorType:      authorType,
		SourceType:      sourceType,
		GitCommit:       gitCommit,
		ArchiveFilename: relFile,
		ArchiveSHA256:   sha,
		ArchiveSize:     size,
		ManifestJSON:    manifestBytes,
		DiffSummaryJSON: diffBytes,
		TotalFiles:      m.TotalFiles,
		TotalBytes:      m.TotalBytes,
	}
	if err := s.Store.CreateRelease(rel); err != nil {
		writeError(w, http.StatusBadRequest, "Release konnte nicht gespeichert werden (Version evtl. doppelt): "+err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "release.created", "release", rel.ID,
		fmt.Sprintf("project=%s version=%s source=%s", proj.Slug, rel.VersionTag, rel.SourceType), clientIP(r))
	s.notifyReleaseCreatedAsync(proj, rel, len(diffSummary.Added), len(diffSummary.Modified), len(diffSummary.Deleted), s.effectivePublicURL(r))

	reviewURL := fmt.Sprintf("%s/projects/%s?release=%s", s.effectivePublicURL(r), proj.Slug, rel.ID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"release":    rel,
		"diff":       diffSummary,
		"review_url": reviewURL,
	})
}

func (s *Server) handleGitImportRelease(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	proj, err := s.Store.GetProjectBySlug(r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, proj.ID, db.RoleEditor) {
		writeError(w, http.StatusForbidden, "Schreibrechte (editor+) erforderlich")
		return
	}
	if proj.GitRepoURL == "" {
		writeError(w, http.StatusBadRequest, "Kein Git-Repository im Projekt konfiguriert")
		return
	}

	var req struct {
		Branch        string `json:"branch"`
		VersionTag    string `json:"version_tag"`
		ChangeSummary string `json:"change_summary"`
		ChangeNote    string `json:"change_note"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	branch := strings.TrimSpace(req.Branch)
	if branch == "" {
		branch = proj.GitBranch
	}

	imp, err := gitimport.CloneSnapshot(r.Context(), proj.GitRepoURL, branch, proj.GitToken)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer imp.Cleanup()

	releaseID := uuid.NewString()
	relFile, sha, size, m, err := s.Artifacts.SaveFromDir(proj.Slug, releaseID, imp.Dir, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	versionTag := strings.TrimSpace(req.VersionTag)
	if versionTag == "" {
		versionTag = "git-" + time.Now().UTC().Format("20060102-1504") + "-" + imp.CommitHash[:min(7, len(imp.CommitHash))]
	}
	summary := strings.TrimSpace(req.ChangeSummary)
	if summary == "" {
		firstLine := strings.Split(imp.CommitMessage, "\n")[0]
		summary = firstLine
	}
	note := req.ChangeNote
	if strings.TrimSpace(note) == "" {
		note = fmt.Sprintf("## Git-Import (`%s` @ `%s`)\n\n%s", branch, imp.CommitHash, imp.CommitMessage)
	}

	var prevManifest *manifest.Manifest
	if prev, err := s.Store.GetLatestRelease(proj.ID); err == nil {
		prevManifest, _ = manifest.ParseJSON(prev.ManifestJSON)
	}
	diffSummary := manifest.Diff(prevManifest, m)
	diffBytes, _ := json.Marshal(diffSummary)
	manifestBytes, _ := json.Marshal(m)

	rel := &db.Release{
		ID:              releaseID,
		ProjectID:       proj.ID,
		VersionTag:      versionTag,
		Status:          "draft",
		ChangeSummary:   summary,
		ChangeNote:      note,
		AuthorName:      p.ActorName,
		AuthorType:      "git",
		SourceType:      "git",
		GitCommit:       imp.CommitHash,
		ArchiveFilename: relFile,
		ArchiveSHA256:   sha,
		ArchiveSize:     size,
		ManifestJSON:    manifestBytes,
		DiffSummaryJSON: diffBytes,
		TotalFiles:      m.TotalFiles,
		TotalBytes:      m.TotalBytes,
	}
	if err := s.Store.CreateRelease(rel); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "release.git_imported", "release", rel.ID,
		fmt.Sprintf("project=%s branch=%s commit=%s", proj.Slug, branch, imp.CommitHash), clientIP(r))
	s.notifyReleaseCreatedAsync(proj, rel, len(diffSummary.Added), len(diffSummary.Modified), len(diffSummary.Deleted), s.effectivePublicURL(r))
	writeJSON(w, http.StatusCreated, map[string]any{"release": rel, "diff": diffSummary})
}

func (s *Server) handleGetRelease(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	rel, err := s.Store.GetReleaseByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Release nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, rel.ProjectID, db.RoleViewer) {
		writeError(w, http.StatusForbidden, "Kein Zugriff")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"release": rel})
}

func (s *Server) handleUpdateRelease(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	rel, err := s.Store.GetReleaseByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Release nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, rel.ProjectID, db.RoleEditor) {
		writeError(w, http.StatusForbidden, "Schreibrechte (editor+) erforderlich")
		return
	}
	var req struct {
		ChangeSummary string `json:"change_summary"`
		ChangeNote    string `json:"change_note"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	updated, err := s.Store.UpdateReleaseNote(rel.ID, req.ChangeSummary, req.ChangeNote)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "release.note_updated", "release", rel.ID, rel.VersionTag, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"release": updated})
}

func (s *Server) handleDownloadRelease(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	rel, err := s.Store.GetReleaseByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Release nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, rel.ProjectID, db.RoleViewer) {
		writeError(w, http.StatusForbidden, "Kein Zugriff")
		return
	}
	if rel.Status == "archived" || !s.Artifacts.Exists(rel.ArchiveFilename) {
		writeError(w, http.StatusNotFound, "Das Archiv dieser Version wurde bereits zur Speicherfreigabe bereinigt")
		return
	}
	full := s.Artifacts.Path(rel.ArchiveFilename)
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", rel.VersionTag+".tar.gz"))
	http.ServeFile(w, r, full)
}

func (s *Server) handleDeleteRelease(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	rel, err := s.Store.GetReleaseByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Release nicht gefunden")
		return
	}
	depCount, err := s.Store.CountDeploymentsByRelease(rel.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Undeployed drafts can be discarded by editor+; deployed releases can be archived by releaser+
	if depCount == 0 {
		if !p.HasProjectRole(s.Store, rel.ProjectID, db.RoleEditor) {
			writeError(w, http.StatusForbidden, "Schreibrechte (editor+) erforderlich um Entwürfe zu verwerfen")
			return
		}
		deleted, err := s.Store.DeleteDraftRelease(rel.ID)
		if err != nil {
			if errors.Is(err, db.ErrReleaseProtected) {
				writeError(w, http.StatusConflict, err.Error())
				return
			}
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		_ = s.Artifacts.DeleteArchive(deleted.ArchiveFilename)
		s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "release.deleted", "release", deleted.ID, deleted.VersionTag, clientIP(r))
		writeJSON(w, http.StatusOK, map[string]any{
			"status":      "deleted",
			"freed_bytes": deleted.ArchiveSize,
		})
		return
	}

	if !p.HasProjectRole(s.Store, rel.ProjectID, db.RoleReleaser) {
		writeError(w, http.StatusForbidden, "Veröffentlichungsrechte (releaser+) erforderlich um veröffentlichte Archive zu bereinigen")
		return
	}
	if rel.Status == "archived" {
		writeJSON(w, http.StatusOK, map[string]any{"status": "archived", "freed_bytes": 0})
		return
	}
	archived, err := s.Store.ArchiveRelease(rel.ID)
	if err != nil {
		if errors.Is(err, db.ErrReleaseProtected) {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = s.Artifacts.DeleteArchive(archived.ArchiveFilename)
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "release.archived", "release", archived.ID, archived.VersionTag, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "archived",
		"freed_bytes": archived.ArchiveSize,
	})
}

func (s *Server) handlePruneProjectReleases(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	proj, err := s.Store.GetProjectBySlug(r.PathValue("slug"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, proj.ID, db.RoleReleaser) {
		writeError(w, http.StatusForbidden, "Veröffentlichungsrechte (releaser+) erforderlich")
		return
	}
	var req struct {
		KeepReleases int `json:"keep_releases"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	keep := req.KeepReleases
	if keep <= 0 {
		keep = 10
	}
	if keep > 500 {
		keep = 500
	}

	pruned, err := s.Store.PruneProjectReleases(proj.ID, keep)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var freedBytes int64
	for _, rel := range pruned {
		_ = s.Artifacts.DeleteArchive(rel.ArchiveFilename)
		freedBytes += rel.ArchiveSize
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "project.releases_pruned", "project", proj.Slug,
		fmt.Sprintf("keep=%d pruned=%d freed=%d", keep, len(pruned), freedBytes), clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{
		"pruned_count": len(pruned),
		"freed_bytes":  freedBytes,
	})
}

func (s *Server) handleProjectDiff(w http.ResponseWriter, r *http.Request) {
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
	fromID := r.URL.Query().Get("from")
	toID := r.URL.Query().Get("to")
	filePath := r.URL.Query().Get("file")

	if toID == "" {
		writeError(w, http.StatusBadRequest, "Parameter 'to' erforderlich")
		return
	}
	toRel, err := s.Store.GetReleaseByID(toID)
	if err != nil || toRel.ProjectID != proj.ID {
		writeError(w, http.StatusNotFound, "Ziel-Release nicht gefunden")
		return
	}
	var fromRel *db.Release
	var fromManifest *manifest.Manifest
	if fromID != "" {
		fromRel, err = s.Store.GetReleaseByID(fromID)
		if err != nil || fromRel.ProjectID != proj.ID {
			writeError(w, http.StatusNotFound, "Quell-Release nicht gefunden")
			return
		}
		fromManifest, _ = manifest.ParseJSON(fromRel.ManifestJSON)
	}
	toManifest, _ := manifest.ParseJSON(toRel.ManifestJSON)

	if filePath != "" {
		oldArchive := ""
		if fromRel != nil {
			oldArchive = fromRel.ArchiveFilename
		}
		fd, err := s.Artifacts.ComputeFileLineDiff(oldArchive, toRel.ArchiveFilename, filePath)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"file_diff": fd})
		return
	}

	diffRes := manifest.Diff(fromManifest, toManifest)
	writeJSON(w, http.StatusOK, map[string]any{
		"from_release": fromRel,
		"to_release":   toRel,
		"diff":         diffRes,
	})
}
