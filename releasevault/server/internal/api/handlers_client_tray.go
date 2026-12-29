package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/releasevault/releasevault/server/internal/db"
)

// requireAPIToken strictly authenticates 256-bit Bearer API tokens (rvt_...) and
// intentionally ignores browser session cookies so /api/v1/client/* endpoints are
// immune to browser CSRF and safe for native desktop / System-Tray clients.
func (s *Server) requireAPIToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if !strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			writeError(w, http.StatusUnauthorized, "Bearer API-Token (rvt_...) erforderlich")
			return
		}
		raw := strings.TrimSpace(authz[7:])
		if raw == "" {
			writeError(w, http.StatusUnauthorized, "Leeres API-Token")
			return
		}
		tok, err := s.Store.AuthenticateAPIToken(raw)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "Ungültiges oder abgelaufenes API-Token")
			return
		}
		s.recordClientPresence(r, tok)
		p := &Principal{
			ActorType:  "api_token",
			ActorID:    tok.ID,
			ActorName:  "Token: " + tok.Name,
			GlobalRole: tok.Role,
			Token:      tok,
		}
		next(w, r.WithContext(withPrincipal(r.Context(), p)))
	}
}

type clientProjectItem struct {
	db.Project
	Targets []db.Target `json:"targets"`
}

// handleClientWorkspace returns all projects (plus their targets and effective roles)
// accessible to the caller's API token in a single round-trip for ReleaseVaultTray.exe.
func (s *Server) handleClientWorkspace(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	allProjects, err := s.Store.ListProjects()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	onlineMap := s.Hub.OnlineAgentIDs()
	items := make([]clientProjectItem, 0, len(allProjects))

	for _, proj := range allProjects {
		eff := p.EffectiveProjectRole(s.Store, proj.ID)
		if db.RoleRank(eff) < db.RoleRank(db.RoleViewer) {
			continue
		}
		proj.EffectiveRole = eff
		targets, _ := s.Store.ListTargetsByProject(proj.ID)
		for i := range targets {
			if targets[i].AgentID != nil {
				targets[i].AgentOnline = onlineMap[*targets[i].AgentID]
			}
		}
		if targets == nil {
			targets = []db.Target{}
		}
		items = append(items, clientProjectItem{
			Project: proj,
			Targets: targets,
		})
	}

	tokenProjectSlug := ""
	if p.Token != nil {
		tokenProjectSlug = p.Token.ProjectSlug
	}

	chocoCfg, _ := s.Store.GetChocoRepoSettings()
	chocoReady := chocoCfg != nil && chocoCfg.Enabled && chocoCfg.RepoURL != "" && chocoCfg.HasAPIKey
	chocoRepoURL := ""
	if chocoCfg != nil {
		chocoRepoURL = chocoCfg.RepoURL
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"actor_name":            p.ActorName,
		"global_role":           p.GlobalRole,
		"token_project_slug":    tokenProjectSlug,
		"public_url":            s.effectivePublicURL(r),
		"choco_repo_configured": chocoReady,
		"choco_repo_url":        chocoRepoURL,
		"projects":              items,
	})
}

// handleClientCreateProject allows creating a new project directly from ReleaseVaultTray.exe
// using a global editor/releaser/admin API token.
func (s *Server) handleClientCreateProject(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	if p.Token != nil && p.Token.ProjectID != nil {
		writeError(w, http.StatusForbidden, "Dieses API-Token ist auf ein einzelnes Projekt beschränkt und darf keine neuen Projekte anlegen")
		return
	}
	if !p.HasGlobalRole(db.RoleEditor) {
		writeError(w, http.StatusForbidden, "Schreibrechte (editor+) erforderlich, um neue Projekte anzulegen")
		return
	}

	var req struct {
		Name        string `json:"name"`
		Slug        string `json:"slug"`
		Description string `json:"description"`
		ProjectType string `json:"project_type"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "Projektname erforderlich")
		return
	}
	proj := &db.Project{
		Slug:        strings.TrimSpace(req.Slug),
		Name:        strings.TrimSpace(req.Name),
		Description: strings.TrimSpace(req.Description),
		ProjectType: strings.TrimSpace(req.ProjectType),
		CreatedBy:   p.ActorName,
	}
	if err := s.Store.CreateProject(proj); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	proj.EffectiveRole = p.EffectiveProjectRole(s.Store, proj.ID)
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "project.created", "project", proj.Slug, proj.Name+" (via tray)", clientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{"project": proj})
}
