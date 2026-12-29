package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/releasevault/releasevault/server/internal/db"
	"github.com/releasevault/releasevault/server/internal/mailer"
	"golang.org/x/crypto/bcrypt"
)

// --- Auth Handlers ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.isSameOriginRequest(r) {
		writeError(w, http.StatusForbidden, "Cross-Site-Anfrage blockiert (CSRF-Schutz)")
		return
	}
	if s.Config.ProxyAuth {
		writeError(w, http.StatusForbidden, "Die Anmeldung erfolgt über das Login von C'RMM")
		return
	}
	ip := clientIP(r)
	if s.loginLimiter != nil {
		if ok, retryAfter := s.loginLimiter.Allow(ip); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			s.Store.AddAudit("system", "", ip, "auth.login_rate_limited", "user", "", "too many failed login attempts", ip)
			writeError(w, http.StatusTooManyRequests, "Zu viele fehlgeschlagene Anmeldeversuche. Bitte in wenigen Minuten erneut versuchen.")
			return
		}
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	u, err := s.Store.GetUserByUsername(req.Username)
	if err != nil || !u.IsActive {
		if s.loginLimiter != nil {
			s.loginLimiter.RecordFailure(ip)
		}
		s.Store.AddAudit("system", "", req.Username, "auth.login_failed", "user", "", "invalid username or inactive", ip)
		writeError(w, http.StatusUnauthorized, "Benutzername oder Passwort ungültig")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(req.Password)); err != nil {
		if s.loginLimiter != nil {
			s.loginLimiter.RecordFailure(ip)
		}
		s.Store.AddAudit("user", u.ID, u.Username, "auth.login_failed", "user", u.ID, "wrong password", ip)
		writeError(w, http.StatusUnauthorized, "Benutzername oder Passwort ungültig")
		return
	}
	if s.loginLimiter != nil {
		s.loginLimiter.Reset(ip)
	}
	const sessionMaxLifetime = 12 * time.Hour
	raw, err := s.Store.CreateSession(u.ID, ip, r.UserAgent(), sessionMaxLifetime)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "Session konnte nicht erstellt werden")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    raw,
		Path:     s.cookiePath(),
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sessionMaxLifetime.Seconds()),
	})
	s.Store.AddAudit("user", u.ID, u.Username, "auth.login", "user", u.ID, "role="+u.Role, ip)
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !s.isSameOriginRequest(r) {
		writeError(w, http.StatusForbidden, "Cross-Site-Anfrage blockiert (CSRF-Schutz)")
		return
	}
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		_ = s.Store.DeleteSession(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     s.cookiePath(),
		HttpOnly: true,
		Secure:   isHTTPS(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	res := map[string]any{
		"actor_type":  p.ActorType,
		"actor_name":  p.ActorName,
		"global_role": p.GlobalRole,
		"user":        p.User,
		"token":       p.Token,
		"public_url":  s.effectivePublicURL(r),
		"sso":         s.Config.ProxyAuth,
	}
	if p.HasGlobalRole(db.RoleAdmin) {
		res["using_fallback_key_file"] = s.Store.UsingFallbackKeyFile
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleChangeOwnPassword(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	if p.User == nil {
		writeError(w, http.StatusForbidden, "Nur für Benutzerkonten verfügbar")
		return
	}
	if s.Config.ProxyAuth {
		writeError(w, http.StatusForbidden, "Passwörter werden im Login von C'RMM verwaltet")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(p.User.PasswordHash), []byte(req.CurrentPassword)); err != nil {
		writeError(w, http.StatusUnauthorized, "Aktuelles Passwort ist falsch")
		return
	}
	keepSession := ""
	if c, err := r.Cookie(sessionCookieName); err == nil {
		keepSession = c.Value
	}
	if err := s.Store.UpdatePasswordKeepSession(p.User.ID, req.NewPassword, keepSession); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "user.password_changed", "user", p.User.ID, "", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "updated"})
}

// --- Dashboard ---

func (s *Server) handleDashboard(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	allProjects, err := s.Store.ListProjects()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	visible := []db.Project{}
	visibleIDs := map[string]bool{}
	for _, proj := range allProjects {
		role := p.EffectiveProjectRole(s.Store, proj.ID)
		if db.RoleRank(role) >= db.RoleRank(db.RoleViewer) {
			proj.EffectiveRole = role
			visible = append(visible, proj)
			visibleIDs[proj.ID] = true
		}
	}

	agents, _ := s.Store.ListAgents()
	onlineMap := s.Hub.OnlineAgentIDs()
	onlineAgents := 0
	for i := range agents {
		agents[i].Online = onlineMap[agents[i].ID]
		if agents[i].Online {
			onlineAgents++
		}
	}

	recentDeps, _ := s.Store.ListRecentDeployments(20)
	filteredDeps := []db.Deployment{}
	for _, d := range recentDeps {
		if visibleIDs[d.ProjectID] {
			filteredDeps = append(filteredDeps, d)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"projects":           visible,
		"agents":             agents,
		"recent_deployments": filteredDeps,
		"stats": map[string]int{
			"projects":      len(visible),
			"agents_total":  len(agents),
			"agents_online": onlineAgents,
		},
	})
}

// --- Users & RBAC Management (Admin only) ---

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.Store.ListUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": users})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	var req struct {
		Username                   string `json:"username"`
		DisplayName                string `json:"display_name"`
		Email                      string `json:"email"`
		Password                   string `json:"password"`
		Role                       string `json:"role"`
		RestrictToAssignedProjects bool   `json:"restrict_to_assigned_projects"`
		SendWelcomeEmail           *bool  `json:"send_welcome_email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	u, err := s.Store.CreateUser(req.Username, req.DisplayName, req.Email, req.Password, req.Role, req.RestrictToAssignedProjects)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "user.created", "user", u.ID, "username="+u.Username+" role="+u.Role, clientIP(r))
	sendWelcome := true
	if req.SendWelcomeEmail != nil {
		sendWelcome = *req.SendWelcomeEmail
	}
	if sendWelcome {
		s.notifyWelcomeUserAsync(u, req.Password, s.effectivePublicURL(r), p.ActorName, false)
	}
	writeJSON(w, http.StatusCreated, map[string]any{"user": u})
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	id := r.PathValue("id")
	existing, err := s.Store.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "Benutzer nicht gefunden")
		return
	}
	var req struct {
		DisplayName                string `json:"display_name"`
		Email                      string `json:"email"`
		Role                       string `json:"role"`
		IsActive                   bool   `json:"is_active"`
		RestrictToAssignedProjects bool   `json:"restrict_to_assigned_projects"`
		NewPassword                string `json:"new_password"`
		SendCredentialsEmail       bool   `json:"send_credentials_email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	// Guard: never remove/demote the last active admin
	if existing.Role == db.RoleAdmin && existing.IsActive && (req.Role != db.RoleAdmin || !req.IsActive) {
		cnt, _ := s.Store.CountActiveAdmins()
		if cnt <= 1 {
			writeError(w, http.StatusBadRequest, "Der letzte aktive Administrator kann nicht herabgestuft oder deaktiviert werden")
			return
		}
	}
	u, err := s.Store.UpdateUser(id, req.DisplayName, req.Email, req.Role, req.IsActive, req.RestrictToAssignedProjects, req.NewPassword)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "user.updated", "user", u.ID, "role="+u.Role+" active="+strconv.FormatBool(u.IsActive), clientIP(r))
	if req.SendCredentialsEmail && strings.TrimSpace(req.NewPassword) != "" {
		s.notifyWelcomeUserAsync(u, req.NewPassword, s.effectivePublicURL(r), p.ActorName, true)
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": u})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	id := r.PathValue("id")
	if p.User != nil && p.User.ID == id {
		writeError(w, http.StatusBadRequest, "Eigenes Benutzerkonto kann nicht gelöscht werden")
		return
	}
	existing, err := s.Store.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "Benutzer nicht gefunden")
		return
	}
	if existing.Role == db.RoleAdmin && existing.IsActive {
		cnt, _ := s.Store.CountActiveAdmins()
		if cnt <= 1 {
			writeError(w, http.StatusBadRequest, "Der letzte aktive Administrator kann nicht gelöscht werden")
			return
		}
	}
	if err := s.Store.DeleteUser(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "user.deleted", "user", id, "username="+existing.Username, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func (s *Server) handleGetUserPermissions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	perms, err := s.Store.GetUserPermissions(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"permissions": perms})
}

func (s *Server) handleSetUserPermissions(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	id := r.PathValue("id")
	targetUser, err := s.Store.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusNotFound, "Benutzer nicht gefunden")
		return
	}
	var req struct {
		Permissions     map[string]string `json:"permissions"` // project_id -> role ("none"|"viewer"|"editor"|"releaser"|"admin"|"inherit")
		SendInviteEmail *bool             `json:"send_invite_email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}

	// Capture effective roles BEFORE update to detect newly granted/upgraded project permissions
	allProjects, _ := s.Store.ListProjects()
	beforeRole := map[string]string{}
	for _, pr := range allProjects {
		beforeRole[pr.ID] = s.Store.ResolveUserProjectRole(targetUser, pr.ID)
	}

	if err := s.Store.SetUserPermissions(id, req.Permissions); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "user.permissions_updated", "user", id, "", clientIP(r))

	sendInvite := true
	if req.SendInviteEmail != nil {
		sendInvite = *req.SendInviteEmail
	}
	if sendInvite {
		var granted []mailer.GrantedProjectItem
		for _, pr := range allProjects {
			after := s.Store.ResolveUserProjectRole(targetUser, pr.ID)
			if db.RoleRank(after) >= db.RoleRank(db.RoleViewer) && db.RoleRank(after) > db.RoleRank(beforeRole[pr.ID]) {
				granted = append(granted, mailer.GrantedProjectItem{
					Name: pr.Name,
					Slug: pr.Slug,
					Role: after,
				})
			}
		}
		if len(granted) > 0 {
			s.notifyProjectAccessAsync(targetUser, granted, s.effectivePublicURL(r), p.ActorName)
		}
	}

	perms, _ := s.Store.GetUserPermissions(id)
	writeJSON(w, http.StatusOK, map[string]any{"permissions": perms})
}

// --- API Tokens ---

func (s *Server) handleListTokens(w http.ResponseWriter, r *http.Request) {
	tokens, err := s.Store.ListAPITokens()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	var req struct {
		Name        string  `json:"name"`
		Role        string  `json:"role"`
		ProjectID   *string `json:"project_id"`
		ExpiresDays int     `json:"expires_days"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		writeError(w, http.StatusBadRequest, "Token-Name erforderlich")
		return
	}
	if req.ProjectID != nil && strings.TrimSpace(*req.ProjectID) == "" {
		req.ProjectID = nil
	}
	var exp *time.Time
	if req.ExpiresDays > 0 {
		t := time.Now().UTC().Add(time.Duration(req.ExpiresDays) * 24 * time.Hour)
		exp = &t
	}
	tok, raw, err := s.Store.CreateAPIToken(req.Name, req.Role, req.ProjectID, p.ActorName, exp)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "token.created", "api_token", tok.ID, "name="+tok.Name+" role="+tok.Role, clientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{"token": tok, "raw_token": raw})
}

func (s *Server) handleDeleteToken(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	id := r.PathValue("id")
	if err := s.Store.DeleteAPIToken(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "token.deleted", "api_token", id, "", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

// --- Audit Logs ---

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request) {
	limit := 150
	if q := r.URL.Query().Get("limit"); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}
	logs, err := s.Store.ListAuditLogs(limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

// --- Agents ---

func (s *Server) handleListAgents(w http.ResponseWriter, r *http.Request) {
	agents, err := s.Store.ListAgents()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	onlineMap := s.Hub.OnlineAgentIDs()
	for i := range agents {
		agents[i].Online = onlineMap[agents[i].ID]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"agents":     agents,
		"public_url": s.effectivePublicURL(r),
	})
}

func (s *Server) handleCreateAgent(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}
	a, raw, err := s.Store.CreateAgent(req.Name)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "agent.created", "agent", a.ID, "name="+a.Name, clientIP(r))
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent":      a,
		"raw_token":  raw,
		"public_url": s.effectivePublicURL(r),
	})
}

func (s *Server) handleRotateAgentToken(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	id := r.PathValue("id")
	raw, err := s.Store.RotateAgentToken(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Hub.DisconnectAgent(id)
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "agent.token_rotated", "agent", id, "", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"raw_token": raw, "public_url": s.effectivePublicURL(r)})
}

func (s *Server) handleDeleteAgent(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	id := r.PathValue("id")
	s.Hub.DisconnectAgent(id)
	if err := s.Store.DeleteAgent(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "agent.deleted", "agent", id, "", clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}
