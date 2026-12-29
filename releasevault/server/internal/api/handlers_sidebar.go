package api

import (
	"net/http"
	"strings"
	"time"

	"github.com/releasevault/releasevault/server/internal/db"
)

// recordClientPresence records live telemetry for ReleaseVaultTray.exe and CLI API token connections.
func (s *Server) recordClientPresence(r *http.Request, tok *db.APIToken) {
	if tok == nil || r == nil {
		return
	}
	ua := strings.TrimSpace(r.Header.Get("User-Agent"))
	clientHdr := strings.TrimSpace(r.Header.Get("X-RV-Client"))
	ver := strings.TrimSpace(r.Header.Get("X-RV-Client-Version"))
	host := strings.TrimSpace(r.Header.Get("X-RV-Client-Host"))
	winUser := strings.TrimSpace(r.Header.Get("X-RV-Client-User"))

	kind := "tray"
	lowUA := strings.ToLower(ua + " " + clientHdr)
	if strings.Contains(lowUA, "releasevault-cli") || strings.Contains(lowUA, "powershell") || strings.Contains(lowUA, "python") {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/client/") && !strings.Contains(lowUA, "tray") {
			kind = "cli"
		}
	}

	s.Store.TouchClientConnection(tok, kind, ver, host, winUser, clientIP(r))
}

type sidebarProjectItem struct {
	ID            string `json:"id"`
	Slug          string `json:"slug"`
	Name          string `json:"name"`
	ProjectType   string `json:"project_type"`
	LatestVersion string `json:"latest_version,omitempty"`
	ActiveVersion string `json:"active_version,omitempty"`
}

func (s *Server) handleSidebarOverview(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	isAdmin := p.HasGlobalRole(db.RoleAdmin)

	allProjects, err := s.Store.ListProjects()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	accessibleIDs := map[string]bool{}
	treeProjects := make([]sidebarProjectItem, 0, len(allProjects))
	for _, proj := range allProjects {
		eff := p.EffectiveProjectRole(s.Store, proj.ID)
		if db.RoleRank(eff) >= db.RoleRank(db.RoleViewer) {
			accessibleIDs[proj.ID] = true
			treeProjects = append(treeProjects, sidebarProjectItem{
				ID:            proj.ID,
				Slug:          proj.Slug,
				Name:          proj.Name,
				ProjectType:   proj.ProjectType,
				LatestVersion: proj.LatestVersion,
				ActiveVersion: proj.ActiveVersion,
			})
		}
	}

	rawRecent, _ := s.Store.ListRecentProjectEdits(30)
	recent := make([]db.RecentProjectEdit, 0, 6)
	for _, re := range rawRecent {
		if accessibleIDs[re.ProjectID] {
			recent = append(recent, re)
			if len(recent) >= 6 {
				break
			}
		}
	}

	onlineUsers, _ := s.Store.ListOnlineUsers(5 * time.Minute)
	if onlineUsers == nil {
		onlineUsers = []db.OnlineUser{}
	}
	if !isAdmin {
		for i := range onlineUsers {
			onlineUsers[i].IPAddress = ""
		}
	}

	trayClients, _ := s.Store.ListTrayConnections(24*time.Hour, 3*time.Minute)
	if trayClients == nil {
		trayClients = []db.TrayClientStatus{}
	}
	if !isAdmin {
		for i := range trayClients {
			trayClients[i].IPAddress = ""
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"projects":     treeProjects,
		"recent_edits": recent,
		"online_users": onlineUsers,
		"tray_clients": trayClients,
	})
}

func (s *Server) handleClientPing(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"actor_name": p.ActorName,
		"role":       p.GlobalRole,
	})
}
