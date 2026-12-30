package api

import (
	"bytes"
	"fmt"
	"html"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/releasevault/releasevault/pkg/brand"
	"github.com/releasevault/releasevault/pkg/protocol"
	"github.com/releasevault/releasevault/server/internal/db"
	"github.com/releasevault/releasevault/server/internal/storage"
	"github.com/releasevault/releasevault/server/internal/ws"
)

type Config struct {
	PublicURL    string
	WebDistDir   string
	DownloadsDir string
	// ProxyAuth: people are identified only by the Remote-User header of a trusted proxy (RV_TRUSTED_PROXIES).
	// Session cookies and the password login are switched off then.
	ProxyAuth     bool
	ProxyAuthRole string // role of accounts created on first access
}

type Server struct {
	Store         *db.Store
	Artifacts     *storage.ArtifactStore
	Hub           *ws.Hub
	Config        Config
	upgrader      websocket.Upgrader
	loginLimiter  *LoginLimiter
	uploadSem     chan struct{}
	pubURLMu      sync.RWMutex
	lastPublicURL string
	resultMu      sync.Mutex
	digestMu      sync.Mutex
	proxyUserMu   sync.Mutex
	proxySeen     map[string]time.Time
}

func NewServer(store *db.Store, artifacts *storage.ArtifactStore, cfg Config) *Server {
	bootTime := time.Now().UTC()
	s := &Server{
		Store:        store,
		Artifacts:    artifacts,
		Config:       cfg,
		loginLimiter: NewLoginLimiter(10, 5*time.Minute),
		uploadSem:    make(chan struct{}, 3),
		proxySeen:    map[string]time.Time{},
	}
	s.upgrader = websocket.Upgrader{
		ReadBufferSize:  8192,
		WriteBufferSize: 8192,
		// /ws/agent authenticates exclusively via 256-bit Bearer agent tokens (never cookies).
		// If a browser ever sends an Origin header, enforce same-origin to prevent CSWSH.
		CheckOrigin: func(r *http.Request) bool {
			if strings.TrimSpace(r.Header.Get("Origin")) == "" {
				return true
			}
			return s.isSameOriginOriginHeader(r)
		},
	}
	s.Hub = ws.NewHub(s)
	go s.reconcilePostBootDeployments(bootTime)
	go s.runDigestSchedulerLoop()
	return s
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()

	// Healthcheck for Docker & Nginx Proxy Manager
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	// Auth
	mux.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /api/v1/auth/me", s.requireAuth(s.handleMe))
	mux.HandleFunc("POST /api/v1/auth/password", s.requireAuth(s.handleChangeOwnPassword))

	// Dashboard & Live Sidebar
	mux.HandleFunc("GET /api/v1/dashboard", s.requireAuth(s.handleDashboard))
	mux.HandleFunc("GET /api/v1/sidebar", s.requireAuth(s.handleSidebarOverview))
	mux.HandleFunc("GET /api/v1/handbook", s.requireAuth(s.handleGetHandbook))
	mux.HandleFunc("GET /api/v1/handbook/download", s.requireAuth(s.handleDownloadHandbook))

	// Users & RBAC (Admin only)
	mux.HandleFunc("GET /api/v1/users", s.requireGlobalRole(db.RoleAdmin, s.handleListUsers))
	mux.HandleFunc("POST /api/v1/users", s.requireGlobalRole(db.RoleAdmin, s.handleCreateUser))
	mux.HandleFunc("PUT /api/v1/users/{id}", s.requireGlobalRole(db.RoleAdmin, s.handleUpdateUser))
	mux.HandleFunc("DELETE /api/v1/users/{id}", s.requireGlobalRole(db.RoleAdmin, s.handleDeleteUser))
	mux.HandleFunc("GET /api/v1/users/{id}/permissions", s.requireGlobalRole(db.RoleAdmin, s.handleGetUserPermissions))
	mux.HandleFunc("PUT /api/v1/users/{id}/permissions", s.requireGlobalRole(db.RoleAdmin, s.handleSetUserPermissions))

	// API Tokens (Admin only)
	mux.HandleFunc("GET /api/v1/tokens", s.requireGlobalRole(db.RoleAdmin, s.handleListTokens))
	mux.HandleFunc("POST /api/v1/tokens", s.requireGlobalRole(db.RoleAdmin, s.handleCreateToken))
	mux.HandleFunc("DELETE /api/v1/tokens/{id}", s.requireGlobalRole(db.RoleAdmin, s.handleDeleteToken))

	// Audit Log & System Settings (Admin only)
	mux.HandleFunc("GET /api/v1/audit", s.requireGlobalRole(db.RoleAdmin, s.handleListAudit))
	mux.HandleFunc("GET /api/v1/settings/smtp", s.requireGlobalRole(db.RoleAdmin, s.handleGetSMTPSettings))
	mux.HandleFunc("PUT /api/v1/settings/smtp", s.requireGlobalRole(db.RoleAdmin, s.handleSaveSMTPSettings))
	mux.HandleFunc("POST /api/v1/settings/smtp/test", s.requireGlobalRole(db.RoleAdmin, s.handleTestSMTPSettings))
	mux.HandleFunc("POST /api/v1/settings/smtp/send-digest", s.requireGlobalRole(db.RoleAdmin, s.handleSendDigestNow))
	mux.HandleFunc("GET /api/v1/settings/choco", s.requireGlobalRole(db.RoleAdmin, s.handleGetChocoSettings))
	mux.HandleFunc("PUT /api/v1/settings/choco", s.requireGlobalRole(db.RoleAdmin, s.handleSaveChocoSettings))
	mux.HandleFunc("POST /api/v1/settings/choco/test", s.requireGlobalRole(db.RoleAdmin, s.handleTestChocoSettings))

	// Agents
	mux.HandleFunc("GET /api/v1/agents", s.requireAuth(s.handleListAgents))
	mux.HandleFunc("POST /api/v1/agents", s.requireGlobalRole(db.RoleAdmin, s.handleCreateAgent))
	mux.HandleFunc("DELETE /api/v1/agents/{id}", s.requireGlobalRole(db.RoleAdmin, s.handleDeleteAgent))
	mux.HandleFunc("POST /api/v1/agents/{id}/rotate-token", s.requireGlobalRole(db.RoleAdmin, s.handleRotateAgentToken))

	// Projects
	mux.HandleFunc("GET /api/v1/projects", s.requireAuth(s.handleListProjects))
	mux.HandleFunc("POST /api/v1/projects", s.requireGlobalRole(db.RoleEditor, s.handleCreateProject))
	mux.HandleFunc("GET /api/v1/projects/{slug}", s.requireAuth(s.handleGetProject))
	mux.HandleFunc("PUT /api/v1/projects/{slug}", s.requireAuth(s.handleUpdateProject))
	mux.HandleFunc("DELETE /api/v1/projects/{slug}", s.requireGlobalRole(db.RoleAdmin, s.handleDeleteProject))

	// Targets
	mux.HandleFunc("GET /api/v1/projects/{slug}/targets", s.requireAuth(s.handleListTargets))
	mux.HandleFunc("POST /api/v1/projects/{slug}/targets", s.requireAuth(s.handleCreateTarget))
	mux.HandleFunc("PUT /api/v1/targets/{id}", s.requireAuth(s.handleUpdateTarget))
	mux.HandleFunc("POST /api/v1/targets/{id}/reset-ssh-key", s.requireAuth(s.handleResetTargetSSHKey))
	mux.HandleFunc("DELETE /api/v1/targets/{id}", s.requireAuth(s.handleDeleteTarget))

	// Releases & Diffs
	mux.HandleFunc("GET /api/v1/projects/{slug}/releases", s.requireAuth(s.handleListReleases))
	mux.HandleFunc("GET /api/v1/projects/{slug}/latest-manifest", s.requireAuth(s.handleLatestManifest))
	mux.HandleFunc("POST /api/v1/projects/{slug}/releases", s.requireAuth(s.handleUploadRelease))
	mux.HandleFunc("POST /api/v1/projects/{slug}/releases/git-import", s.requireAuth(s.handleGitImportRelease))
	mux.HandleFunc("POST /api/v1/projects/{slug}/prune-releases", s.requireAuth(s.handlePruneProjectReleases))
	mux.HandleFunc("GET /api/v1/releases/{id}", s.requireAuth(s.handleGetRelease))
	mux.HandleFunc("PUT /api/v1/releases/{id}", s.requireAuth(s.handleUpdateRelease))
	mux.HandleFunc("DELETE /api/v1/releases/{id}", s.requireAuth(s.handleDeleteRelease))
	mux.HandleFunc("GET /api/v1/releases/{id}/download", s.requireAuth(s.handleDownloadRelease))
	mux.HandleFunc("GET /api/v1/releases/{id}/download.nupkg", s.requireAuth(s.handleDownloadReleaseNupkg))
	mux.HandleFunc("GET /api/v1/releases/{id}/choco-info", s.requireAuth(s.handleGetReleaseChocoInfo))
	mux.HandleFunc("POST /api/v1/releases/{id}/choco-push", s.requireAuth(s.handlePushReleaseToChoco))
	mux.HandleFunc("GET /api/v1/releases/{id}/workspace.zip", s.requireAuth(s.handleDownloadReleaseWorkspaceZip))
	mux.HandleFunc("GET /api/v1/projects/{slug}/workspace.zip", s.requireAuth(s.handleDownloadProjectWorkspaceZip))
	mux.HandleFunc("GET /api/v1/projects/{slug}/diff", s.requireAuth(s.handleProjectDiff))

	// Deployments & Restores
	mux.HandleFunc("POST /api/v1/targets/{id}/deploy", s.requireAuth(s.handleTriggerDeploy))
	mux.HandleFunc("POST /api/v1/targets/{id}/restore", s.requireAuth(s.handleTriggerRestore))
	mux.HandleFunc("GET /api/v1/projects/{slug}/deployments", s.requireAuth(s.handleListDeployments))
	mux.HandleFunc("GET /api/v1/deployments/{id}", s.requireAuth(s.handleGetDeployment))
	mux.HandleFunc("GET /api/v1/deployments/{id}/stream", s.requireAuth(s.handleStreamDeploymentLogs))

	// Native Windows Tray / Desktop Client API (strictly 256-bit Bearer API token only, no cookies)
	mux.HandleFunc("GET /api/v1/client/ping", s.requireAPIToken(s.handleClientPing))
	mux.HandleFunc("GET /api/v1/client/workspace", s.requireAPIToken(s.handleClientWorkspace))
	mux.HandleFunc("POST /api/v1/client/projects", s.requireAPIToken(s.handleClientCreateProject))
	mux.HandleFunc("POST /api/v1/client/targets/{id}/deploy", s.requireAPIToken(s.handleTriggerDeploy))
	mux.HandleFunc("GET /api/v1/client/deployments/{id}", s.requireAPIToken(s.handleGetDeployment))
	mux.HandleFunc("POST /api/v1/client/releases/{id}/choco-push", s.requireAPIToken(s.handlePushReleaseToChoco))

	// Agent WebSocket & Artifact Download
	mux.HandleFunc("GET /ws/agent", s.handleAgentWS)
	mux.HandleFunc("GET /api/v1/agent/artifacts/{id}", s.handleAgentDownloadArtifact)

	// Binary Downloads (Agent & CLI binaries for Linux & Windows — authenticated only)
	mux.HandleFunc("GET /api/v1/downloads", s.requireAuth(s.handleListDownloads))
	mux.HandleFunc("GET /downloads/{filename}", s.requireDownloadAuth(s.handleDownloadBinary))

	// SPA Frontend
	mux.HandleFunc("/", s.handleSPA)

	return withSecurityHeaders(withErrorLanguage(mux))
}

func withSecurityHeaders(next http.Handler) http.Handler {
	const csp = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		w.Header().Set("Content-Security-Policy", csp)
		next.ServeHTTP(w, r)
	})
}

// --- ws.DeploymentEventHandler callbacks ---

func (s *Server) OnAgentHello(agentID string, hello protocol.HelloPayload) {
	_ = s.Store.UpdateAgentHello(agentID, hello.Hostname, hello.OS, hello.Arch, hello.AgentVersion)
}

func (s *Server) OnAgentHeartbeat(agentID string) {
	_ = s.Store.TouchAgent(agentID)
}

func (s *Server) OnDeployLog(chunk protocol.LogChunkPayload) {
	ts := chunk.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	line := fmt.Sprintf("[%s] [%s] %s", ts.Format("15:04:05"), strings.ToUpper(chunk.Level), chunk.Message)
	_ = s.Store.AppendDeploymentLog(chunk.DeploymentID, line)
	s.Hub.BroadcastLog(chunk.DeploymentID, line)
}

func (s *Server) OnDeployResult(res protocol.DeployResultPayload) {
	s.finalizeDeployment(res, true)
}

func (s *Server) finalizeDeployment(res protocol.DeployResultPayload, sendMail bool) {
	s.resultMu.Lock()
	defer s.resultMu.Unlock()

	dep, err := s.Store.GetDeploymentByID(res.DeploymentID)
	if err != nil {
		return
	}
	// Idempotency guard: ignore duplicate ACKs / post-boot reconciliation if already finalized
	if dep.Status != "running" && dep.Status != "pending" {
		return
	}

	var rbID *string
	if res.RolledBackToID != "" {
		rbID = &res.RolledBackToID
	} else if res.Status == "rolled_back" && dep.PreviousReleaseID != nil {
		rbID = dep.PreviousReleaseID
	}

	_ = s.Store.CompleteDeployment(res.DeploymentID, res.Status, rbID, res.PreSnapshotBackup, res.DriftDetectedFiles, res.ErrorMessage, res.DurationMs)

	if res.Status == "active" {
		_ = s.Store.SetTargetActiveRelease(dep.TargetID, dep.ReleaseID)
		_ = s.Store.SetReleaseStatus(dep.ReleaseID, "published")
	} else if res.Status == "rolled_back" && rbID != nil {
		_ = s.Store.SetTargetActiveRelease(dep.TargetID, *rbID)
	}

	s.Store.AddAudit("agent", dep.TargetID, "Agent/"+dep.TargetName, "deployment."+res.Status, "deployment", dep.ID,
		fmt.Sprintf("release=%s action=%s err=%s", dep.VersionTag, dep.Action, res.ErrorMessage), "")
	s.Hub.BroadcastDone(res.DeploymentID)
	if sendMail {
		s.notifyDeploymentResultAsync(dep.ID)
	}
}

// reconcilePostBootDeployments runs once shortly after Control Plane startup to heal any self-update
// deployment (releasevault-platform) whose WebSocket connection was severed when Docker recreated this container,
// as well as cleaning up stale zombie deployments (> 30 min across a server restart).
func (s *Server) reconcilePostBootDeployments(bootTime time.Time) {
	time.Sleep(8 * time.Second)
	openDeps, err := s.Store.ListOpenDeployments()
	if err != nil || len(openDeps) == 0 {
		return
	}
	for _, dep := range openDeps {
		if dep.StartedAt.After(bootTime) {
			continue
		}
		age := bootTime.Sub(dep.StartedAt)
		if dep.ProjectSlug == "releasevault-platform" {
			line := fmt.Sprintf("[%s] [SUCCESS] Neuer ReleaseVault-Container ist aktiv – Self-Update Rollout (%s) erfolgreich verifiziert.",
				time.Now().UTC().Format("15:04:05"), dep.VersionTag)
			_ = s.Store.AppendDeploymentLog(dep.ID, line)
			s.Hub.BroadcastLog(dep.ID, line)
			durMs := time.Since(dep.StartedAt).Milliseconds()
			// Only send completion email for the fresh self-update (< 15 min), silently heal older historical rows
			s.finalizeDeployment(protocol.DeployResultPayload{
				DeploymentID: dep.ID,
				Status:       "active",
				DurationMs:   durMs,
			}, age < 15*time.Minute)
		} else if age > 30*time.Minute {
			line := fmt.Sprintf("[%s] [ERROR] Rollout war beim Server-Neustart seit >30 Min ohne Rückmeldung offen – als abgebrochen markiert.",
				time.Now().UTC().Format("15:04:05"))
			_ = s.Store.AppendDeploymentLog(dep.ID, line)
			s.finalizeDeployment(protocol.DeployResultPayload{
				DeploymentID: dep.ID,
				Status:       "failed",
				ErrorMessage: "Timeout / Verbindungsabbruch während Server-Neustart",
				DurationMs:   age.Milliseconds(),
			}, false)
		}
	}
}

// --- Downloads, Handbook & SPA ---

// germanWanted reports whether the web interface asked for the German version of a text.
func germanWanted(r *http.Request) bool {
	return r.URL.Query().Get("lang") == "de"
}

func (s *Server) resolveHandbookPath(german bool) (path, name string) {
	name = "Vault-Handbook.md"
	if german {
		name = "Vault-Handbuch.md"
	}
	candidates := []string{}
	if s.Config.DownloadsDir != "" {
		candidates = append(candidates, filepath.Join(s.Config.DownloadsDir, name))
	}
	candidates = append(candidates, "/app/downloads/"+name)
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, name
		}
	}
	return "", name
}

func (s *Server) handleGetHandbook(w http.ResponseWriter, r *http.Request) {
	hbPath, _ := s.resolveHandbookPath(germanWanted(r))
	if hbPath == "" {
		writeError(w, http.StatusNotFound, "Handbuch-Datei auf dem Server nicht gefunden")
		return
	}
	raw, err := os.ReadFile(hbPath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	info, _ := os.Stat(hbPath)
	var updatedAt string
	if info != nil {
		updatedAt = info.ModTime().UTC().Format(time.RFC3339)
	}
	title := "User, security & operations handbook"
	if germanWanted(r) {
		title = "Benutzer-, Sicherheits- & Betriebshandbuch"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"title":        brand.Name() + " – " + title,
		"markdown":     string(raw),
		"updated_at":   updatedAt,
		"download_url": "/api/v1/handbook/download",
	})
}

func (s *Server) handleDownloadHandbook(w http.ResponseWriter, r *http.Request) {
	hbPath, name := s.resolveHandbookPath(germanWanted(r))
	if hbPath == "" {
		writeError(w, http.StatusNotFound, "Handbuch-Datei auf dem Server nicht gefunden")
		return
	}
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	http.ServeFile(w, r, hbPath)
}

func (s *Server) handleListDownloads(w http.ResponseWriter, r *http.Request) {
	type item struct {
		Name string `json:"name"`
		Size int64  `json:"size"`
		URL  string `json:"url"`
	}
	out := []item{}
	if s.Config.DownloadsDir != "" {
		entries, err := os.ReadDir(s.Config.DownloadsDir)
		if err == nil {
			for _, e := range entries {
				if e.IsDir() {
					continue
				}
				info, err := e.Info()
				if err != nil {
					continue
				}
				out = append(out, item{
					Name: e.Name(),
					Size: info.Size(),
					URL:  "/downloads/" + e.Name(),
				})
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"public_url": s.effectivePublicURL(r),
		"files":      out,
	})
}

func (s *Server) handleDownloadBinary(w http.ResponseWriter, r *http.Request) {
	if s.Config.DownloadsDir == "" {
		writeError(w, http.StatusNotFound, "Downloads nicht verfügbar")
		return
	}
	name := filepath.Base(r.PathValue("filename"))
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") || strings.Contains(name, "\\") {
		writeError(w, http.StatusBadRequest, "Ungültiger Dateiname")
		return
	}
	full := filepath.Join(s.Config.DownloadsDir, name)
	if _, err := os.Stat(full); err != nil {
		writeError(w, http.StatusNotFound, "Datei nicht gefunden")
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	http.ServeFile(w, r, full)
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ws/") {
		writeError(w, http.StatusNotFound, "Endpoint nicht gefunden")
		return
	}
	if s.Config.WebDistDir == "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ReleaseVault API läuft. Frontend-Build nicht gefunden."))
		return
	}
	clean := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
	candidate := filepath.Join(s.Config.WebDistDir, clean)
	if info, err := os.Stat(candidate); err == nil && !info.IsDir() && clean != "index.html" {
		http.ServeFile(w, r, candidate)
		return
	}
	indexPath := filepath.Join(s.Config.WebDistDir, "index.html")
	index, err := os.ReadFile(indexPath)
	if err != nil {
		writeError(w, http.StatusNotFound, "Frontend nicht gebaut")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(bytes.ReplaceAll(index, []byte("__RV_BRAND__"), []byte(html.EscapeString(brand.Company()))))
}

func (s *Server) effectivePublicURL(r *http.Request) string {
	if strings.TrimSpace(s.Config.PublicURL) != "" {
		return strings.TrimRight(s.Config.PublicURL, "/")
	}
	scheme := "http"
	if isHTTPS(r) {
		scheme = "https"
	}
	u := scheme + "://" + r.Host
	s.pubURLMu.Lock()
	s.lastPublicURL = u
	s.pubURLMu.Unlock()
	return u
}

func maxUploadLimitMB() int64 {
	if raw := strings.TrimSpace(os.Getenv("RV_MAX_UPLOAD_MB")); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v >= 10 && v <= 4096 {
			return v
		}
	}
	return 1024
}

func (s *Server) backgroundPublicURL() string {
	if strings.TrimSpace(s.Config.PublicURL) != "" {
		return strings.TrimRight(s.Config.PublicURL, "/")
	}
	s.pubURLMu.RLock()
	u := s.lastPublicURL
	s.pubURLMu.RUnlock()
	if u != "" {
		return u
	}
	return "http://localhost:8080"
}
