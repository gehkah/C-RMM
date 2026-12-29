package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/releasevault/releasevault/pkg/archive"
	"github.com/releasevault/releasevault/server/internal/chocorepo"
	"github.com/releasevault/releasevault/server/internal/db"
)

// --- Chocolatey Repository Settings (Admin only) ---

func (s *Server) handleGetChocoSettings(w http.ResponseWriter, r *http.Request) {
	cfg, err := s.Store.GetChocoRepoSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"choco": cfg})
}

func (s *Server) handleSaveChocoSettings(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	var req struct {
		Enabled            bool   `json:"enabled"`
		RepoURL            string `json:"repo_url"`
		APIKey             string `json:"api_key"`
		UpdateAPIKey       bool   `json:"update_api_key"`
		InsecureSkipVerify bool   `json:"insecure_skip_verify"`
		AutoStampVersion   bool   `json:"auto_stamp_version"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "Ungültiges JSON")
		return
	}

	in := &db.ChocoRepoSettings{
		Enabled:            req.Enabled,
		RepoURL:            req.RepoURL,
		InsecureSkipVerify: req.InsecureSkipVerify,
		AutoStampVersion:   req.AutoStampVersion,
	}
	saved, err := s.Store.SaveChocoRepoSettings(in, req.APIKey, req.UpdateAPIKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "settings.choco_updated", "system_settings", "choco_repo_config",
		fmt.Sprintf("enabled=%v repo_url=%s auto_stamp=%v insecure_skip_verify=%v", saved.Enabled, saved.RepoURL, saved.AutoStampVersion, saved.InsecureSkipVerify), clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"choco": saved})
}

func (s *Server) handleTestChocoSettings(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	var req struct {
		RepoURL            string `json:"repo_url"`
		APIKey             string `json:"api_key"`
		InsecureSkipVerify *bool  `json:"insecure_skip_verify"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	saved, err := s.Store.GetChocoRepoSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	repoURL := strings.TrimSpace(req.RepoURL)
	if repoURL == "" {
		repoURL = saved.RepoURL
	}
	apiKey := strings.TrimSpace(req.APIKey)
	if apiKey == "" {
		apiKey = saved.APIKey
	}
	skipVerify := saved.InsecureSkipVerify
	if req.InsecureSkipVerify != nil {
		skipVerify = *req.InsecureSkipVerify
	}

	msg, err := chocorepo.TestConnection(r.Context(), chocorepo.Config{
		RepoURL:            repoURL,
		APIKey:             apiKey,
		InsecureSkipVerify: skipVerify,
	})
	if err != nil {
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "settings.choco_tested", "system_settings", "choco_repo_config", "repo="+repoURL, clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"message": msg,
	})
}

// --- Release Inspection, .nupkg Download & 1-Click Push to Chocolatey Repo ---

func (s *Server) handleGetReleaseChocoInfo(w http.ResponseWriter, r *http.Request) {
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

	chocoCfg, _ := s.Store.GetChocoRepoSettings()
	repoReady := chocoCfg != nil && chocoCfg.Enabled && chocoCfg.RepoURL != "" && chocoCfg.HasAPIKey
	repoURL := ""
	autoStamp := true
	if chocoCfg != nil {
		repoURL = chocoCfg.RepoURL
		autoStamp = chocoCfg.AutoStampVersion
	}

	if rel.Status == "archived" || !s.Artifacts.Exists(rel.ArchiveFilename) {
		writeJSON(w, http.StatusOK, map[string]any{
			"detected":        false,
			"archived":        true,
			"repo_configured": repoReady,
			"repo_url":        repoURL,
		})
		return
	}

	meta, err := archive.InspectChocoRelease(s.Artifacts.Path(rel.ArchiveFilename))
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"detected":        false,
			"reason":          err.Error(),
			"repo_configured": repoReady,
			"repo_url":        repoURL,
		})
		return
	}

	suggestedVer := meta.Version
	if autoStamp && !meta.IsPrebuilt {
		if normVer, ok := archive.NormalizeNuGetVersion(rel.VersionTag); ok {
			suggestedVer = normVer
		}
	}

	alreadyInRepo := false
	nextPatchVer := ""
	if repoReady && chocoCfg != nil {
		exists, _ := chocorepo.CheckPackageVersionExists(r.Context(), chocorepo.Config{
			RepoURL:            chocoCfg.RepoURL,
			APIKey:             chocoCfg.APIKey,
			InsecureSkipVerify: chocoCfg.InsecureSkipVerify,
		}, meta.ID, suggestedVer)
		if exists {
			alreadyInRepo = true
			nextPatchVer = chocorepo.BumpPatchVersion(suggestedVer)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"detected":           true,
		"metadata":           meta,
		"suggested_version":  suggestedVer,
		"already_in_repo":    alreadyInRepo,
		"next_patch_version": nextPatchVer,
		"auto_stamp":         autoStamp,
		"repo_configured":    repoReady,
		"repo_url":           repoURL,
	})
}

func (s *Server) handleDownloadReleaseNupkg(w http.ResponseWriter, r *http.Request) {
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
	if rel.Status == "archived" || !s.Artifacts.Exists(rel.ArchiveFilename) {
		writeError(w, http.StatusNotFound, "Das Archiv dieser Version ist nicht mehr gespeichert")
		return
	}

	chocoCfg, _ := s.Store.GetChocoRepoSettings()
	verOverride := strings.TrimSpace(r.URL.Query().Get("version"))
	if verOverride == "" && (chocoCfg == nil || chocoCfg.AutoStampVersion) {
		if normVer, ok := archive.NormalizeNuGetVersion(rel.VersionTag); ok {
			verOverride = normVer
		}
	}

	tmpDir, err := os.MkdirTemp("", "rv-nupkg-dl-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	tmpOut := filepath.Join(tmpDir, "package.nupkg")
	meta, _, _, err := archive.BuildChocoNupkg(s.Artifacts.Path(rel.ArchiveFilename), tmpOut, verOverride)
	if err != nil {
		writeError(w, http.StatusBadRequest, "nupkg konnte nicht gebaut werden: "+err.Error())
		return
	}

	filename := fmt.Sprintf("%s.%s.nupkg", meta.ID, meta.Version)
	if meta.Version == "" {
		filename = meta.ID + ".nupkg"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, strings.ReplaceAll(filename, `"`, "")))
	http.ServeFile(w, r, tmpOut)
}

func (s *Server) handlePushReleaseToChoco(w http.ResponseWriter, r *http.Request) {
	p := getPrincipal(r)
	rel, err := s.Store.GetReleaseByID(r.PathValue("id"))
	if err != nil {
		writeError(w, http.StatusNotFound, "Release nicht gefunden")
		return
	}
	proj, err := s.Store.GetProjectByID(rel.ProjectID)
	if err != nil {
		writeError(w, http.StatusNotFound, "Projekt nicht gefunden")
		return
	}
	if !p.HasProjectRole(s.Store, proj.ID, db.RoleReleaser) {
		writeError(w, http.StatusForbidden, "Veröffentlichungsrechte (releaser oder admin) erforderlich, um Pakete ins Chocolatey-Repository zu pushen")
		return
	}
	if rel.Status == "archived" || !s.Artifacts.Exists(rel.ArchiveFilename) {
		writeError(w, http.StatusBadRequest, "Das Archiv dieser Version wurde bereits archiviert und kann nicht mehr gebaut werden")
		return
	}

	chocoCfg, err := s.Store.GetChocoRepoSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !chocoCfg.Enabled || strings.TrimSpace(chocoCfg.RepoURL) == "" || strings.TrimSpace(chocoCfg.APIKey) == "" {
		writeError(w, http.StatusBadRequest, "Chocolatey-Repository ist noch nicht aktiv konfiguriert (bitte unter Benutzer & Tokens -> Chocolatey Repo einrichten)")
		return
	}

	var req struct {
		VersionOverride string `json:"version_override"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)

	verOverride := strings.TrimSpace(req.VersionOverride)
	if verOverride == "" && chocoCfg.AutoStampVersion {
		if normVer, ok := archive.NormalizeNuGetVersion(rel.VersionTag); ok {
			verOverride = normVer
		}
	}

	tmpDir, err := os.MkdirTemp("", "rv-nupkg-push-*")
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	tmpNupkg := filepath.Join(tmpDir, "package.nupkg")
	meta, sha, sizeBytes, err := archive.BuildChocoNupkg(s.Artifacts.Path(rel.ArchiveFilename), tmpNupkg, verOverride)
	if err != nil {
		writeError(w, http.StatusBadRequest, "nupkg-Erstellung fehlgeschlagen: "+err.Error())
		return
	}

	namedNupkg := filepath.Join(tmpDir, fmt.Sprintf("%s.%s.nupkg", meta.ID, meta.Version))
	if err := os.Rename(tmpNupkg, namedNupkg); err == nil {
		tmpNupkg = namedNupkg
	}

	pushRes, err := chocorepo.PushPackageWithMeta(r.Context(), chocorepo.Config{
		RepoURL:            chocoCfg.RepoURL,
		APIKey:             chocoCfg.APIKey,
		InsecureSkipVerify: chocoCfg.InsecureSkipVerify,
	}, tmpNupkg, meta.ID, meta.Version)
	if err != nil {
		s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "release.choco_push_failed", "release", rel.ID,
			fmt.Sprintf("project=%s pkg=%s@%s err=%s", proj.Slug, meta.ID, meta.Version, err.Error()), clientIP(r))
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}

	updatedRel, err := s.Store.MarkReleaseChocoPushed(rel.ID, meta.ID, meta.Version, p.ActorName)
	if err != nil {
		updatedRel = rel
	}

	s.Store.AddAudit(p.ActorType, p.ActorID, p.ActorName, "release.choco_pushed", "release", rel.ID,
		fmt.Sprintf("project=%s pkg=%s@%s size=%d sha256=%s endpoint=%s", proj.Slug, meta.ID, meta.Version, sizeBytes, sha[:12], pushRes.EndpointURL), clientIP(r))

	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "pushed",
		"release":         updatedRel,
		"package_id":      meta.ID,
		"package_version": meta.Version,
		"nupkg_sha256":    sha,
		"nupkg_size":      sizeBytes,
		"pushed_to":       pushRes.EndpointURL,
		"cache_cleared":   pushRes.CacheCleared,
		"repo_url":        chocoCfg.RepoURL,
	})
}
