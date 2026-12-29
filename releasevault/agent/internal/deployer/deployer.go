package deployer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/releasevault/releasevault/agent/internal/health"
	"github.com/releasevault/releasevault/agent/internal/platform"
	"github.com/releasevault/releasevault/pkg/archive"
	"github.com/releasevault/releasevault/pkg/compose"
	"github.com/releasevault/releasevault/pkg/manifest"
	"github.com/releasevault/releasevault/pkg/protocol"
)

type LogFunc = func(level, msg string)
type DownloadFunc = func(archivePath, dstFile string) error

// LocalState is persisted on the target host so restores and auto-rollbacks remain
// 100% deterministic even if network connectivity to the Control Plane drops.
type LocalState struct {
	ActiveReleaseID   string            `json:"active_release_id"`
	ActiveVersionTag  string            `json:"active_version_tag"`
	ActiveReleaseDir  string            `json:"active_release_dir"`
	PreviousReleaseID string            `json:"previous_release_id"`
	PreviousVersion   string            `json:"previous_version_tag"`
	PreviousDir       string            `json:"previous_release_dir"`
	LastManifest      *manifest.Manifest `json:"last_manifest,omitempty"`
	UpdatedAt         time.Time         `json:"updated_at"`
}

// Execute performs a deploy or restore according to cmd.Config.Strategy.
func Execute(cmd protocol.DeployCommandPayload, download DownloadFunc, logf LogFunc) protocol.DeployResultPayload {
	start := time.Now()
	var res protocol.DeployResultPayload
	switch cmd.Config.Strategy {
	case "mirror_snapshot":
		res = executeMirrorSnapshot(cmd, download, logf)
	default: // "symlink" or "docker_compose"
		res = executeSymlink(cmd, download, logf)
	}
	res.DeploymentID = cmd.DeploymentID
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

// --- Strategy A & C: Immutable Releases + Atomic Symlink/Junction ---

func executeSymlink(cmd protocol.DeployCommandPayload, download DownloadFunc, logf LogFunc) protocol.DeployResultPayload {
	res := protocol.DeployResultPayload{Status: "failed"}
	root, err := filepath.Abs(cmd.Config.DeployRoot)
	if err != nil {
		res.ErrorMessage = fmt.Sprintf("Ungültiger Deploy-Pfad: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}

	releasesDir := filepath.Join(root, "releases")
	sharedDir := filepath.Join(root, "shared")
	currentLink := filepath.Join(root, "current")
	statePath := filepath.Join(root, ".releasevault-state.json")

	if err := os.MkdirAll(releasesDir, 0o755); err != nil {
		res.ErrorMessage = fmt.Sprintf("releases-Verzeichnis konnte nicht angelegt werden: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}
	if err := os.MkdirAll(sharedDir, 0o755); err != nil {
		res.ErrorMessage = fmt.Sprintf("shared-Verzeichnis konnte nicht angelegt werden: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}

	state := loadState(statePath)
	relDirName := sanitizeDirName(cmd.VersionTag) + "_" + shortID(cmd.ReleaseID)
	targetRelDir := filepath.Join(releasesDir, relDirName)
	stagingDir := targetRelDir + ".staging"

	// 1. Check if immutable release already exists locally and passes full SHA-256 verification!
	var verifiedManifest *manifest.Manifest
	reuseLocal := false
	if _, err := os.Stat(targetRelDir); err == nil {
		if mBytes, err := os.ReadFile(filepath.Join(targetRelDir, manifest.EmbeddedManifestName)); err == nil {
			if localM, err := manifest.ParseJSON(mBytes); err == nil {
				if err := manifest.VerifyDir(targetRelDir, localM, cmd.Config.SharedPaths); err == nil {
					reuseLocal = true
					verifiedManifest = localM
					logf("success", fmt.Sprintf("Lokales Release '%s' vollständig per SHA-256 verifiziert (%d Dateien) – kein erneuter Download nötig.", relDirName, localM.TotalFiles))
				} else {
					logf("warn", fmt.Sprintf("Lokales Release '%s' ist unvollständig/verändert (%v) – lade saubere Kopie neu.", relDirName, err))
				}
			}
		}
	}

	if !reuseLocal {
		tmpArchive := filepath.Join(root, ".download_"+shortID(cmd.ReleaseID)+".tar.gz")
		defer os.Remove(tmpArchive)

		logf("info", fmt.Sprintf("Lade Release-Archiv %s herunter...", cmd.VersionTag))
		if err := download(cmd.ArchivePath, tmpArchive); err != nil {
			res.ErrorMessage = fmt.Sprintf("Download fehlgeschlagen: %v", err)
			logf("error", res.ErrorMessage)
			return res
		}

		_ = os.RemoveAll(stagingDir)
		logf("info", "Prüfe Archiv-SHA-256 und entpacke isoliert in Staging-Verzeichnis...")
		m, err := archive.ExtractTarGzSafe(tmpArchive, cmd.ArchiveSHA256, stagingDir)
		if err != nil {
			_ = os.RemoveAll(stagingDir)
			res.ErrorMessage = fmt.Sprintf("Archiv-Integritätsprüfung/Entpacken fehlgeschlagen: %v", err)
			logf("error", res.ErrorMessage)
			return res
		}
		verifiedManifest = m
		logf("success", fmt.Sprintf("Archiv & %d Dateien per SHA-256 verifiziert (RootHash %s...).", m.TotalFiles, shortID(m.RootHash)))

		// Wire shared paths inside staging release
		if err := linkSharedPaths(sharedDir, stagingDir, cmd.Config.SharedPaths, logf); err != nil {
			_ = os.RemoveAll(stagingDir)
			res.ErrorMessage = fmt.Sprintf("Shared-Pfade konnten nicht verknüpft werden: %v", err)
			logf("error", res.ErrorMessage)
			return res
		}

		// Optional pre_switch hook runs inside staging before live traffic sees anything
		if strings.TrimSpace(cmd.Config.PreSwitchCmd) != "" {
			logf("info", "Führe Pre-Switch-Hook aus: "+cmd.Config.PreSwitchCmd)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			out, err := platform.RunShellCommand(ctx, stagingDir, cmd.Config.PreSwitchCmd)
			cancel()
			if strings.TrimSpace(out) != "" {
				logf("info", strings.TrimSpace(out))
			}
			if err != nil {
				_ = os.RemoveAll(stagingDir)
				res.ErrorMessage = fmt.Sprintf("Pre-Switch-Hook fehlgeschlagen: %v", err)
				logf("error", res.ErrorMessage)
				return res
			}
		}

		// Promote staging -> immutable release directory
		_ = os.RemoveAll(targetRelDir)
		if err := os.Rename(stagingDir, targetRelDir); err != nil {
			_ = os.RemoveAll(stagingDir)
			res.ErrorMessage = fmt.Sprintf("Release-Aktivierung (Rename) fehlgeschlagen: %v", err)
			logf("error", res.ErrorMessage)
			return res
		}
	} else {
		// Ensure shared links are still intact and run pre_switch if defined
		if err := linkSharedPaths(sharedDir, targetRelDir, cmd.Config.SharedPaths, logf); err != nil {
			res.ErrorMessage = fmt.Sprintf("Shared-Pfade konnten nicht verknüpft werden: %v", err)
			logf("error", res.ErrorMessage)
			return res
		}
		if strings.TrimSpace(cmd.Config.PreSwitchCmd) != "" {
			logf("info", "Führe Pre-Switch-Hook aus: "+cmd.Config.PreSwitchCmd)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			out, err := platform.RunShellCommand(ctx, targetRelDir, cmd.Config.PreSwitchCmd)
			cancel()
			if strings.TrimSpace(out) != "" {
				logf("info", strings.TrimSpace(out))
			}
			if err != nil {
				res.ErrorMessage = fmt.Sprintf("Pre-Switch-Hook fehlgeschlagen: %v", err)
				logf("error", res.ErrorMessage)
				return res
			}
		}
	}

	// Check the Compose file and choose the project name before switching
	var env, prevEnv []string
	var project compose.Project
	if cmd.Config.Strategy == "docker_compose" {
		logf("info", "Validiere Docker Compose Konfiguration ("+composeFile(cmd.Config)+")...")
		project, err = resolveCompose(root, targetRelDir, composeFile(cmd.Config), state.ActiveReleaseDir != "")
		var warnings []string
		if err == nil {
			warnings, err = project.Check()
		}
		if err != nil {
			res.ErrorMessage = err.Error()
			logf("error", res.ErrorMessage)
			return res
		}
		logf("info", "Docker-Stack: "+project.Name)
		for _, w := range warnings {
			logf("warn", w)
		}
		if e := project.Env(); e != "" {
			env = []string{e}
		}
		if project.Previous != "" && state.ActiveReleaseDir != "" {
			// The active release may set its name itself, that stays the same with this value
			prevEnv = []string{compose.EnvName + "=" + project.Previous}
		}
	}

	prevDir := state.ActiveReleaseDir
	prevID := state.ActiveReleaseID
	prevTag := state.ActiveVersionTag

	// 2. Atomic switch of `current` link
	logf("info", fmt.Sprintf("Schalte 'current' atomar auf %s um...", relDirName))
	if err := platform.AtomicSwapDirLink(currentLink, targetRelDir); err != nil {
		res.ErrorMessage = fmt.Sprintf("Atomares Umschalten fehlgeschlagen: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}

	// 3. Post-Switch Hook (or default docker compose up)
	postCmd := strings.TrimSpace(cmd.Config.PostSwitchCmd)
	if cmd.Config.Strategy == "docker_compose" && postCmd == "" {
		postCmd = fmt.Sprintf("docker compose -f %q up -d --remove-orphans", composeFile(cmd.Config))
	}

	var activationErr error
	if postCmd != "" {
		logf("info", "Führe Post-Switch-Hook aus: "+postCmd)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		out, err := platform.RunShellCommand(ctx, currentLink, postCmd, env...)
		cancel()
		if strings.TrimSpace(out) != "" {
			logf("info", strings.TrimSpace(out))
		}
		if err != nil {
			activationErr = fmt.Errorf("Post-Switch-Hook fehlgeschlagen: %w", err)
			logf("error", activationErr.Error())
		}
	}

	// 4. Healthcheck
	if activationErr == nil {
		activationErr = health.Check(cmd.Config, currentLink, logf, env...)
	}

	// 5. Automatic Rollback on failure!
	if activationErr != nil {
		res.ErrorMessage = activationErr.Error()
		if cmd.Config.AutoRollback && prevDir != "" && prevDir != targetRelDir {
			if _, statErr := os.Stat(prevDir); statErr == nil {
				logf("warn", fmt.Sprintf("AUTO-ROLLBACK ausgelöst! Schalte zurück auf vorherige Version %s (%s)...", prevTag, filepath.Base(prevDir)))
				if rbErr := platform.AtomicSwapDirLink(currentLink, prevDir); rbErr != nil {
					logf("error", fmt.Sprintf("Auto-Rollback fehlgeschlagen: %v", rbErr))
					return res
				}
				if postCmd != "" {
					logf("info", "Starte Post-Switch-Hook für wiederhergestellte Version...")
					ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
					out, _ := platform.RunShellCommand(ctx, currentLink, postCmd, prevEnv...)
					cancel()
					if strings.TrimSpace(out) != "" {
						logf("info", strings.TrimSpace(out))
					}
				}
				res.Status = "rolled_back"
				res.RolledBackToID = prevID
				res.RolledBackToTag = prevTag
				logf("warn", fmt.Sprintf("AUTO-ROLLBACK erfolgreich: Ziel läuft wieder stabil auf %s.", prevTag))
				return res
			}
		}
		return res
	}

	// 6. Persist updated state journal
	newState := LocalState{
		ActiveReleaseID:   cmd.ReleaseID,
		ActiveVersionTag:  cmd.VersionTag,
		ActiveReleaseDir:  targetRelDir,
		PreviousReleaseID: prevID,
		PreviousVersion:   prevTag,
		PreviousDir:       prevDir,
		LastManifest:      verifiedManifest,
		UpdatedAt:         time.Now().UTC(),
	}
	saveState(statePath, newState)
	if project.Name != "" {
		if err := os.WriteFile(filepath.Join(root, compose.NameFile), []byte(project.Name+"\n"), 0o644); err != nil {
			logf("warn", fmt.Sprintf("Name des Docker-Stacks konnte nicht gespeichert werden: %v", err))
		}
	}

	// 7. Prune old releases (never removing active or immediate previous)
	if cmd.Config.KeepReleases > 0 {
		pruneReleases(releasesDir, cmd.Config.KeepReleases, targetRelDir, prevDir)
	}

	res.Status = "active"
	if verifiedManifest != nil {
		res.VerifiedFiles = verifiedManifest.TotalFiles
	}
	logf("success", fmt.Sprintf("%s auf %s erfolgreich aktiviert und verifiziert.", strings.ToUpper(cmd.Action), cmd.VersionTag))
	return res
}

func composeFile(cfg protocol.TargetConfig) string {
	if cfg.ComposeFile == "" {
		return "docker-compose.yml"
	}
	return cfg.ComposeFile
}

func resolveCompose(root, releaseDir, file string, hadRelease bool) (compose.Project, error) {
	resolved, _ := filepath.EvalSymlinks(root)
	return compose.Resolve(compose.Host{
		Run: func(dir, command string) (string, error) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			return platform.RunShellCommand(ctx, dir, command)
		},
		ReadFile: func(p string) (string, error) {
			data, err := os.ReadFile(filepath.FromSlash(p))
			return string(data), err
		},
		Quote: func(s string) string { return fmt.Sprintf("%q", s) },
	}, compose.Request{Root: root, RootAliases: []string{resolved}, ReleaseDir: releaseDir, File: file, HadRelease: hadRelease})
}

// --- Strategy B: Mirror Snapshot (for rigid paths like /etc/nginx, existing IIS folders, scripts) ---

func executeMirrorSnapshot(cmd protocol.DeployCommandPayload, download DownloadFunc, logf LogFunc) protocol.DeployResultPayload {
	res := protocol.DeployResultPayload{Status: "failed"}
	root, err := filepath.Abs(cmd.Config.DeployRoot)
	if err != nil {
		res.ErrorMessage = fmt.Sprintf("Ungültiger Deploy-Pfad: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		res.ErrorMessage = fmt.Sprintf("Zielordner konnte nicht angelegt werden: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}

	backupDir := filepath.Join(root, ".releasevault-backups")
	if err := os.MkdirAll(backupDir, 0o755); err != nil {
		res.ErrorMessage = fmt.Sprintf("Backup-Ordner konnte nicht angelegt werden: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}
	statePath := filepath.Join(backupDir, "state.json")
	state := loadState(statePath)

	ignoreForScan := append([]string{".releasevault-backups", ".releasevault-backups/**"}, cmd.Config.ProtectedPaths...)

	// 1. Scan current target directory for Drift Detection + Mandatory Pre-Snapshot!
	currentManifest, err := manifest.BuildFromDir(root, ignoreForScan)
	if err != nil {
		res.ErrorMessage = fmt.Sprintf("Ist-Zustand konnte nicht gelesen werden: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}
	if state.LastManifest != nil {
		drift := manifest.Diff(state.LastManifest, currentManifest)
		for _, f := range drift.Added {
			res.DriftDetectedFiles = append(res.DriftDetectedFiles, "+ "+f.Path)
		}
		for _, f := range drift.Modified {
			res.DriftDetectedFiles = append(res.DriftDetectedFiles, "~ "+f.Path)
		}
		for _, f := range drift.Deleted {
			res.DriftDetectedFiles = append(res.DriftDetectedFiles, "- "+f.Path)
		}
		if len(res.DriftDetectedFiles) > 0 {
			logf("warn", fmt.Sprintf("Drift erkannt (%d manuell geänderte Dateien im Zielordner) – wird im Pre-Snapshot gesichert.", len(res.DriftDetectedFiles)))
		}
	}

	backupName := fmt.Sprintf("pre_%s_%s.tar.gz", time.Now().UTC().Format("20060102-150405"), shortID(cmd.ReleaseID))
	backupPath := filepath.Join(backupDir, backupName)
	logf("info", fmt.Sprintf("Erstelle Pflicht-Pre-Snapshot (%d Dateien) → %s", currentManifest.TotalFiles, backupName))
	if _, _, err := archive.CreateTarGz(root, currentManifest, backupPath); err != nil {
		res.ErrorMessage = fmt.Sprintf("Pre-Snapshot fehlgeschlagen: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}
	res.PreSnapshotBackup = backupName

	// 2. Prepare staging directory (either from explicit Pre-Snapshot restore or from downloaded release)
	stagingDir := filepath.Join(backupDir, "staging_"+shortID(cmd.DeploymentID))
	defer os.RemoveAll(stagingDir)
	_ = os.RemoveAll(stagingDir) // left over from an interrupted run

	var newManifest *manifest.Manifest
	if cmd.Config.UsePreSnapshotBackup != "" {
		snapPath := filepath.Join(backupDir, filepath.Base(cmd.Config.UsePreSnapshotBackup))
		logf("info", "Stelle expliziten Pre-Snapshot wieder her: "+filepath.Base(snapPath))
		newManifest, err = archive.ExtractTarGzSafe(snapPath, "", stagingDir)
		if err != nil {
			res.ErrorMessage = fmt.Sprintf("Pre-Snapshot konnte nicht entpackt werden: %v", err)
			logf("error", res.ErrorMessage)
			return res
		}
	} else {
		tmpArchive := filepath.Join(backupDir, "dl_"+shortID(cmd.DeploymentID)+".tar.gz")
		defer os.Remove(tmpArchive)
		logf("info", fmt.Sprintf("Lade Release-Archiv %s herunter...", cmd.VersionTag))
		if err := download(cmd.ArchivePath, tmpArchive); err != nil {
			res.ErrorMessage = fmt.Sprintf("Download fehlgeschlagen: %v", err)
			logf("error", res.ErrorMessage)
			return res
		}
		newManifest, err = archive.ExtractTarGzSafe(tmpArchive, cmd.ArchiveSHA256, stagingDir)
		if err != nil {
			res.ErrorMessage = fmt.Sprintf("Integritätsprüfung fehlgeschlagen: %v", err)
			logf("error", res.ErrorMessage)
			return res
		}
		logf("success", fmt.Sprintf("Archiv & %d Dateien per SHA-256 verifiziert.", newManifest.TotalFiles))
	}

	// 3. Pre-Switch Hook
	if strings.TrimSpace(cmd.Config.PreSwitchCmd) != "" {
		logf("info", "Führe Pre-Switch-Hook aus: "+cmd.Config.PreSwitchCmd)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		out, err := platform.RunShellCommand(ctx, root, cmd.Config.PreSwitchCmd)
		cancel()
		if strings.TrimSpace(out) != "" {
			logf("info", strings.TrimSpace(out))
		}
		if err != nil {
			res.ErrorMessage = fmt.Sprintf("Pre-Switch-Hook fehlgeschlagen: %v", err)
			logf("error", res.ErrorMessage)
			return res
		}
	}

	// 4. Exact Mirror Sync (removes orphaned files, preserves protected_paths!)
	logf("info", "Synchronisiere Dateien exakt in Zielordner (geschützte Pfade bleiben unberührt)...")
	if err := syncDirectoryExact(stagingDir, root, newManifest, cmd.Config.ProtectedPaths); err != nil {
		res.ErrorMessage = fmt.Sprintf("Spiegelung fehlgeschlagen: %v", err)
		logf("error", res.ErrorMessage)
		if cmd.Config.AutoRollback {
			restoreFromMirrorBackup(backupPath, root, cmd.Config.ProtectedPaths, cmd.Config.PostSwitchCmd, logf)
			res.Status = "rolled_back"
			res.RolledBackToID = state.ActiveReleaseID
			res.RolledBackToTag = state.ActiveVersionTag
		}
		return res
	}

	// Verify deployed non-protected files
	if err := manifest.VerifyDir(root, newManifest, ignoreForScan); err != nil {
		res.ErrorMessage = fmt.Sprintf("Post-Sync-Verifikation fehlgeschlagen: %v", err)
		logf("error", res.ErrorMessage)
		if cmd.Config.AutoRollback {
			restoreFromMirrorBackup(backupPath, root, cmd.Config.ProtectedPaths, cmd.Config.PostSwitchCmd, logf)
			res.Status = "rolled_back"
			res.RolledBackToID = state.ActiveReleaseID
			res.RolledBackToTag = state.ActiveVersionTag
		}
		return res
	}

	// 5. Post-Switch Hook & Healthcheck
	var actErr error
	if strings.TrimSpace(cmd.Config.PostSwitchCmd) != "" {
		logf("info", "Führe Post-Switch-Hook aus: "+cmd.Config.PostSwitchCmd)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		out, err := platform.RunShellCommand(ctx, root, cmd.Config.PostSwitchCmd)
		cancel()
		if strings.TrimSpace(out) != "" {
			logf("info", strings.TrimSpace(out))
		}
		if err != nil {
			actErr = fmt.Errorf("Post-Switch-Hook fehlgeschlagen: %w", err)
			logf("error", actErr.Error())
		}
	}
	if actErr == nil {
		actErr = health.Check(cmd.Config, root, logf)
	}

	if actErr != nil {
		res.ErrorMessage = actErr.Error()
		if cmd.Config.AutoRollback {
			logf("warn", "AUTO-ROLLBACK ausgelöst! Stelle exakten Pre-Snapshot "+backupName+" wieder her...")
			if rbErr := restoreFromMirrorBackup(backupPath, root, cmd.Config.ProtectedPaths, cmd.Config.PostSwitchCmd, logf); rbErr == nil {
				res.Status = "rolled_back"
				res.RolledBackToID = state.ActiveReleaseID
				res.RolledBackToTag = state.ActiveVersionTag
				logf("warn", "AUTO-ROLLBACK aus Pre-Snapshot erfolgreich abgeschlossen.")
			}
		}
		return res
	}

	saveState(statePath, LocalState{
		ActiveReleaseID:   cmd.ReleaseID,
		ActiveVersionTag:  cmd.VersionTag,
		PreviousReleaseID: state.ActiveReleaseID,
		PreviousVersion:   state.ActiveVersionTag,
		LastManifest:      newManifest,
		UpdatedAt:         time.Now().UTC(),
	})

	res.Status = "active"
	res.VerifiedFiles = newManifest.TotalFiles
	logf("success", fmt.Sprintf("Mirror-%s auf %s erfolgreich abgeschlossen und verifiziert.", strings.ToUpper(cmd.Action), cmd.VersionTag))
	return res
}

func restoreFromMirrorBackup(backupArchive, root string, protectedPaths []string, postCmd string, logf LogFunc) error {
	rbStage := backupArchive + ".restore"
	defer os.RemoveAll(rbStage)
	_ = os.RemoveAll(rbStage) // left over from an interrupted run
	m, err := archive.ExtractTarGzSafe(backupArchive, "", rbStage)
	if err != nil {
		logf("error", "Pre-Snapshot Entpacken fehlgeschlagen: "+err.Error())
		return err
	}
	if err := syncDirectoryExact(rbStage, root, m, protectedPaths); err != nil {
		logf("error", "Pre-Snapshot Sync fehlgeschlagen: "+err.Error())
		return err
	}
	if strings.TrimSpace(postCmd) != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		_, _ = platform.RunShellCommand(ctx, root, postCmd)
		cancel()
	}
	return nil
}

// syncDirectoryExact mirrors srcDir -> dstDir according to m while preserving protectedPaths and .releasevault-backups.
func syncDirectoryExact(srcDir, dstDir string, m *manifest.Manifest, protectedPaths []string) error {
	alwaysSkip := append([]string{".releasevault-backups", ".releasevault-backups/**", manifest.EmbeddedManifestName}, protectedPaths...)
	desired := make(map[string]manifest.FileEntry, len(m.Files))
	for _, f := range m.Files {
		desired[f.Path] = f
	}

	// 1. Delete files in dstDir that are NOT in desired and NOT protected
	var toDelete []string
	_ = filepath.WalkDir(dstDir, func(full string, d fs.DirEntry, err error) error {
		if err != nil || full == dstDir {
			return nil
		}
		relOS, err := filepath.Rel(dstDir, full)
		if err != nil {
			return nil
		}
		rel := strings.ReplaceAll(relOS, "\\", "/")
		if manifest.MatchAny(rel, alwaysSkip) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if _, ok := desired[rel]; !ok {
			toDelete = append(toDelete, full)
		}
		return nil
	})
	for _, p := range toDelete {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove obsolete %s: %w", p, err)
		}
	}

	// 2. Copy/overwrite all desired files (skipping protected paths if they already exist in dstDir)
	for _, entry := range m.Files {
		if manifest.MatchAny(entry.Path, []string{".releasevault-backups", ".releasevault-backups/**", manifest.EmbeddedManifestName}) {
			continue
		}
		dstPath := filepath.Join(dstDir, filepath.FromSlash(entry.Path))
		if manifest.MatchAny(entry.Path, protectedPaths) {
			if _, err := os.Lstat(dstPath); err == nil {
				continue // Preserve existing protected file!
			}
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}
		if entry.IsSymlink {
			_ = os.Remove(dstPath)
			if err := os.Symlink(entry.LinkTarget, dstPath); err != nil {
				return err
			}
			continue
		}
		srcPath := filepath.Join(srcDir, filepath.FromSlash(entry.Path))
		mode := os.FileMode(entry.Mode) & 0o777
		if mode == 0 {
			mode = 0o644
		}
		if err := copyFileAtomic(srcPath, dstPath, mode); err != nil {
			return fmt.Errorf("sync %s: %w", entry.Path, err)
		}
	}

	// 3. Remove now-empty non-protected subdirectories
	cleanEmptyDirs(dstDir, dstDir, alwaysSkip)
	return nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".rvtmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		// Windows overwrite fallback if dst exists
		_ = os.Remove(dst)
		if err2 := os.Rename(tmp, dst); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}

func cleanEmptyDirs(root, dir string, skip []string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	empty := true
	for _, e := range entries {
		full := filepath.Join(dir, e.Name())
		relOS, _ := filepath.Rel(root, full)
		rel := strings.ReplaceAll(relOS, "\\", "/")
		if manifest.MatchAny(rel, skip) {
			empty = false
			continue
		}
		if e.IsDir() {
			if cleanEmptyDirs(root, full, skip) {
				_ = os.Remove(full)
			} else {
				empty = false
			}
		} else {
			empty = false
		}
	}
	return empty && dir != root
}

func linkSharedPaths(sharedDir, releaseDir string, sharedPaths []string, logf LogFunc) error {
	for _, raw := range sharedPaths {
		rel := strings.Trim(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/"), "/")
		if rel == "" {
			continue
		}
		sharedFull := filepath.Join(sharedDir, filepath.FromSlash(rel))
		destFull := filepath.Join(releaseDir, filepath.FromSlash(rel))

		// Seed shared path from release template if it doesn't exist yet
		sharedInfo, err := os.Stat(sharedFull)
		isDir := strings.HasSuffix(strings.TrimSpace(raw), "/")
		if os.IsNotExist(err) {
			if destInfo, dErr := os.Stat(destFull); dErr == nil {
				isDir = destInfo.IsDir()
				if isDir {
					_ = copyDirRecursive(destFull, sharedFull)
				} else {
					_ = os.MkdirAll(filepath.Dir(sharedFull), 0o755)
					_ = copyFileAtomic(destFull, sharedFull, destInfo.Mode().Perm())
				}
			} else {
				if isDir || !strings.Contains(filepath.Base(rel), ".") {
					isDir = true
					_ = os.MkdirAll(sharedFull, 0o755)
				} else {
					_ = os.MkdirAll(filepath.Dir(sharedFull), 0o755)
					_ = os.WriteFile(sharedFull, []byte{}, 0o644)
				}
			}
		} else if err == nil {
			isDir = sharedInfo.IsDir()
		}

		if err := platform.CreateSharedLink(sharedFull, destFull, isDir); err != nil {
			return fmt.Errorf("shared link %s: %w", rel, err)
		}
		logf("info", "Shared-Pfad verknüpft: "+rel)
	}
	return nil
}

func copyDirRecursive(src, dst string) error {
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return copyFileAtomic(path, target, info.Mode().Perm())
	})
}

func pruneReleases(releasesDir string, keep int, activeDir, prevDir string) {
	entries, err := os.ReadDir(releasesDir)
	if err != nil || len(entries) <= keep {
		return
	}
	type dirItem struct {
		path    string
		modTime time.Time
	}
	var dirs []dirItem
	for _, e := range entries {
		if !e.IsDir() || strings.HasSuffix(e.Name(), ".staging") {
			continue
		}
		full := filepath.Join(releasesDir, e.Name())
		if full == activeDir || full == prevDir {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		dirs = append(dirs, dirItem{path: full, modTime: info.ModTime()})
	}
	sort.Slice(dirs, func(i, j int) bool {
		return dirs[i].modTime.After(dirs[j].modTime)
	})
	allowedExtra := keep - 2
	if allowedExtra < 0 {
		allowedExtra = 0
	}
	for i := allowedExtra; i < len(dirs); i++ {
		_ = os.RemoveAll(dirs[i].path)
	}
}

func loadState(path string) LocalState {
	var st LocalState
	data, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(data, &st)
	}
	return st
}

func saveState(path string, st LocalState) {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err == nil {
		_ = os.Rename(tmp, path)
	}
}

func sanitizeDirName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "rel"
	}
	return b.String()
}

func shortID(s string) string {
	if len(s) > 8 {
		return s[:8]
	}
	return s
}
