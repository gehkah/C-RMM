package sshrunner

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"github.com/releasevault/releasevault/pkg/compose"
	"github.com/releasevault/releasevault/pkg/protocol"
	"github.com/releasevault/releasevault/server/internal/db"
	"golang.org/x/crypto/ssh"
)

type LogFunc func(level, msg string)
type SaveFingerprintFunc func(fingerprint string) error

// VerifyOrLearnHostKey implements Trust-On-First-Use (TOFU) SSH host key pinning.
// If expectedFingerprint is empty, it returns the learned SHA256 fingerprint with no error.
// Otherwise it strictly enforces an exact fingerprint match.
func VerifyOrLearnHostKey(expectedFingerprint string, key ssh.PublicKey) (learned string, matched bool, err error) {
	fp := ssh.FingerprintSHA256(key)
	expected := strings.TrimSpace(expectedFingerprint)
	if expected == "" {
		return fp, false, nil
	}
	if expected != fp {
		return "", false, fmt.Errorf(
			"SSH-Host-Key-Konflikt (MITM-Schutz)! Erwartet %s, vom Zielserver präsentiert: %s – falls der Server legitim neu installiert wurde, bitte im Ziel-Dialog den SSH-Host-Key zurücksetzen",
			expected, fp,
		)
	}
	return fp, true, nil
}

// Execute runs an atomic symlink, mirror_snapshot, or docker_compose deploy/restore over SSH/SFTP.
func Execute(target *db.Target, release *db.Release, localArchivePath string, action string, logf LogFunc, saveFingerprint SaveFingerprintFunc) protocol.DeployResultPayload {
	start := time.Now()
	res := protocol.DeployResultPayload{
		Status: "failed",
	}
	defer func() {
		res.DurationMs = time.Since(start).Milliseconds()
	}()

	logf("info", fmt.Sprintf("SSH-Verbindung zu %s@%s:%d wird aufgebaut...", target.SSHUser, target.SSHHost, target.SSHPort))
	client, err := dialSSH(target, logf, saveFingerprint)
	if err != nil {
		res.ErrorMessage = fmt.Sprintf("SSH-Verbindung fehlgeschlagen: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}
	defer client.Close()

	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		res.ErrorMessage = fmt.Sprintf("SFTP-Initialisierung fehlgeschlagen: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}
	defer sftpClient.Close()

	root := strings.TrimRight(target.DeployRoot, "/")
	if root == "" {
		res.ErrorMessage = "deploy_root darf nicht leer sein"
		logf("error", res.ErrorMessage)
		return res
	}

	tmpDir := path.Join(root, ".releasevault-tmp")
	if _, err := runSSH(client, fmt.Sprintf("mkdir -p %s", shellQuote(tmpDir))); err != nil {
		res.ErrorMessage = fmt.Sprintf("Konnte Temp-Verzeichnis nicht anlegen: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}

	remoteArchive := path.Join(tmpDir, release.ID+".tar.gz")
	logf("info", fmt.Sprintf("Lade Release-Archiv %s (%.1f KB) per SFTP hoch...", release.VersionTag, float64(release.ArchiveSize)/1024))
	if err := uploadFile(sftpClient, localArchivePath, remoteArchive); err != nil {
		res.ErrorMessage = fmt.Sprintf("SFTP-Upload fehlgeschlagen: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}

	// Verify SHA-256 remotely
	out, err := runSSH(client, fmt.Sprintf("sha256sum %s | awk '{print $1}'", shellQuote(remoteArchive)))
	if err != nil {
		res.ErrorMessage = fmt.Sprintf("Remote-SHA256-Prüfung fehlgeschlagen: %v", err)
		logf("error", res.ErrorMessage)
		return res
	}
	remoteHash := strings.TrimSpace(out)
	if !strings.EqualFold(remoteHash, release.ArchiveSHA256) {
		res.ErrorMessage = fmt.Sprintf("SHA-256-Fehler am Zielserver: got %s, want %s", remoteHash, release.ArchiveSHA256)
		logf("error", res.ErrorMessage)
		return res
	}
	logf("success", "SHA-256-Prüfsumme am Zielserver bestätigt ("+remoteHash[:12]+"...)")

	switch target.Strategy {
	case "mirror_snapshot":
		return executeMirrorSSH(client, target, release, remoteArchive, action, logf, start)
	default: // "symlink" or "docker_compose"
		return executeSymlinkSSH(client, target, release, remoteArchive, action, logf, start)
	}
}

func executeSymlinkSSH(client *ssh.Client, target *db.Target, release *db.Release, remoteArchive, action string, logf LogFunc, start time.Time) protocol.DeployResultPayload {
	res := protocol.DeployResultPayload{Status: "failed"}
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()

	root := strings.TrimRight(target.DeployRoot, "/")
	releasesDir := path.Join(root, "releases")
	sharedDir := path.Join(root, "shared")
	currentLink := path.Join(root, "current")
	relDirName := sanitizeName(release.VersionTag) + "_" + release.ID[:8]
	targetRelDir := path.Join(releasesDir, relDirName)
	stagingDir := targetRelDir + ".staging"

	// Remember previous release target for auto-rollback
	prevTarget, _ := runSSH(client, fmt.Sprintf("[ -d %s ] && readlink -f %s || true", shellQuote(currentLink), shellQuote(currentLink)))
	prevTarget = strings.TrimSpace(prevTarget)

	logf("info", "Entpacke Release in isoliertes Staging-Verzeichnis: "+targetRelDir)
	setupCmd := fmt.Sprintf(
		"set -e; mkdir -p %s %s; rm -rf %s; mkdir -p %s; tar -xzf %s -C %s; rm -f %s",
		shellQuote(releasesDir), shellQuote(sharedDir),
		shellQuote(stagingDir), shellQuote(stagingDir),
		shellQuote(remoteArchive), shellQuote(stagingDir), shellQuote(remoteArchive),
	)
	if out, err := runSSH(client, setupCmd); err != nil {
		res.ErrorMessage = fmt.Sprintf("Entpacken fehlgeschlagen: %v (%s)", err, strings.TrimSpace(out))
		logf("error", res.ErrorMessage)
		return res
	}

	// Link shared paths
	for _, sp := range target.SharedPaths {
		sp = strings.Trim(strings.TrimSpace(sp), "/")
		if sp == "" {
			continue
		}
		sharedFull := path.Join(sharedDir, sp)
		destFull := path.Join(stagingDir, sp)
		cmd := fmt.Sprintf(
			"set -e; mkdir -p %s %s; if [ ! -e %s ]; then if [ -d %s ]; then cp -a %s %s; elif [ -f %s ]; then cp -a %s %s; else mkdir -p %s; fi; fi; rm -rf %s; ln -s %s %s",
			shellQuote(path.Dir(sharedFull)), shellQuote(path.Dir(destFull)),
			shellQuote(sharedFull), shellQuote(destFull), shellQuote(destFull), shellQuote(sharedFull),
			shellQuote(destFull), shellQuote(destFull), shellQuote(sharedFull), shellQuote(sharedFull),
			shellQuote(destFull), shellQuote(sharedFull), shellQuote(destFull),
		)
		if out, err := runSSH(client, cmd); err != nil {
			res.ErrorMessage = fmt.Sprintf("Shared-Link für %s fehlgeschlagen: %v (%s)", sp, err, strings.TrimSpace(out))
			logf("error", res.ErrorMessage)
			return res
		}
		logf("info", "Shared-Pfad verknüpft: "+sp)
	}

	// Optional pre_switch hook
	if strings.TrimSpace(target.PreSwitchCmd) != "" {
		logf("info", "Führe Pre-Switch-Hook aus...")
		if out, err := runSSH(client, fmt.Sprintf("cd %s && %s", shellQuote(stagingDir), target.PreSwitchCmd)); err != nil {
			res.ErrorMessage = fmt.Sprintf("Pre-Switch-Hook fehlgeschlagen: %v (%s)", err, strings.TrimSpace(out))
			logf("error", res.ErrorMessage)
			return res
		}
	}

	// Check the Compose file and choose the project name before switching
	var env, prevEnv string
	var project compose.Project
	if target.Strategy == "docker_compose" {
		var err error
		var warnings []string
		project, err = resolveCompose(client, root, stagingDir, composeFile(target), prevTarget != "")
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
		env = exportEnv(project.Env())
		if project.Previous != "" && prevTarget != "" {
			// The active release may set its name itself, that stays the same with this value
			prevEnv = exportEnv(compose.EnvName + "=" + project.Previous)
		}
	}

	// Atomic move staging -> final release & atomic symlink swap
	logf("info", "Schalte Symlink 'current' atomar auf "+relDirName+" um...")
	switchCmd := fmt.Sprintf(
		"set -e; rm -rf %s; mv %s %s; ln -sfn %s %s.next; mv -Tf %s.next %s",
		shellQuote(targetRelDir), shellQuote(stagingDir), shellQuote(targetRelDir),
		shellQuote(targetRelDir), shellQuote(currentLink),
		shellQuote(currentLink), shellQuote(currentLink),
	)
	if out, err := runSSH(client, switchCmd); err != nil {
		res.ErrorMessage = fmt.Sprintf("Atomares Umschalten fehlgeschlagen: %v (%s)", err, strings.TrimSpace(out))
		logf("error", res.ErrorMessage)
		return res
	}

	// Docker compose or post_switch hook
	postCmd := strings.TrimSpace(target.PostSwitchCmd)
	if target.Strategy == "docker_compose" && postCmd == "" {
		postCmd = fmt.Sprintf("docker compose -f %s up -d --remove-orphans", shellQuote(composeFile(target)))
	}

	var postErr error
	if postCmd != "" {
		logf("info", "Führe Post-Switch-Hook aus: "+postCmd)
		if out, err := runSSH(client, fmt.Sprintf("cd %s && %s%s", shellQuote(currentLink), env, postCmd)); err != nil {
			postErr = fmt.Errorf("Post-Switch fehlgeschlagen: %v (%s)", err, strings.TrimSpace(out))
			logf("error", postErr.Error())
		}
	}

	// Healthcheck
	if postErr == nil && target.HealthcheckType != "" && target.HealthcheckType != "none" {
		postErr = runSSHHealthcheck(client, target, currentLink, env, logf)
	}

	if postErr != nil {
		res.ErrorMessage = postErr.Error()
		if target.AutoRollback && prevTarget != "" && prevTarget != targetRelDir {
			logf("warn", "Auto-Rollback wird gestartet → zurück auf "+prevTarget)
			rbCmd := fmt.Sprintf("set -e; ln -sfn %s %s.next; mv -Tf %s.next %s",
				shellQuote(prevTarget), shellQuote(currentLink), shellQuote(currentLink), shellQuote(currentLink))
			if _, rbErr := runSSH(client, rbCmd); rbErr == nil {
				if postCmd != "" {
					_, _ = runSSH(client, fmt.Sprintf("cd %s && %s%s", shellQuote(currentLink), prevEnv, postCmd))
				}
				res.Status = "rolled_back"
				logf("warn", "Auto-Rollback erfolgreich abgeschlossen.")
				return res
			}
		}
		return res
	}

	if project.Name != "" {
		if _, err := runSSH(client, fmt.Sprintf("echo %s > %s", shellQuote(project.Name), shellQuote(path.Join(root, compose.NameFile)))); err != nil {
			logf("warn", fmt.Sprintf("Name des Docker-Stacks konnte nicht gespeichert werden: %v", err))
		}
	}

	// Cleanup old releases keeping KeepReleases
	if target.KeepReleases > 0 {
		cleanup := fmt.Sprintf("cd %s && ls -1dt */ 2>/dev/null | tail -n +%d | xargs -r rm -rf", shellQuote(releasesDir), target.KeepReleases+1)
		_, _ = runSSH(client, cleanup)
	}

	res.Status = "active"
	res.VerifiedFiles = release.TotalFiles
	logf("success", fmt.Sprintf("SSH-%s auf %s erfolgreich abgeschlossen.", strings.ToUpper(action), release.VersionTag))
	return res
}

func composeFile(target *db.Target) string {
	if target.ComposeFile == "" {
		return "docker-compose.yml"
	}
	return target.ComposeFile
}

func exportEnv(assignment string) string {
	if assignment == "" {
		return ""
	}
	return "export " + shellQuote(assignment) + " && "
}

func resolveCompose(client *ssh.Client, root, releaseDir, file string, hadRelease bool) (compose.Project, error) {
	resolved, _ := runSSH(client, "readlink -f "+shellQuote(root))
	return compose.Resolve(compose.Host{
		Run: func(dir, command string) (string, error) {
			return runSSH(client, "cd "+shellQuote(dir)+" && "+command)
		},
		ReadFile: func(p string) (string, error) { return runSSH(client, "cat "+shellQuote(p)) },
		Quote:    shellQuote,
	}, compose.Request{Root: root, RootAliases: []string{strings.TrimSpace(resolved)}, ReleaseDir: releaseDir, File: file, HadRelease: hadRelease})
}

func executeMirrorSSH(client *ssh.Client, target *db.Target, release *db.Release, remoteArchive, action string, logf LogFunc, start time.Time) protocol.DeployResultPayload {
	res := protocol.DeployResultPayload{Status: "failed"}
	defer func() { res.DurationMs = time.Since(start).Milliseconds() }()

	root := strings.TrimRight(target.DeployRoot, "/")
	backupDir := path.Join(root, ".releasevault-backups")
	backupName := fmt.Sprintf("pre_%s_%s.tar.gz", time.Now().UTC().Format("20060102-150405"), release.ID[:8])
	backupPath := path.Join(backupDir, backupName)

	logf("info", "Erstelle Pflicht-Pre-Snapshot vor Spiegelung: "+backupName)
	snapCmd := fmt.Sprintf(
		"set -e; mkdir -p %s %s; tar --exclude='.releasevault-backups' --exclude='.releasevault-tmp' -czf %s -C %s . || true",
		shellQuote(root), shellQuote(backupDir), shellQuote(backupPath), shellQuote(root),
	)
	if out, err := runSSH(client, snapCmd); err != nil {
		res.ErrorMessage = fmt.Sprintf("Pre-Snapshot fehlgeschlagen: %v (%s)", err, strings.TrimSpace(out))
		logf("error", res.ErrorMessage)
		return res
	}
	res.PreSnapshotBackup = backupName

	// Extract into staging then mirror with protected paths preserved
	stagingDir := path.Join(root, ".releasevault-tmp", "stage_"+release.ID[:8])
	var excludes []string
	excludes = append(excludes, "--exclude=.releasevault-backups", "--exclude=.releasevault-tmp")
	for _, pp := range target.ProtectedPaths {
		pp = strings.TrimSpace(pp)
		if pp != "" {
			excludes = append(excludes, "--exclude="+shellQuote(pp))
		}
	}

	if strings.TrimSpace(target.PreSwitchCmd) != "" {
		logf("info", "Führe Pre-Switch-Hook aus...")
		if out, err := runSSH(client, fmt.Sprintf("cd %s && %s", shellQuote(root), target.PreSwitchCmd)); err != nil {
			res.ErrorMessage = fmt.Sprintf("Pre-Switch fehlgeschlagen: %v (%s)", err, strings.TrimSpace(out))
			logf("error", res.ErrorMessage)
			return res
		}
	}

	logf("info", "Synchronisiere Release in Zielordner (geschützte Pfade bleiben unberührt)...")
	syncCmd := fmt.Sprintf(
		"set -e; rm -rf %s; mkdir -p %s; tar -xzf %s -C %s; rm -f %s; "+
			"if command -v rsync >/dev/null 2>&1; then rsync -a --delete %s %s/ %s/; else cp -a %s/. %s/; fi; rm -rf %s",
		shellQuote(stagingDir), shellQuote(stagingDir), shellQuote(remoteArchive), shellQuote(stagingDir), shellQuote(remoteArchive),
		strings.Join(excludes, " "), shellQuote(stagingDir), shellQuote(root),
		shellQuote(stagingDir), shellQuote(root), shellQuote(stagingDir),
	)
	if out, err := runSSH(client, syncCmd); err != nil {
		res.ErrorMessage = fmt.Sprintf("Mirror-Sync fehlgeschlagen: %v (%s)", err, strings.TrimSpace(out))
		logf("error", res.ErrorMessage)
		return res
	}

	var postErr error
	if strings.TrimSpace(target.PostSwitchCmd) != "" {
		logf("info", "Führe Post-Switch-Hook aus...")
		if out, err := runSSH(client, fmt.Sprintf("cd %s && %s", shellQuote(root), target.PostSwitchCmd)); err != nil {
			postErr = fmt.Errorf("Post-Switch fehlgeschlagen: %v (%s)", err, strings.TrimSpace(out))
			logf("error", postErr.Error())
		}
	}

	if postErr == nil && target.HealthcheckType != "" && target.HealthcheckType != "none" {
		postErr = runSSHHealthcheck(client, target, root, "", logf)
	}

	if postErr != nil {
		res.ErrorMessage = postErr.Error()
		if target.AutoRollback {
			logf("warn", "Auto-Rollback aus Pre-Snapshot "+backupName+"...")
			rbCmd := fmt.Sprintf("set -e; tar -xzf %s -C %s", shellQuote(backupPath), shellQuote(root))
			if _, err := runSSH(client, rbCmd); err == nil {
				if strings.TrimSpace(target.PostSwitchCmd) != "" {
					_, _ = runSSH(client, fmt.Sprintf("cd %s && %s", shellQuote(root), target.PostSwitchCmd))
				}
				res.Status = "rolled_back"
				logf("warn", "Auto-Rollback aus Pre-Snapshot erfolgreich.")
				return res
			}
		}
		return res
	}

	res.Status = "active"
	res.VerifiedFiles = release.TotalFiles
	logf("success", fmt.Sprintf("SSH-Mirror-%s auf %s erfolgreich abgeschlossen.", strings.ToUpper(action), release.VersionTag))
	return res
}

func runSSHHealthcheck(client *ssh.Client, target *db.Target, workDir, env string, logf LogFunc) error {
	retries := target.HealthcheckRetries
	if retries <= 0 {
		retries = 3
	}
	timeout := target.HealthcheckTimeout
	if timeout <= 0 {
		timeout = 10
	}
	var cmd string
	switch target.HealthcheckType {
	case "http":
		curlFlags := "-fsS"
		if target.HealthcheckInsecureTLS {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(target.HealthcheckTarget)), "https://") {
				logf("warn", "Sicherheitshinweis: TLS-Zertifikatsprüfung ist für diesen HTTPS-Healthcheck deaktiviert (healthcheck_insecure_tls=true).")
			}
			curlFlags = "-k -fsS"
		}
		cmd = fmt.Sprintf("curl %s --max-time %d %s >/dev/null", curlFlags, timeout, shellQuote(target.HealthcheckTarget))
	case "command":
		cmd = fmt.Sprintf("cd %s && %s%s", shellQuote(workDir), env, target.HealthcheckTarget)
	case "tcp":
		parts := strings.Split(target.HealthcheckTarget, ":")
		if len(parts) == 2 {
			cmd = fmt.Sprintf("nc -z -w %d %s %s", timeout, shellQuote(parts[0]), shellQuote(parts[1]))
		}
	}
	if cmd == "" {
		return nil
	}
	var lastErr error
	for i := 1; i <= retries; i++ {
		logf("info", fmt.Sprintf("Healthcheck (%s) Versuch %d/%d...", target.HealthcheckType, i, retries))
		if _, err := runSSH(client, cmd); err == nil {
			logf("success", "Healthcheck bestanden!")
			return nil
		} else {
			lastErr = err
			time.Sleep(2 * time.Second)
		}
	}
	return fmt.Errorf("Healthcheck nach %d Versuchen fehlgeschlagen: %v", retries, lastErr)
}

func dialSSH(t *db.Target, logf LogFunc, saveFingerprint SaveFingerprintFunc) (*ssh.Client, error) {
	var auth []ssh.AuthMethod
	if t.SSHAuthType == "password" {
		auth = append(auth, ssh.Password(t.SSHSecret))
	} else {
		signer, err := ssh.ParsePrivateKey([]byte(t.SSHSecret))
		if err != nil {
			return nil, fmt.Errorf("ungültiger SSH Private Key: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	}
	cfg := &ssh.ClientConfig{
		User: t.SSHUser,
		Auth: auth,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			fp, matched, err := VerifyOrLearnHostKey(t.SSHHostFingerprint, key)
			if err != nil {
				return err
			}
			if !matched {
				t.SSHHostFingerprint = fp
				if saveFingerprint != nil {
					if sErr := saveFingerprint(fp); sErr != nil {
						logf("warn", fmt.Sprintf("SSH-Host-Key konnte nicht in DB gespeichert werden: %v", sErr))
					}
				}
				logf("info", fmt.Sprintf("SSH-Host-Key beim Erstkontakt gespeichert (TOFU): %s (%s)", fp, key.Type()))
			} else {
				logf("info", fmt.Sprintf("SSH-Host-Key verifiziert (%s)", fp))
			}
			return nil
		},
		Timeout: 15 * time.Second,
	}
	addr := net.JoinHostPort(t.SSHHost, fmt.Sprintf("%d", t.SSHPort))
	return ssh.Dial("tcp", addr, cfg)
}

func runSSH(client *ssh.Client, cmd string) (string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var out lockedBuffer
	sess.Stdout = &out
	sess.Stderr = &out
	err = sess.Run(cmd)
	return out.buf.String(), err
}

// lockedBuffer collects stdout and stderr, which the SSH library copies at the same time. A plain
// bytes.Buffer loses output there.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func uploadFile(sc *sftp.Client, localPath, remotePath string) error {
	src, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := sc.Create(remotePath)
	if err != nil {
		return err
	}
	defer dst.Close()
	_, err = io.Copy(dst, src)
	return err
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sanitizeName(s string) string {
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
