package gitimport

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type ImportResult struct {
	Dir           string
	CommitHash    string
	CommitMessage string
	Cleanup       func()
}

var rxSCPGitURL = regexp.MustCompile(`^git@[A-Za-z0-9._-]+:[A-Za-z0-9._/-]+$`)

// ValidateRepoURL ensures repoURL uses an allowed remote transport (https://, ssh://, or git@host:path)
// and rejects CLI option injection (leading '-'), local paths, file://, http://, and control characters.
func ValidateRepoURL(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		return fmt.Errorf("git repository URL is empty")
	}
	if strings.HasPrefix(s, "-") {
		return fmt.Errorf("ungültige Git-URL: führendes '-' ist nicht erlaubt")
	}
	if strings.ContainsAny(s, " \t\r\n\x00") {
		return fmt.Errorf("ungültige Git-URL: Leer- oder Steuerzeichen sind nicht erlaubt")
	}
	if rxSCPGitURL.MatchString(s) {
		if strings.Contains(s, "..") {
			return fmt.Errorf("ungültige Git-URL: '..' ist nicht erlaubt")
		}
		return nil
	}
	u, err := url.Parse(s)
	if err != nil {
		return fmt.Errorf("ungültige Git-URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "ssh" {
		return fmt.Errorf("ungültiges Git-Protokoll %q (erlaubt sind nur https://, ssh:// oder git@host:repo)", u.Scheme)
	}
	if u.Host == "" || strings.HasPrefix(u.Host, "-") {
		return fmt.Errorf("ungültiger Host in Git-URL")
	}
	if u.Path == "" || u.Path == "/" {
		return fmt.Errorf("ungültiger Repository-Pfad in Git-URL")
	}
	return nil
}

// ValidateBranch rejects leading dashes (argument injection) and illegal git ref characters.
func ValidateBranch(raw string) error {
	b := strings.TrimSpace(raw)
	if b == "" {
		return nil
	}
	if strings.HasPrefix(b, "-") {
		return fmt.Errorf("ungültiger Git-Branch: führendes '-' ist nicht erlaubt")
	}
	if strings.Contains(b, "..") || strings.ContainsAny(b, " \t\r\n\x00~^:?*[\\") {
		return fmt.Errorf("ungültiger Git-Branch %q", b)
	}
	return nil
}

// CloneSnapshot clones a shallow copy of repoURL at branch/ref into a temp directory.
func CloneSnapshot(ctx context.Context, repoURL, branch, token string) (*ImportResult, error) {
	repoURL = strings.TrimSpace(repoURL)
	if err := ValidateRepoURL(repoURL); err != nil {
		return nil, err
	}
	branch = strings.TrimSpace(branch)
	if err := ValidateBranch(branch); err != nil {
		return nil, err
	}

	cloneURL := repoURL
	if token != "" && strings.HasPrefix(strings.ToLower(repoURL), "https://") {
		u, err := url.Parse(repoURL)
		if err == nil {
			u.User = url.UserPassword("oauth2", token)
			cloneURL = u.String()
		}
	}

	tmpDir, err := os.MkdirTemp("", "rv-git-*")
	if err != nil {
		return nil, err
	}
	cleanup := func() { _ = os.RemoveAll(tmpDir) }

	ctxTimeout, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	args := []string{"clone", "--depth", "1"}
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	// '--' strictly terminates git option parsing so cloneURL can never be interpreted as a flag.
	args = append(args, "--", cloneURL, tmpDir)

	cmd := exec.CommandContext(ctxTimeout, "git", args...)
	cmd.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_ALLOW_PROTOCOL=https:ssh",
	)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		cleanup()
		safeOut := out.String()
		if token != "" {
			safeOut = strings.ReplaceAll(safeOut, token, "***")
		}
		return nil, fmt.Errorf("git clone failed: %v (%s)", err, strings.TrimSpace(safeOut))
	}

	hashCmd := exec.CommandContext(ctxTimeout, "git", "-C", tmpDir, "rev-parse", "--short=12", "HEAD")
	hashBytes, _ := hashCmd.Output()
	msgCmd := exec.CommandContext(ctxTimeout, "git", "-C", tmpDir, "log", "-1", "--pretty=%B")
	msgBytes, _ := msgCmd.Output()

	return &ImportResult{
		Dir:           tmpDir,
		CommitHash:    strings.TrimSpace(string(hashBytes)),
		CommitMessage: strings.TrimSpace(string(msgBytes)),
		Cleanup:       cleanup,
	}, nil
}
