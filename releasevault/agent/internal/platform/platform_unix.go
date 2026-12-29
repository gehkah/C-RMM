//go:build !windows

package platform

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// AtomicSwapDirLink atomically points linkPath at targetDir using POSIX symlink + rename.
func AtomicSwapDirLink(linkPath, targetDir string) error {
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	tmpLink := linkPath + ".rvnext"
	_ = os.Remove(tmpLink)
	if err := os.Symlink(absTarget, tmpLink); err != nil {
		return fmt.Errorf("create temp symlink: %w", err)
	}
	if err := os.Rename(tmpLink, linkPath); err != nil {
		_ = os.Remove(tmpLink)
		return fmt.Errorf("atomic rename symlink: %w", err)
	}
	return nil
}

// CreateSharedLink creates a symlink inside a release pointing to the shared file/directory.
func CreateSharedLink(sharedPath, destPath string, isDir bool) error {
	absShared, err := filepath.Abs(sharedPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return err
	}
	_ = os.RemoveAll(destPath)
	return os.Symlink(absShared, destPath)
}

// RunShellCommand (env: additional NAME=value pairs) executes a shell command via /bin/sh -c.
func RunShellCommand(ctx context.Context, workDir, command string, env ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.Dir = workDir
	if len(env) > 0 {
		cmd.Env = append(cmd.Environ(), env...)
	}
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// RunAsServiceIfManaged runs fn directly on Unix (systemd manages the foreground process).
func RunAsServiceIfManaged(fn func(stop <-chan struct{})) (bool, error) {
	return false, nil
}

// InstallService installs a systemd service unit on Linux.
func InstallService(binaryPath, serverURL, token string, insecure bool) error {
	absBin, err := filepath.Abs(binaryPath)
	if err != nil {
		return err
	}
	cfgDir := "/etc/releasevault"
	if err := os.MkdirAll(cfgDir, 0o750); err != nil {
		return fmt.Errorf("mkdir %s (root/sudo erforderlich): %w", cfgDir, err)
	}
	serverURL = strings.TrimSpace(serverURL)
	token = strings.Join(strings.Fields(token), "")
	envContent := fmt.Sprintf("RV_SERVER_URL=%s\nRV_AGENT_TOKEN=%s\nRV_INSECURE_TLS=%t\n", serverURL, token, insecure)
	if err := os.WriteFile(filepath.Join(cfgDir, "agent.env"), []byte(envContent), 0o600); err != nil {
		return err
	}

	unit := fmt.Sprintf(`[Unit]
Description=ReleaseVault Deployment Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/releasevault/agent.env
ExecStart=%s run
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, absBin)

	unitPath := "/etc/systemd/system/releasevault-agent.service"
	if err := os.WriteFile(unitPath, []byte(unit), 0o644); err != nil {
		return fmt.Errorf("write systemd unit: %w", err)
	}
	for _, args := range [][]string{
		{"daemon-reload"},
		{"enable", "releasevault-agent"},
		{"restart", "releasevault-agent"},
	} {
		out, err := exec.Command("systemctl", args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("systemctl %s: %v (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// UninstallService removes the systemd service unit on Linux.
func UninstallService() error {
	_, _ = exec.Command("systemctl", "disable", "--now", "releasevault-agent").CombinedOutput()
	_ = os.Remove("/etc/systemd/system/releasevault-agent.service")
	_, _ = exec.Command("systemctl", "daemon-reload").CombinedOutput()
	return nil
}
