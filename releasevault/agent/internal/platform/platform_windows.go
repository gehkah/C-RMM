//go:build windows

package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows/svc"
)

const windowsServiceName = "ReleaseVaultAgent"

// AtomicSwapDirLink points linkPath to targetDir using a Windows Directory Junction (mklink /J),
// which works reliably on NTFS without requiring Developer Mode or SeCreateSymbolicLinkPrivilege.
// Windows cannot replace a directory link in one step, so the new link is prepared next to the old one
// and linkPath is missing only between two renames. If anything fails, the old link stays or comes back.
func AtomicSwapDirLink(linkPath, targetDir string) error {
	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return err
	}
	absLink, err := filepath.Abs(linkPath)
	if err != nil {
		return err
	}
	if info, err := os.Stat(absTarget); err != nil {
		return err
	} else if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", absTarget)
	}

	nextLink, oldLink := absLink+".rvnext", absLink+".rvold"
	for _, p := range []string{nextLink, oldLink} { // left over from an interrupted run
		if err := removeDirLink(p); err != nil {
			return err
		}
	}
	exists, err := isDirLink(absLink)
	if err != nil {
		return err
	}

	out, err := shellCommand(context.Background(), fmt.Sprintf(`mklink /J "%s" "%s"`, nextLink, absTarget)).CombinedOutput()
	if err != nil {
		// Fallback to os.Symlink
		if symErr := os.Symlink(absTarget, nextLink); symErr != nil {
			return fmt.Errorf("mklink /J failed: %v (%s); symlink fallback: %w", err, strings.TrimSpace(string(out)), symErr)
		}
	}
	if exists {
		if err := os.Rename(absLink, oldLink); err != nil {
			_ = os.Remove(nextLink)
			return fmt.Errorf("move old link: %w", err)
		}
	}
	if err := os.Rename(nextLink, absLink); err != nil {
		_ = os.Remove(nextLink)
		if exists {
			if backErr := os.Rename(oldLink, absLink); backErr != nil {
				return fmt.Errorf("activate new link: %w; old link not restored: %v", err, backErr)
			}
		}
		return fmt.Errorf("activate new link: %w", err)
	}
	if exists {
		_ = os.Remove(oldLink) // removes the link only, retried at the next switch
	}
	return nil
}

// isDirLink reports whether path is a junction or symlink. A real file or folder is an error, so that
// it is never replaced. Since Go 1.23 a junction is ModeIrregular, neither ModeSymlink nor a directory.
func isDirLink(path string) (bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
		return false, fmt.Errorf("%s exists and is not a link", path)
	}
	return true, nil
}

func removeDirLink(path string) error {
	exists, err := isDirLink(path)
	if err != nil || !exists {
		return err
	}
	return os.Remove(path)
}

// CreateSharedLink links a shared directory (via Junction) or file (symlink -> hardlink -> copy) into a release.
func CreateSharedLink(sharedPath, destPath string, isDir bool) error {
	absShared, err := filepath.Abs(sharedPath)
	if err != nil {
		return err
	}
	absDest, err := filepath.Abs(destPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(absDest), 0o755); err != nil {
		return err
	}
	_ = os.RemoveAll(absDest)

	if isDir {
		return AtomicSwapDirLink(absDest, absShared)
	}
	// File: try symlink, then hardlink (works on same NTFS volume without elevated privileges), then copy
	if err := os.Symlink(absShared, absDest); err == nil {
		return nil
	}
	if err := os.Link(absShared, absDest); err == nil {
		return nil
	}
	return copyFile(absShared, absDest)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

// shellCommand passes the command to cmd.exe unchanged. As a normal argument Go would turn " into \",
// which cmd.exe does not understand.
func shellCommand(ctx context.Context, command string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "cmd")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd /S /C "` + command + `"`}
	return cmd
}

// RunShellCommand (env: additional NAME=value pairs) executes a command via cmd /C on Windows.
func RunShellCommand(ctx context.Context, workDir, command string, env ...string) (string, error) {
	cmd := shellCommand(ctx, command)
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

type winServiceHandler struct {
	fn func(stop <-chan struct{})
}

func (h *winServiceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	s <- svc.Status{State: svc.StartPending}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	go func() {
		defer close(doneCh)
		h.fn(stopCh)
	}()
	s <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending}
				close(stopCh)
				<-doneCh
				return false, 0
			}
		case <-doneCh:
			return false, 0
		}
	}
}

// RunAsServiceIfManaged detects if running under the Windows Service Control Manager.
func RunAsServiceIfManaged(fn func(stop <-chan struct{})) (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, err
	}
	return true, svc.Run(windowsServiceName, &winServiceHandler{fn: fn})
}

// InstallService installs and starts ReleaseVaultAgent as a Windows Service using sc.exe.
func InstallService(binaryPath, serverURL, token string, insecure bool) error {
	absBin, err := filepath.Abs(binaryPath)
	if err != nil {
		return err
	}
	cfgDir := filepath.Join(os.Getenv("ProgramData"), "ReleaseVault")
	if cfgDir == "ReleaseVault" {
		cfgDir = filepath.Dir(absBin)
	}
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		return err
	}
	cfgPath := filepath.Join(cfgDir, "agent-config.json")
	cfgData, _ := json.MarshalIndent(map[string]any{
		"server_url":   serverURL,
		"token":        token,
		"insecure_tls": insecure,
	}, "", "  ")
	if err := os.WriteFile(cfgPath, cfgData, 0o600); err != nil {
		return err
	}

	binCmd := fmt.Sprintf(`"%s" run --config "%s"`, absBin, cfgPath)
	_, _ = exec.Command("sc.exe", "stop", windowsServiceName).CombinedOutput()
	_, _ = exec.Command("sc.exe", "delete", windowsServiceName).CombinedOutput()

	out, err := exec.Command("sc.exe", "create", windowsServiceName, "binPath=", binCmd, "start=", "auto", "DisplayName=", "ReleaseVault Deployment Agent").CombinedOutput()
	if err != nil {
		return fmt.Errorf("sc create fehlgeschlagen (Administratorrechte erforderlich): %v (%s)", err, strings.TrimSpace(string(out)))
	}
	_, _ = exec.Command("sc.exe", "failure", windowsServiceName, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/30000").CombinedOutput()
	out, err = exec.Command("sc.exe", "start", windowsServiceName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sc start fehlgeschlagen: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UninstallService stops and removes the Windows Service.
func UninstallService() error {
	_, _ = exec.Command("sc.exe", "stop", windowsServiceName).CombinedOutput()
	out, err := exec.Command("sc.exe", "delete", windowsServiceName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sc delete: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
