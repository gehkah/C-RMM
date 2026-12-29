//go:build windows

package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mkRelease(t *testing.T, root, name string) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.txt"), []byte(name), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func expectContent(t *testing.T, path, want string) {
	t.Helper()
	if got, err := os.ReadFile(path); err != nil || string(got) != want {
		t.Fatalf("%s: got %q (err=%v), want %q", path, got, err, want)
	}
}

func TestAtomicSwapDirLinkReplacesJunction(t *testing.T) {
	root := filepath.Join(t.TempDir(), "with space & more")
	v1, v2 := mkRelease(t, root, "v1"), mkRelease(t, root, "v2")
	link := filepath.Join(root, "current")

	for _, dir := range []string{v1, v2, v2, v1} {
		if err := AtomicSwapDirLink(link, dir); err != nil {
			t.Fatal(err)
		}
		expectContent(t, filepath.Join(link, "app.txt"), filepath.Base(dir))
	}

	// A running program with an open file of the old version does not block the switch
	f, err := os.Open(filepath.Join(link, "app.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := AtomicSwapDirLink(link, v2); err != nil {
		t.Fatal(err)
	}
	expectContent(t, filepath.Join(link, "app.txt"), "v2")

	// The releases themselves are untouched, no helper links are left
	expectContent(t, filepath.Join(v1, "app.txt"), "v1")
	entries, _ := os.ReadDir(root)
	if len(entries) != 3 {
		t.Fatalf("unexpected entries: %v", entries)
	}
}

func TestAtomicSwapDirLinkKeepsOldLinkAndRealFolders(t *testing.T) {
	root := t.TempDir()
	v1 := mkRelease(t, root, "v1")
	link := filepath.Join(root, "current")
	if err := AtomicSwapDirLink(link, v1); err != nil {
		t.Fatal(err)
	}
	if err := AtomicSwapDirLink(link, filepath.Join(root, "missing")); err == nil {
		t.Fatal("missing target accepted")
	}
	expectContent(t, filepath.Join(link, "app.txt"), "v1")

	real := mkRelease(t, root, "real")
	if err := AtomicSwapDirLink(real, v1); err == nil {
		t.Fatal("real folder replaced")
	}
	expectContent(t, filepath.Join(real, "app.txt"), "real")
}

func TestRemoveAllKeepsSharedFolder(t *testing.T) {
	root := t.TempDir()
	shared, release := mkRelease(t, root, "shared"), mkRelease(t, root, "release")
	for i := 0; i < 2; i++ {
		if err := CreateSharedLink(shared, filepath.Join(release, "data"), true); err != nil {
			t.Fatal(err)
		}
	}
	expectContent(t, filepath.Join(release, "data", "app.txt"), "shared")
	if err := os.RemoveAll(release); err != nil {
		t.Fatal(err)
	}
	expectContent(t, filepath.Join(shared, "app.txt"), "shared")
}

// docker_compose passes the file name in quotes
func TestRunShellCommandKeepsQuotes(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := mkRelease(t, t.TempDir(), "v1")
	out, err := RunShellCommand(ctx, dir, `type "app.txt"`)
	if err != nil || strings.TrimSpace(out) != "v1" {
		t.Fatalf("got %q (err=%v)", out, err)
	}
}
