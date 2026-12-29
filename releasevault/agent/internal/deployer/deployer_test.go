package deployer_test

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/releasevault/releasevault/agent/internal/deployer"
	"github.com/releasevault/releasevault/pkg/archive"
	"github.com/releasevault/releasevault/pkg/manifest"
	"github.com/releasevault/releasevault/pkg/protocol"
)

func makeReleaseArchive(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	src := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(src, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	m, err := manifest.BuildFromDir(src, nil)
	if err != nil {
		t.Fatal(err)
	}
	arcPath := filepath.Join(t.TempDir(), "rel.tar.gz")
	sha, _, err := archive.CreateTarGz(src, m, arcPath)
	if err != nil {
		t.Fatal(err)
	}
	return arcPath, sha
}

func copyDownload(archives map[string]string) deployer.DownloadFunc {
	return func(archivePath, dstFile string) error {
		src, ok := archives[archivePath]
		if !ok {
			return os.ErrNotExist
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.Create(dstFile)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, in)
		return err
	}
}

func TestSymlinkDeployAutoRollbackAndRestore(t *testing.T) {
	deployRoot := t.TempDir()
	arcV1, shaV1 := makeReleaseArchive(t, map[string]string{
		"app.txt": "version-1",
		".env":    "DEFAULT_ENV=1",
	})
	arcV2Broken, shaV2 := makeReleaseArchive(t, map[string]string{
		"app.txt": "version-2-broken",
	})
	dl := copyDownload(map[string]string{
		"/v1": arcV1,
		"/v2": arcV2Broken,
	})
	noopLog := func(level, msg string) {}

	// 1. Deploy v1 -> active
	res1 := deployer.Execute(protocol.DeployCommandPayload{
		DeploymentID:  "dep-1",
		Action:        "deploy",
		ReleaseID:     "rel-11111111",
		VersionTag:    "v1.0.0",
		ArchivePath:   "/v1",
		ArchiveSHA256: shaV1,
		Config: protocol.TargetConfig{
			Strategy:     "symlink",
			DeployRoot:   deployRoot,
			SharedPaths:  []string{".env"},
			AutoRollback: true,
			KeepReleases: 5,
		},
	}, dl, noopLog)
	if res1.Status != "active" {
		t.Fatalf("v1 deploy failed: %+v", res1)
	}

	// Simulate production secret change in shared/.env
	if err := os.WriteFile(filepath.Join(deployRoot, "shared", ".env"), []byte("PROD_SECRET=42"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Deploy v2 with failing healthcheck -> MUST auto-rollback to v1!
	res2 := deployer.Execute(protocol.DeployCommandPayload{
		DeploymentID:  "dep-2",
		Action:        "deploy",
		ReleaseID:     "rel-22222222",
		VersionTag:    "v2.0.0",
		ArchivePath:   "/v2",
		ArchiveSHA256: shaV2,
		Config: protocol.TargetConfig{
			Strategy:           "symlink",
			DeployRoot:         deployRoot,
			SharedPaths:        []string{".env"},
			HealthcheckType:    "command",
			HealthcheckTarget:  "exit 1",
			HealthcheckRetries: 1,
			HealthcheckTimeout: 5,
			AutoRollback:       true,
			KeepReleases:       5,
		},
	}, dl, noopLog)
	if res2.Status != "rolled_back" || res2.RolledBackToID != "rel-11111111" {
		t.Fatalf("expected auto-rollback to rel-11111111, got: %+v", res2)
	}

	// Verify current points back to v1 and shared .env secret is untouched!
	gotApp, err := os.ReadFile(filepath.Join(deployRoot, "current", "app.txt"))
	if err != nil || string(gotApp) != "version-1" {
		t.Fatalf("expected current/app.txt == version-1, got %q (err=%v)", string(gotApp), err)
	}
	gotEnv, err := os.ReadFile(filepath.Join(deployRoot, "current", ".env"))
	if err != nil || string(gotEnv) != "PROD_SECRET=42" {
		t.Fatalf("shared .env was lost! got %q (err=%v)", string(gotEnv), err)
	}
}

// Every rollout after the first one replaces an existing link, on Windows a junction.
func TestSymlinkRepeatedDeployRestoreAndPrune(t *testing.T) {
	deployRoot := t.TempDir()
	archives, shas := map[string]string{}, map[string]string{}
	for _, v := range []string{"v1", "v2", "v3", "v4"} {
		archives["/"+v], shas[v] = makeReleaseArchive(t, map[string]string{"app.txt": v, "uploads/seed.txt": "seed"})
	}
	dl := copyDownload(archives)
	upload := filepath.Join(deployRoot, "shared", "uploads", "user.txt")

	// v3 again after v4 is a restore from the local release
	for i, v := range []string{"v1", "v2", "v3", "v4", "v3"} {
		res := deployer.Execute(protocol.DeployCommandPayload{
			DeploymentID:  "dep",
			Action:        "deploy",
			ReleaseID:     "rel-" + v,
			VersionTag:    v,
			ArchivePath:   "/" + v,
			ArchiveSHA256: shas[v],
			Config: protocol.TargetConfig{
				Strategy:     "symlink",
				DeployRoot:   deployRoot,
				SharedPaths:  []string{"uploads/"},
				AutoRollback: true,
				KeepReleases: 2,
			},
		}, dl, func(level, msg string) {})
		if res.Status != "active" {
			t.Fatalf("rollout %d (%s) failed: %+v", i+1, v, res)
		}
		if got, err := os.ReadFile(filepath.Join(deployRoot, "current", "app.txt")); err != nil || string(got) != v {
			t.Fatalf("current is %q (err=%v), want %s", got, err, v)
		}
		if i == 0 {
			if err := os.WriteFile(upload, []byte("keep"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		// Shared data survives the switch and the removal of old releases
		if got, err := os.ReadFile(filepath.Join(deployRoot, "current", "uploads", "user.txt")); err != nil || string(got) != "keep" {
			t.Fatalf("shared file lost after %s: %q (err=%v)", v, got, err)
		}
	}
	if entries, _ := os.ReadDir(filepath.Join(deployRoot, "releases")); len(entries) != 2 {
		t.Fatalf("expected 2 releases, got %v", entries)
	}
}

func TestMirrorSnapshotProtectedPathsAndOrphanCleanup(t *testing.T) {
	deployRoot := t.TempDir()
	// Existing production config + protected secret
	_ = os.WriteFile(filepath.Join(deployRoot, ".env"), []byte("SECRET=keepme"), 0o644)
	_ = os.WriteFile(filepath.Join(deployRoot, "site.conf"), []byte("old-config"), 0o644)

	arcV1, shaV1 := makeReleaseArchive(t, map[string]string{
		"site.conf":  "v1-config",
		"extra.conf": "only-in-v1",
		".env":       "SHOULD_NOT_OVERWRITE",
	})
	arcV2, shaV2 := makeReleaseArchive(t, map[string]string{
		"site.conf": "v2-config",
	})
	dl := copyDownload(map[string]string{"/v1": arcV1, "/v2": arcV2})
	noopLog := func(level, msg string) {}

	// Deploy v1
	r1 := deployer.Execute(protocol.DeployCommandPayload{
		DeploymentID:  "m-1",
		Action:        "deploy",
		ReleaseID:     "mrel-1111",
		VersionTag:    "v1",
		ArchivePath:   "/v1",
		ArchiveSHA256: shaV1,
		Config: protocol.TargetConfig{
			Strategy:       "mirror_snapshot",
			DeployRoot:     deployRoot,
			ProtectedPaths: []string{".env"},
			AutoRollback:   true,
		},
	}, dl, noopLog)
	if r1.Status != "active" || r1.PreSnapshotBackup == "" {
		t.Fatalf("mirror v1 failed: %+v", r1)
	}

	// Protected .env must remain intact
	envBytes, _ := os.ReadFile(filepath.Join(deployRoot, ".env"))
	if string(envBytes) != "SECRET=keepme" {
		t.Fatalf("protected .env was overwritten: %q", string(envBytes))
	}

	// Deploy v2 -> extra.conf MUST be cleaned up (no orphan files!)
	r2 := deployer.Execute(protocol.DeployCommandPayload{
		DeploymentID:  "m-2",
		Action:        "deploy",
		ReleaseID:     "mrel-2222",
		VersionTag:    "v2",
		ArchivePath:   "/v2",
		ArchiveSHA256: shaV2,
		Config: protocol.TargetConfig{
			Strategy:       "mirror_snapshot",
			DeployRoot:     deployRoot,
			ProtectedPaths: []string{".env"},
			AutoRollback:   true,
		},
	}, dl, noopLog)
	if r2.Status != "active" {
		t.Fatalf("mirror v2 failed: %+v", r2)
	}
	if _, err := os.Stat(filepath.Join(deployRoot, "extra.conf")); !os.IsNotExist(err) {
		t.Fatalf("expected orphan extra.conf to be removed")
	}

	// Restore v1 -> extra.conf MUST return and site.conf == v1-config
	r3 := deployer.Execute(protocol.DeployCommandPayload{
		DeploymentID:  "m-3",
		Action:        "restore",
		ReleaseID:     "mrel-1111",
		VersionTag:    "v1",
		ArchivePath:   "/v1",
		ArchiveSHA256: shaV1,
		Config: protocol.TargetConfig{
			Strategy:       "mirror_snapshot",
			DeployRoot:     deployRoot,
			ProtectedPaths: []string{".env"},
			AutoRollback:   true,
		},
	}, dl, noopLog)
	if r3.Status != "active" {
		t.Fatalf("mirror restore v1 failed: %+v", r3)
	}
	gotConf, _ := os.ReadFile(filepath.Join(deployRoot, "site.conf"))
	gotExtra, _ := os.ReadFile(filepath.Join(deployRoot, "extra.conf"))
	if strings.TrimSpace(string(gotConf)) != "v1-config" || strings.TrimSpace(string(gotExtra)) != "only-in-v1" {
		t.Fatalf("restore mismatch: site.conf=%q extra.conf=%q", string(gotConf), string(gotExtra))
	}
}
