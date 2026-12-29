package manifest_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/releasevault/releasevault/pkg/archive"
	"github.com/releasevault/releasevault/pkg/manifest"
)

func TestManifestArchiveAndTamperDetection(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "index.php"), []byte("<?php echo 'v1';"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "node_modules", "pkg", "ignored.js"), []byte("ignore me"), 0o644); err != nil {
		t.Fatal(err)
	}

	m, err := manifest.BuildFromDir(srcDir, nil)
	if err != nil {
		t.Fatalf("BuildFromDir: %v", err)
	}
	if m.TotalFiles != 1 {
		t.Fatalf("expected 1 file (node_modules ignored), got %d", m.TotalFiles)
	}

	arcPath := filepath.Join(t.TempDir(), "release.tar.gz")
	sha, _, err := archive.CreateTarGz(srcDir, m, arcPath)
	if err != nil {
		t.Fatalf("CreateTarGz: %v", err)
	}

	// Wrong SHA-256 must fail
	extractBad := t.TempDir()
	if _, err := archive.ExtractTarGzSafe(arcPath, "0000deadbeef", extractBad); err == nil {
		t.Fatalf("expected error on mismatched archive sha256")
	}

	// Valid extraction must pass
	extractOK := t.TempDir()
	extractedM, err := archive.ExtractTarGzSafe(arcPath, sha, extractOK)
	if err != nil {
		t.Fatalf("ExtractTarGzSafe failed: %v", err)
	}
	if extractedM.RootHash != m.RootHash {
		t.Fatalf("root hash mismatch")
	}

	// Tampering with extracted file must be caught by VerifyDir
	if err := os.WriteFile(filepath.Join(extractOK, "index.php"), []byte("TAMPERED"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := manifest.VerifyDir(extractOK, extractedM, nil); err == nil {
		t.Fatalf("expected VerifyDir to detect tampered file")
	}
}
