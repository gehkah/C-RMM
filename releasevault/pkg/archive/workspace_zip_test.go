package archive

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/releasevault/releasevault/pkg/manifest"
)

func TestStreamWorkspaceZipInjectsAntigravityConfig(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "index.php"), []byte("<?php echo 'ok';\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := manifest.BuildFromDir(srcDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	tarPath := filepath.Join(t.TempDir(), "rel.tar.gz")
	if _, _, err := CreateTarGz(srcDir, m, tarPath); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	err = StreamWorkspaceZip(&buf, tarPath, WorkspaceMeta{
		ProjectName: "Sample Shop",
		ProjectSlug: "sample-shop",
		VersionTag:  "v1.0.0",
		PublicURL:   "https://rv.example.com",
	})
	if err != nil {
		t.Fatalf("StreamWorkspaceZip: %v", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}

	found := map[string]bool{}
	for _, f := range zr.File {
		found[f.Name] = true
		if f.Name == manifest.EmbeddedManifestName {
			t.Fatalf("embedded manifest should not be exported to workspace zip")
		}
	}
	for _, want := range []string{"index.php", ".releasevault.json", ".releasevaultignore", "ANTIGRAVITY_START.md"} {
		if !found[want] {
			t.Fatalf("missing expected file %q in workspace zip (got %v)", want, found)
		}
	}
	// Check .releasevault.json content
	for _, f := range zr.File {
		if f.Name == ".releasevault.json" {
			rc, _ := f.Open()
			var b bytes.Buffer
			_, _ = b.ReadFrom(rc)
			rc.Close()
			if !strings.Contains(b.String(), `"project": "sample-shop"`) {
				t.Fatalf("unexpected .releasevault.json: %s", b.String())
			}
		}
	}
}
