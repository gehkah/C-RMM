package archive

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/releasevault/releasevault/pkg/manifest"
)

func TestBuildAndInspectChocoNupkg(t *testing.T) {
	srcDir := t.TempDir()

	nuspec := `<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>sample-app</id>
    <version>1.0.0</version>
    <title>Sample App</title>
    <authors>Example Ltd</authors>
    <description>Beispielpaket mit Installer &amp; Skript</description>
    <tags>sample rmm</tags>
  </metadata>
  <files>
    <file src="tools\**" target="tools" />
    <file src="VERIFICATION.txt" target="tools" />
  </files>
</package>`

	if err := os.WriteFile(filepath.Join(srcDir, "sample.nuspec"), []byte(nuspec), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "tools"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "tools", "chocolateyInstall.ps1"), []byte("Write-Host 'Install OK'\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "tools", "setup.msi"), []byte("DUMMY-MSI-BINARY"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "VERIFICATION.txt"), []byte("Verified SHA256"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Extra file outside <files> should NOT end up in .nupkg
	if err := os.WriteFile(filepath.Join(srcDir, "build-notes.md"), []byte("dev only"), 0o644); err != nil {
		t.Fatal(err)
	}

	m, err := manifest.BuildFromDir(srcDir, nil)
	if err != nil {
		t.Fatal(err)
	}
	tarGzPath := filepath.Join(t.TempDir(), "release.tar.gz")
	if _, _, err := CreateTarGz(srcDir, m, tarGzPath); err != nil {
		t.Fatal(err)
	}

	inspected, err := InspectChocoRelease(tarGzPath)
	if err != nil {
		t.Fatalf("InspectChocoRelease failed: %v", err)
	}
	if inspected.ID != "sample-app" || inspected.Version != "1.0.0" {
		t.Fatalf("unexpected inspected metadata: %+v", inspected)
	}

	nupkgPath := filepath.Join(t.TempDir(), "sample-app.1.2.3.nupkg")
	builtMeta, sha, sz, err := BuildChocoNupkg(tarGzPath, nupkgPath, "v1.2.3")
	if err != nil {
		t.Fatalf("BuildChocoNupkg failed: %v", err)
	}
	if builtMeta.Version != "1.2.3" || len(sha) != 64 || sz <= 0 {
		t.Fatalf("unexpected build result: meta=%+v sha=%s sz=%d", builtMeta, sha, sz)
	}

	zr, err := zip.OpenReader(nupkgPath)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()

	entries := map[string]string{}
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		entries[zf.Name] = string(b)
	}

	for _, required := range []string{
		"_rels/.rels",
		"[Content_Types].xml",
		"sample-app.nuspec",
		"tools/chocolateyInstall.ps1",
		"tools/setup.msi",
		"tools/VERIFICATION.txt",
	} {
		if _, ok := entries[required]; !ok {
			t.Fatalf("missing required nupkg entry %q; got %v", required, keysOf(entries))
		}
	}
	if _, leaked := entries["build-notes.md"]; leaked {
		t.Fatalf("build-notes.md should have been excluded by <files> rules")
	}
	nuspecOut := entries["sample-app.nuspec"]
	if !strings.Contains(nuspecOut, "<version>1.2.3</version>") {
		t.Fatalf("expected stamped version 1.2.3 in packaged nuspec, got:\n%s", nuspecOut)
	}
	if strings.Contains(nuspecOut, "<files>") {
		t.Fatalf("expected <files> block to be stripped from packaged nuspec, got:\n%s", nuspecOut)
	}
}

func keysOf(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}
