package archive

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/releasevault/releasevault/pkg/manifest"
)

type tarItem struct {
	name string
	typ  byte
	link string
	body string
}

func file(name, body string) tarItem { return tarItem{name: name, typ: tar.TypeReg, body: body} }
func link(name, target string) tarItem {
	return tarItem{name: name, typ: tar.TypeSymlink, link: target}
}
func dir(name string) tarItem { return tarItem{name: name, typ: tar.TypeDir} }

func embedded(t *testing.T, entries ...manifest.FileEntry) tarItem {
	t.Helper()
	data, err := json.Marshal(manifest.Manifest{SchemaVersion: "1", Files: entries, RootHash: manifest.ComputeRootHash(entries)})
	if err != nil {
		t.Fatal(err)
	}
	return file(manifest.EmbeddedManifestName, string(data))
}

func entry(name, body string) manifest.FileEntry {
	h := sha256.Sum256([]byte(body))
	return manifest.FileEntry{Path: name, Size: int64(len(body)), SHA256: hex.EncodeToString(h[:]), Mode: 0o644}
}

func writeTar(t *testing.T, items ...tarItem) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "a.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for _, it := range items {
		if err := tw.WriteHeader(&tar.Header{Name: it.name, Typeflag: it.typ, Linkname: it.link, Size: int64(len(it.body)), Mode: 0o644}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(it.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUntrustworthyArchivesAreRejected(t *testing.T) {
	cases := map[string]struct {
		items []tarItem
		want  string
	}{
		"file hidden from the manifest": {[]tarItem{embedded(t, entry("a", "1")), file("a", "1"), file("hidden.sh", "x")}, "does not list"},
		"wrong hash in the manifest":    {[]tarItem{embedded(t, entry("a", "good")), file("a", "evil")}, "does not match"},
		"manifest lists missing file":   {[]tarItem{embedded(t, entry("a", "1"), entry("b", "2")), file("a", "1")}, "missing in the archive"},
		"manifest at the end":           {[]tarItem{file("a", "1"), file("b", "2"), embedded(t, entry("a", "1"))}, "does not list"},
		"second manifest":               {[]tarItem{embedded(t), embedded(t)}, "duplicate"},
		"duplicate path":                {[]tarItem{file("a", "1"), file("./a", "2")}, "duplicate"},
		"write through symlink":         {[]tarItem{link("d", "sub"), file("d/f", "x")}, "lies below"},
		"symlink declared afterwards":   {[]tarItem{file("d/f", "x"), link("d", "sub")}, "lies below"},
		"symlink chain":                 {[]tarItem{link("dir/l1", ".."), link("dir/l1/l2", ".."), file("l2/evil", "x")}, "lies below"},
		"hardlink":                      {[]tarItem{file("a", "1"), {name: "b", typ: tar.TypeLink, link: "a"}}, "unsupported"},
		"parent path":                   {[]tarItem{file("../a", "1")}, "unsafe"},
		"folder and file":               {[]tarItem{dir("a/"), file("a", "1")}, "both"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			p := writeTar(t, tc.items...)
			if _, err := ReadManifestFromTarGz(p); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ReadManifestFromTarGz: got %v, want %q", err, tc.want)
			}
			base := t.TempDir()
			if _, err := ExtractTarGzSafe(p, "", filepath.Join(base, "x", "out")); err == nil {
				t.Error("ExtractTarGzSafe accepted the archive")
			}
			if left, _ := filepath.Glob(filepath.Join(base, "*")); len(left) != 1 {
				t.Errorf("files outside the target folder: %v", left)
			}
		})
	}
}

func TestSymlinkTargets(t *testing.T) {
	cases := []struct {
		links map[string]string
		ok    bool
	}{
		{map[string]string{"current": "releases/v1"}, true},
		{map[string]string{"a/b/l": "../../x"}, true},
		{map[string]string{"dir/up": "..", "l": "dir/up/x"}, true},
		{map[string]string{"l": ".."}, false},
		{map[string]string{"l": "/etc"}, false},
		{map[string]string{"l": `\\server\share`}, false},
		{map[string]string{"l": `C:\Windows`}, false},
		{map[string]string{"a/l": "../../x"}, false},
		// Harmless as text, but dir/up is the root, so dir/up/.. is outside
		{map[string]string{"dir/up": "..", "l": "dir/up/../x"}, false},
		{map[string]string{"a": "b", "b": "a"}, false},
	}
	for _, tc := range cases {
		if err := checkSymlinks(tc.links); (err == nil) != tc.ok {
			t.Errorf("%v: ok=%v, err=%v", tc.links, tc.ok, err)
		}
	}
}

func TestExtractNormalArchive(t *testing.T) {
	items := []tarItem{dir("./"), dir("empty/"), file("./sub/a.txt", "1"), file("b.txt", "2")}
	if runtime.GOOS != "windows" { // symlinks need extra rights there
		items = append(items, link("sub/l", "../b.txt"))
	}
	p := writeTar(t, items...)
	out := filepath.Join(t.TempDir(), "out")
	m, err := ExtractTarGzSafe(p, "", out)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ReadManifestFromTarGz(p)
	if err != nil || server.RootHash != m.RootHash {
		t.Fatalf("server and agent see different content: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(out, "sub", "a.txt")); err != nil || string(data) != "1" {
		t.Fatalf("sub/a.txt: %q %v", data, err)
	}
	if info, err := os.Stat(filepath.Join(out, "empty")); err != nil || !info.IsDir() {
		t.Fatalf("empty folder is missing: %v", err)
	}
	if runtime.GOOS != "windows" {
		if data, err := os.ReadFile(filepath.Join(out, "sub", "l")); err != nil || string(data) != "2" {
			t.Fatalf("symlink: %q %v", data, err)
		}
	}
	if _, err := ExtractTarGzSafe(p, "", out); err == nil {
		t.Fatal("extraction into a used folder must fail")
	}
}
