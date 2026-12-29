package archive

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/releasevault/releasevault/pkg/manifest"
)

// CreateTarGz creates a deterministic .tar.gz archive from srcDir according to m,
// embeds .releasevault-manifest.json, and returns the archive's SHA-256 and byte size.
func CreateTarGz(srcDir string, m *manifest.Manifest, dstPath string) (string, int64, error) {
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return "", 0, err
	}

	tmpPath := dstPath + ".tmp"
	outFile, err := os.Create(tmpPath)
	if err != nil {
		return "", 0, err
	}
	defer func() {
		outFile.Close()
		os.Remove(tmpPath)
	}()

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(outFile, hasher)}
	gzw := gzip.NewWriter(cw)
	tw := tar.NewWriter(gzw)

	// 1. Write embedded manifest first
	manifestBytes, err := m.MarshalJSONBytes()
	if err != nil {
		return "", 0, err
	}
	if err := tw.WriteHeader(&tar.Header{
		Name:     manifest.EmbeddedManifestName,
		Mode:     0o644,
		Size:     int64(len(manifestBytes)),
		ModTime:  time.Unix(0, 0).UTC(),
		Typeflag: tar.TypeReg,
	}); err != nil {
		return "", 0, err
	}
	if _, err := tw.Write(manifestBytes); err != nil {
		return "", 0, err
	}

	// 2. Write each file in sorted manifest order
	for _, entry := range m.Files {
		norm, err := manifest.NormalizeRelPath(entry.Path)
		if err != nil {
			return "", 0, err
		}
		if entry.IsSymlink {
			hdr := &tar.Header{
				Name:     norm,
				Mode:     int64(entry.Mode),
				ModTime:  time.Unix(0, 0).UTC(),
				Typeflag: tar.TypeSymlink,
				Linkname: entry.LinkTarget,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				return "", 0, err
			}
			continue
		}

		fullPath := filepath.Join(srcDir, filepath.FromSlash(norm))
		f, err := os.Open(fullPath)
		if err != nil {
			return "", 0, fmt.Errorf("open %s: %w", norm, err)
		}
		info, err := f.Stat()
		if err != nil {
			f.Close()
			return "", 0, err
		}
		mode := int64(entry.Mode)
		if mode == 0 {
			mode = 0o644
		}
		hdr := &tar.Header{
			Name:     norm,
			Mode:     mode,
			Size:     info.Size(),
			ModTime:  info.ModTime().UTC(),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			f.Close()
			return "", 0, err
		}
		if _, err := io.Copy(tw, f); err != nil {
			f.Close()
			return "", 0, err
		}
		f.Close()
	}

	if err := tw.Close(); err != nil {
		return "", 0, err
	}
	if err := gzw.Close(); err != nil {
		return "", 0, err
	}
	if err := outFile.Sync(); err != nil {
		return "", 0, err
	}
	if err := outFile.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), cw.n, nil
}

// Limits for archives received over the network. Local backups are not limited: a rollback must never fail because of them.
const (
	maxExtractedBytes = 20 << 30
	maxArchiveEntries = 500_000
	maxManifestBytes  = 50 << 20
	maxSymlinkHops    = 255
)

// archiveContent is what an archive really contains, independent of what its embedded manifest claims.
type archiveContent struct {
	manifest *manifest.Manifest // computed from the tar entries
	dirs     []string
	links    map[string]string // path -> link target
}

// readArchive streams through a .tar.gz, hashes every entry and rejects everything that could make the reviewed
// content differ from the extracted content: duplicate paths, entries below a symlink or file, hardlinks, devices,
// and an embedded manifest that does not match. openFile (optional) receives the content of regular files.
func readArchive(archivePath string, limited bool, openFile func(rel string, mode os.FileMode) (io.WriteCloser, error)) (*archiveContent, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("gzip open: %w", err)
	}
	defer gzr.Close()

	content := &archiveContent{links: map[string]string{}}
	files := []manifest.FileEntry{}
	leaves := map[string]bool{} // files and symlinks: nothing may exist below them
	dirs := map[string]bool{}
	var embedded *manifest.Manifest
	var totalBytes int64
	entries := 0

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("tar read: %w", err)
		}
		if hdr.Typeflag == tar.TypeXGlobalHeader { // comment written by "git archive"
			continue
		}
		entries++
		if limited && entries > maxArchiveEntries {
			return nil, fmt.Errorf("archive has more than %d entries", maxArchiveEntries)
		}

		if hdr.Typeflag == tar.TypeDir && path.Clean(strings.ReplaceAll(hdr.Name, "\\", "/")) == "." {
			continue // "./" written by "tar -C dir ."
		}
		norm, err := manifest.NormalizeRelPath(hdr.Name)
		if err != nil {
			return nil, fmt.Errorf("unsafe archive entry %q: %w", hdr.Name, err)
		}
		if hdr.Typeflag == tar.TypeDir {
			if !dirs[norm] {
				dirs[norm] = true
				content.dirs = append(content.dirs, norm)
			}
			continue
		}
		if leaves[norm] {
			return nil, fmt.Errorf("duplicate archive entry: %q", norm)
		}
		leaves[norm] = true

		switch hdr.Typeflag {
		case tar.TypeSymlink:
			if norm == manifest.EmbeddedManifestName {
				return nil, fmt.Errorf("embedded manifest must be a regular file")
			}
			h := sha256.Sum256([]byte("symlink:" + hdr.Linkname))
			content.links[norm] = hdr.Linkname
			files = append(files, manifest.FileEntry{
				Path:       norm,
				Size:       int64(len(hdr.Linkname)),
				SHA256:     hex.EncodeToString(h[:]),
				Mode:       uint32(hdr.Mode & 0o777),
				IsSymlink:  true,
				LinkTarget: hdr.Linkname,
			})
		case tar.TypeReg:
			if limited && hdr.Size > maxExtractedBytes-totalBytes {
				return nil, fmt.Errorf("archive content is larger than %d GB", maxExtractedBytes>>30)
			}
			if norm == manifest.EmbeddedManifestName {
				if hdr.Size > maxManifestBytes {
					return nil, fmt.Errorf("embedded manifest is too large")
				}
				data, err := io.ReadAll(tr)
				if err != nil {
					return nil, fmt.Errorf("read embedded manifest: %w", err)
				}
				if embedded, err = manifest.ParseJSON(data); err != nil {
					return nil, fmt.Errorf("parse embedded manifest: %w", err)
				}
				continue
			}
			mode := os.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			sum, err := hashEntry(tr, norm, mode, openFile)
			if err != nil {
				return nil, fmt.Errorf("extract %s: %w", norm, err)
			}
			totalBytes += hdr.Size
			files = append(files, manifest.FileEntry{Path: norm, Size: hdr.Size, SHA256: sum, Mode: uint32(mode)})
		default:
			return nil, fmt.Errorf("unsupported archive entry type %q: %s (only files, folders and symlinks are allowed)", hdr.Typeflag, norm)
		}
	}

	for _, paths := range []map[string]bool{leaves, dirs} {
		for p := range paths {
			if dirs[p] && leaves[p] {
				return nil, fmt.Errorf("archive entry is both a folder and a file: %q", p)
			}
			for parent := path.Dir(p); parent != "."; parent = path.Dir(parent) {
				if leaves[parent] {
					return nil, fmt.Errorf("archive entry %q lies below the symlink or file %q", p, parent)
				}
			}
		}
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	content.manifest = &manifest.Manifest{
		SchemaVersion: manifest.SchemaVersion,
		CreatedAt:     time.Now().UTC(),
		Files:         files,
		TotalFiles:    len(files),
		TotalBytes:    totalBytes,
		RootHash:      manifest.ComputeRootHash(files),
	}
	if embedded != nil {
		if err := compareManifest(embedded, content.manifest); err != nil {
			return nil, err
		}
		content.manifest.CreatedAt = embedded.CreatedAt
	}
	return content, nil
}

func hashEntry(r io.Reader, rel string, mode os.FileMode, openFile func(string, os.FileMode) (io.WriteCloser, error)) (string, error) {
	h := sha256.New()
	if openFile == nil {
		_, err := io.Copy(h, r)
		return hex.EncodeToString(h.Sum(nil)), err
	}
	out, err := openFile(rel, mode)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(io.MultiWriter(out, h), r); err != nil {
		out.Close()
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), out.Close()
}

// compareManifest checks the manifest written by the uploader against the real content.
func compareManifest(claimed, actual *manifest.Manifest) error {
	want := make(map[string]manifest.FileEntry, len(claimed.Files))
	for _, e := range claimed.Files {
		norm, err := manifest.NormalizeRelPath(e.Path)
		if err != nil {
			return fmt.Errorf("embedded manifest: %w", err)
		}
		if _, dup := want[norm]; dup {
			return fmt.Errorf("embedded manifest lists %q twice", norm)
		}
		want[norm] = e
	}
	for _, a := range actual.Files {
		c, ok := want[a.Path]
		if !ok {
			return fmt.Errorf("archive contains %q, which its manifest does not list", a.Path)
		}
		if !strings.EqualFold(c.SHA256, a.SHA256) || c.IsSymlink != a.IsSymlink || c.LinkTarget != a.LinkTarget ||
			(!a.IsSymlink && c.Size != a.Size) {
			return fmt.Errorf("content of %q does not match the embedded manifest", a.Path)
		}
		delete(want, a.Path)
	}
	for p := range want {
		return fmt.Errorf("manifest lists %q, which is missing in the archive", p)
	}
	return nil
}

// checkSymlinks follows every symlink through the other symlinks of the archive, the way the operating system
// would, and rejects links that leave the target folder. A purely textual check misses chains like a -> .., b -> a/..
func checkSymlinks(links map[string]string) error {
	for name, target := range links {
		cur := []string{}
		if dir := path.Dir(name); dir != "." {
			cur = strings.Split(dir, "/")
		}
		todo := []string{target}
		for hops := 0; len(todo) > 0; {
			next := strings.ReplaceAll(todo[0], "\\", "/")
			todo = todo[1:]
			if strings.HasPrefix(next, "/") || (len(next) >= 2 && next[1] == ':') {
				return fmt.Errorf("absolute symlink blocked: %s -> %s", name, target)
			}
			parts := strings.Split(next, "/")
			for i, part := range parts {
				if part == "" || part == "." {
					continue
				}
				if part == ".." {
					if len(cur) == 0 {
						return fmt.Errorf("escaping symlink blocked: %s -> %s", name, target)
					}
					cur = cur[:len(cur)-1]
					continue
				}
				via, isLink := links[strings.Join(append(cur[:len(cur):len(cur)], part), "/")]
				if !isLink {
					cur = append(cur, part)
					continue
				}
				if hops++; hops > maxSymlinkHops {
					return fmt.Errorf("symlink loop: %s -> %s", name, target)
				}
				todo = append([]string{via, strings.Join(parts[i+1:], "/")}, todo...)
				break
			}
		}
	}
	return nil
}

// makeRealDirs creates rel below root and refuses to pass through anything that is not a real folder.
func makeRealDirs(root, rel string) error {
	if rel == "." {
		return nil
	}
	cur := root
	for _, part := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			if err := os.Mkdir(cur, 0o755); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is not a folder", cur)
		}
	}
	return nil
}

// ExtractTarGzSafe verifies expectedSHA256 (if non-empty) and extracts into dstDir, which must be empty or missing.
// Symlinks are created last, so no file can be written through them. The returned manifest is computed from the
// archive; an embedded manifest has to match it.
func ExtractTarGzSafe(archivePath string, expectedSHA256 string, dstDir string) (*manifest.Manifest, error) {
	if expectedSHA256 != "" {
		actual, _, err := manifest.HashFile(archivePath)
		if err != nil {
			return nil, fmt.Errorf("hash archive: %w", err)
		}
		if !strings.EqualFold(actual, expectedSHA256) {
			return nil, fmt.Errorf("archive sha256 mismatch: got %s, want %s", actual, expectedSHA256)
		}
	}

	absDst, err := filepath.Abs(dstDir)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(absDst, 0o755); err != nil {
		return nil, err
	}
	if existing, err := os.ReadDir(absDst); err != nil {
		return nil, err
	} else if len(existing) > 0 {
		return nil, fmt.Errorf("extraction folder is not empty: %s", absDst)
	}

	// Only an archive that was downloaded comes with a checksum
	content, err := readArchive(archivePath, expectedSHA256 != "", func(rel string, mode os.FileMode) (io.WriteCloser, error) {
		if !filepath.IsLocal(filepath.FromSlash(rel)) { // also device names like NUL on Windows
			return nil, fmt.Errorf("path not allowed on this system")
		}
		if err := makeRealDirs(absDst, path.Dir(rel)); err != nil {
			return nil, err
		}
		return os.OpenFile(filepath.Join(absDst, filepath.FromSlash(rel)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	})
	if err != nil {
		return nil, err
	}
	if err := checkSymlinks(content.links); err != nil {
		return nil, err
	}
	for _, dir := range content.dirs {
		if err := makeRealDirs(absDst, dir); err != nil {
			return nil, err
		}
	}
	for _, entry := range content.manifest.Files {
		if !entry.IsSymlink {
			continue
		}
		if err := makeRealDirs(absDst, path.Dir(entry.Path)); err != nil {
			return nil, err
		}
		if err := os.Symlink(entry.LinkTarget, filepath.Join(absDst, filepath.FromSlash(entry.Path))); err != nil {
			return nil, fmt.Errorf("create symlink %s: %w", entry.Path, err)
		}
	}

	if err := manifest.VerifyDir(absDst, content.manifest, nil); err != nil {
		return nil, fmt.Errorf("post-extract verification failed: %w", err)
	}
	// Kept in the folder so that a later restore can verify it without a download
	data, err := content.manifest.MarshalJSONBytes()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(absDst, manifest.EmbeddedManifestName), data, 0o644); err != nil {
		return nil, err
	}
	return content.manifest, nil
}

// ReadManifestFromTarGz computes the manifest from the content of an uploaded archive. An embedded manifest is
// only compared: it comes from the uploader and must not decide what a reviewer gets to see.
func ReadManifestFromTarGz(archivePath string) (*manifest.Manifest, error) {
	content, err := readArchive(archivePath, true, nil)
	if err != nil {
		return nil, err
	}
	return content.manifest, nil
}

// ReadFileFromTarGz extracts a single file's bytes from an archive (up to maxBytes).
func ReadFileFromTarGz(archivePath string, relPath string, maxBytes int64) ([]byte, bool, error) {
	want, err := manifest.NormalizeRelPath(relPath)
	if err != nil {
		return nil, false, err
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return nil, false, err
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		cleanName := strings.TrimPrefix(strings.ReplaceAll(hdr.Name, "\\", "/"), "./")
		norm, err := manifest.NormalizeRelPath(cleanName)
		if err != nil {
			continue
		}
		if norm == want {
			data, err := io.ReadAll(io.LimitReader(tr, maxBytes+1))
			if err != nil {
				return nil, false, err
			}
			return data, true, nil
		}
	}
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}
