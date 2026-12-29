package manifest

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const SchemaVersion = "1"
const EmbeddedManifestName = ".releasevault-manifest.json"

// FileEntry describes a single tracked file or symlink inside a release.
type FileEntry struct {
	Path       string `json:"path"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	Mode       uint32 `json:"mode"`
	IsSymlink  bool   `json:"is_symlink,omitempty"`
	LinkTarget string `json:"link_target,omitempty"`
}

// Manifest is the immutable integrity record for a release archive.
type Manifest struct {
	SchemaVersion string      `json:"schema_version"`
	CreatedAt     time.Time   `json:"created_at"`
	Files         []FileEntry `json:"files"`
	TotalFiles    int         `json:"total_files"`
	TotalBytes    int64       `json:"total_bytes"`
	RootHash      string      `json:"root_hash"`
}

// ManifestDiff summarizes file-level differences between two manifests.
type ManifestDiff struct {
	Added          []FileEntry    `json:"added"`
	Modified       []ModifiedFile `json:"modified"`
	Deleted        []FileEntry    `json:"deleted"`
	UnchangedCount int            `json:"unchanged_count"`
}

type ModifiedFile struct {
	Path      string `json:"path"`
	OldSize   int64  `json:"old_size"`
	NewSize   int64  `json:"new_size"`
	OldSHA256 string `json:"old_sha256"`
	NewSHA256 string `json:"new_sha256"`
}

// DefaultIgnorePatterns are always excluded when snapshotting source folders.
var DefaultIgnorePatterns = []string{
	".git",
	".git/**",
	".svn",
	".svn/**",
	".hg",
	".hg/**",
	"node_modules",
	"node_modules/**",
	"__pycache__",
	"__pycache__/**",
	".DS_Store",
	"Thumbs.db",
	".releasevault.json",
	EmbeddedManifestName,
	".releasevault-backups",
	".releasevault-backups/**",
	".releasevault-state.json",
}

// LoadIgnoreFile reads patterns from .releasevaultignore or .gitignore if present.
func LoadIgnoreFile(filePath string) []string {
	f, err := os.Open(filePath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var patterns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		line = strings.TrimPrefix(line, "./")
		line = strings.TrimPrefix(line, "/")
		patterns = append(patterns, line)
		if strings.HasSuffix(line, "/") {
			trimmed := strings.TrimSuffix(line, "/")
			patterns = append(patterns, trimmed, trimmed+"/**")
		}
	}
	return patterns
}

// MatchAny checks whether a forward-slash relative path matches any ignore/protect pattern.
func MatchAny(relPath string, patterns []string) bool {
	relPath = path.Clean(strings.ReplaceAll(relPath, "\\", "/"))
	relPath = strings.TrimPrefix(relPath, "./")
	if relPath == "." || relPath == "" {
		return false
	}
	segments := strings.Split(relPath, "/")

	for _, raw := range patterns {
		p := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
		p = strings.TrimPrefix(p, "./")
		p = strings.TrimPrefix(p, "/")
		p = strings.TrimSuffix(p, "/")
		if p == "" {
			continue
		}
		// Exact match or directory prefix match
		if relPath == p || strings.HasPrefix(relPath, p+"/") {
			return true
		}
		// Suffix wildcard like dir/**
		if strings.HasSuffix(p, "/**") {
			prefix := strings.TrimSuffix(p, "/**")
			if relPath == prefix || strings.HasPrefix(relPath, prefix+"/") {
				return true
			}
		}
		// Match full path with path.Match
		if ok, _ := path.Match(p, relPath); ok {
			return true
		}
		// If pattern has no slash, match against any path segment (gitignore behavior)
		if !strings.Contains(p, "/") {
			for _, seg := range segments {
				if ok, _ := path.Match(p, seg); ok {
					return true
				}
			}
		}
	}
	return false
}

// NormalizeRelPath converts an OS path to a safe relative forward-slash path.
func NormalizeRelPath(p string) (string, error) {
	p = strings.ReplaceAll(p, "\\", "/")
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "../") || cleaned == ".." {
		return "", fmt.Errorf("invalid relative path: %q", p)
	}
	if strings.Contains(cleaned, ":") && len(cleaned) >= 2 && cleaned[1] == ':' {
		return "", fmt.Errorf("absolute windows path not allowed: %q", p)
	}
	return cleaned, nil
}

// BuildFromDir walks root and creates a deterministic SHA-256 manifest.
func BuildFromDir(root string, extraIgnore []string) (*Manifest, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return nil, fmt.Errorf("resolve root: %w", err)
	}

	patterns := make([]string, 0, len(DefaultIgnorePatterns)+len(extraIgnore)+32)
	patterns = append(patterns, DefaultIgnorePatterns...)
	patterns = append(patterns, LoadIgnoreFile(filepath.Join(absRoot, ".gitignore"))...)
	patterns = append(patterns, LoadIgnoreFile(filepath.Join(absRoot, ".releasevaultignore"))...)
	patterns = append(patterns, extraIgnore...)

	var files []FileEntry
	var totalBytes int64

	err = filepath.WalkDir(absRoot, func(fullPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if fullPath == absRoot {
			return nil
		}
		relOS, err := filepath.Rel(absRoot, fullPath)
		if err != nil {
			return err
		}
		rel := strings.ReplaceAll(relOS, "\\", "/")

		if MatchAny(rel, patterns) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("stat %s: %w", rel, err)
		}

		if info.Mode()&os.ModeSymlink != 0 {
			target, err := os.Readlink(fullPath)
			if err != nil {
				return fmt.Errorf("readlink %s: %w", rel, err)
			}
			h := sha256.Sum256([]byte("symlink:" + target))
			files = append(files, FileEntry{
				Path:       rel,
				Size:       int64(len(target)),
				SHA256:     hex.EncodeToString(h[:]),
				Mode:       uint32(info.Mode().Perm()),
				IsSymlink:  true,
				LinkTarget: target,
			})
			return nil
		}

		if !info.Mode().IsRegular() {
			return nil
		}

		hash, size, err := HashFile(fullPath)
		if err != nil {
			return fmt.Errorf("hash %s: %w", rel, err)
		}
		totalBytes += size
		files = append(files, FileEntry{
			Path:   rel,
			Size:   size,
			SHA256: hash,
			Mode:   uint32(info.Mode().Perm()),
		})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(files, func(i, j int) bool {
		return files[i].Path < files[j].Path
	})

	m := &Manifest{
		SchemaVersion: SchemaVersion,
		CreatedAt:     time.Now().UTC(),
		Files:         files,
		TotalFiles:    len(files),
		TotalBytes:    totalBytes,
	}
	m.RootHash = ComputeRootHash(m.Files)
	return m, nil
}

// ComputeRootHash produces a single deterministic SHA-256 over all manifest entries.
func ComputeRootHash(files []FileEntry) string {
	sorted := make([]FileEntry, len(files))
	copy(sorted, files)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].Path < sorted[j].Path
	})
	h := sha256.New()
	for _, f := range sorted {
		if f.IsSymlink {
			fmt.Fprintf(h, "L:%s:%s:%s\n", f.Path, f.LinkTarget, f.SHA256)
		} else {
			fmt.Fprintf(h, "F:%s:%d:%s\n", f.Path, f.Size, f.SHA256)
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// HashFile computes the SHA-256 hex digest and size of a file.
func HashFile(filePath string) (string, int64, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// VerifyDir checks that every file in manifest m exists inside root with matching SHA-256.
// Paths matching skipPaths (e.g. shared symlinks or protected paths) are skipped.
func VerifyDir(root string, m *Manifest, skipPaths []string) error {
	if m == nil {
		return fmt.Errorf("manifest is nil")
	}
	expectedRoot := ComputeRootHash(m.Files)
	if m.RootHash != "" && m.RootHash != expectedRoot {
		return fmt.Errorf("manifest root hash mismatch: got %s, computed %s", m.RootHash, expectedRoot)
	}

	for _, entry := range m.Files {
		if MatchAny(entry.Path, skipPaths) {
			continue
		}
		norm, err := NormalizeRelPath(entry.Path)
		if err != nil {
			return err
		}
		fullPath := filepath.Join(root, filepath.FromSlash(norm))
		info, err := os.Lstat(fullPath)
		if err != nil {
			return fmt.Errorf("missing file %s: %w", norm, err)
		}
		if entry.IsSymlink {
			if info.Mode()&os.ModeSymlink == 0 {
				return fmt.Errorf("expected symlink at %s", norm)
			}
			target, err := os.Readlink(fullPath)
			if err != nil {
				return fmt.Errorf("readlink %s: %w", norm, err)
			}
			if target != entry.LinkTarget {
				return fmt.Errorf("symlink target mismatch for %s: got %q, want %q", norm, target, entry.LinkTarget)
			}
			continue
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("expected regular file at %s", norm)
		}
		hash, size, err := HashFile(fullPath)
		if err != nil {
			return fmt.Errorf("hash verify %s: %w", norm, err)
		}
		if size != entry.Size || hash != entry.SHA256 {
			return fmt.Errorf("integrity mismatch for %s: got sha256=%s size=%d, want sha256=%s size=%d",
				norm, hash, size, entry.SHA256, entry.Size)
		}
	}
	return nil
}

// Diff computes file-level additions, modifications, and deletions between oldM and newM.
func Diff(oldM, newM *Manifest) ManifestDiff {
	diff := ManifestDiff{
		Added:    []FileEntry{},
		Modified: []ModifiedFile{},
		Deleted:  []FileEntry{},
	}
	oldMap := make(map[string]FileEntry)
	if oldM != nil {
		for _, f := range oldM.Files {
			oldMap[f.Path] = f
		}
	}
	newMap := make(map[string]FileEntry)
	if newM != nil {
		for _, f := range newM.Files {
			newMap[f.Path] = f
		}
	}

	if newM != nil {
		for _, nf := range newM.Files {
			of, ok := oldMap[nf.Path]
			if !ok {
				diff.Added = append(diff.Added, nf)
				continue
			}
			if of.SHA256 != nf.SHA256 || of.IsSymlink != nf.IsSymlink || of.LinkTarget != nf.LinkTarget {
				diff.Modified = append(diff.Modified, ModifiedFile{
					Path:      nf.Path,
					OldSize:   of.Size,
					NewSize:   nf.Size,
					OldSHA256: of.SHA256,
					NewSHA256: nf.SHA256,
				})
			} else {
				diff.UnchangedCount++
			}
		}
	}
	if oldM != nil {
		for _, of := range oldM.Files {
			if _, ok := newMap[of.Path]; !ok {
				diff.Deleted = append(diff.Deleted, of)
			}
		}
	}
	return diff
}

func (m *Manifest) MarshalJSONBytes() ([]byte, error) {
	return json.MarshalIndent(m, "", "  ")
}

func ParseJSON(data []byte) (*Manifest, error) {
	var raw struct {
		SchemaVersion any         `json:"schema_version"`
		CreatedAt     time.Time   `json:"created_at"`
		Files         []FileEntry `json:"files"`
		TotalFiles    int         `json:"total_files"`
		TotalBytes    int64       `json:"total_bytes"`
		RootHash      string      `json:"root_hash"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	sv := SchemaVersion
	if raw.SchemaVersion != nil {
		sv = fmt.Sprintf("%v", raw.SchemaVersion)
	}
	if raw.Files == nil {
		raw.Files = []FileEntry{}
	}
	return &Manifest{
		SchemaVersion: sv,
		CreatedAt:     raw.CreatedAt,
		Files:         raw.Files,
		TotalFiles:    raw.TotalFiles,
		TotalBytes:    raw.TotalBytes,
		RootHash:      raw.RootHash,
	}, nil
}
