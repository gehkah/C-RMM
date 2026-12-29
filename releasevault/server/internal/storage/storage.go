package storage

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/releasevault/releasevault/pkg/archive"
	"github.com/releasevault/releasevault/pkg/diff"
	"github.com/releasevault/releasevault/pkg/manifest"
)

type ArtifactStore struct {
	BaseDir string
}

func New(baseDir string) (*ArtifactStore, error) {
	clean := filepath.Clean(baseDir)
	if err := os.MkdirAll(clean, 0o700); err != nil {
		return nil, err
	}
	return &ArtifactStore{BaseDir: clean}, nil
}

func (a *ArtifactStore) Path(relFilename string) string {
	return filepath.Join(a.BaseDir, filepath.FromSlash(relFilename))
}

func (a *ArtifactStore) isWithinBase(fullPath string) bool {
	base := filepath.Clean(a.BaseDir)
	clean := filepath.Clean(fullPath)
	return strings.HasPrefix(clean, base+string(os.PathSeparator))
}

// Exists reports whether the release archive file is currently present on disk.
func (a *ArtifactStore) Exists(relFilename string) bool {
	if strings.TrimSpace(relFilename) == "" {
		return false
	}
	full := a.Path(relFilename)
	if !a.isWithinBase(full) {
		return false
	}
	info, err := os.Stat(full)
	return err == nil && !info.IsDir()
}

// DeleteArchive safely deletes a single release .tar.gz file from disk.
func (a *ArtifactStore) DeleteArchive(relFilename string) error {
	if strings.TrimSpace(relFilename) == "" {
		return nil
	}
	full := filepath.Clean(a.Path(relFilename))
	if !a.isWithinBase(full) {
		return errors.New("artifact path escapes base directory")
	}
	if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
		return err
	}
	// Best-effort cleanup of empty project directory
	parent := filepath.Dir(full)
	if a.isWithinBase(parent) {
		_ = os.Remove(parent)
	}
	return nil
}

// DeleteProjectDir removes all stored release archives for a deleted project slug.
func (a *ArtifactStore) DeleteProjectDir(projectSlug string) error {
	slug := strings.TrimSpace(projectSlug)
	if slug == "" || strings.ContainsAny(slug, `/\`) || slug == "." || slug == ".." {
		return errors.New("invalid project slug")
	}
	dir := filepath.Clean(filepath.Join(a.BaseDir, slug))
	if !a.isWithinBase(dir) {
		return errors.New("project artifact dir escapes base directory")
	}
	return os.RemoveAll(dir)
}

// SaveArchive stores an uploaded .tar.gz unchanged and returns its SHA-256 and the manifest computed from its content.
// An archive whose embedded manifest does not match its content is rejected.
func (a *ArtifactStore) SaveArchive(projectSlug, releaseID string, r io.Reader) (relFilename string, sha string, size int64, m *manifest.Manifest, err error) {
	relFilename = filepath.ToSlash(filepath.Join(projectSlug, releaseID+".tar.gz"))
	dstPath := a.Path(relFilename)
	if !a.isWithinBase(dstPath) {
		return "", "", 0, nil, errors.New("invalid artifact destination path")
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return "", "", 0, nil, err
	}
	tmpPath := dstPath + ".upload"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", "", 0, nil, err
	}
	defer func() {
		f.Close()
		os.Remove(tmpPath)
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), r)
	if err != nil {
		return "", "", 0, nil, err
	}
	if err := f.Close(); err != nil {
		return "", "", 0, nil, err
	}

	m, err = archive.ReadManifestFromTarGz(tmpPath)
	if err != nil {
		return "", "", 0, nil, fmt.Errorf("invalid tar.gz archive: %w", err)
	}
	if err := archive.ScanTarGzForSecrets(tmpPath); err != nil {
		return "", "", 0, nil, err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return "", "", 0, nil, err
	}
	return relFilename, hex.EncodeToString(h.Sum(nil)), n, m, nil
}

// SaveFromDir packages a directory into a deterministic signed .tar.gz archive.
func (a *ArtifactStore) SaveFromDir(projectSlug, releaseID, srcDir string, extraIgnore []string) (relFilename string, sha string, size int64, m *manifest.Manifest, err error) {
	m, err = manifest.BuildFromDir(srcDir, extraIgnore)
	if err != nil {
		return "", "", 0, nil, err
	}
	relFilename = filepath.ToSlash(filepath.Join(projectSlug, releaseID+".tar.gz"))
	dstPath := a.Path(relFilename)
	if !a.isWithinBase(dstPath) {
		return "", "", 0, nil, errors.New("invalid artifact destination path")
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return "", "", 0, nil, err
	}
	sha, size, err = archive.CreateTarGz(srcDir, m, dstPath)
	if err != nil {
		return "", "", 0, nil, err
	}
	return relFilename, sha, size, m, nil
}

// ComputeFileLineDiff reads a single file from two release archives and generates a structured unified diff.
func (a *ArtifactStore) ComputeFileLineDiff(oldArchiveRel, newArchiveRel, filePath string) (diff.FileDiff, error) {
	const maxDiffBytes = 2 * 1024 * 1024
	var oldBytes, newBytes []byte
	var err error
	if oldArchiveRel != "" {
		if !a.Exists(oldArchiveRel) {
			return diff.FileDiff{}, errors.New("das Archiv der Basis-Version wurde bereits zur Speicherfreigabe bereinigt")
		}
		oldBytes, _, err = archive.ReadFileFromTarGz(a.Path(oldArchiveRel), filePath, maxDiffBytes)
		if err != nil {
			return diff.FileDiff{}, err
		}
	}
	if newArchiveRel != "" {
		if !a.Exists(newArchiveRel) {
			return diff.FileDiff{}, errors.New("das Archiv dieser Version wurde bereits zur Speicherfreigabe bereinigt")
		}
		newBytes, _, err = archive.ReadFileFromTarGz(a.Path(newArchiveRel), filePath, maxDiffBytes)
		if err != nil {
			return diff.FileDiff{}, err
		}
	}
	return diff.ComputeFileDiff(filePath, oldBytes, newBytes, 3), nil
}

// StreamWorkspaceZip streams a ready-to-use .zip workspace for a stored release archive.
func (a *ArtifactStore) StreamWorkspaceZip(w io.Writer, relFilename string, meta archive.WorkspaceMeta) error {
	if !a.Exists(relFilename) {
		return errors.New("das Archiv dieser Version wurde bereits zur Speicherfreigabe bereinigt")
	}
	return archive.StreamWorkspaceZip(w, a.Path(relFilename), meta)
}
