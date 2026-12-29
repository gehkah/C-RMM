package archive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strings"
)

const maxSecretScanFileBytes = 2 * 1024 * 1024 // 2 MiB max per text file

type secretRule struct {
	Name    string
	Pattern *regexp.Regexp
}

var contentSecretRules = []secretRule{
	{
		Name:    "PEM Private Key",
		Pattern: regexp.MustCompile(`(?m)^-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{32,}`),
	},
	{
		Name:    "ReleaseVault API/Agent-Token",
		Pattern: regexp.MustCompile(`\brv[ta]_[0-9a-f]{64}\b`),
	},
	{
		Name:    "GitHub Personal Access Token",
		Pattern: regexp.MustCompile(`\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,})\b`),
	},
	{
		Name:    "AWS Access Key ID",
		Pattern: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`),
	},
}

var scannableTextExts = map[string]bool{
	".ps1": true, ".psm1": true, ".psd1": true,
	".sh": true, ".bash": true, ".zsh": true,
	".py": true, ".rb": true, ".php": true,
	".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".tsx": true, ".jsx": true,
	".go": true, ".cs": true, ".java": true, ".rs": true,
	".json": true, ".yml": true, ".yaml": true, ".toml": true, ".ini": true, ".conf": true, ".config": true, ".xml": true, ".nuspec": true,
	".env": true, ".txt": true, ".md": true, ".sql": true, ".dockerfile": true,
}

func shouldScanPathForSecrets(relPath string) bool {
	clean := strings.ToLower(strings.TrimSpace(relPath))
	if clean == "" || clean == ".releasevault-manifest.json" {
		return false
	}
	// Skip unit test files so test fixtures never trigger false positives
	if strings.HasSuffix(clean, "_test.go") || strings.Contains(clean, "/testdata/") {
		return false
	}
	base := path.Base(clean)
	if base == "dockerfile" || strings.HasPrefix(base, ".env") {
		return true
	}
	ext := path.Ext(base)
	return scannableTextExts[ext]
}

// ScanBytesForSecrets inspects UTF-8/ASCII text content for high-confidence leaked credentials.
// Returns the matched rule name if a secret is detected, or "" if clean.
func ScanBytesForSecrets(relPath string, data []byte) string {
	if !shouldScanPathForSecrets(relPath) || len(data) == 0 {
		return ""
	}
	// Skip binary files (NUL byte in first 4 KB)
	probe := data
	if len(probe) > 4096 {
		probe = probe[:4096]
	}
	if bytes.IndexByte(probe, 0) >= 0 {
		return ""
	}
	for _, rule := range contentSecretRules {
		if rule.Pattern.Match(data) {
			return rule.Name
		}
	}
	return ""
}

// ScanTarGzForSecrets streams through a ReleaseVault .tar.gz archive and verifies no text/script
// file contains embedded private keys or live API tokens.
func ScanTarGzForSecrets(tarGzPath string) error {
	f, err := os.Open(tarGzPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg || hdr.Size <= 0 || hdr.Size > maxSecretScanFileBytes {
			continue
		}
		rel := strings.TrimPrefix(path.Clean(strings.ReplaceAll(hdr.Name, "\\", "/")), "./")
		if !shouldScanPathForSecrets(rel) {
			continue
		}
		buf, err := io.ReadAll(io.LimitReader(tr, maxSecretScanFileBytes))
		if err != nil {
			return err
		}
		if matched := ScanBytesForSecrets(rel, buf); matched != "" {
			return fmt.Errorf("Sicherheits-Stopp: %s im Dateiinhalt von %q erkannt! Bitte Secret entfernen oder auslagern", matched, rel)
		}
	}
}
