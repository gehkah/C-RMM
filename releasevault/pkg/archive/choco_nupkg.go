package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/releasevault/releasevault/pkg/manifest"
)

// NuspecMetadata describes the Chocolatey / NuGet package metadata discovered in a release.
type NuspecMetadata struct {
	ID          string `json:"id"`
	Version     string `json:"version"`
	Title       string `json:"title"`
	Authors     string `json:"authors"`
	Owners      string `json:"owners"`
	Summary     string `json:"summary"`
	Description string `json:"description"`
	Tags        string `json:"tags"`
	ProjectURL  string `json:"project_url"`
	NuspecPath  string `json:"nuspec_path"`
	IsPrebuilt  bool   `json:"is_prebuilt"`
}

type xmlNuspecPackage struct {
	Metadata struct {
		ID          string `xml:"id"`
		Version     string `xml:"version"`
		Title       string `xml:"title"`
		Authors     string `xml:"authors"`
		Owners      string `xml:"owners"`
		Summary     string `xml:"summary"`
		Description string `xml:"description"`
		Tags        string `xml:"tags"`
		ProjectURL  string `xml:"projectUrl"`
	} `xml:"metadata"`
	Files struct {
		Items []xmlNuspecFile `xml:"file"`
	} `xml:"files"`
}

type xmlNuspecFile struct {
	Src     string `xml:"src,attr"`
	Target  string `xml:"target,attr"`
	Exclude string `xml:"exclude,attr"`
}

var (
	reNuGetVersion = regexp.MustCompile(`^\d+\.\d+(?:\.\d+)?(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?$`)
	rePkgIDSafe    = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	reVersionTag   = regexp.MustCompile(`(?s)(<version>\s*)([^<]*?)(\s*</version>)`)
	reFilesBlock   = regexp.MustCompile(`(?s)\s*<files(?:\s[^>]*)?>.*?</files>`)
	reFilesSelf    = regexp.MustCompile(`(?s)\s*<files(?:\s[^>]*)?/>`)
)

// NormalizeNuGetVersion converts a ReleaseVault tag like "v1.2.3" into a valid NuGet/Chocolatey version "1.2.3".
func NormalizeNuGetVersion(tag string) (string, bool) {
	s := strings.TrimSpace(tag)
	if len(s) > 1 && (s[0] == 'v' || s[0] == 'V') && s[1] >= '0' && s[1] <= '9' {
		s = s[1:]
	}
	if !reNuGetVersion.MatchString(s) {
		return "", false
	}
	return s, true
}

// InspectChocoRelease inspects a stored ReleaseVault .tar.gz archive for a .nuspec (or prebuilt .nupkg) without extracting to disk.
func InspectChocoRelease(tarGzPath string) (*NuspecMetadata, error) {
	f, err := os.Open(tarGzPath)
	if err != nil {
		return nil, fmt.Errorf("open release archive: %w", err)
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return nil, fmt.Errorf("gzip open: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)

	type candidate struct {
		relPath string
		depth   int
		data    []byte
	}
	var nuspecs []candidate
	var prebuiltPath string
	var prebuiltBytes []byte

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read tar: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		norm, err := manifest.NormalizeRelPath(hdr.Name)
		if err != nil || norm == manifest.EmbeddedManifestName {
			continue
		}
		low := strings.ToLower(norm)
		if strings.HasSuffix(low, ".nuspec") {
			b, err := io.ReadAll(io.LimitReader(tr, 2*1024*1024))
			if err != nil {
				return nil, err
			}
			nuspecs = append(nuspecs, candidate{
				relPath: norm,
				depth:   strings.Count(norm, "/"),
				data:    b,
			})
		} else if strings.HasSuffix(low, ".nupkg") && prebuiltPath == "" && hdr.Size <= 64*1024*1024 {
			prebuiltPath = norm
			prebuiltBytes, _ = io.ReadAll(tr)
		} else if strings.HasSuffix(low, ".nupkg") && prebuiltPath == "" {
			prebuiltPath = norm
		}
	}

	if len(nuspecs) > 0 {
		sort.Slice(nuspecs, func(i, j int) bool {
			if nuspecs[i].depth != nuspecs[j].depth {
				return nuspecs[i].depth < nuspecs[j].depth
			}
			return nuspecs[i].relPath < nuspecs[j].relPath
		})
		meta, _, err := parseNuspecBytes(nuspecs[0].data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", nuspecs[0].relPath, err)
		}
		meta.NuspecPath = nuspecs[0].relPath
		return meta, nil
	}

	if prebuiltPath != "" {
		if len(prebuiltBytes) > 0 {
			if meta, err := inspectNupkgBytes(prebuiltBytes); err == nil {
				meta.NuspecPath = prebuiltPath
				meta.IsPrebuilt = true
				return meta, nil
			}
		}
		base := path.Base(prebuiltPath)
		baseNoExt := strings.TrimSuffix(base, path.Ext(base))
		return &NuspecMetadata{
			ID:         baseNoExt,
			NuspecPath: prebuiltPath,
			IsPrebuilt: true,
		}, nil
	}

	return nil, errors.New("keine .nuspec- oder .nupkg-Datei im Release-Archiv gefunden")
}

// BuildChocoNupkg builds an OPC-compliant Chocolatey .nupkg archive from a ReleaseVault .tar.gz archive.
// If versionOverride is non-empty, it must be a valid NuGet version (or v-prefixed version) and stamps <version> in .nuspec & .psmdcp.
func BuildChocoNupkg(tarGzPath string, dstNupkgPath string, versionOverride string) (*NuspecMetadata, string, int64, error) {
	var cleanOverride string
	if strings.TrimSpace(versionOverride) != "" {
		v, ok := NormalizeNuGetVersion(versionOverride)
		if !ok {
			return nil, "", 0, fmt.Errorf("ungültige Chocolatey/NuGet-Versionsnummer %q (erwartet z. B. 1.2.0 oder 24.9.0.1)", versionOverride)
		}
		cleanOverride = v
	}

	tmpDir, err := os.MkdirTemp("", "rv-choco-pack-*")
	if err != nil {
		return nil, "", 0, err
	}
	defer os.RemoveAll(tmpDir)

	if _, err := ExtractTarGzSafe(tarGzPath, "", tmpDir); err != nil {
		return nil, "", 0, fmt.Errorf("entpacken des Release-Archivs fehlgeschlagen: %w", err)
	}

	// Locate .nuspec (prefer shallowest path)
	var nuspecFiles []string
	var nupkgFiles []string
	err = filepath.Walk(tmpDir, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info == nil || info.IsDir() {
			return walkErr
		}
		rel, err := filepath.Rel(tmpDir, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if relSlash == manifest.EmbeddedManifestName {
			return nil
		}
		low := strings.ToLower(relSlash)
		if strings.HasSuffix(low, ".nuspec") {
			nuspecFiles = append(nuspecFiles, relSlash)
		} else if strings.HasSuffix(low, ".nupkg") {
			nupkgFiles = append(nupkgFiles, relSlash)
		}
		return nil
	})
	if err != nil {
		return nil, "", 0, err
	}

	// Fallback: prebuilt .nupkg without .nuspec source
	if len(nuspecFiles) == 0 && len(nupkgFiles) > 0 {
		sort.Strings(nupkgFiles)
		srcNupkg := filepath.Join(tmpDir, filepath.FromSlash(nupkgFiles[0]))
		rawBytes, readErr := os.ReadFile(srcNupkg)
		var meta *NuspecMetadata
		if readErr == nil {
			meta, _ = inspectNupkgBytes(rawBytes)
		}
		if meta == nil {
			base := path.Base(nupkgFiles[0])
			meta = &NuspecMetadata{ID: strings.TrimSuffix(base, path.Ext(base))}
		}
		meta.NuspecPath = nupkgFiles[0]
		meta.IsPrebuilt = true

		if err := os.MkdirAll(filepath.Dir(dstNupkgPath), 0o700); err != nil {
			return nil, "", 0, err
		}
		sha, sz, err := copyFileWithHash(srcNupkg, dstNupkgPath)
		if err != nil {
			return nil, "", 0, err
		}
		return meta, sha, sz, nil
	}

	if len(nuspecFiles) == 0 {
		return nil, "", 0, errors.New("dieses Release enthält keine .nuspec-Datei (und kein fertiges .nupkg)")
	}

	sort.Slice(nuspecFiles, func(i, j int) bool {
		di, dj := strings.Count(nuspecFiles[i], "/"), strings.Count(nuspecFiles[j], "/")
		if di != dj {
			return di < dj
		}
		return nuspecFiles[i] < nuspecFiles[j]
	})

	chosenNuspecRel := nuspecFiles[0]
	nuspecFullPath := filepath.Join(tmpDir, filepath.FromSlash(chosenNuspecRel))
	nuspecBaseDir := filepath.Dir(nuspecFullPath)

	rawNuspec, err := os.ReadFile(nuspecFullPath)
	if err != nil {
		return nil, "", 0, err
	}

	meta, parsedPkg, err := parseNuspecBytes(rawNuspec)
	if err != nil {
		return nil, "", 0, fmt.Errorf("ungültige .nuspec (%s): %w", chosenNuspecRel, err)
	}
	meta.NuspecPath = chosenNuspecRel

	if cleanOverride != "" {
		meta.Version = cleanOverride
	}
	if _, ok := NormalizeNuGetVersion(meta.Version); !ok {
		return nil, "", 0, fmt.Errorf("ungültige Paket-Version %q in %s (bitte gültige NuGet-Version wie 1.0.0 angeben)", meta.Version, chosenNuspecRel)
	}

	// Prepare packaged .nuspec content: stamp <version> and remove <files> section (matching choco pack)
	packagedNuspec := stampAndCleanNuspec(rawNuspec, meta.Version)

	// Resolve payload files relative to nuspecBaseDir
	payloadMap, err := resolvePackageFiles(nuspecBaseDir, filepath.Base(nuspecFullPath), parsedPkg.Files.Items)
	if err != nil {
		return nil, "", 0, err
	}

	// Write .nupkg atomically
	if err := os.MkdirAll(filepath.Dir(dstNupkgPath), 0o700); err != nil {
		return nil, "", 0, err
	}
	tmpOut := dstNupkgPath + ".tmp"
	outFile, err := os.OpenFile(tmpOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, "", 0, err
	}
	defer func() {
		outFile.Close()
		os.Remove(tmpOut)
	}()

	hasher := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(outFile, hasher)}
	zw := zip.NewWriter(cw)
	now := time.Now().UTC()

	nuspecEntryName := meta.ID + ".nuspec"
	psmdcpID := randomHex(16) // 32 hex chars
	psmdcpEntryName := "package/services/metadata/core-properties/" + psmdcpID + ".psmdcp"
	relManifestID := "R" + strings.ToUpper(randomHex(8))
	relPropsID := "R" + strings.ToUpper(randomHex(8))

	// 1. _rels/.rels
	relsXML := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Type="http://schemas.microsoft.com/packaging/2010/07/manifest" Target="/%s" Id="%s" />
  <Relationship Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="/%s" Id="%s" />
</Relationships>`, xmlEscapeAttr(nuspecEntryName), relManifestID, psmdcpEntryName, relPropsID)

	if err := writeZipBytes(zw, "_rels/.rels", []byte(relsXML), now); err != nil {
		return nil, "", 0, err
	}

	// 2. <id>.nuspec
	if err := writeZipBytes(zw, nuspecEntryName, packagedNuspec, now); err != nil {
		return nil, "", 0, err
	}

	// 3. Payload files (sorted deterministically)
	extensions := map[string]bool{
		"rels":   true,
		"psmdcp": true,
		"nuspec": true,
	}
	var extensionlessParts []string

	targetPaths := make([]string, 0, len(payloadMap))
	for tp := range payloadMap {
		targetPaths = append(targetPaths, tp)
	}
	sort.Strings(targetPaths)

	for _, targetRel := range targetPaths {
		srcDiskPath := payloadMap[targetRel]
		ext := strings.TrimPrefix(strings.ToLower(path.Ext(targetRel)), ".")
		if ext != "" && rePkgIDSafe.MatchString(ext) {
			extensions[ext] = true
		} else {
			extensionlessParts = append(extensionlessParts, "/"+targetRel)
		}
		if err := writeZipDiskFile(zw, targetRel, srcDiskPath, now); err != nil {
			return nil, "", 0, err
		}
	}

	// 4. Core properties (.psmdcp)
	creator := meta.Authors
	if creator == "" {
		creator = meta.Owners
	}
	psmdcpXML := fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<coreProperties xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns="http://schemas.openxmlformats.org/package/2006/metadata/core-properties">
  <dc:creator>%s</dc:creator>
  <dc:description>%s</dc:description>
  <dc:identifier>%s</dc:identifier>
  <version>%s</version>
  <keywords>%s</keywords>
  <lastModifiedBy>ReleaseVault Chocolatey Packager 1.0</lastModifiedBy>
</coreProperties>`,
		xmlEscapeText(creator),
		xmlEscapeText(meta.Description),
		xmlEscapeText(meta.ID),
		xmlEscapeText(meta.Version),
		xmlEscapeText(meta.Tags),
	)
	if err := writeZipBytes(zw, psmdcpEntryName, []byte(psmdcpXML), now); err != nil {
		return nil, "", 0, err
	}

	// 5. [Content_Types].xml
	contentTypesXML := buildContentTypesXML(extensions, extensionlessParts)
	if err := writeZipBytes(zw, "[Content_Types].xml", []byte(contentTypesXML), now); err != nil {
		return nil, "", 0, err
	}

	if err := zw.Close(); err != nil {
		return nil, "", 0, err
	}
	if err := outFile.Sync(); err != nil {
		return nil, "", 0, err
	}
	if err := outFile.Close(); err != nil {
		return nil, "", 0, err
	}
	if err := os.Rename(tmpOut, dstNupkgPath); err != nil {
		return nil, "", 0, err
	}

	return meta, hex.EncodeToString(hasher.Sum(nil)), cw.n, nil
}

func parseNuspecBytes(raw []byte) (*NuspecMetadata, *xmlNuspecPackage, error) {
	trimmed := bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	var pkg xmlNuspecPackage
	if err := xml.Unmarshal(trimmed, &pkg); err != nil {
		return nil, nil, fmt.Errorf("XML-Fehler: %w", err)
	}
	id := strings.TrimSpace(pkg.Metadata.ID)
	if id == "" {
		return nil, nil, errors.New("Pflichtfeld <id> fehlt in <metadata>")
	}
	if !rePkgIDSafe.MatchString(id) {
		return nil, nil, fmt.Errorf("ungültige Paket-ID %q (nur Buchstaben, Zahlen, '.', '-', '_' erlaubt)", id)
	}
	ver := strings.TrimSpace(pkg.Metadata.Version)
	meta := &NuspecMetadata{
		ID:          id,
		Version:     ver,
		Title:       strings.TrimSpace(pkg.Metadata.Title),
		Authors:     strings.TrimSpace(pkg.Metadata.Authors),
		Owners:      strings.TrimSpace(pkg.Metadata.Owners),
		Summary:     strings.TrimSpace(pkg.Metadata.Summary),
		Description: strings.TrimSpace(pkg.Metadata.Description),
		Tags:        strings.TrimSpace(pkg.Metadata.Tags),
		ProjectURL:  strings.TrimSpace(pkg.Metadata.ProjectURL),
	}
	return meta, &pkg, nil
}

func inspectNupkgBytes(raw []byte) (*NuspecMetadata, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, err
	}
	for _, zf := range zr.File {
		if !strings.Contains(zf.Name, "/") && strings.HasSuffix(strings.ToLower(zf.Name), ".nuspec") {
			rc, err := zf.Open()
			if err != nil {
				return nil, err
			}
			b, err := io.ReadAll(io.LimitReader(rc, 2*1024*1024))
			rc.Close()
			if err != nil {
				return nil, err
			}
			meta, _, err := parseNuspecBytes(b)
			return meta, err
		}
	}
	return nil, errors.New("keine .nuspec im .nupkg gefunden")
}

func stampAndCleanNuspec(raw []byte, version string) []byte {
	s := string(bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF}))
	escapedVer := xmlEscapeText(version)
	loc := reVersionTag.FindStringSubmatchIndex(s)
	if loc != nil {
		s = s[:loc[4]] + escapedVer + s[loc[5]:]
	}
	s = reFilesBlock.ReplaceAllString(s, "")
	s = reFilesSelf.ReplaceAllString(s, "")
	return []byte(s)
}

func resolvePackageFiles(baseDir string, nuspecFilename string, rules []xmlNuspecFile) (map[string]string, error) {
	// Collect all regular files under baseDir
	type localFile struct {
		relSlash string
		fullPath string
	}
	var allFiles []localFile
	err := filepath.Walk(baseDir, func(p string, info os.FileInfo, walkErr error) error {
		if walkErr != nil || info == nil || info.IsDir() {
			return walkErr
		}
		rel, err := filepath.Rel(baseDir, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		baseLow := strings.ToLower(path.Base(relSlash))
		if relSlash == manifest.EmbeddedManifestName ||
			strings.EqualFold(relSlash, nuspecFilename) ||
			strings.HasPrefix(baseLow, ".releasevault") ||
			strings.HasPrefix(baseLow, ".git") ||
			baseLow == "antigravity_start.md" ||
			strings.HasSuffix(baseLow, ".nupkg") {
			return nil
		}
		allFiles = append(allFiles, localFile{relSlash: relSlash, fullPath: p})
		return nil
	})
	if err != nil {
		return nil, err
	}

	result := map[string]string{} // zipTargetRel -> fullDiskPath

	// Default Chocolatey / NuGet behavior when <files> is omitted: include all package files
	if len(rules) == 0 {
		for _, lf := range allFiles {
			if isProtectedOpcPath(lf.relSlash) {
				continue
			}
			result[lf.relSlash] = lf.fullPath
		}
		return result, nil
	}

	// Explicit <files><file src="..." target="..." exclude="..." /></files>
	for _, rule := range rules {
		srcRaw := strings.TrimSpace(strings.ReplaceAll(rule.Src, "\\", "/"))
		srcRaw = strings.TrimPrefix(srcRaw, "./")
		if srcRaw == "" {
			continue
		}
		targetRaw := strings.Trim(strings.TrimSpace(strings.ReplaceAll(rule.Target, "\\", "/")), "/")
		var excludes []string
		for _, ex := range strings.Split(rule.Exclude, ";") {
			ex = strings.TrimSpace(strings.ReplaceAll(ex, "\\", "/"))
			if ex != "" {
				excludes = append(excludes, ex)
			}
		}

		isWildcard := strings.ContainsAny(srcRaw, "*?")
		srcPrefix := wildcardBaseDir(srcRaw)

		matchedCount := 0
		for _, lf := range allFiles {
			if !matchNuGetPattern(srcRaw, lf.relSlash) {
				continue
			}
			if len(excludes) > 0 && manifest.MatchAny(lf.relSlash, excludes) {
				continue
			}
			matchedCount++

			var zipRel string
			if !isWildcard {
				// Exact single file mapping:
				// If target ends with same filename (case-insensitive) or has same extension and rule.Target didn't end with slash, check if target is directory or file
				ruleTargetHadTrailingSlash := strings.HasSuffix(strings.ReplaceAll(strings.TrimSpace(rule.Target), "\\", "/"), "/")
				if targetRaw == "" {
					zipRel = path.Base(lf.relSlash)
				} else if !ruleTargetHadTrailingSlash && strings.EqualFold(path.Ext(targetRaw), path.Ext(lf.relSlash)) && path.Ext(targetRaw) != "" {
					zipRel = targetRaw
				} else {
					zipRel = targetRaw + "/" + path.Base(lf.relSlash)
				}
			} else {
				// Wildcard mapping: preserve relative tail underneath wildcardBaseDir
				tail := lf.relSlash
				if srcPrefix != "" && strings.HasPrefix(strings.ToLower(lf.relSlash), strings.ToLower(srcPrefix)+"/") {
					tail = lf.relSlash[len(srcPrefix)+1:]
				} else if srcPrefix == "" {
					tail = lf.relSlash
				} else {
					tail = path.Base(lf.relSlash)
				}
				if targetRaw == "" {
					zipRel = tail
				} else {
					zipRel = targetRaw + "/" + tail
				}
			}

			normZip, err := manifest.NormalizeRelPath(zipRel)
			if err != nil || isProtectedOpcPath(normZip) {
				continue
			}
			result[normZip] = lf.fullPath
		}

		if !isWildcard && matchedCount == 0 {
			return nil, fmt.Errorf("in .nuspec referenzierte Datei %q wurde im Projektordner nicht gefunden", rule.Src)
		}
	}

	return result, nil
}

func wildcardBaseDir(pattern string) string {
	parts := strings.Split(pattern, "/")
	var fixed []string
	for _, part := range parts {
		if strings.ContainsAny(part, "*?") {
			break
		}
		fixed = append(fixed, part)
	}
	if len(fixed) == len(parts) && len(fixed) > 0 {
		fixed = fixed[:len(fixed)-1]
	}
	return strings.Join(fixed, "/")
}

func matchNuGetPattern(pattern, relSlash string) bool {
	pLow := strings.ToLower(strings.TrimPrefix(pattern, "/"))
	rLow := strings.ToLower(relSlash)

	if pLow == "**" || pLow == "**/*" || pLow == "*" && !strings.Contains(rLow, "/") {
		return true
	}
	if pLow == rLow {
		return true
	}
	if strings.HasSuffix(pLow, "/**") {
		base := strings.TrimSuffix(pLow, "/**")
		return strings.HasPrefix(rLow, base+"/")
	}
	if strings.HasSuffix(pLow, "/**/*") {
		base := strings.TrimSuffix(pLow, "/**/*")
		return strings.HasPrefix(rLow, base+"/")
	}
	// Convert glob with ** and * into regex
	var rx strings.Builder
	rx.WriteString("^")
	for i := 0; i < len(pLow); i++ {
		c := pLow[i]
		if c == '*' {
			if i+1 < len(pLow) && pLow[i+1] == '*' {
				rx.WriteString(".*")
				i++
				if i+1 < len(pLow) && pLow[i+1] == '/' {
					i++
				}
			} else {
				rx.WriteString("[^/]*")
			}
		} else if c == '?' {
			rx.WriteString("[^/]")
		} else {
			rx.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	rx.WriteString("$")
	re, err := regexp.Compile(rx.String())
	if err != nil {
		return false
	}
	return re.MatchString(rLow)
}

func isProtectedOpcPath(relSlash string) bool {
	low := strings.ToLower(relSlash)
	return low == "[content_types].xml" ||
		low == "_rels/.rels" ||
		strings.HasPrefix(low, "_rels/") ||
		strings.HasPrefix(low, "package/services/metadata/")
}

func buildContentTypesXML(extensions map[string]bool, extensionlessParts []string) string {
	var b strings.Builder
	b.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
	b.WriteString("<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\n")
	b.WriteString("  <Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\" />\n")
	b.WriteString("  <Default Extension=\"psmdcp\" ContentType=\"application/vnd.openxmlformats-package.core-properties+xml\" />\n")

	var otherExts []string
	for ext := range extensions {
		if ext == "rels" || ext == "psmdcp" {
			continue
		}
		otherExts = append(otherExts, ext)
	}
	sort.Strings(otherExts)
	for _, ext := range otherExts {
		b.WriteString(fmt.Sprintf("  <Default Extension=\"%s\" ContentType=\"application/octet\" />\n", xmlEscapeAttr(ext)))
	}
	sort.Strings(extensionlessParts)
	for _, part := range extensionlessParts {
		b.WriteString(fmt.Sprintf("  <Override PartName=\"%s\" ContentType=\"application/octet\" />\n", xmlEscapeAttr(part)))
	}
	b.WriteString("</Types>")
	return b.String()
}

func writeZipBytes(zw *zip.Writer, entryName string, data []byte, modTime time.Time) error {
	zh := &zip.FileHeader{
		Name:     entryName,
		Method:   zip.Deflate,
		Modified: modTime,
	}
	w, err := zw.CreateHeader(zh)
	if err != nil {
		return err
	}
	_, err = w.Write(data)
	return err
}

func writeZipDiskFile(zw *zip.Writer, entryName string, diskPath string, fallbackTime time.Time) error {
	f, err := os.Open(diskPath)
	if err != nil {
		return err
	}
	defer f.Close()

	info, err := f.Stat()
	mod := fallbackTime
	if err == nil && !info.ModTime().IsZero() && info.ModTime().Year() >= 1980 {
		mod = info.ModTime().UTC()
	}

	// Already-compressed installer formats (.msi, .cab, .zip, .7z) compress faster or fine with Deflate,
	// use Deflate universally as required by NuGet/OPC readers.
	zh := &zip.FileHeader{
		Name:     entryName,
		Method:   zip.Deflate,
		Modified: mod,
	}
	w, err := zw.CreateHeader(zh)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, f)
	return err
}

func copyFileWithHash(src, dst string) (string, int64, error) {
	in, err := os.Open(src)
	if err != nil {
		return "", 0, err
	}
	defer in.Close()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer func() {
		out.Close()
		os.Remove(tmp)
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), in)
	if err != nil {
		return "", 0, err
	}
	if err := out.Sync(); err != nil {
		return "", 0, err
	}
	if err := out.Close(); err != nil {
		return "", 0, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

func randomHex(nBytes int) string {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		h := sha256.Sum256([]byte(fmt.Sprintf("%d", time.Now().UnixNano())))
		return hex.EncodeToString(h[:nBytes])
	}
	return hex.EncodeToString(buf)
}

func xmlEscapeText(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

func xmlEscapeAttr(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}
