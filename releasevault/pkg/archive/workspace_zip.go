package archive

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/releasevault/releasevault/pkg/manifest"
)

// WorkspaceMeta holds metadata embedded into a downloaded Antigravity workspace .zip.
type WorkspaceMeta struct {
	ProjectName string
	ProjectSlug string
	VersionTag  string
	PublicURL   string
	German      bool // language of the quickstart guide
}

// StreamWorkspaceZip converts a stored .tar.gz release archive into a ready-to-use .zip
// workspace for Windows/macOS/Linux + Antigravity, injecting .releasevault.json,
// .releasevaultignore (if missing), and ANTIGRAVITY_START.md (if missing).
func StreamWorkspaceZip(w io.Writer, tarGzPath string, meta WorkspaceMeta) error {
	f, err := os.Open(tarGzPath)
	if err != nil {
		return fmt.Errorf("open release archive: %w", err)
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("gzip reader: %w", err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	zw := zip.NewWriter(w)

	seenFiles := map[string]bool{}
	now := time.Now().UTC()

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = zw.Close()
			return fmt.Errorf("read tar entry: %w", err)
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		norm, err := manifest.NormalizeRelPath(hdr.Name)
		if err != nil || norm == manifest.EmbeddedManifestName {
			continue
		}
		low := strings.ToLower(norm)
		seenFiles[low] = true

		zh := &zip.FileHeader{
			Name:     norm,
			Method:   zip.Deflate,
			Modified: hdr.ModTime.UTC(),
		}
		if zh.Modified.IsZero() || zh.Modified.Year() < 1980 {
			zh.Modified = now
		}
		if hdr.Mode != 0 {
			zh.SetMode(os.FileMode(hdr.Mode))
		}
		ew, err := zw.CreateHeader(zh)
		if err != nil {
			_ = zw.Close()
			return err
		}
		if _, err := io.Copy(ew, tr); err != nil {
			_ = zw.Close()
			return err
		}
	}

	srvURL := strings.TrimRight(strings.TrimSpace(meta.PublicURL), "/")
	if srvURL == "" {
		srvURL = "http://localhost:8080"
	}

	// 1. Always ensure .releasevault.json is present so push_release.ps1 / Antigravity works out of the box
	if !seenFiles[".releasevault.json"] {
		cfgObj := map[string]string{
			"server_url": srvURL,
			"project":    meta.ProjectSlug,
		}
		cfgBytes, _ := json.MarshalIndent(cfgObj, "", "  ")
		cfgBytes = append(cfgBytes, '\n')
		if err := writeZipTextFile(zw, ".releasevault.json", string(cfgBytes), now); err != nil {
			_ = zw.Close()
			return err
		}
	}

	// 2. Ensure .releasevaultignore exists with safe secret/runtime exclusions
	if !seenFiles[".releasevaultignore"] {
		defaultIgnore := strings.Join([]string{
			"# Never upload local configuration, secrets & runtime data",
			".env",
			"*.key",
			"*.pwd",
			"*.pfx",
			"*.p12",
			"*.cer",
			"*.crt",
			"*.db",
			"*.sqlite",
			"*.sqlite3",
			"*.log",
			"config.local.php",
			"uploads/",
			"ANTIGRAVITY_START.md",
			"push_release.ps1",
			"",
		}, "\n")
		if err := writeZipTextFile(zw, ".releasevaultignore", defaultIgnore, now); err != nil {
			_ = zw.Close()
			return err
		}
	}

	// 3. Include ANTIGRAVITY_START.md quickstart instructions for teammates
	if !seenFiles["antigravity_start.md"] {
		template := workspaceGuideEN
		if meta.German {
			template = workspaceGuideDE
		}
		guide := fmt.Sprintf(template,
			meta.ProjectName,
			meta.ProjectSlug,
			meta.ProjectName,
			meta.ProjectSlug,
			meta.VersionTag,
			srvURL,
			meta.ProjectSlug,
			srvURL,
			srvURL,
			srvURL,
		)
		if err := writeZipTextFile(zw, "ANTIGRAVITY_START.md", guide, now); err != nil {
			_ = zw.Close()
			return err
		}
	}

	return zw.Close()
}

func writeZipTextFile(zw *zip.Writer, name, content string, modTime time.Time) error {
	zh := &zip.FileHeader{
		Name:     name,
		Method:   zip.Deflate,
		Modified: modTime,
	}
	zh.SetMode(0o644)
	ew, err := zw.CreateHeader(zh)
	if err != nil {
		return err
	}
	_, err = io.WriteString(ew, content)
	return err
}

const workspaceGuideEN = `# Antigravity & Vault – quick start (%s)

This folder was exported from the **Vault** and is already linked through ` + "`.releasevault.json`" + ` to the project **` + "`%s`" + `**:

- **Project:** %s (` + "`/%s`" + `)
- **Exported version:** ` + "`%s`" + `
- **Server:** %s/projects/%s

---

## 1. One-time setup (on your Windows PC)

1. Download the official PowerShell CLI (once, e.g. directly into this folder or to a central place):
   - Browser download: %s/downloads/push_release.ps1
2. Ask the administrator for an **API token with the role ` + "`editor`" + `** and store it once in your Windows profile:
   ` + "```powershell" + `
   pwsh .\push_release.ps1 save-token -Server '%s' -Token 'rvt_YOUR_PERSONAL_TOKEN'
   ` + "```" + `

---

## 2. Work on this project with Antigravity

Simply open this unpacked folder as a workspace in **Antigravity**. You can tell Antigravity directly:

> *“Please check the changes in this folder against ` + "`%s`" + ` and submit them to the Vault as a new release draft with a clean Markdown change note.”*

Or manually in the terminal (PowerShell 7):

` + "```powershell" + `
# 1. Check local changes against the current version on the server:
pwsh .\push_release.ps1 diff -Dir .

# 2. Upload a new draft with change note (it only goes live after review with a commit):
pwsh .\push_release.ps1 push -Dir . -Version 'v1.0.x' -Summary 'Short description' -Note "## Changes` + "`" + `n- ..."

# 3. Later, pull the current project state from the server (creates backups of changed files automatically):
pwsh .\push_release.ps1 pull -Dir .
` + "```" + `
`

const workspaceGuideDE = `# Antigravity & Vault – Schnellstart (%s)

Dieser Ordner wurde aus dem **Vault** exportiert und ist bereits über ` + "`.releasevault.json`" + ` mit dem Projekt **` + "`%s`" + `** verknüpft:

- **Projekt:** %s (` + "`/%s`" + `)
- **Exportierter Stand:** ` + "`%s`" + `
- **Server:** %s/projects/%s

---

## 1. Einmalige Einrichtung (auf deinem Windows-PC)

1. Lade das offizielle PowerShell-CLI herunter (einmalig z. B. direkt in diesen Ordner oder zentral):
   - Browser-Download: %s/downloads/push_release.ps1
2. Lass dir vom Administrator ein **API-Token mit Rolle ` + "`editor`" + `** ausstellen und speichere es einmalig sicher in deinem Windows-Profil:
   ` + "```powershell" + `
   pwsh .\push_release.ps1 save-token -Server '%s' -Token 'rvt_DEIN_PERSOENLICHES_TOKEN'
   ` + "```" + `

---

## 2. Mit Antigravity an diesem Projekt arbeiten

Öffne diesen entpackten Ordner einfach als Workspace in **Antigravity**. Du kannst Antigravity direkt anweisen:

> *„Prüfe bitte die Änderungen in diesem Ordner gegen ` + "`%s`" + ` und reiche sie als neuen Release-Entwurf mit sauberer deutscher Markdown-Change-Notiz im Vault ein.“*

Oder manuell im Terminal (PowerShell 7):

` + "```powershell" + `
# 1. Lokale Änderungen gegen den aktuellen Server-Stand prüfen:
pwsh .\push_release.ps1 diff -Dir .

# 2. Neuen Entwurf (Draft) inkl. Change-Notiz hochladen (produktiv geschaltet wird erst nach Review per Commit):
pwsh .\push_release.ps1 push -Dir . -Version 'v1.0.x' -Summary 'Kurzbeschreibung' -Note "## Änderungen` + "`" + `n- ..."

# 3. Später aktuellen Projektstand vom Server nachziehen (erstellt automatisch Backups geänderter Dateien):
pwsh .\push_release.ps1 pull -Dir .
` + "```" + `
`
