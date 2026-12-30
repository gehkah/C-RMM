package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/releasevault/releasevault/pkg/archive"
	"github.com/releasevault/releasevault/pkg/manifest"
)

type LocalConfig struct {
	ServerURL string   `json:"server_url"`
	Project   string   `json:"project"`
	Ignore    []string `json:"ignore,omitempty"`
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}
	sub := os.Args[1]
	args := os.Args[2:]

	switch sub {
	case "init":
		cmdInit(args)
	case "diff":
		cmdDiff(args)
	case "push":
		cmdPush(args)
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println(tr(`ReleaseVault CLI (rvcli) - Versionierung & Change-Notizen aus jedem Projektordner

Befehle:
  rvcli init  --server <URL> --project <SLUG> [--dir .]
  rvcli diff  [--dir .] [--server <URL>] [--project <SLUG>] [--token <RV_TOKEN>]
  rvcli push  [--dir .] [--version <TAG>] [--summary "..."] [--note "..." | --note-file FILE] [--server <URL>] [--project <SLUG>] [--token <RV_TOKEN>]

Umgebungsvariablen:
  RV_SERVER_URL   URL der ReleaseVault Web-App
  RV_TOKEN        API-Token (z. B. Rolle 'editor' für KI-Agenten)
  RV_INSECURE_TLS true für selbstsignierte Zertifikate`, `ReleaseVault CLI (rvcli) - versioning & change notes from any project folder

Commands:
  rvcli init  --server <URL> --project <SLUG> [--dir .]
  rvcli diff  [--dir .] [--server <URL>] [--project <SLUG>] [--token <RV_TOKEN>]
  rvcli push  [--dir .] [--version <TAG>] [--summary "..."] [--note "..." | --note-file FILE] [--server <URL>] [--project <SLUG>] [--token <RV_TOKEN>]

Environment variables:
  RV_SERVER_URL   URL of the ReleaseVault web app
  RV_TOKEN        API token (e.g. role 'editor' for AI agents)
  RV_INSECURE_TLS true for self-signed certificates`))
}

func loadConfig(dir, serverFlag, projFlag string) (LocalConfig, error) {
	cfg := LocalConfig{}
	if data, err := os.ReadFile(filepath.Join(dir, ".releasevault.json")); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	if serverFlag != "" {
		cfg.ServerURL = serverFlag
	} else if cfg.ServerURL == "" {
		cfg.ServerURL = os.Getenv("RV_SERVER_URL")
	}
	if projFlag != "" {
		cfg.Project = projFlag
	}
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	if cfg.ServerURL == "" || cfg.Project == "" {
		return cfg, fmt.Errorf(tr("server_url und project erforderlich (via .releasevault.json oder --server / --project)", "server_url and project required (in .releasevault.json or --server / --project)"))
	}
	return cfg, nil
}

func httpClient() *http.Client {
	insecure := os.Getenv("RV_INSECURE_TLS") == "true"
	return &http.Client{
		Timeout: 5 * time.Minute,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: insecure},
		},
	}
}

func cmdInit(args []string) {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	dir := fs.String("dir", ".", tr("Projektordner", "project folder"))
	server := fs.String("server", os.Getenv("RV_SERVER_URL"), "ReleaseVault URL")
	project := fs.String("project", "", tr("Projekt-Slug", "project slug"))
	_ = fs.Parse(args)

	if *server == "" || *project == "" {
		fmt.Fprintln(os.Stderr, tr("Fehler: --server und --project sind erforderlich.", "Error: --server and --project are required."))
		os.Exit(1)
	}
	cfg := LocalConfig{
		ServerURL: strings.TrimRight(*server, "/"),
		Project:   *project,
	}
	data, _ := json.MarshalIndent(cfg, "", "  ")
	outPath := filepath.Join(*dir, ".releasevault.json")
	if err := os.WriteFile(outPath, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, tr("Fehler beim Schreiben: %v\n", "Error while writing: %v\n"), err)
		os.Exit(1)
	}
	fmt.Printf(tr("Initialisiert: %s (Projekt '%s' @ %s)\n", "Initialised: %s (project '%s' @ %s)\n"), outPath, cfg.Project, cfg.ServerURL)
}

func fetchLatestManifest(cfg LocalConfig, token string) (*manifest.Manifest, string, error) {
	url := fmt.Sprintf("%s/api/v1/projects/%s/latest-manifest", cfg.ServerURL, cfg.Project)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-RV-Lang", tr("de", "en"))
	resp, err := httpClient().Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var payload struct {
		VersionTag string          `json:"version_tag"`
		Manifest   json.RawMessage `json:"manifest"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, "", err
	}
	if len(payload.Manifest) == 0 || string(payload.Manifest) == "null" {
		return nil, "", nil
	}
	m, err := manifest.ParseJSON(payload.Manifest)
	return m, payload.VersionTag, err
}

func cmdDiff(args []string) {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	dir := fs.String("dir", ".", tr("Projektordner", "project folder"))
	server := fs.String("server", "", "ReleaseVault URL")
	project := fs.String("project", "", tr("Projekt-Slug", "project slug"))
	token := fs.String("token", os.Getenv("RV_TOKEN"), tr("API-Token", "API token"))
	_ = fs.Parse(args)

	cfg, err := loadConfig(*dir, *server, *project)
	if err != nil {
		fmt.Fprintln(os.Stderr, tr("Fehler:", "Error:"), err)
		os.Exit(1)
	}
	if *token == "" {
		fmt.Fprintln(os.Stderr, tr("Fehler: API-Token fehlt (--token oder RV_TOKEN)", "Error: API token missing (--token or RV_TOKEN)"))
		os.Exit(1)
	}
	localM, err := manifest.BuildFromDir(*dir, cfg.Ignore)
	if err != nil {
		fmt.Fprintln(os.Stderr, tr("Fehler beim Scannen:", "Error while scanning:"), err)
		os.Exit(1)
	}
	remoteM, prevTag, err := fetchLatestManifest(cfg, *token)
	if err != nil {
		fmt.Fprintln(os.Stderr, tr("Fehler beim Abruf des letzten Manifests:", "Error while fetching the latest manifest:"), err)
		os.Exit(1)
	}
	diff := manifest.Diff(remoteM, localM)
	if prevTag == "" {
		fmt.Printf(tr("Erstes Release für '%s': %d Dateien (%d Bytes)\n", "First release for '%s': %d files (%d bytes)\n"), cfg.Project, localM.TotalFiles, localM.TotalBytes)
	} else {
		fmt.Printf(tr("Vergleich gegen letztes Release '%s': +%d neu, ~%d geändert, -%d entfernt (%d unverändert)\n", "Compared with latest release '%s': +%d new, ~%d changed, -%d removed (%d unchanged)\n"),
			prevTag, len(diff.Added), len(diff.Modified), len(diff.Deleted), diff.UnchangedCount)
	}
	for _, f := range diff.Added {
		fmt.Printf("  + %s\n", f.Path)
	}
	for _, f := range diff.Modified {
		fmt.Printf("  ~ %s\n", f.Path)
	}
	for _, f := range diff.Deleted {
		fmt.Printf("  - %s\n", f.Path)
	}
}

func cmdPush(args []string) {
	fs := flag.NewFlagSet("push", flag.ExitOnError)
	dir := fs.String("dir", ".", tr("Projektordner", "project folder"))
	server := fs.String("server", "", "ReleaseVault URL")
	project := fs.String("project", "", tr("Projekt-Slug", "project slug"))
	token := fs.String("token", os.Getenv("RV_TOKEN"), tr("API-Token", "API token"))
	version := fs.String("version", "", tr("Version-Tag (z. B. v1.2.0; leer = Zeitstempel)", "version tag (e.g. v1.2.0; empty = timestamp)"))
	summary := fs.String("summary", "", tr("Kurze Zusammenfassung der Änderung", "short summary of the change"))
	note := fs.String("note", "", tr("Ausführliche Change-Notiz (Markdown)", "detailed change note (Markdown)"))
	noteFile := fs.String("note-file", "", tr("Markdown-Datei mit Change-Notiz", "Markdown file with the change note"))
	_ = fs.Parse(args)

	cfg, err := loadConfig(*dir, *server, *project)
	if err != nil {
		fmt.Fprintln(os.Stderr, tr("Fehler:", "Error:"), err)
		os.Exit(1)
	}
	if *token == "" {
		fmt.Fprintln(os.Stderr, tr("Fehler: API-Token fehlt (--token oder RV_TOKEN)", "Error: API token missing (--token or RV_TOKEN)"))
		os.Exit(1)
	}

	changeNote := *note
	if *noteFile != "" {
		b, err := os.ReadFile(*noteFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, tr("Change-Notiz-Datei nicht lesbar:", "Change note file not readable:"), err)
			os.Exit(1)
		}
		changeNote = string(b)
	}

	verTag := strings.TrimSpace(*version)
	if verTag == "" {
		verTag = "v" + time.Now().UTC().Format("2006.01.02-150405")
	}

	fmt.Printf(tr("Erstelle SHA-256-Manifest für %s ...\n", "Creating SHA-256 manifest for %s ...\n"), *dir)
	m, err := manifest.BuildFromDir(*dir, cfg.Ignore)
	if err != nil {
		fmt.Fprintln(os.Stderr, tr("Manifest-Fehler:", "Manifest error:"), err)
		os.Exit(1)
	}

	tmpFile, err := os.CreateTemp("", "rv-push-*.tar.gz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	defer os.Remove(tmpPath)

	sha, size, err := archive.CreateTarGz(*dir, m, tmpPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Archivierung fehlgeschlagen:", err)
		os.Exit(1)
	}
	fmt.Printf(tr("Archiv erstellt: %d Dateien, %.1f KB (SHA-256: %s...)\n", "Archive created: %d files, %.1f KB (SHA-256: %s...)\n"), m.TotalFiles, float64(size)/1024, sha[:12])

	gitCommit := ""
	if out, err := exec.Command("git", "-C", *dir, "rev-parse", "--short=12", "HEAD").Output(); err == nil {
		gitCommit = strings.TrimSpace(string(out))
	}

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("version_tag", verTag)
	_ = mw.WriteField("change_summary", *summary)
	_ = mw.WriteField("change_note", changeNote)
	_ = mw.WriteField("source_type", "cli")
	_ = mw.WriteField("git_commit", gitCommit)

	part, err := mw.CreateFormFile("archive", verTag+".tar.gz")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	af, err := os.Open(tmpPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	_, _ = io.Copy(part, af)
	af.Close()
	mw.Close()

	url := fmt.Sprintf("%s/api/v1/projects/%s/releases", cfg.ServerURL, cfg.Project)
	req, err := http.NewRequest("POST", url, &body)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	req.Header.Set("Authorization", "Bearer "+*token)
	req.Header.Set("X-RV-Lang", tr("de", "en"))
	req.Header.Set("Content-Type", mw.FormDataContentType())

	resp, err := httpClient().Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, tr("Upload fehlgeschlagen:", "Upload failed:"), err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		fmt.Fprintf(os.Stderr, tr("Server-Fehler (HTTP %d): %s\n", "Server error (HTTP %d): %s\n"), resp.StatusCode, strings.TrimSpace(string(respBytes)))
		os.Exit(1)
	}

	var result struct {
		ReviewURL string `json:"review_url"`
		Release   struct {
			ID         string `json:"id"`
			VersionTag string `json:"version_tag"`
			Status     string `json:"status"`
		} `json:"release"`
	}
	_ = json.Unmarshal(respBytes, &result)
	fmt.Printf(tr("\nErfolgreich als Entwurf (%s) eingereicht!\n", "\nSubmitted as a draft (%s)!\n"), result.Release.Status)
	fmt.Printf("Version:    %s (ID: %s)\n", result.Release.VersionTag, result.Release.ID)
	fmt.Printf(tr("Review-URL: %s\n", "Review URL: %s\n"), result.ReviewURL)
	fmt.Println(tr("Hinweis: Bitte prüfe die Change-Notiz & Diff in der Web-App und klicke dort auf 'Commit'.", "Note: please check the change note & diff in the web app and click 'Commit' there."))
}

// tr picks the language of the messages: German if the system language is German, otherwise English.
func tr(de, en string) string {
	for _, name := range []string{"LC_ALL", "LC_MESSAGES", "LANG"} {
		if v := os.Getenv(name); v != "" {
			if strings.HasPrefix(strings.ToLower(v), "de") {
				return de
			}
			return en
		}
	}
	return en
}
