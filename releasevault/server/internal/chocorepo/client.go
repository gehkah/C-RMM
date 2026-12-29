package chocorepo

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds the server-side Chocolatey / NuGet v2 repository connection settings.
type Config struct {
	RepoURL            string
	APIKey             string
	InsecureSkipVerify bool
}

// PushResult describes a completed .nupkg upload to the Chocolatey repository.
type PushResult struct {
	EndpointURL  string `json:"endpoint_url"`
	HTTPStatus   int    `json:"http_status"`
	CacheCleared bool   `json:"cache_cleared"`
}

func ValidateURL(rawURL string) (*url.URL, error) {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return nil, errors.New("Repository-URL darf nicht leer sein")
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("ungültige Repository-URL: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return nil, errors.New("Repository-URL muss mit https:// oder http:// beginnen")
	}
	if u.Host == "" {
		return nil, errors.New("Repository-Host fehlt in der URL")
	}
	return u, nil
}

func buildHTTPClient(insecureSkipVerify bool, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: insecureSkipVerify, //nolint:gosec // explicit admin opt-in for internal CAs
		},
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

// TestConnection verifies reachability of the Chocolatey / NuGet feed AND, when an APIKey is provided,
// probes PUT authentication with an empty multipart body so invalid/rotated API keys or reverse-proxy
// PUT blocks (HTTP 401/403) are detected immediately during testing without uploading a package.
func TestConnection(ctx context.Context, cfg Config) (string, error) {
	u, err := ValidateURL(cfg.RepoURL)
	if err != nil {
		return "", err
	}
	base := strings.TrimRight(u.String(), "/")
	client := buildHTTPClient(cfg.InsecureSkipVerify, 12*time.Second)

	candidates := []string{
		base + "/$metadata",
		base + "/Packages()?$top=1",
		base,
	}

	var reachableURL string
	var reachableCode int
	var lastErr error
	for _, target := range candidates {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "NuGet Command Line/6.7.0 (ReleaseVault ChocoPublisher)")
		req.Header.Set("Accept", "application/xml, application/atom+xml, application/json, */*")
		if strings.TrimSpace(cfg.APIKey) != "" {
			req.Header.Set("X-NuGet-ApiKey", strings.TrimSpace(cfg.APIKey))
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			reachableURL = target
			reachableCode = resp.StatusCode
			break
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			return "", fmt.Errorf("Lesezugriff auf %s verweigert (HTTP %d) – bitte URL / Authentifizierung prüfen", target, resp.StatusCode)
		}
		lastErr = fmt.Errorf("%s antwortete mit HTTP %d", target, resp.StatusCode)
	}

	if reachableURL == "" {
		if lastErr != nil {
			return "", fmt.Errorf("Verbindungstest fehlgeschlagen: %w", lastErr)
		}
		return "", errors.New("Verbindungstest fehlgeschlagen")
	}

	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return fmt.Sprintf("Chocolatey-Feed erreichbar (%s -> HTTP %d, noch kein Push-API-Key angegeben)", reachableURL, reachableCode), nil
	}

	// Probe PUT authentication with an empty multipart form (0 files):
	// - Wrong API key or PUT blocked by the reverse proxy -> 401 / 403
	// - Accepted API key & allowed PUT route -> 400 Bad Request (no package file attached)
	var lastPutAuthErr error
	pushRoutes := buildPushCandidateURLs(u)
	for i, ep := range pushRoutes {
		var emptyBuf bytes.Buffer
		mw := multipart.NewWriter(&emptyBuf)
		_ = mw.Close()

		req, err := http.NewRequestWithContext(ctx, http.MethodPut, ep, &emptyBuf)
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("X-NuGet-ApiKey", apiKey)
		req.Header.Set("X-NuGet-Protocol-Version", "4.1.0")
		req.Header.Set("User-Agent", "NuGet Command Line/6.7.0 (ReleaseVault ChocoPublisher)")

		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()

		if resp.StatusCode == http.StatusBadRequest || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
			return fmt.Sprintf("Chocolatey-Feed erreichbar & Push-API-Key für %s akzeptiert!", ep), nil
		}
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			lastPutAuthErr = formatAuthOrForbiddenError(u, ep, resp.StatusCode, resp.Status, string(bodyBytes))
			if i+1 < len(pushRoutes) {
				continue
			}
			return "", lastPutAuthErr
		}
		if (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusMethodNotAllowed) && i+1 < len(pushRoutes) {
			continue
		}
		break
	}
	if lastPutAuthErr != nil {
		return "", lastPutAuthErr
	}

	return fmt.Sprintf("Chocolatey-Feed erreichbar (%s -> HTTP %d)", reachableURL, reachableCode), nil
}

// CheckPackageVersionExists queries the NuGet v2 OData feed to check whether (packageID, version)
// already exists in the repository (important when allowOverrideExistingPackageOnPush="false").
func CheckPackageVersionExists(ctx context.Context, cfg Config, packageID, version string) (bool, error) {
	pkgID := strings.TrimSpace(packageID)
	ver := strings.TrimPrefix(strings.TrimSpace(version), "v")
	ver = strings.TrimPrefix(ver, "V")
	if pkgID == "" || ver == "" || strings.ContainsAny(pkgID+ver, "/?&# \t\r\n\"'") {
		return false, nil
	}
	u, err := ValidateURL(cfg.RepoURL)
	if err != nil {
		return false, err
	}
	base := strings.TrimRight(u.String(), "/")

	ctxShort, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	client := buildHTTPClient(cfg.InsecureSkipVerify, 3*time.Second)

	entityURL := fmt.Sprintf("%s/Packages(Id='%s',Version='%s')", base, pkgID, ver)
	req, err := http.NewRequestWithContext(ctxShort, http.MethodGet, entityURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "NuGet Command Line/6.7.0 (ReleaseVault ChocoPublisher)")
	req.Header.Set("Accept", "application/atom+xml, application/xml, application/json")
	if strings.TrimSpace(cfg.APIKey) != "" {
		req.Header.Set("X-NuGet-ApiKey", strings.TrimSpace(cfg.APIKey))
	}

	resp, err := client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
	if resp.StatusCode == http.StatusOK {
		low := strings.ToLower(string(raw))
		if strings.Contains(low, "<entry") || strings.Contains(low, `"version"`) || strings.Contains(low, "<d:version") {
			return true, nil
		}
	}
	return false, nil
}

// BumpPatchVersion increments the last numeric segment of a NuGet version (e.g. "1.0.8" -> "1.0.9").
func BumpPatchVersion(ver string) string {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(ver, "v"), "V"))
	if v == "" {
		return ""
	}
	suffix := ""
	if dash := strings.IndexByte(v, '-'); dash > 0 {
		suffix = v[dash:]
		v = v[:dash]
	}
	parts := strings.Split(v, ".")
	lastIdx := len(parts) - 1
	n, err := strconv.Atoi(parts[lastIdx])
	if err != nil {
		return ""
	}
	parts[lastIdx] = strconv.Itoa(n + 1)
	if len(parts) == 1 {
		parts = append(parts, "1")
	}
	return strings.Join(parts, ".") + suffix
}

// ClearRepoCache triggers Chocolatey.Server's /clear-cache endpoint (best-effort)
// so newly pushed packages become visible immediately without waiting for file-watcher polling.
func ClearRepoCache(ctx context.Context, cfg Config) bool {
	u, err := ValidateURL(cfg.RepoURL)
	if err != nil {
		return false
	}
	clearURL := strings.TrimRight(u.String(), "/") + "/clear-cache"
	ctxShort, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	client := buildHTTPClient(cfg.InsecureSkipVerify, 4*time.Second)

	req, err := http.NewRequestWithContext(ctxShort, http.MethodGet, clearURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "ReleaseVault ChocoPublisher")
	if strings.TrimSpace(cfg.APIKey) != "" {
		req.Header.Set("X-NuGet-ApiKey", strings.TrimSpace(cfg.APIKey))
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

// PushPackage streams a .nupkg file to a Chocolatey / NuGet v2 repository using standard X-NuGet-ApiKey authentication.
func PushPackage(ctx context.Context, cfg Config, nupkgPath string) (*PushResult, error) {
	return PushPackageWithMeta(ctx, cfg, nupkgPath, "", "")
}

// PushPackageWithMeta checks for duplicate versions against hardened repos (allowOverrideExistingPackageOnPush=false),
// pushes the .nupkg via PUT, and refreshes the Chocolatey.Server cache on success.
func PushPackageWithMeta(ctx context.Context, cfg Config, nupkgPath, packageID, packageVersion string) (*PushResult, error) {
	u, err := ValidateURL(cfg.RepoURL)
	if err != nil {
		return nil, err
	}
	apiKey := strings.TrimSpace(cfg.APIKey)
	if apiKey == "" {
		return nil, errors.New("kein Chocolatey API-Key konfiguriert")
	}

	info, err := os.Stat(nupkgPath)
	if err != nil || info.IsDir() {
		return nil, fmt.Errorf("nupkg-Datei nicht gefunden: %w", err)
	}

	// Pre-flight duplicate check: Chocolatey.Server with allowOverrideExistingPackageOnPush="false"
	// otherwise rejects duplicate versions with a generic HTTP 403 Forbidden.
	if strings.TrimSpace(packageID) != "" && strings.TrimSpace(packageVersion) != "" {
		if exists, _ := CheckPackageVersionExists(ctx, cfg, packageID, packageVersion); exists {
			nextHint := ""
			if bumped := BumpPatchVersion(packageVersion); bumped != "" {
				nextHint = fmt.Sprintf(" – Vorschlag: Version %s verwenden", bumped)
			}
			return nil, fmt.Errorf(
				"Paket '%s' in Version '%s' existiert im Chocolatey-Repository (%s) bereits und das Überschreiben ist gesperrt (allowOverrideExistingPackageOnPush=false)%s",
				packageID, packageVersion, strings.TrimRight(u.String(), "/"), nextHint,
			)
		}
	}

	endpoints := buildPushCandidateURLs(u)
	client := buildHTTPClient(cfg.InsecureSkipVerify, 10*time.Minute)

	var lastStatus int
	var lastStatusLine string
	var lastBody string
	var lastEndpoint string
	var firstAuthErr error

	for i, ep := range endpoints {
		status, statusLine, bodyText, err := putSinglePackage(ctx, client, ep, apiKey, nupkgPath)
		if err != nil {
			return nil, fmt.Errorf("Netzwerkfehler beim Push an %s: %w", ep, err)
		}
		if status >= 200 && status < 300 {
			cleared := ClearRepoCache(ctx, cfg)
			return &PushResult{
				EndpointURL:  ep,
				HTTPStatus:   status,
				CacheCleared: cleared,
			}, nil
		}

		if (status == http.StatusUnauthorized || status == http.StatusForbidden) && firstAuthErr == nil {
			firstAuthErr = formatAuthOrForbiddenError(u, ep, status, statusLine, bodyText)
		}

		lastStatus = status
		lastStatusLine = statusLine
		lastBody = bodyText
		lastEndpoint = ep

		// Fallback to alternative NuGet route conventions on 404, 405, or IIS directory 403 (e.g. /chocolatey/ vs /api/v2/package)
		if (status == http.StatusNotFound || status == http.StatusMethodNotAllowed || status == http.StatusForbidden) && i+1 < len(endpoints) {
			continue
		}
		break
	}

	if firstAuthErr != nil && (lastStatus == http.StatusNotFound || lastStatus == http.StatusMethodNotAllowed || lastStatus == http.StatusUnauthorized || lastStatus == http.StatusForbidden) {
		return nil, firstAuthErr
	}

	switch lastStatus {
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, formatAuthOrForbiddenError(u, lastEndpoint, lastStatus, lastStatusLine, lastBody)
	case http.StatusConflict:
		return nil, fmt.Errorf("diese Paket-Version existiert auf %s bereits (HTTP 409 Conflict) – bitte Versionsnummer erhöhen", lastEndpoint)
	case http.StatusRequestEntityTooLarge:
		return nil, fmt.Errorf("Paket ist grösser als das Upload-Limit von %s (HTTP 413 Request Entity Too Large – ggf. maxAllowedContentLength im IIS prüfen)", lastEndpoint)
	default:
		msg := strings.TrimSpace(lastBody)
		if len(msg) > 280 {
			msg = msg[:280] + "..."
		}
		if msg != "" {
			return nil, fmt.Errorf("Chocolatey-Push fehlgeschlagen (HTTP %d auf %s): %s", lastStatus, lastEndpoint, msg)
		}
		return nil, fmt.Errorf("Chocolatey-Push fehlgeschlagen (HTTP %d auf %s)", lastStatus, lastEndpoint)
	}
}

func formatAuthOrForbiddenError(repoURL *url.URL, endpoint string, status int, statusLine, body string) error {
	combinedLow := strings.ToLower(statusLine + "\n" + body)
	if strings.Contains(combinedLow, "crowdsec") {
		return fmt.Errorf("Reverse-Proxy / CrowdSec AppSec hat den Paket-Upload blockiert (HTTP %d auf %s – bei Paketen >10 MB z. B. in NPMplus 'set $crowdsec_disable_appsec 1; client_max_body_size 2048m;' setzen)", status, endpoint)
	}
	if strings.Contains(combinedLow, "already exists") || strings.Contains(combinedLow, "allowoverride") || strings.Contains(combinedLow, "override") {
		return fmt.Errorf("diese Paket-Version existiert auf %s bereits und darf nicht überschrieben werden (HTTP %d, allowOverrideExistingPackageOnPush=false) – bitte Versionsnummer erhöhen", endpoint, status)
	}

	// Extract non-generic ASP.NET StatusDescription or concise server body snippet if present
	detail := strings.TrimSpace(strings.TrimPrefix(statusLine, strconv.Itoa(status)))
	if strings.EqualFold(detail, "Forbidden") || strings.EqualFold(detail, "Unauthorized") {
		detail = ""
	}
	cleanBody := strings.TrimSpace(body)
	if cleanBody != "" && !strings.Contains(strings.ToLower(cleanBody), "<html") {
		cleanBody = strings.Join(strings.Fields(cleanBody), " ")
		if len(cleanBody) > 160 {
			cleanBody = cleanBody[:160] + "..."
		}
		if detail == "" {
			detail = cleanBody
		} else if !strings.Contains(detail, cleanBody) {
			detail = detail + ": " + cleanBody
		}
	} else if strings.Contains(combinedLow, "403.14") {
		detail = "IIS 403.14 Directory Listing Denied"
	} else if strings.Contains(combinedLow, "403.6") {
		detail = "IIS 403.6 IP-Adresse abgelehnt"
	}
	detailSuffix := ""
	if detail != "" {
		detailSuffix = " [" + detail + "]"
	}

	hostLow := strings.ToLower(repoURL.Hostname())
	if repoURL.Scheme == "https" && strings.HasPrefix(hostLow, "choco.") {
		return fmt.Errorf(
			"PUT-Upload auf %s wurde mit HTTP %d abgewiesen%s – der Reverse Proxy (%s) lässt Uploads eventuell nicht zu; bitte interne Server-URL (z. B. http://choco.example.com/chocolatey) und aktuellen Key aus App_Data\\choco_push.key verwenden",
			endpoint, status, detailSuffix, hostLow,
		)
	}

	return fmt.Errorf(
		"Chocolatey-Server hat den API-Key abgelehnt (HTTP %d auf %s)%s – bitte aktuellen Schlüssel aus App_Data\\choco_push.key unter 'Benutzer, Tokens & Mail -> Chocolatey Repo' hinterlegen (oder prüfen, ob die Paketversion im Repo bereits existiert)",
		status, endpoint, detailSuffix,
	)
}

func buildPushCandidateURLs(u *url.URL) []string {
	base := strings.TrimRight(u.String(), "/")
	low := strings.ToLower(base)

	var candidates []string
	addUnique := func(s string) {
		for _, c := range candidates {
			if c == s {
				return
			}
		}
		candidates = append(candidates, s)
	}

	if strings.HasSuffix(low, "/api/v2/package") {
		addUnique(base)
		addUnique(base + "/")
		return candidates
	}

	// 1. Standard NuGet v2 push sub-route relative to feed URL
	addUnique(base + "/api/v2/package")
	// 2. Direct PUT to feed URL with trailing slash (Chocolatey.Server convention: http://choco.example.com/chocolatey/)
	addUnique(base + "/")
	addUnique(base)
	// 3. Site-root /api/v2/package when feed URL is /chocolatey on IIS root
	if u.Path != "" && u.Path != "/" {
		origin := u.Scheme + "://" + u.Host
		addUnique(origin + "/api/v2/package")
	}
	return candidates
}

func putSinglePackage(ctx context.Context, client *http.Client, endpointURL, apiKey, nupkgPath string) (int, string, string, error) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	contentType := mw.FormDataContentType()

	go func() {
		f, err := os.Open(nupkgPath)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		defer f.Close()

		hdr := make(textproto.MIMEHeader)
		fname := filepath.Base(nupkgPath)
		if fname == "" {
			fname = "package.nupkg"
		}
		hdr.Set("Content-Disposition", fmt.Sprintf(`form-data; name="package"; filename="%s"`, strings.ReplaceAll(fname, `"`, "")))
		hdr.Set("Content-Type", "application/octet-stream")

		part, err := mw.CreatePart(hdr)
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(part, f); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		_ = pw.CloseWithError(mw.Close())
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodPut, endpointURL, pr)
	if err != nil {
		_ = pr.Close()
		return 0, "", "", err
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("X-NuGet-ApiKey", apiKey)
	req.Header.Set("X-NuGet-Protocol-Version", "4.1.0")
	req.Header.Set("X-NuGet-Client-Version", "6.7.0")
	req.Header.Set("User-Agent", "NuGet Command Line/6.7.0 (ReleaseVault ChocoPublisher)")

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	return resp.StatusCode, resp.Status, string(bodyBytes), nil
}
