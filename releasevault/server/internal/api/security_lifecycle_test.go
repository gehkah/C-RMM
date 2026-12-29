package api_test

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/releasevault/releasevault/pkg/manifest"
	"github.com/releasevault/releasevault/server/internal/api"
	"github.com/releasevault/releasevault/server/internal/crypto"
	"github.com/releasevault/releasevault/server/internal/db"
	"github.com/releasevault/releasevault/server/internal/gitimport"
	"github.com/releasevault/releasevault/server/internal/sshrunner"
	"github.com/releasevault/releasevault/server/internal/storage"
	"golang.org/x/crypto/ssh"
)

func TestSecretEncryptionAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "vault.db")
	store, err := db.OpenWithSecret(dbPath, "my-production-secret-key-2026")
	if err != nil {
		t.Fatal(err)
	}

	proj := &db.Project{
		Slug:       "sec-proj",
		Name:       "Secure Project",
		GitRepoURL: "https://github.com/example/private.git",
		GitToken:   "ghp_TopSecretToken123",
	}
	if err := store.CreateProject(proj); err != nil {
		t.Fatal(err)
	}
	tgt := &db.Target{
		ProjectID:      proj.ID,
		Name:           "SSH Prod",
		ConnectionType: "ssh",
		SSHHost:        "10.0.0.10",
		SSHUser:        "deploy",
		SSHAuthType:    "password",
		SSHSecret:      "ssh-super-secret-pw",
		DeployRoot:     "/var/www/app",
	}
	if err := store.CreateTarget(tgt); err != nil {
		t.Fatal(err)
	}

	// Verify raw SQLite columns are encrypted at rest
	var rawGit, rawSSH string
	if err := store.DB.QueryRow(`SELECT git_token FROM projects WHERE id = ?`, proj.ID).Scan(&rawGit); err != nil {
		t.Fatal(err)
	}
	if err := store.DB.QueryRow(`SELECT ssh_secret FROM targets WHERE id = ?`, tgt.ID).Scan(&rawSSH); err != nil {
		t.Fatal(err)
	}
	if !crypto.IsEncrypted(rawGit) || strings.Contains(rawGit, "ghp_TopSecretToken123") {
		t.Fatalf("expected encrypted git_token in DB, got %q", rawGit)
	}
	if !crypto.IsEncrypted(rawSSH) || strings.Contains(rawSSH, "ssh-super-secret-pw") {
		t.Fatalf("expected encrypted ssh_secret in DB, got %q", rawSSH)
	}

	// Verify transparent decryption when reading via Store
	gotProj, err := store.GetProjectBySlug("sec-proj")
	if err != nil || gotProj.GitToken != "ghp_TopSecretToken123" || !gotProj.HasGitToken {
		t.Fatalf("decrypted project mismatch: %+v (err=%v)", gotProj, err)
	}
	gotTgt, err := store.GetTargetByID(tgt.ID)
	if err != nil || gotTgt.SSHSecret != "ssh-super-secret-pw" || !gotTgt.HasSSHSecret {
		t.Fatalf("decrypted target mismatch: %+v (err=%v)", gotTgt, err)
	}

	// Simulate legacy plaintext row in SQLite and reopen -> must auto-migrate to enc:v1:
	if _, err := store.DB.Exec(`UPDATE projects SET git_token = 'legacy_plain_token' WHERE id = ?`, proj.ID); err != nil {
		t.Fatal(err)
	}
	store.Close()

	reopened, err := db.OpenWithSecret(dbPath, "my-production-secret-key-2026")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()

	if err := reopened.DB.QueryRow(`SELECT git_token FROM projects WHERE id = ?`, proj.ID).Scan(&rawGit); err != nil {
		t.Fatal(err)
	}
	if !crypto.IsEncrypted(rawGit) {
		t.Fatalf("expected legacy plaintext git_token to be auto-migrated, got %q", rawGit)
	}
	migratedProj, err := reopened.GetProjectBySlug("sec-proj")
	if err != nil || migratedProj.GitToken != "legacy_plain_token" {
		t.Fatalf("expected migrated token to decrypt cleanly, got %+v (err=%v)", migratedProj, err)
	}
}

func TestAgentArtifactProjectScoping(t *testing.T) {
	_, handler, store := setupTestServer(t)
	adminC := loginCookie(t, handler, "admin", "admin123")

	projA := &db.Project{Slug: "proj-a", Name: "Project A"}
	projB := &db.Project{Slug: "proj-b", Name: "Project B"}
	_ = store.CreateProject(projA)
	_ = store.CreateProject(projB)

	agentA, tokA, _ := store.CreateAgent("agent-a")
	agentB, tokB, _ := store.CreateAgent("agent-b")
	_, tokUnassigned, _ := store.CreateAgent("agent-unassigned")

	_ = store.CreateTarget(&db.Target{ProjectID: projA.ID, Name: "A-Prod", ConnectionType: "agent", AgentID: &agentA.ID, DeployRoot: "/srv/a"})
	_ = store.CreateTarget(&db.Target{ProjectID: projB.ID, Name: "B-Prod", ConnectionType: "agent", AgentID: &agentB.ID, DeployRoot: "/srv/b"})

	tarBytes := makeSampleTarGz(t)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, uploadReleaseReq(t, "proj-a", "v1.0.0", tarBytes, adminC, ""))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload release failed: %d %s", rec.Code, rec.Body.String())
	}
	var up struct {
		Release struct{ ID string } `json:"release"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &up)

	// Agent A IS assigned to proj-a -> 200 OK
	req := httptest.NewRequest("GET", "/api/v1/agent/artifacts/"+up.Release.ID, nil)
	req.Header.Set("Authorization", "Bearer "+tokA)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("assigned agent expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	// Agent B (assigned only to proj-b) MUST get 403 Forbidden on proj-a's artifact
	req = httptest.NewRequest("GET", "/api/v1/agent/artifacts/"+up.Release.ID, nil)
	req.Header.Set("Authorization", "Bearer "+tokB)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("other project's agent expected 403, got %d: %s", rec.Code, rec.Body.String())
	}

	// Unassigned agent MUST get 403 Forbidden
	req = httptest.NewRequest("GET", "/api/v1/agent/artifacts/"+up.Release.ID, nil)
	req.Header.Set("Authorization", "Bearer "+tokUnassigned)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unassigned agent expected 403, got %d", rec.Code)
	}
}

func TestSSHHostKeyTOFUAndResetEndpoint(t *testing.T) {
	pub1, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub1, _ := ssh.NewPublicKey(pub1)
	pub2, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub2, _ := ssh.NewPublicKey(pub2)

	// 1. First contact learns fingerprint
	fp, matched, err := sshrunner.VerifyOrLearnHostKey("", sshPub1)
	if err != nil || matched || !strings.HasPrefix(fp, "SHA256:") {
		t.Fatalf("expected TOFU learn, got fp=%q matched=%v err=%v", fp, matched, err)
	}

	// 2. Subsequent contact with identical key matches
	_, matched, err = sshrunner.VerifyOrLearnHostKey(fp, sshPub1)
	if err != nil || !matched {
		t.Fatalf("expected pinned key match, got matched=%v err=%v", matched, err)
	}

	// 3. Different key is blocked (MITM protection)
	if _, _, err := sshrunner.VerifyOrLearnHostKey(fp, sshPub2); err == nil {
		t.Fatalf("expected MITM mismatch error when host key changes")
	}

	// 4. API reset endpoint clears stored fingerprint for releaser+
	_, handler, store := setupTestServer(t)
	adminC := loginCookie(t, handler, "admin", "admin123")
	proj := &db.Project{Slug: "ssh-demo", Name: "SSH Demo"}
	_ = store.CreateProject(proj)
	tgt := &db.Target{ProjectID: proj.ID, Name: "SSH1", ConnectionType: "ssh", SSHHost: "1.2.3.4", SSHUser: "root", DeployRoot: "/opt/x", SSHHostFingerprint: fp}
	_ = store.CreateTarget(tgt)

	req := httptest.NewRequest("POST", "/api/v1/targets/"+tgt.ID+"/reset-ssh-key", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminC)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reset-ssh-key expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	updated, _ := store.GetTargetByID(tgt.ID)
	if updated.SSHHostFingerprint != "" {
		t.Fatalf("expected fingerprint to be cleared, got %q", updated.SSHHostFingerprint)
	}
}

func TestCSRFGuardAndLoginRateLimit(t *testing.T) {
	_, handler, _ := setupTestServer(t)
	adminC := loginCookie(t, handler, "admin", "admin123")

	// Cross-Origin cookie mutation MUST be blocked (403)
	body := strings.NewReader(`{"name":"CSRF Project"}`)
	req := httptest.NewRequest("POST", "/api/v1/projects", body)
	req.AddCookie(adminC)
	req.Header.Set("Origin", "https://evil.attacker.example")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST expected 403, got %d", rec.Code)
	}

	// Same-Origin (matching PublicURL http://test.local) MUST succeed (201)
	req = httptest.NewRequest("POST", "/api/v1/projects", strings.NewReader(`{"name":"Valid Origin Project"}`))
	req.AddCookie(adminC)
	req.Header.Set("Origin", "http://test.local")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("same-origin POST expected 201, got %d: %s", rec.Code, rec.Body.String())
	}

	// Brute-force login attempts from one IP must hit 429 Too Many Requests
	got429 := false
	for i := 0; i < 15; i++ {
		badLogin, _ := json.Marshal(map[string]string{"username": "admin", "password": "wrong"})
		r := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(badLogin))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "203.0.113.77:54321"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("expected brute-force login attempts to be rate-limited with HTTP 429")
	}
}

func TestReleaseLifecycleDraftDeleteProtectionAndPrune(t *testing.T) {
	srv, handler, store := setupTestServer(t)
	adminC := loginCookie(t, handler, "admin", "admin123")

	proj := &db.Project{Slug: "life", Name: "Lifecycle"}
	_ = store.CreateProject(proj)
	tgt := &db.Target{ProjectID: proj.ID, Name: "Prod", ConnectionType: "agent", DeployRoot: "/srv/life"}
	_ = store.CreateTarget(tgt)

	tarBytes := makeSampleTarGz(t)
	upload := func(ver string) db.Release {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, uploadReleaseReq(t, "life", ver, tarBytes, adminC, ""))
		if rec.Code != http.StatusCreated {
			t.Fatalf("upload %s failed: %d %s", ver, rec.Code, rec.Body.String())
		}
		var out struct {
			Release db.Release `json:"release"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		rel, _ := store.GetReleaseByID(out.Release.ID)
		return *rel
	}

	// 1. Upload draft and discard -> deleted from DB & disk
	draft := upload("v0.1.0-draft")
	if !srv.Artifacts.Exists(draft.ArchiveFilename) {
		t.Fatalf("expected draft archive on disk")
	}
	req := httptest.NewRequest("DELETE", "/api/v1/releases/"+draft.ID, nil)
	req.Header.Set("X-Requested-With", "ReleaseVault")
	req.AddCookie(adminC)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete draft expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if srv.Artifacts.Exists(draft.ArchiveFilename) {
		t.Fatalf("expected draft archive file to be removed from disk")
	}

	// 2. Create published releases v1 (old), v2 (previous rollback), v3 (LIVE), plus v4-draft
	r1 := upload("v1.0.0")
	r2 := upload("v2.0.0")
	r3 := upload("v3.0.0")
	r4Draft := upload("v4.0.0-draft")

	for _, r := range []db.Release{r1, r2, r3} {
		_ = store.SetReleaseStatus(r.ID, "published")
	}
	// Record deployments: v1 -> v2 -> v3 (active)
	prev1 := r1.ID
	prev2 := r2.ID
	_ = store.CreateDeployment(&db.Deployment{ProjectID: proj.ID, TargetID: tgt.ID, ReleaseID: r1.ID, Action: "deploy", Status: "active"})
	_ = store.CreateDeployment(&db.Deployment{ProjectID: proj.ID, TargetID: tgt.ID, ReleaseID: r2.ID, PreviousReleaseID: &prev1, Action: "deploy", Status: "active"})
	_ = store.CreateDeployment(&db.Deployment{ProjectID: proj.ID, TargetID: tgt.ID, ReleaseID: r3.ID, PreviousReleaseID: &prev2, Action: "deploy", Status: "active"})
	_ = store.SetTargetActiveRelease(tgt.ID, r3.ID)

	// Attempting to delete LIVE release r3 or rollback target r2 MUST fail with 409 Conflict!
	for _, protRel := range []db.Release{r3, r2} {
		req = httptest.NewRequest("DELETE", "/api/v1/releases/"+protRel.ID, nil)
		req.Header.Set("X-Requested-With", "ReleaseVault")
		req.AddCookie(adminC)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusConflict {
			t.Fatalf("expected protected release %s to return 409 Conflict, got %d: %s", protRel.VersionTag, rec.Code, rec.Body.String())
		}
	}

	// 3. Prune keeping latest 1 published release -> r1 is archived & .tar.gz removed; r2 (rollback), r3 (LIVE) and r4Draft stay untouched!
	req = httptest.NewRequest("POST", "/api/v1/projects/life/prune-releases", strings.NewReader(`{"keep_releases":1}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminC)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("prune expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	r1After, _ := store.GetReleaseByID(r1.ID)
	if r1After.Status != "archived" || srv.Artifacts.Exists(r1.ArchiveFilename) {
		t.Fatalf("expected r1 to be archived and its .tar.gz deleted, got status=%s exists=%v", r1After.Status, srv.Artifacts.Exists(r1.ArchiveFilename))
	}
	if !srv.Artifacts.Exists(r2.ArchiveFilename) || !srv.Artifacts.Exists(r3.ArchiveFilename) || !srv.Artifacts.Exists(r4Draft.ArchiveFilename) {
		t.Fatalf("expected r2, r3, and r4Draft archives to remain intact")
	}

	// 4. Deleting entire project cleans up /artifacts/life directory
	req = httptest.NewRequest("DELETE", "/api/v1/projects/life", nil)
	req.Header.Set("X-Requested-With", "ReleaseVault")
	req.AddCookie(adminC)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete project expected 200, got %d", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(srv.Artifacts.BaseDir, "life")); !os.IsNotExist(err) {
		t.Fatalf("expected project artifact directory to be deleted on project removal")
	}
}

func TestSecurityReviewHardeningSuite(t *testing.T) {
	// 1. Git argument injection & protocol whitelist
	badURLs := []string{
		"--upload-pack=touch /tmp/pwn",
		"-u./pwn.sh",
		"file:///etc/passwd",
		"/var/lib/git/repo",
		"http://insecure.example.com/org/repo.git",
		"ext::sh -c touch% /tmp/pwn",
	}
	for _, u := range badURLs {
		if err := gitimport.ValidateRepoURL(u); err == nil {
			t.Fatalf("expected malicious git URL %q to be rejected", u)
		}
	}
	goodURLs := []string{
		"https://github.com/example/app.git",
		"ssh://git@gitlab.example.com:2222/team/service.git",
		"git@github.com:example/service.git",
	}
	for _, u := range goodURLs {
		if err := gitimport.ValidateRepoURL(u); err != nil {
			t.Fatalf("expected valid git URL %q to be accepted, got %v", u, err)
		}
	}
	if err := gitimport.ValidateBranch("--upload-pack=evil"); err == nil {
		t.Fatalf("expected leading-dash branch injection to be rejected")
	}

	// 2. Bootstrap random password + must_change_password enforcement
	dir := t.TempDir()
	store, err := db.OpenWithSecret(filepath.Join(dir, "hardened.db"), "unit-test-secret-key-256")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()

	created, genPass, err := store.EnsureBootstrapAdminWithGenerated("admin", "changeme123")
	if err != nil || !created || len(genPass) < 20 || genPass == "changeme123" {
		t.Fatalf("expected random bootstrap password instead of changeme123, got created=%v len=%d err=%v", created, len(genPass), err)
	}

	dlDir := filepath.Join(dir, "downloads")
	_ = os.MkdirAll(dlDir, 0o755)
	_ = os.WriteFile(filepath.Join(dlDir, "releasevault-agent-linux-amd64"), []byte("binary"), 0o644)
	arts, _ := storage.New(filepath.Join(dir, "artifacts"))
	srv := api.NewServer(store, arts, api.Config{
		PublicURL:    "https://rv.example.com",
		DownloadsDir: dlDir,
	})
	handler := srv.Routes()

	adminC := loginCookie(t, handler, "admin", genPass)

	// While must_change_password=true, creating projects MUST be blocked (403)
	req := httptest.NewRequest("POST", "/api/v1/projects", strings.NewReader(`{"name":"Blocked"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminC)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "must_change_password") {
		t.Fatalf("expected 403 must_change_password before initial password change, got %d %s", rec.Code, rec.Body.String())
	}

	// Change password -> unblocks API
	pwBody, _ := json.Marshal(map[string]string{"current_password": genPass, "new_password": "NewStrongPassword!2026"})
	req = httptest.NewRequest("POST", "/api/v1/auth/password", bytes.NewReader(pwBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminC)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("password change failed: %d %s", rec.Code, rec.Body.String())
	}

	// API rejects malicious git_repo_url on project creation
	req = httptest.NewRequest("POST", "/api/v1/projects", strings.NewReader(`{"name":"BadGit","git_repo_url":"--upload-pack=id"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminC)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on malicious git_repo_url, got %d %s", rec.Code, rec.Body.String())
	}

	// 3. Authenticated /downloads/* (401 anonymous, 200 cookie or agent token)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/downloads/releasevault-agent-linux-amd64", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected anonymous /downloads/* to return 401, got %d", rec.Code)
	}
	req = httptest.NewRequest("GET", "/downloads/releasevault-agent-linux-amd64", nil)
	req.AddCookie(adminC)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected cookie-authenticated /downloads/* to return 200, got %d", rec.Code)
	}
	_, agentTok, _ := store.CreateAgent("dl-test-agent")
	req = httptest.NewRequest("GET", "/downloads/releasevault-agent-linux-amd64", nil)
	req.Header.Set("Authorization", "Bearer "+agentTok)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected agent-token /downloads/* to return 200, got %d", rec.Code)
	}

	// 4. Right-to-left X-Forwarded-For with RV_TRUSTED_PROXIES=192.0.2.24 prevents XFF rate-limit bypass
	t.Setenv("RV_TRUSTED_PROXIES", "192.0.2.24,127.0.0.1")
	got429 := false
	for i := 0; i < 15; i++ {
		badLogin, _ := json.Marshal(map[string]string{"username": "admin", "password": "wrong"})
		r := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(badLogin))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = "192.0.2.24:44322" // reverse proxy
		// Attacker rotates leftmost fake IP on every attempt; the proxy appends real attacker IP 198.51.100.42 on the right
		r.Header.Set("X-Forwarded-For", "1.2.3."+strconv.Itoa(i+1)+", 198.51.100.42")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("expected right-to-left XFF parsing to block leftmost XFF spoofing with HTTP 429")
	}

	// 5. Multipart form POST without Origin and without X-Requested-With is blocked by CSRF defense-in-depth
	proj := &db.Project{Slug: "csrf-mp", Name: "CSRF Multipart"}
	_ = store.CreateProject(proj)
	mpReq := uploadReleaseReq(t, "csrf-mp", "v1.0.0", makeSampleTarGz(t), adminC, "")
	mpReq.Header.Del("X-Requested-With")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, mpReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected cookie multipart POST without Origin/X-Requested-With to return 403, got %d", rec.Code)
	}

	// 6. Hook changes by Admin record old & new commands in Audit Log + manual SSH fingerprint & healthcheck_insecure_tls
	createTgtBody := `{"name":"ProdSSH","connection_type":"ssh","ssh_host":"192.0.2.50","ssh_user":"deploy","ssh_host_fingerprint":"SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU","deploy_root":"/srv/app","post_switch_cmd":"systemctl reload nginx","healthcheck_type":"http","healthcheck_target":"https://127.0.0.1/health","healthcheck_insecure_tls":true}`
	req = httptest.NewRequest("POST", "/api/v1/projects/csrf-mp/targets", strings.NewReader(createTgtBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminC)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("admin create target failed: %d %s", rec.Code, rec.Body.String())
	}
	var tRes struct {
		Target db.Target `json:"target"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &tRes)
	if !tRes.Target.HealthcheckInsecureTLS || tRes.Target.SSHHostFingerprint == "" {
		t.Fatalf("expected manual SSH fingerprint and healthcheck_insecure_tls to persist, got %+v", tRes.Target)
	}

	updTgtBody := `{"name":"ProdSSH","connection_type":"ssh","ssh_host":"192.0.2.50","ssh_user":"deploy","deploy_root":"/srv/app","post_switch_cmd":"systemctl restart app","healthcheck_type":"http","healthcheck_target":"https://127.0.0.1/health","healthcheck_insecure_tls":false}`
	req = httptest.NewRequest("PUT", "/api/v1/targets/"+tRes.Target.ID, strings.NewReader(updTgtBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(adminC)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin update target failed: %d %s", rec.Code, rec.Body.String())
	}
	logs, _ := store.ListAuditLogs(5)
	foundHookDiff := false
	for _, l := range logs {
		if l.Action == "target.updated" && strings.Contains(l.Details, "systemctl reload nginx") && strings.Contains(l.Details, "systemctl restart app") {
			foundHookDiff = true
			break
		}
	}
	if !foundHookDiff {
		t.Fatalf("expected audit log to record old and new post_switch_cmd")
	}

	// 7. Session 4h idle timeout invalidates inactive session
	_, _ = store.DB.Exec(`UPDATE sessions SET last_seen_at = ?`, time.Now().UTC().Add(-5*time.Hour))
	req = httptest.NewRequest("GET", "/api/v1/auth/me", nil)
	req.AddCookie(adminC)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected session idle >4h to expire with 401, got %d", rec.Code)
	}
}

func TestFourHourDigestLifecycleAndNoIdleSpam(t *testing.T) {
	// Verify fixed 4-hour local-time slot alignment (00, 04, 08, 12, 16, 20)
	sample := time.Date(2026, 12, 11, 10, 45, 0, 0, time.Local)
	slot := api.CurrentDigestSlotStart(sample, 4).In(time.Local)
	if slot.Hour() != 8 || slot.Minute() != 0 {
		t.Fatalf("expected 10:45 to map to 08:00 slot, got %v", slot)
	}

	srv, _, store := setupTestServer(t)

	// Start local mock SMTP collector supporting multiple deliveries
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	var smtpCount int
	smtpCh := make(chan string, 10)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				r := bufio.NewReader(c)
				_, _ = c.Write([]byte("220 mock ESMTP\r\n"))
				var buf strings.Builder
				inData := false
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					if inData {
						if line == ".\r\n" || line == ".\n" {
							inData = false
							_, _ = c.Write([]byte("250 Queued\r\n"))
							continue
						}
						buf.WriteString(line)
						continue
					}
					up := strings.ToUpper(strings.TrimSpace(line))
					switch {
					case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
						_, _ = c.Write([]byte("250-mock\r\n250 SIZE 10485760\r\n"))
					case up == "DATA":
						inData = true
						_, _ = c.Write([]byte("354 go ahead\r\n"))
					case up == "QUIT":
						_, _ = c.Write([]byte("221 bye\r\n"))
						smtpCh <- buf.String()
						return
					default:
						_, _ = c.Write([]byte("250 OK\r\n"))
					}
				}
			}(conn)
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	// Configure SMTP in 4h digest mode (default) and assign emails to two admins
	_, err = store.SaveSMTPSettings(&db.SMTPSettings{
		Enabled:                 true,
		Host:                    "127.0.0.1",
		Port:                    port,
		TLSMode:                 "none",
		FromAddress:             "vault@example.com",
		FromName:                "ReleaseVault",
		DeliveryMode:            "digest",
		DigestIntervalHours:     4,
		ImmediateAlertOnFailure: true,
		NotifyReleaseCreated:    true,
		NotifyDeploymentResult:  true,
	}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = store.CreateUser("admin2", "Admin Zwei", "admin2@example.com", "pass1234", db.RoleAdmin, false)

	baseTime := time.Now().UTC().Add(-6 * time.Hour)
	winStart := baseTime.Add(1 * time.Hour) // T-5h
	winEnd := baseTime.Add(5 * time.Hour)   // T-1h

	// 1. Empty 4h window -> MUST send 0 emails!
	sent, projs, err := srv.DispatchDigestWindow(winStart, winEnd, "https://rv.example.com")
	if err != nil || sent != 0 || projs != 0 {
		t.Fatalf("expected 0 emails on idle 4h window, got sent=%d projs=%d err=%v", sent, projs, err)
	}

	// 2. Create project with pre-window baseline v1.0.0, intermediate superseded draft v1.0.5-rc,
	//    productive release v1.1.0, and latest open draft v1.2.0-draft
	proj := &db.Project{Slug: "erp-sync", Name: "ERP Sync"}
	_ = store.CreateProject(proj)
	tgt := &db.Target{ProjectID: proj.ID, Name: "Prod", ConnectionType: "agent", DeployRoot: "/srv/erp"}
	_ = store.CreateTarget(tgt)

	mkManifest := func(files map[string]string) json.RawMessage {
		var entries []manifest.FileEntry
		for p, sha := range files {
			entries = append(entries, manifest.FileEntry{Path: p, Size: 10, SHA256: sha, Mode: 0o644})
		}
		b, _ := json.Marshal(manifest.Manifest{SchemaVersion: "1", Files: entries, TotalFiles: len(entries)})
		return b
	}

	rBase := &db.Release{
		ID:              "rel-base",
		ProjectID:       proj.ID,
		VersionTag:      "v1.0.0",
		Status:          "published",
		ChangeSummary:   "Initial",
		ArchiveFilename: "erp/base.tar.gz",
		ArchiveSHA256:   "aaa",
		ManifestJSON:    mkManifest(map[string]string{"main.go": "h1", "old.go": "h2"}),
	}
	_ = store.CreateRelease(rBase)
	_, _ = store.DB.Exec(`UPDATE releases SET created_at = ? WHERE id = ?`, baseTime, rBase.ID)

	rSuperseded := &db.Release{
		ID:              "rel-rc-superseded",
		ProjectID:       proj.ID,
		VersionTag:      "v1.0.5-rc1",
		Status:          "draft",
		ChangeSummary:   "Zwischenstand (darf nicht in Summary auftauchen)",
		ArchiveFilename: "erp/rc.tar.gz",
		ArchiveSHA256:   "bbb",
		ManifestJSON:    mkManifest(map[string]string{"main.go": "h1_rc", "old.go": "h2", "temp.txt": "htmp"}),
	}
	_ = store.CreateRelease(rSuperseded)
	_, _ = store.DB.Exec(`UPDATE releases SET created_at = ? WHERE id = ?`, winStart.Add(30*time.Minute), rSuperseded.ID)

	rPub := &db.Release{
		ID:              "rel-pub-110",
		ProjectID:       proj.ID,
		VersionTag:      "v1.1.0",
		Status:          "published",
		ChangeSummary:   "Neuer Sync-Worker produktiv",
		AuthorName:      "Alex",
		ArchiveFilename: "erp/110.tar.gz",
		ArchiveSHA256:   "ccc",
		ManifestJSON:    mkManifest(map[string]string{"main.go": "h1_new", "worker.go": "hw"}),
	}
	_ = store.CreateRelease(rPub)
	_, _ = store.DB.Exec(`UPDATE releases SET created_at = ? WHERE id = ?`, winStart.Add(90*time.Minute), rPub.ID)

	prevID := rBase.ID
	dep := &db.Deployment{
		ID:                "dep-110",
		ProjectID:         proj.ID,
		TargetID:          tgt.ID,
		ReleaseID:         rPub.ID,
		PreviousReleaseID: &prevID,
		Action:            "deploy",
		Status:            "active",
		TriggeredByName:   "Alex",
	}
	_ = store.CreateDeployment(dep)
	finAt := winStart.Add(95 * time.Minute)
	_, _ = store.DB.Exec(`UPDATE deployments SET started_at = ?, finished_at = ? WHERE id = ?`, finAt, finAt, dep.ID)

	sent, projs, err = srv.DispatchDigestWindow(winStart, winEnd, "https://rv.example.com")
	if err != nil || sent != 1 || projs != 1 {
		t.Fatalf("expected 1 digest recipient & 1 changed project, got sent=%d projs=%d err=%v", sent, projs, err)
	}

	select {
	case rawMail := <-smtpCh:
		smtpCount++
		if strings.Contains(rawMail, "v1.0.5-rc1") {
			t.Fatalf("superseded intermediate draft v1.0.5-rc1 should NOT appear in summary:\n%s", rawMail)
		}
		if !strings.Contains(rawMail, "v1.1.0") || !strings.Contains(rawMail, "worker.go") || !strings.Contains(rawMail, "old.go") {
			t.Fatalf("expected productive v1.1.0 and net file diff (worker.go, old.go) in summary:\n%s", rawMail)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for 4h summary email")
	}
	_ = smtpCount
}
