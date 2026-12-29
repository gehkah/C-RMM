package api_test

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/releasevault/releasevault/pkg/archive"
	"github.com/releasevault/releasevault/pkg/manifest"
	"github.com/releasevault/releasevault/server/internal/api"
	"github.com/releasevault/releasevault/server/internal/db"
	"github.com/releasevault/releasevault/server/internal/storage"
)

func setupTestServer(t *testing.T) (*api.Server, http.Handler, *db.Store) {
	t.Helper()
	dir := t.TempDir()
	store, err := db.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if _, err := store.EnsureBootstrapAdmin("admin", "admin123"); err != nil {
		t.Fatal(err)
	}
	arts, err := storage.New(filepath.Join(dir, "artifacts"))
	if err != nil {
		t.Fatal(err)
	}
	srv := api.NewServer(store, arts, api.Config{PublicURL: "http://test.local"})
	return srv, srv.Routes(), store
}

func loginCookie(t *testing.T, handler http.Handler, username, password string) *http.Cookie {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	req := httptest.NewRequest("POST", "/api/v1/auth/login", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("login %s failed: %d %s", username, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "rv_session" {
			return c
		}
	}
	t.Fatalf("missing session cookie for %s", username)
	return nil
}

func makeSampleTarGz(t *testing.T) []byte {
	t.Helper()
	src := t.TempDir()
	_ = os.WriteFile(filepath.Join(src, "hello.txt"), []byte("hello world"), 0o644)
	m, err := manifest.BuildFromDir(src, nil)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "rel.tar.gz")
	if _, _, err := archive.CreateTarGz(src, m, dst); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(dst)
	return data
}

func uploadReleaseReq(t *testing.T, slug, ver string, tarBytes []byte, cookie *http.Cookie, bearer string) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("version_tag", ver)
	_ = mw.WriteField("change_summary", "Test change")
	_ = mw.WriteField("change_note", "## Notes\n- changed")
	part, _ := mw.CreateFormFile("archive", ver+".tar.gz")
	_, _ = io.Copy(part, bytes.NewReader(tarBytes))
	mw.Close()

	req := httptest.NewRequest("POST", "/api/v1/projects/"+slug+"/releases", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if cookie != nil {
		req.AddCookie(cookie)
		req.Header.Set("X-Requested-With", "ReleaseVault")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	return req
}

func TestRBACRolesAndProjectOverrides(t *testing.T) {
	_, handler, store := setupTestServer(t)

	// Create viewer, editor, releaser users
	viewer, err := store.CreateUser("viewer1", "Viewer", "", "pass123", db.RoleViewer, false)
	if err != nil {
		t.Fatal(err)
	}
	editor, err := store.CreateUser("editor1", "Editor", "", "pass123", db.RoleEditor, false)
	if err != nil {
		t.Fatal(err)
	}
	releaser, err := store.CreateUser("releaser1", "Releaser", "", "pass123", db.RoleReleaser, false)
	if err != nil {
		t.Fatal(err)
	}
	_ = viewer
	_ = editor
	_ = releaser

	adminC := loginCookie(t, handler, "admin", "admin123")
	viewerC := loginCookie(t, handler, "viewer1", "pass123")
	editorC := loginCookie(t, handler, "editor1", "pass123")
	releaserC := loginCookie(t, handler, "releaser1", "pass123")

	// Admin creates project & agent & target
	proj := &db.Project{Slug: "demo", Name: "Demo", ProjectType: "web"}
	if err := store.CreateProject(proj); err != nil {
		t.Fatal(err)
	}
	tgt := &db.Target{ProjectID: proj.ID, Name: "Prod", ConnectionType: "agent", Strategy: "symlink", DeployRoot: "/tmp/demo"}
	if err := store.CreateTarget(tgt); err != nil {
		t.Fatal(err)
	}

	tarBytes := makeSampleTarGz(t)

	// 1. Viewer can read project (200) but CANNOT upload release (403) or manage users (403)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/projects/demo", nil)
	req.AddCookie(viewerC)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("viewer GET project expected 200, got %d", rec.Code)
	}

	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, uploadReleaseReq(t, "demo", "v0.1", tarBytes, viewerC, ""))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer upload expected 403, got %d", rec.Code)
	}

	// 2. Editor CAN upload draft release (201), CANNOT commit/deploy (403)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, uploadReleaseReq(t, "demo", "v1.0.0", tarBytes, editorC, ""))
	if rec.Code != http.StatusCreated {
		t.Fatalf("editor upload expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	var upRes struct {
		Release struct{ ID string } `json:"release"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &upRes)

	deployBody, _ := json.Marshal(map[string]string{"release_id": upRes.Release.ID})
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/targets/"+tgt.ID+"/deploy", bytes.NewReader(deployBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(editorC)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("editor deploy expected 403, got %d", rec.Code)
	}

	// 3. Releaser passes RBAC check on deploy (gets 400 "no agent assigned", NOT 403),
	//    but CANNOT create/edit targets or hooks (Admin-only!) and gets 403 on /api/v1/users.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/targets/"+tgt.ID+"/deploy", bytes.NewReader(deployBody))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(releaserC)
	handler.ServeHTTP(rec, req)
	if rec.Code == http.StatusForbidden || rec.Code == http.StatusUnauthorized {
		t.Fatalf("releaser deploy should pass RBAC, got %d: %s", rec.Code, rec.Body.String())
	}

	tgtCreateBody := strings.NewReader(`{"name":"EvilTarget","deploy_root":"/etc","post_switch_cmd":"id"}`)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/projects/demo/targets", tgtCreateBody)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(releaserC)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("releaser POST target expected 403 (admin-only), got %d: %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/users", nil)
	req.AddCookie(releaserC)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("releaser GET /users expected 403, got %d", rec.Code)
	}

	// 4. Admin can list users (200) and override viewer1 -> none on demo project -> viewer1 gets 403!
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/users", nil)
	req.AddCookie(adminC)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("admin GET /users expected 200, got %d", rec.Code)
	}

	if err := store.SetUserPermissions(viewer.ID, map[string]string{proj.ID: db.RoleNone}); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/v1/projects/demo", nil)
	req.AddCookie(viewerC)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("revoked viewer GET project expected 403, got %d", rec.Code)
	}

	// 5. AI API Token with role=editor can submit draft (201) but CANNOT commit (403)
	_, rawTok, err := store.CreateAPIToken("AI Bot", db.RoleEditor, &proj.ID, "admin", nil)
	if err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, uploadReleaseReq(t, "demo", "v1.1.0", tarBytes, nil, rawTok))
	if rec.Code != http.StatusCreated {
		t.Fatalf("AI token upload expected 201, got %d: %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("POST", "/api/v1/targets/"+tgt.ID+"/deploy", bytes.NewReader(deployBody))
	req.Header.Set("Authorization", "Bearer "+rawTok)
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("AI editor token deploy expected 403, got %d", rec.Code)
	}
}
