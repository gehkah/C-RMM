package api_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/releasevault/releasevault/server/internal/api"
	"github.com/releasevault/releasevault/server/internal/db"
	"github.com/releasevault/releasevault/server/internal/storage"
)

func TestProxyAuth(t *testing.T) {
	t.Setenv("RV_TRUSTED_PROXIES", "172.30.250.2")
	dir := t.TempDir()
	store, err := db.OpenWithSecret(filepath.Join(dir, "v.db"), "test-secret")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	art, err := storage.New(filepath.Join(dir, "a"))
	if err != nil {
		t.Fatal(err)
	}
	h := api.NewServer(store, art, api.Config{PublicURL: "https://rmm.example.com/rv", ProxyAuth: true, ProxyAuthRole: db.RoleAdmin}).Routes()

	do := func(method, path, peer, user, origin, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "rmm.example.com"
		r.RemoteAddr = peer + ":1234"
		r.Header.Set("Content-Type", "application/json")
		if user != "" {
			r.Header.Set("Remote-User", user)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	expect := func(name string, w *httptest.ResponseRecorder, code int) {
		t.Helper()
		if w.Code != code {
			t.Fatalf("%s: HTTP %d, expected %d: %s", name, w.Code, code, w.Body.String())
		}
	}
	const proxy, other, me = "172.30.250.2", "172.30.250.9", "/api/v1/auth/me"

	expect("no user", do("GET", me, proxy, "", "", "", nil), 401)
	expect("header from another container", do("GET", me, other, "alice", "", "", nil), 401)
	expect("bad name", do("GET", me, proxy, "a b", "", "", nil), 401)
	expect("first access", do("GET", me, proxy, "Alice", "", "", nil), 200)
	u, err := store.GetUserByUsername("alice")
	if err != nil || u.Role != db.RoleAdmin {
		t.Fatalf("account not created: %+v %v", u, err)
	}
	if on, _ := store.ListOnlineUsers(0); len(on) != 1 {
		t.Fatalf("expected one online user, got %d", len(on))
	}

	// Neither cookies nor the password login work in this mode
	raw, err := store.CreateSession(u.ID, "", "", 3600e9)
	if err != nil {
		t.Fatal(err)
	}
	expect("cookie", do("GET", me, proxy, "", "", "", &http.Cookie{Name: "rv_session", Value: raw}), 401)
	expect("presence row as cookie", do("GET", me, proxy, "", "", "", &http.Cookie{Name: "rv_session", Value: "proxy:" + u.ID}), 401)
	expect("password login", do("POST", "/api/v1/auth/login", proxy, "", "https://rmm.example.com", `{"username":"alice","password":"x"}`, nil), 403)

	expect("cross-site write", do("POST", "/api/v1/projects", proxy, "alice", "https://evil.example.com", `{"name":"x"}`, nil), 403)
	expect("own write", do("POST", "/api/v1/projects", proxy, "alice", "https://rmm.example.com", `{"name":"x"}`, nil), 201)
	expect("client api needs a token", do("GET", "/api/v1/client/ping", proxy, "alice", "", "", nil), 401)

	if _, err := store.UpdateUser(u.ID, "Alice", "", db.RoleAdmin, false, false, ""); err != nil {
		t.Fatal(err)
	}
	expect("disabled account", do("GET", me, proxy, "alice", "", "", nil), 401)
}
