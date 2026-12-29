package chocorepo

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPushPackageWithRouteFallbackAndTestConnection(t *testing.T) {
	var receivedKey string
	var receivedBytes []byte
	var cacheCleared bool

	// Simulate a Chocolatey.Server instance where OData lives at /chocolatey/$metadata,
	// existing version 1.0.8 lives at /chocolatey/Packages(Id='wireguard-sample',Version='1.0.8'),
	// cache clear lives at /chocolatey/clear-cache,
	// and package push lives at root /api/v2/package (enforcing X-NuGet-ApiKey = test-choco-key-123)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/chocolatey/$metadata" {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<edmx:Edmx/>"))
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/chocolatey/clear-cache" {
			cacheCleared = true
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/chocolatey/Packages(Id='wireguard-sample',Version='1.0.8')" {
			w.Header().Set("Content-Type", "application/atom+xml")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("<entry><d:Version>1.0.8</d:Version></entry>"))
			return
		}
		if r.Method == http.MethodPut && r.URL.Path == "/api/v2/package" {
			receivedKey = r.Header.Get("X-NuGet-ApiKey")
			if receivedKey != "test-choco-key-123" {
				http.Error(w, "Specified API key is invalid", http.StatusForbidden)
				return
			}
			if err := r.ParseMultipartForm(10 << 20); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			f, _, err := r.FormFile("package")
			if err != nil {
				http.Error(w, "missing package field", http.StatusBadRequest)
				return
			}
			defer f.Close()
			receivedBytes, _ = io.ReadAll(f)
			w.WriteHeader(http.StatusCreated)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// 1. Wrong API key MUST be caught right during TestConnection (even though GET /$metadata is public!)
	badCfg := Config{
		RepoURL: srv.URL + "/chocolatey",
		APIKey:  "old-rotated-key",
	}
	if _, err := TestConnection(context.Background(), badCfg); err == nil {
		t.Fatalf("expected TestConnection to detect invalid/rotated Push API key via PUT probe")
	}

	// 2. Valid API key succeeds in TestConnection
	cfg := Config{
		RepoURL: srv.URL + "/chocolatey",
		APIKey:  "test-choco-key-123",
	}

	msg, err := TestConnection(context.Background(), cfg)
	if err != nil {
		t.Fatalf("TestConnection failed: %v", err)
	}
	if !strings.Contains(msg, "akzeptiert") && !strings.Contains(msg, "erreichbar") {
		t.Fatalf("unexpected TestConnection message: %s", msg)
	}

	dummyPkg := filepath.Join(t.TempDir(), "sample.1.0.0.nupkg")
	if err := os.WriteFile(dummyPkg, []byte("PK-DUMMY-NUPKG-PAYLOAD"), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Pre-flight check blocks duplicate version when allowOverrideExistingPackageOnPush=false
	if _, err := PushPackageWithMeta(context.Background(), cfg, dummyPkg, "wireguard-sample", "1.0.8"); err == nil || !strings.Contains(err.Error(), "1.0.9") {
		t.Fatalf("expected duplicate version pre-flight error suggesting 1.0.9, got: %v", err)
	}

	// 4. Pushing a new version succeeds and automatically calls /chocolatey/clear-cache
	res, err := PushPackageWithMeta(context.Background(), cfg, dummyPkg, "wireguard-sample", "1.0.9")
	if err != nil {
		t.Fatalf("PushPackage failed: %v", err)
	}
	if res.HTTPStatus != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", res.HTTPStatus)
	}
	if !res.CacheCleared || !cacheCleared {
		t.Fatalf("expected /chocolatey/clear-cache to be triggered after successful push")
	}
	if receivedKey != "test-choco-key-123" {
		t.Fatalf("expected X-NuGet-ApiKey header, got %q", receivedKey)
	}
	if string(receivedBytes) != "PK-DUMMY-NUPKG-PAYLOAD" {
		t.Fatalf("unexpected uploaded package bytes: %q", string(receivedBytes))
	}
}
