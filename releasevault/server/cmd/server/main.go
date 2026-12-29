package main

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/releasevault/releasevault/server/internal/api"
	"github.com/releasevault/releasevault/server/internal/db"
	"github.com/releasevault/releasevault/server/internal/storage"
)

func main() {
	addr := envOr("RV_LISTEN_ADDR", ":8080")
	dataDir := envOr("RV_DATA_DIR", "./data")
	publicURL := envOr("RV_PUBLIC_URL", "")
	webDistDir := envOr("RV_WEB_DIST_DIR", "./web/dist")
	downloadsDir := envOr("RV_DOWNLOADS_DIR", "./downloads")
	adminUser := envOr("RV_ADMIN_USER", "admin")
	adminPass := os.Getenv("RV_ADMIN_PASSWORD")
	secretKey := os.Getenv("RV_SECRET_KEY")
	proxyAuth := os.Getenv("RV_PROXY_AUTH") == "true"
	proxyAuthRole := envOr("RV_PROXY_AUTH_ROLE", db.RoleViewer)
	if proxyAuth && !db.IsValidRole(proxyAuthRole, false) {
		log.Fatalf("RV_PROXY_AUTH_ROLE ist ungültig: %q", proxyAuthRole)
	}
	// Large uploads and git clones are buffered here: must be on disk, /tmp is a small tmpfs in the container
	if tmp := os.Getenv("TMPDIR"); tmp != "" {
		if err := os.MkdirAll(tmp, 0o700); err != nil {
			log.Fatalf("TMPDIR konnte nicht angelegt werden: %v", err)
		}
	}

	store, err := db.OpenWithSecret(filepath.Join(dataDir, "releasevault.db"), secretKey)
	if err != nil {
		log.Fatalf("Datenbank konnte nicht geöffnet werden: %v", err)
	}
	defer store.Close()

	if store.GeneratedKeyAt != "" {
		log.Printf("[security] Kein RV_SECRET_KEY gesetzt – neuer Master-Key wurde unter %s erzeugt. Bitte extern als RV_SECRET_KEY in .env hinterlegen!", store.GeneratedKeyAt)
	} else if store.UsingFallbackKeyFile {
		log.Printf("[security] Hinweis: Master-Key wird aus %s/.master.key geladen. Empfehlung: Schlüssel als RV_SECRET_KEY in .env hinterlegen und .master.key aus dem Daten-Volume entfernen.", dataDir)
	}

	// Periodic cleanup of expired browser sessions (12h max / 4h idle)
	go func() {
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			_ = store.CleanupExpiredSessions()
		}
	}()

	var created bool
	var generatedPass string
	if !proxyAuth { // with proxy login accounts are created on first access, passwords are not used
		created, generatedPass, err = store.EnsureBootstrapAdminWithGenerated(adminUser, adminPass)
		if err != nil {
			log.Fatalf("Initialer Admin-Benutzer konnte nicht erstellt werden: %v", err)
		}
	}
	if created {
		if generatedPass != "" {
			log.Printf("[bootstrap] Initialer Admin-Benutzer '%s' mit Zufallspasswort erstellt: %s (Passwortwechsel beim ersten Login erforderlich!)", adminUser, generatedPass)
		} else {
			log.Printf("[bootstrap] Initialer Admin-Benutzer '%s' erstellt.", adminUser)
		}
	}

	artifacts, err := storage.New(filepath.Join(dataDir, "artifacts"))
	if err != nil {
		log.Fatalf("Artefakt-Speicher konnte nicht initialisiert werden: %v", err)
	}

	srv := api.NewServer(store, artifacts, api.Config{
		PublicURL:    publicURL,
		WebDistDir:   webDistDir,
		DownloadsDir: downloadsDir,

		ProxyAuth:     proxyAuth,
		ProxyAuthRole: proxyAuthRole,
	})

	httpServer := &http.Server{
		Addr:              addr,
		Handler:           srv.Routes(),
		ReadHeaderTimeout: 30 * time.Second,
	}

	log.Printf("ReleaseVault Control Plane läuft auf %s (DataDir=%s)", addr, dataDir)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("HTTP-Server-Fehler: %v", err)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
