package api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestErrorLanguage(t *testing.T) {
	handler := withErrorLanguage(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusBadGateway, "keine aktive WebSocket-Verbindung")
	}))
	for header, want := range map[string]string{"en": "no active WebSocket connection", "": "keine aktive WebSocket-Verbindung"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("X-RV-Lang", header)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("X-RV-Lang %q: %d %s", header, rec.Code, rec.Body)
		}
	}
}
