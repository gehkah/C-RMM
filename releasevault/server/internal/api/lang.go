package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/releasevault/releasevault/pkg/lang"
)

// withErrorLanguage translates error messages for the command line programs, which send "X-RV-Lang: en".
// The web app does not send it: it translates the messages itself and depends on the German original.
func withErrorLanguage(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("X-RV-Lang"), "en") && r.Header.Get("Upgrade") == "" {
			w = &englishErrors{ResponseWriter: w}
		}
		next.ServeHTTP(w, r)
	})
}

type englishErrors struct {
	http.ResponseWriter
	failed bool
}

func (e *englishErrors) WriteHeader(status int) {
	e.failed = status >= 400
	e.ResponseWriter.WriteHeader(status)
}

// Unwrap gives http.ResponseController access to the original writer
func (e *englishErrors) Unwrap() http.ResponseWriter { return e.ResponseWriter }

func (e *englishErrors) Write(data []byte) (int, error) {
	if e.failed {
		// writeJSON sends the complete answer in one piece
		var body map[string]any
		if json.Unmarshal(data, &body) == nil {
			if msg, ok := body["error"].(string); ok {
				body["error"] = lang.English(msg)
				if out, err := json.Marshal(body); err == nil {
					_, err = e.ResponseWriter.Write(append(out, '\n'))
					return len(data), err
				}
			}
		}
	}
	return e.ResponseWriter.Write(data)
}
