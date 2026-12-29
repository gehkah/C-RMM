// Package brand holds the displayed name of the app.
package brand

import (
	"html"
	"os"
	"strings"
)

// Company returns the name set in C'RMM (RMM_BRAND_NAME).
func Company() string {
	if n := strings.TrimSpace(os.Getenv("RV_BRAND_NAME")); n != "" {
		return n
	}
	return "C'RMM"
}

// Name returns the displayed name of the app.
func Name() string { return Company() + " Vault" }

// HTML returns Name escaped for HTML.
func HTML() string { return html.EscapeString(Name()) }
