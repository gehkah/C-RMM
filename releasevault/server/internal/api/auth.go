package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/releasevault/releasevault/server/internal/db"
)

const sessionCookieName = "rv_session"

type Principal struct {
	ActorType  string // "user" or "api_token"
	ActorID    string
	ActorName  string
	GlobalRole string
	User       *db.User
	Token      *db.APIToken
}

func (p *Principal) EffectiveProjectRole(store *db.Store, projectID string) string {
	if p == nil {
		return db.RoleNone
	}
	if p.User != nil {
		return store.ResolveUserProjectRole(p.User, projectID)
	}
	if p.Token != nil {
		if p.Token.ProjectID != nil && *p.Token.ProjectID != projectID {
			return db.RoleNone
		}
		return p.Token.Role
	}
	return db.RoleNone
}

func (p *Principal) HasGlobalRole(minRole string) bool {
	if p == nil {
		return false
	}
	return db.RoleRank(p.GlobalRole) >= db.RoleRank(minRole)
}

func (p *Principal) HasProjectRole(store *db.Store, projectID, minRole string) bool {
	return db.RoleRank(p.EffectiveProjectRole(store, projectID)) >= db.RoleRank(minRole)
}

type ctxKey struct{}

func withPrincipal(ctx context.Context, p *Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

func getPrincipal(r *http.Request) *Principal {
	p, _ := r.Context().Value(ctxKey{}).(*Principal)
	return p
}

func (s *Server) authenticateRequest(r *http.Request) *Principal {
	// 1. Check Authorization: Bearer rvt_...
	authz := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
		raw := strings.TrimSpace(authz[7:])
		if raw != "" {
			if tok, err := s.Store.AuthenticateAPIToken(raw); err == nil {
				s.recordClientPresence(r, tok)
				return &Principal{
					ActorType:  "api_token",
					ActorID:    tok.ID,
					ActorName:  "Token: " + tok.Name,
					GlobalRole: tok.Role,
					Token:      tok,
				}
			}
		}
	}

	// 2. Login of the reverse proxy (replaces cookies completely)
	if s.Config.ProxyAuth {
		u := s.proxyUser(r)
		if u == nil {
			return nil
		}
		return userPrincipal(u)
	}

	// 3. Check session cookie
	if c, err := r.Cookie(sessionCookieName); err == nil && c.Value != "" {
		if u, err := s.Store.GetUserBySession(c.Value); err == nil {
			s.Store.TouchSession(c.Value, clientIP(r))
			return userPrincipal(u)
		}
	}
	return nil
}

func (s *Server) matchesAllowedHost(r *http.Request, candidateHost string) bool {
	if candidateHost == "" {
		return false
	}
	if strings.EqualFold(candidateHost, r.Host) {
		return true
	}
	if isTrustedProxyPeer(remoteIPFromRequest(r)) {
		if xfh := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); xfh != "" {
			firstHost := strings.TrimSpace(strings.Split(xfh, ",")[0])
			if firstHost != "" && strings.EqualFold(candidateHost, firstHost) {
				return true
			}
		}
	}
	if pub := strings.TrimSpace(s.Config.PublicURL); pub != "" {
		if pu, err := url.Parse(pub); err == nil && pu.Host != "" && strings.EqualFold(candidateHost, pu.Host) {
			return true
		}
	}
	return false
}

func (s *Server) isSameOriginOriginHeader(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return false
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return s.matchesAllowedHost(r, u.Host)
}

func (s *Server) isSameOriginRequest(r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")), "cross-site") {
		return false
	}
	if origin := strings.TrimSpace(r.Header.Get("Origin")); origin != "" {
		return s.isSameOriginOriginHeader(r)
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		ru, err := url.Parse(ref)
		if err != nil || ru.Host == "" || !s.matchesAllowedHost(r, ru.Host) {
			return false
		}
	}
	// Defense in depth when Origin is absent: cross-site HTML <form> submissions can only send
	// application/x-www-form-urlencoded, multipart/form-data, or text/plain, and cannot set
	// custom headers like X-Requested-With or Content-Type: application/json.
	if strings.TrimSpace(r.Header.Get("X-Requested-With")) != "" {
		return true
	}
	ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
	return strings.HasPrefix(ct, "application/json")
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p := s.authenticateRequest(r)
		if p == nil {
			writeError(w, http.StatusUnauthorized, "Nicht angemeldet")
			return
		}
		if p.ActorType == "user" && !s.isSameOriginRequest(r) {
			writeError(w, http.StatusForbidden, "Cross-Site-Anfrage blockiert (CSRF-Schutz)")
			return
		}
		if p.User != nil && p.User.MustChangePassword {
			path := r.URL.Path
			if path != "/api/v1/auth/me" && path != "/api/v1/auth/password" && path != "/api/v1/auth/logout" {
				writeJSON(w, http.StatusForbidden, map[string]any{
					"error":                "Bitte ändere zuerst dein initiales Passwort",
					"must_change_password": true,
				})
				return
			}
		}
		next(w, r.WithContext(withPrincipal(r.Context(), p)))
	}
}

// requireDownloadAuth restricts /downloads/* to authenticated users, API tokens, or registered agents.
func (s *Server) requireDownloadAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p := s.authenticateRequest(r); p != nil {
			next(w, r.WithContext(withPrincipal(r.Context(), p)))
			return
		}
		authz := strings.TrimSpace(r.Header.Get("Authorization"))
		if strings.HasPrefix(strings.ToLower(authz), "bearer ") {
			raw := strings.TrimSpace(authz[7:])
			if raw != "" {
				if _, err := s.Store.AuthenticateAgent(raw); err == nil {
					next(w, r)
					return
				}
			}
		}
		writeError(w, http.StatusUnauthorized, "Anmeldung erforderlich für Datei-Downloads")
	}
}

func (s *Server) requireGlobalRole(minRole string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAuth(func(w http.ResponseWriter, r *http.Request) {
		p := getPrincipal(r)
		if !p.HasGlobalRole(minRole) {
			writeError(w, http.StatusForbidden, "Unzureichende Berechtigung (erforderlich: "+minRole+")")
			return
		}
		next(w, r)
	})
}

func remoteIPFromRequest(r *http.Request) net.IP {
	remoteHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteHost = host
	}
	return net.ParseIP(strings.TrimSpace(remoteHost))
}

func isTrustedProxyPeer(remoteIP net.IP) bool {
	if remoteIP == nil {
		return false
	}
	if rawCfg := strings.TrimSpace(os.Getenv("RV_TRUSTED_PROXIES")); rawCfg != "" {
		for _, entry := range strings.Split(rawCfg, ",") {
			entry = strings.TrimSpace(entry)
			if entry == "" {
				continue
			}
			if strings.Contains(entry, "/") {
				if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(remoteIP) {
					return true
				}
			} else if ip := net.ParseIP(entry); ip != nil && ip.Equal(remoteIP) {
				return true
			}
		}
		return false
	}
	// Default when RV_TRUSTED_PROXIES is unset: trust loopback only (never arbitrary LAN peers).
	return remoteIP.IsLoopback()
}

func clientIP(r *http.Request) string {
	remoteHost := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		remoteHost = host
	}
	remoteIP := net.ParseIP(strings.TrimSpace(remoteHost))

	// Only honor X-Forwarded-For / X-Real-IP when the immediate peer is a trusted reverse proxy.
	// Walk X-Forwarded-For from right to left and return the first valid IP that is NOT a trusted proxy,
	// preventing attackers from spoofing leftmost X-Forwarded-For entries to bypass login rate limits.
	if isTrustedProxyPeer(remoteIP) {
		xffVals := r.Header.Values("X-Forwarded-For")
		if len(xffVals) > 0 {
			parts := strings.Split(strings.Join(xffVals, ","), ",")
			fallbackValid := ""
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				if cand == "" {
					continue
				}
				parsed := net.ParseIP(cand)
				if parsed == nil {
					continue
				}
				fallbackValid = parsed.String()
				if !isTrustedProxyPeer(parsed) {
					return parsed.String()
				}
			}
			if fallbackValid != "" {
				return fallbackValid
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if parsed := net.ParseIP(xri); parsed != nil {
				return parsed.String()
			}
		}
	}
	if remoteIP != nil {
		return remoteIP.String()
	}
	return remoteHost
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
