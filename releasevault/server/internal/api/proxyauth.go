package api

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/releasevault/releasevault/server/internal/db"
)

var rxProxyUser = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

func userPrincipal(u *db.User) *Principal {
	name := u.DisplayName
	if name == "" {
		name = u.Username
	}
	return &Principal{
		ActorType:  "user",
		ActorID:    u.ID,
		ActorName:  name + " (" + u.Username + ")",
		GlobalRole: u.Role,
		User:       u,
	}
}

// proxyUser returns the account of the person the trusted reverse proxy has signed in and creates it on
// first access. Disabled accounts stay locked out, even with a valid proxy login.
func (s *Server) proxyUser(r *http.Request) *db.User {
	if !isTrustedProxyPeer(remoteIPFromRequest(r)) {
		return nil
	}
	name := strings.ToLower(strings.TrimSpace(r.Header.Get("Remote-User")))
	if !rxProxyUser.MatchString(name) {
		return nil
	}

	s.proxyUserMu.Lock()
	defer s.proxyUserMu.Unlock()
	u, err := s.Store.GetUserByUsername(name)
	if errors.Is(err, sql.ErrNoRows) {
		pw, perr := db.GenerateRandomPassword(32) // never shown, the password login is off
		if perr != nil {
			return nil
		}
		u, err = s.Store.CreateUser(name, strings.TrimSpace(r.Header.Get("Remote-Name")),
			strings.TrimSpace(r.Header.Get("Remote-Email")), pw, s.Config.ProxyAuthRole, false)
		if err == nil {
			s.Store.AddAudit("system", "", "Proxy-Login", "user.created", "user", u.ID, "username="+name+" role="+u.Role, clientIP(r))
		}
	}
	if err != nil || !u.IsActive {
		return nil
	}
	if now := time.Now(); now.Sub(s.proxySeen[u.ID]) > time.Minute {
		s.proxySeen[u.ID] = now
		s.Store.TouchProxyPresence(u.ID, clientIP(r), r.UserAgent())
	}
	u.MustChangePassword = false
	return u
}

// cookiePath limits the session cookie to the path of the public URL (e.g. /rv behind a shared domain).
func (s *Server) cookiePath() string {
	if u, err := url.Parse(strings.TrimSpace(s.Config.PublicURL)); err == nil {
		if p := strings.TrimRight(u.Path, "/"); p != "" {
			return p
		}
	}
	return "/"
}
