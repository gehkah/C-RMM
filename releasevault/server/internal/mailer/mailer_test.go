package mailer

import (
	"bufio"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/releasevault/releasevault/server/internal/db"
)

func TestSendPlainRelayAndMIME(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	received := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(conn)
		_, _ = conn.Write([]byte("220 mock-relay ESMTP\r\n"))
		var dataBuf strings.Builder
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				break
			}
			if inData {
				if line == ".\r\n" || line == ".\n" {
					inData = false
					_, _ = conn.Write([]byte("250 2.0.0 Queued\r\n"))
					continue
				}
				dataBuf.WriteString(line)
				continue
			}
			up := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
				_, _ = conn.Write([]byte("250-mock-relay\r\n250 SIZE 10485760\r\n"))
			case strings.HasPrefix(up, "MAIL FROM:"):
				_, _ = conn.Write([]byte("250 OK\r\n"))
			case strings.HasPrefix(up, "RCPT TO:"):
				_, _ = conn.Write([]byte("250 OK\r\n"))
			case up == "DATA":
				inData = true
				_, _ = conn.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
			case up == "QUIT":
				_, _ = conn.Write([]byte("221 Bye\r\n"))
				received <- dataBuf.String()
				return
			default:
				_, _ = conn.Write([]byte("250 OK\r\n"))
			}
		}
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var port int
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}

	cfg := &db.SMTPSettings{
		Enabled:     true,
		Host:        "127.0.0.1",
		Port:        port,
		TLSMode:     "none",
		FromAddress: "noreply@example.com",
		FromName:    "Vault Test",
	}

	u := &db.User{
		Username:    "anna",
		DisplayName: "Anna",
		Email:       "anna@example.com",
		Role:        db.RoleEditor,
	}
	msg := BuildProjectAccessMessage(u, []GrantedProjectItem{
		{Name: "Sample Shop", Slug: "sample-shop", Role: db.RoleEditor},
	}, "https://rv.example.com", "admin")

	if err := Send(cfg, msg); err != nil {
		t.Fatalf("Send failed: %v", err)
	}

	select {
	case raw := <-received:
		if !strings.Contains(raw, "sample-shop") || !strings.Contains(raw, "workspace.zip") {
			t.Fatalf("expected project slug and workspace.zip link in MIME body, got:\n%s", raw)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SMTP message")
	}
}

func TestBuildDigestSummaryMessage(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	since := now.Add(-4 * time.Hour)
	act := &db.DigestActivity{
		Since: since,
		Until: now,
		Projects: []db.DigestProjectActivity{
			{
				Project: db.Project{ID: "p1", Slug: "web-portal", Name: "Web Portal"},
				Deployments: []db.Deployment{
					{
						TargetName:         "Produktion",
						PreviousVersionTag: "v1.0.0",
						VersionTag:         "v1.1.0",
						Status:             "active",
						TriggeredByName:    "Alex",
						Reason:             "Security Hardening",
					},
				},
				PublishedReleases: []db.Release{
					{
						ID:            "r2",
						VersionTag:    "v1.1.0",
						ChangeSummary: "CSRF & Proxy-Check gehärtet",
						ChangeNote:    "## Änderungen\n- XFF von rechts nach links\n- Admin-Hooks",
						AuthorName:    "Alex",
					},
				},
				PendingDraft: &db.Release{
					ID:            "r3",
					VersionTag:    "v1.2.0-rc1",
					ChangeSummary: "4h Mail-Summary",
					AuthorName:    "Alex",
				},
				AddedFiles:    []string{"server/internal/mailer/digest.go"},
				ModifiedFiles: []string{"server/internal/api/auth.go"},
				DeletedFiles:  []string{"legacy.txt"},
			},
		},
	}

	msg := BuildDigestSummaryMessage([]string{"team@example.com"}, act, "https://rv.example.com")
	if !strings.Contains(msg.Subject, "1 project") || !strings.Contains(msg.Subject, "1 Rollout") {
		t.Fatalf("unexpected digest subject: %s", msg.Subject)
	}
	for _, needle := range []string{
		"Web Portal",
		"v1.0.0 → v1.1.0",
		"CSRF & Proxy-Check gehärtet",
		"v1.2.0-rc1",
		"+ server/internal/mailer/digest.go",
		"~ server/internal/api/auth.go",
		"- legacy.txt",
	} {
		if !strings.Contains(msg.TextBody, needle) {
			t.Fatalf("expected %q in digest TextBody, got:\n%s", needle, msg.TextBody)
		}
	}
}

func TestMailsAreEnglishUnlessGermanIsConfigured(t *testing.T) {
	proj := &db.Project{ID: "p1", Slug: "shop", Name: "Shop"}
	u := &db.User{Username: "anna", DisplayName: "Anna", Email: "anna@example.com", Role: db.RoleEditor}
	build := func() []Message {
		return []Message{
			BuildTestMessage("a@example.com", "https://rv.example.com", "admin"),
			BuildWelcomeUserMessage(u, "secret", "https://rv.example.com", "admin", false),
			BuildWelcomeUserMessage(u, "secret", "https://rv.example.com", "admin", true),
			BuildProjectAccessMessage(u, []GrantedProjectItem{{Name: "Shop", Slug: "shop", Role: db.RoleReleaser}, {Name: "B", Slug: "b", Role: db.RoleViewer}}, "https://rv.example.com", "admin"),
			BuildReleaseCreatedMessage([]string{"a@example.com"}, proj, &db.Release{ID: "r1", VersionTag: "v1", ChangeSummary: "x", ChangeNote: "y", AuthorName: "A", SourceType: "cli"}, 1, 2, 3, "https://rv.example.com"),
			BuildDeploymentResultMessage([]string{"a@example.com"}, proj, &db.Deployment{Action: "restore", Status: "failed", TargetName: "prod", VersionTag: "v1", ErrorMessage: "e", TriggeredByName: "A"}, "https://rv.example.com"),
			BuildDeploymentResultMessage([]string{"a@example.com"}, proj, &db.Deployment{Action: "deploy", Status: "active", TargetName: "prod", VersionTag: "v1", TriggeredByName: "A"}, "https://rv.example.com"),
			BuildDigestSummaryMessage([]string{"a@example.com"}, &db.DigestActivity{Since: time.Now().Add(-time.Hour), Until: time.Now(), Projects: []db.DigestProjectActivity{{
				Project:      *proj,
				Deployments:  []db.Deployment{{TargetName: "prod", VersionTag: "v1", Status: "failed", TriggeredByName: "A"}},
				ChocoPushes:  []db.Release{{ChocoPackageID: "shop", ChocoPackageVersion: "1.0", AuthorName: "A"}},
				PendingDraft: &db.Release{ID: "r2", VersionTag: "v2", ChangeSummary: "x", AuthorName: "A"},
				AddedFiles:   strings.Split("a b c d e f g h i j k l m n", " "),
			}}}, "https://rv.example.com"),
		}
	}
	german := regexp.MustCompile(`(?i)[äöüß„]|\b(und|der|die|das|dein|deine|von|für|ist|wurde|hallo|projekt|projekte|datei|dateien|neu|entwurf|öffnen|grund|zeitpunkt|benutzername|fehler)\b`)
	for _, m := range build() {
		if hit := german.FindString(m.Subject + "\n" + m.TextBody + "\n" + m.HTMLBody); hit != "" {
			t.Errorf("German text %q in English mail %q:\n%s", hit, m.Subject, m.TextBody)
		}
		if strings.Contains(m.Subject+m.TextBody+m.HTMLBody, "%!") {
			t.Errorf("broken placeholder in %q:\n%s", m.Subject, m.TextBody)
		}
	}
	t.Setenv("RV_MAIL_LANG", "de")
	for _, m := range build() {
		if !german.MatchString(m.TextBody) || strings.Contains(m.TextBody+m.HTMLBody, "%!") {
			t.Errorf("mail %q is not German:\n%s", m.Subject, m.TextBody)
		}
	}
}
