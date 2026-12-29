package db

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/releasevault/releasevault/pkg/brand"
	"github.com/releasevault/releasevault/pkg/manifest"
	"github.com/releasevault/releasevault/server/internal/crypto"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

var (
	ErrReleaseProtected = errors.New("diese Version ist aktuell auf einem Zielsystem LIVE (oder unmittelbares Rollback-Ziel) und daher geschützt")
)

type Store struct {
	DB                   *sql.DB
	Secrets              *crypto.SecretBox
	GeneratedKeyAt       string
	UsingFallbackKeyFile bool
}

const SessionIdleTimeout = 4 * time.Hour

// Roles ordered by privilege rank.
const (
	RoleNone     = "none"
	RoleViewer   = "viewer"
	RoleEditor   = "editor"
	RoleReleaser = "releaser"
	RoleAdmin    = "admin"
)

func RoleRank(role string) int {
	switch role {
	case RoleViewer:
		return 1
	case RoleEditor:
		return 2
	case RoleReleaser:
		return 3
	case RoleAdmin:
		return 4
	default:
		return 0
	}
}

func IsValidRole(role string, allowNone bool) bool {
	if allowNone && role == RoleNone {
		return true
	}
	return RoleRank(role) > 0
}

type User struct {
	ID                         string     `json:"id"`
	Username                   string     `json:"username"`
	DisplayName                string     `json:"display_name"`
	Email                      string     `json:"email"`
	PasswordHash               string     `json:"-"`
	Role                       string     `json:"role"`
	IsActive                   bool       `json:"is_active"`
	RestrictToAssignedProjects bool       `json:"restrict_to_assigned_projects"`
	MustChangePassword         bool       `json:"must_change_password"`
	CreatedAt                  time.Time  `json:"created_at"`
	UpdatedAt                  time.Time  `json:"updated_at"`
	LastLoginAt                *time.Time `json:"last_login_at,omitempty"`
}

type ProjectPermission struct {
	ID          string    `json:"id"`
	UserID      string    `json:"user_id"`
	ProjectID   string    `json:"project_id"`
	ProjectSlug string    `json:"project_slug,omitempty"`
	ProjectName string    `json:"project_name,omitempty"`
	Role        string    `json:"role"`
	CreatedAt   time.Time `json:"created_at"`
}

type APIToken struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenPrefix string     `json:"token_prefix"`
	Role        string     `json:"role"`
	ProjectID   *string    `json:"project_id,omitempty"`
	ProjectSlug string     `json:"project_slug,omitempty"`
	CreatedBy   string     `json:"created_by"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	IsActive    bool       `json:"is_active"`
	CreatedAt   time.Time  `json:"created_at"`
}

type Project struct {
	ID            string    `json:"id"`
	Slug          string    `json:"slug"`
	Name          string    `json:"name"`
	Description   string    `json:"description"`
	ProjectType   string    `json:"project_type"`
	GitRepoURL    string    `json:"git_repo_url"`
	GitBranch     string    `json:"git_branch"`
	GitToken      string    `json:"-"`
	HasGitToken   bool      `json:"has_git_token"`
	CreatedBy     string    `json:"created_by"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
	EffectiveRole string    `json:"effective_role,omitempty"`
	ReleaseCount  int       `json:"release_count,omitempty"`
	TargetCount   int       `json:"target_count,omitempty"`
	LatestVersion string    `json:"latest_version,omitempty"`
	ActiveVersion string    `json:"active_version,omitempty"`
}

type Agent struct {
	ID           string     `json:"id"`
	Name         string     `json:"name"`
	TokenPrefix  string     `json:"token_prefix"`
	OS           string     `json:"os"`
	Arch         string     `json:"arch"`
	Hostname     string     `json:"hostname"`
	AgentVersion string     `json:"agent_version"`
	LastSeenAt   *time.Time `json:"last_seen_at,omitempty"`
	IsActive     bool       `json:"is_active"`
	Online       bool       `json:"online"`
	CreatedAt    time.Time  `json:"created_at"`
}

type Target struct {
	ID                     string    `json:"id"`
	ProjectID              string    `json:"project_id"`
	Name                   string    `json:"name"`
	Environment            string    `json:"environment"`
	ConnectionType         string    `json:"connection_type"` // "agent", "ssh"
	AgentID                *string   `json:"agent_id,omitempty"`
	AgentName              string    `json:"agent_name,omitempty"`
	AgentOnline            bool      `json:"agent_online"`
	SSHHost                string    `json:"ssh_host,omitempty"`
	SSHPort                int       `json:"ssh_port,omitempty"`
	SSHUser                string    `json:"ssh_user,omitempty"`
	SSHAuthType            string    `json:"ssh_auth_type,omitempty"` // "key", "password"
	SSHSecret              string    `json:"-"`
	HasSSHSecret           bool      `json:"has_ssh_secret"`
	SSHHostFingerprint     string    `json:"ssh_host_fingerprint,omitempty"`
	Strategy               string    `json:"strategy"` // "symlink", "mirror_snapshot", "docker_compose"
	DeployRoot             string    `json:"deploy_root"`
	SharedPaths            []string  `json:"shared_paths"`
	ProtectedPaths         []string  `json:"protected_paths"`
	PreSwitchCmd           string    `json:"pre_switch_cmd"`
	PostSwitchCmd          string    `json:"post_switch_cmd"`
	HealthcheckType        string    `json:"healthcheck_type"` // "none", "http", "tcp", "command"
	HealthcheckTarget      string    `json:"healthcheck_target"`
	HealthcheckTimeout     int       `json:"healthcheck_timeout"`
	HealthcheckRetries     int       `json:"healthcheck_retries"`
	HealthcheckInsecureTLS bool      `json:"healthcheck_insecure_tls"`
	AutoRollback           bool      `json:"auto_rollback"`
	RequireWeb2FA          bool      `json:"require_web_2fa"`
	KeepReleases           int       `json:"keep_releases"`
	ComposeFile            string    `json:"compose_file"`
	ActiveReleaseID        *string   `json:"active_release_id,omitempty"`
	ActiveVersionTag       string    `json:"active_version_tag,omitempty"`
	CreatedAt              time.Time `json:"created_at"`
	UpdatedAt              time.Time `json:"updated_at"`
}

type Release struct {
	ID                  string          `json:"id"`
	ProjectID           string          `json:"project_id"`
	VersionTag          string          `json:"version_tag"`
	Status              string          `json:"status"` // "draft", "published", "archived"
	ChangeSummary       string          `json:"change_summary"`
	ChangeNote          string          `json:"change_note"`
	AuthorName          string          `json:"author_name"`
	AuthorType          string          `json:"author_type"` // "user", "ai_token", "git"
	SourceType          string          `json:"source_type"` // "upload", "cli", "git"
	GitCommit           string          `json:"git_commit,omitempty"`
	ArchiveFilename     string          `json:"-"`
	ArchiveSHA256       string          `json:"archive_sha256"`
	ArchiveSize         int64           `json:"archive_size"`
	ManifestJSON        json.RawMessage `json:"manifest,omitempty"`
	DiffSummaryJSON     json.RawMessage `json:"diff_summary,omitempty"`
	TotalFiles          int             `json:"total_files"`
	TotalBytes          int64           `json:"total_bytes"`
	ChocoPackageID      string          `json:"choco_package_id,omitempty"`
	ChocoPackageVersion string          `json:"choco_package_version,omitempty"`
	ChocoPushedAt       *time.Time      `json:"choco_pushed_at,omitempty"`
	ChocoPushedBy       string          `json:"choco_pushed_by,omitempty"`
	CreatedAt           time.Time       `json:"created_at"`
}

type Deployment struct {
	ID                 string     `json:"id"`
	ProjectID          string     `json:"project_id"`
	ProjectSlug        string     `json:"project_slug,omitempty"`
	TargetID           string     `json:"target_id"`
	TargetName         string     `json:"target_name,omitempty"`
	ReleaseID          string     `json:"release_id"`
	VersionTag         string     `json:"version_tag,omitempty"`
	PreviousReleaseID  *string    `json:"previous_release_id,omitempty"`
	PreviousVersionTag string     `json:"previous_version_tag,omitempty"`
	Action             string     `json:"action"` // "deploy", "restore"
	Reason             string     `json:"reason"`
	Status             string     `json:"status"` // "pending", "running", "active", "rolled_back", "failed"
	TriggeredByName    string     `json:"triggered_by_name"`
	RolledBackToID     *string    `json:"rolled_back_to_release_id,omitempty"`
	PreSnapshotBackup  string     `json:"pre_snapshot_backup,omitempty"`
	DriftFiles         []string   `json:"drift_files"`
	ErrorMessage       string     `json:"error_message,omitempty"`
	LogsText           string     `json:"logs_text"`
	DurationMs         int64      `json:"duration_ms"`
	StartedAt          time.Time  `json:"started_at"`
	FinishedAt         *time.Time `json:"finished_at,omitempty"`
}

type AuditLog struct {
	ID           string    `json:"id"`
	ActorType    string    `json:"actor_type"`
	ActorID      string    `json:"actor_id"`
	ActorName    string    `json:"actor_name"`
	Action       string    `json:"action"`
	ResourceType string    `json:"resource_type"`
	ResourceID   string    `json:"resource_id"`
	Details      string    `json:"details"`
	IPAddress    string    `json:"ip_address"`
	CreatedAt    time.Time `json:"created_at"`
}

type SMTPSettings struct {
	Enabled                 bool       `json:"enabled"`
	Host                    string     `json:"host"`
	Port                    int        `json:"port"`
	TLSMode                 string     `json:"tls_mode"` // "starttls", "tls", "none"
	InsecureSkipVerify      bool       `json:"insecure_skip_verify"`
	Username                string     `json:"username"`
	Password                string     `json:"-"`
	HasPassword             bool       `json:"has_password"`
	FromAddress             string     `json:"from_address"`
	FromName                string     `json:"from_name"`
	DeliveryMode            string     `json:"delivery_mode"`              // "digest" (4h summary) or "instant"
	DigestIntervalHours     int        `json:"digest_interval_hours"`      // default 4 (00:00, 04:00, 08:00, 12:00, 16:00, 20:00)
	ImmediateAlertOnFailure bool       `json:"immediate_alert_on_failure"` // send failed / rolled_back deployments immediately even in digest mode
	LastDigestSentAt        *time.Time `json:"last_digest_sent_at,omitempty"`
	NotifyWelcomeUser       bool       `json:"notify_welcome_user"`
	NotifyProjectAccess     bool       `json:"notify_project_access"`
	NotifyReleaseCreated    bool       `json:"notify_release_created"`
	NotifyDeploymentResult  bool       `json:"notify_deployment_result"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

type ChocoRepoSettings struct {
	Enabled            bool       `json:"enabled"`
	RepoURL            string     `json:"repo_url"`
	APIKey             string     `json:"-"`
	HasAPIKey          bool       `json:"has_api_key"`
	InsecureSkipVerify bool       `json:"insecure_skip_verify"`
	AutoStampVersion   bool       `json:"auto_stamp_version"`
	UpdatedAt          *time.Time `json:"updated_at,omitempty"`
}

type RecentProjectEdit struct {
	ProjectID   string    `json:"project_id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	ProjectType string    `json:"project_type"`
	VersionTag  string    `json:"version_tag,omitempty"`
	EditedBy    string    `json:"edited_by"`
	EditedAt    time.Time `json:"edited_at"`
}

type OnlineUser struct {
	UserID      string    `json:"user_id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"display_name"`
	Role        string    `json:"role"`
	IPAddress   string    `json:"ip_address,omitempty"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

type TrayClientStatus struct {
	ID            string    `json:"id"`
	TokenID       string    `json:"token_id"`
	TokenName     string    `json:"token_name"`
	TokenRole     string    `json:"token_role"`
	ClientKind    string    `json:"client_kind"`
	ClientVersion string    `json:"client_version,omitempty"`
	ClientHost    string    `json:"client_host,omitempty"`
	ClientUser    string    `json:"client_user,omitempty"`
	IPAddress     string    `json:"ip_address,omitempty"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	Online        bool      `json:"online"`
}

func Open(dbPath string) (*Store, error) {
	return OpenWithSecret(dbPath, os.Getenv("RV_SECRET_KEY"))
}

func OpenWithSecret(dbPath, rawSecret string) (*Store, error) {
	dataDir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	box, generatedKey, err := crypto.LoadOrCreate(rawSecret, dataDir)
	if err != nil {
		return nil, err
	}

	dsn := fmt.Sprintf("file:%s?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(ON)", dbPath)
	sqlDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(1)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, err
	}
	s := &Store{
		DB:                   sqlDB,
		Secrets:              box,
		UsingFallbackKeyFile: strings.TrimSpace(rawSecret) == "",
	}
	if generatedKey {
		s.GeneratedKeyAt = filepath.Join(dataDir, ".master.key")
	}
	if err := s.migrate(); err != nil {
		sqlDB.Close()
		return nil, err
	}
	if err := s.migrateSecrets(); err != nil {
		sqlDB.Close()
		return nil, err
	}
	_ = s.CleanupExpiredSessions()
	return s, nil
}

func (s *Store) Close() error {
	return s.DB.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	display_name TEXT NOT NULL DEFAULT '',
	email TEXT NOT NULL DEFAULT '',
	password_hash TEXT NOT NULL,
	role TEXT NOT NULL DEFAULT 'viewer',
	is_active INTEGER NOT NULL DEFAULT 1,
	restrict_to_assigned_projects INTEGER NOT NULL DEFAULT 0,
	must_change_password INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL,
	last_login_at DATETIME
);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	expires_at DATETIME NOT NULL,
	created_at DATETIME NOT NULL,
	ip_address TEXT NOT NULL DEFAULT '',
	user_agent TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS projects (
	id TEXT PRIMARY KEY,
	slug TEXT NOT NULL UNIQUE,
	name TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	project_type TEXT NOT NULL DEFAULT 'web',
	git_repo_url TEXT NOT NULL DEFAULT '',
	git_branch TEXT NOT NULL DEFAULT 'main',
	git_token TEXT NOT NULL DEFAULT '',
	created_by TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS project_permissions (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	role TEXT NOT NULL,
	created_at DATETIME NOT NULL,
	UNIQUE(user_id, project_id)
);

CREATE TABLE IF NOT EXISTS api_tokens (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	token_prefix TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	role TEXT NOT NULL DEFAULT 'editor',
	project_id TEXT REFERENCES projects(id) ON DELETE CASCADE,
	created_by TEXT NOT NULL DEFAULT '',
	last_used_at DATETIME,
	expires_at DATETIME,
	is_active INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS agents (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL UNIQUE,
	token_prefix TEXT NOT NULL,
	token_hash TEXT NOT NULL UNIQUE,
	os TEXT NOT NULL DEFAULT '',
	arch TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	agent_version TEXT NOT NULL DEFAULT '',
	last_seen_at DATETIME,
	is_active INTEGER NOT NULL DEFAULT 1,
	created_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS targets (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	name TEXT NOT NULL,
	environment TEXT NOT NULL DEFAULT 'production',
	connection_type TEXT NOT NULL DEFAULT 'agent',
	agent_id TEXT REFERENCES agents(id) ON DELETE SET NULL,
	ssh_host TEXT NOT NULL DEFAULT '',
	ssh_port INTEGER NOT NULL DEFAULT 22,
	ssh_user TEXT NOT NULL DEFAULT '',
	ssh_auth_type TEXT NOT NULL DEFAULT 'key',
	ssh_secret TEXT NOT NULL DEFAULT '',
	ssh_host_fingerprint TEXT NOT NULL DEFAULT '',
	strategy TEXT NOT NULL DEFAULT 'symlink',
	deploy_root TEXT NOT NULL,
	shared_paths_json TEXT NOT NULL DEFAULT '[]',
	protected_paths_json TEXT NOT NULL DEFAULT '[]',
	pre_switch_cmd TEXT NOT NULL DEFAULT '',
	post_switch_cmd TEXT NOT NULL DEFAULT '',
	healthcheck_type TEXT NOT NULL DEFAULT 'none',
	healthcheck_target TEXT NOT NULL DEFAULT '',
	healthcheck_timeout INTEGER NOT NULL DEFAULT 15,
	healthcheck_retries INTEGER NOT NULL DEFAULT 3,
	healthcheck_insecure_tls INTEGER NOT NULL DEFAULT 0,
	auto_rollback INTEGER NOT NULL DEFAULT 1,
	require_web_2fa INTEGER NOT NULL DEFAULT 0,
	keep_releases INTEGER NOT NULL DEFAULT 10,
	compose_file TEXT NOT NULL DEFAULT 'docker-compose.yml',
	active_release_id TEXT,
	created_at DATETIME NOT NULL,
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS releases (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	version_tag TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'draft',
	change_summary TEXT NOT NULL DEFAULT '',
	change_note TEXT NOT NULL DEFAULT '',
	author_name TEXT NOT NULL DEFAULT '',
	author_type TEXT NOT NULL DEFAULT 'user',
	source_type TEXT NOT NULL DEFAULT 'upload',
	git_commit TEXT NOT NULL DEFAULT '',
	archive_filename TEXT NOT NULL,
	archive_sha256 TEXT NOT NULL,
	archive_size INTEGER NOT NULL DEFAULT 0,
	manifest_json TEXT NOT NULL DEFAULT '{}',
	diff_summary_json TEXT NOT NULL DEFAULT '{}',
	total_files INTEGER NOT NULL DEFAULT 0,
	total_bytes INTEGER NOT NULL DEFAULT 0,
	created_at DATETIME NOT NULL,
	UNIQUE(project_id, version_tag)
);

CREATE TABLE IF NOT EXISTS deployments (
	id TEXT PRIMARY KEY,
	project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
	target_id TEXT NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
	release_id TEXT NOT NULL REFERENCES releases(id) ON DELETE CASCADE,
	previous_release_id TEXT,
	action TEXT NOT NULL DEFAULT 'deploy',
	reason TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL DEFAULT 'pending',
	triggered_by_name TEXT NOT NULL DEFAULT '',
	rolled_back_to_release_id TEXT,
	pre_snapshot_backup TEXT NOT NULL DEFAULT '',
	drift_files_json TEXT NOT NULL DEFAULT '[]',
	error_message TEXT NOT NULL DEFAULT '',
	logs_text TEXT NOT NULL DEFAULT '',
	duration_ms INTEGER NOT NULL DEFAULT 0,
	started_at DATETIME NOT NULL,
	finished_at DATETIME
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id TEXT PRIMARY KEY,
	actor_type TEXT NOT NULL,
	actor_id TEXT NOT NULL DEFAULT '',
	actor_name TEXT NOT NULL,
	action TEXT NOT NULL,
	resource_type TEXT NOT NULL DEFAULT '',
	resource_id TEXT NOT NULL DEFAULT '',
	details_json TEXT NOT NULL DEFAULT '',
	ip_address TEXT NOT NULL DEFAULT '',
	created_at DATETIME NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_releases_project ON releases(project_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_deployments_project ON deployments(project_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_deployments_target ON deployments(target_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS system_settings (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL DEFAULT '',
	updated_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS client_connections (
	id TEXT PRIMARY KEY,
	token_id TEXT NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
	token_name TEXT NOT NULL DEFAULT '',
	token_role TEXT NOT NULL DEFAULT '',
	client_kind TEXT NOT NULL DEFAULT 'tray',
	client_version TEXT NOT NULL DEFAULT '',
	client_host TEXT NOT NULL DEFAULT '',
	client_user TEXT NOT NULL DEFAULT '',
	ip_address TEXT NOT NULL DEFAULT '',
	last_seen_at DATETIME NOT NULL
);
`
	if _, err := s.DB.Exec(schema); err != nil {
		return err
	}
	// Backwards-compatible schema upgrades for existing databases
	if !s.hasColumn("targets", "ssh_host_fingerprint") {
		if _, err := s.DB.Exec(`ALTER TABLE targets ADD COLUMN ssh_host_fingerprint TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("migrate targets.ssh_host_fingerprint: %w", err)
		}
	}
	if !s.hasColumn("targets", "require_web_2fa") {
		if _, err := s.DB.Exec(`ALTER TABLE targets ADD COLUMN require_web_2fa INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("migrate targets.require_web_2fa: %w", err)
		}
	}
	if !s.hasColumn("sessions", "last_seen_at") {
		if _, err := s.DB.Exec(`ALTER TABLE sessions ADD COLUMN last_seen_at DATETIME`); err != nil {
			return fmt.Errorf("migrate sessions.last_seen_at: %w", err)
		}
	}
	if !s.hasColumn("users", "must_change_password") {
		if _, err := s.DB.Exec(`ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("migrate users.must_change_password: %w", err)
		}
	}
	if !s.hasColumn("targets", "healthcheck_insecure_tls") {
		// Existing targets keep permissive TLS (DEFAULT 1) to avoid unexpected auto-rollbacks on local endpoints;
		// newly created targets explicitly write 0 (strict TLS) unless opted in.
		if _, err := s.DB.Exec(`ALTER TABLE targets ADD COLUMN healthcheck_insecure_tls INTEGER NOT NULL DEFAULT 1`); err != nil {
			return fmt.Errorf("migrate targets.healthcheck_insecure_tls: %w", err)
		}
	}
	for _, colDef := range []struct{ col, ddl string }{
		{"choco_package_id", `ALTER TABLE releases ADD COLUMN choco_package_id TEXT NOT NULL DEFAULT ''`},
		{"choco_package_version", `ALTER TABLE releases ADD COLUMN choco_package_version TEXT NOT NULL DEFAULT ''`},
		{"choco_pushed_at", `ALTER TABLE releases ADD COLUMN choco_pushed_at DATETIME`},
		{"choco_pushed_by", `ALTER TABLE releases ADD COLUMN choco_pushed_by TEXT NOT NULL DEFAULT ''`},
	} {
		if !s.hasColumn("releases", colDef.col) {
			if _, err := s.DB.Exec(colDef.ddl); err != nil {
				return fmt.Errorf("migrate releases.%s: %w", colDef.col, err)
			}
		}
	}
	return nil
}

func (s *Store) hasColumn(table, col string) bool {
	rows, err := s.DB.Query(fmt.Sprintf("PRAGMA table_info(%s)", table))
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err == nil && strings.EqualFold(name, col) {
			return true
		}
	}
	return false
}

func (s *Store) encryptSecret(plain string) (string, error) {
	if plain == "" || s.Secrets == nil {
		return plain, nil
	}
	return s.Secrets.Encrypt(plain)
}

func (s *Store) decryptSecret(stored string) (string, error) {
	if stored == "" || s.Secrets == nil {
		return stored, nil
	}
	return s.Secrets.Decrypt(stored)
}

// migrateSecrets upgrades any legacy plaintext git_token or ssh_secret rows to AES-256-GCM in-place.
func (s *Store) migrateSecrets() error {
	if s.Secrets == nil {
		return nil
	}
	type kv struct{ id, val string }
	var projRows []kv
	rows, err := s.DB.Query(`SELECT id, git_token FROM projects WHERE git_token != ''`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var item kv
		if err := rows.Scan(&item.id, &item.val); err != nil {
			rows.Close()
			return err
		}
		if !crypto.IsEncrypted(item.val) {
			projRows = append(projRows, item)
		}
	}
	rows.Close()

	for _, item := range projRows {
		enc, err := s.Secrets.Encrypt(item.val)
		if err != nil {
			return err
		}
		if _, err := s.DB.Exec(`UPDATE projects SET git_token = ? WHERE id = ?`, enc, item.id); err != nil {
			return err
		}
	}

	var tgtRows []kv
	rows2, err := s.DB.Query(`SELECT id, ssh_secret FROM targets WHERE ssh_secret != ''`)
	if err != nil {
		return err
	}
	for rows2.Next() {
		var item kv
		if err := rows2.Scan(&item.id, &item.val); err != nil {
			rows2.Close()
			return err
		}
		if !crypto.IsEncrypted(item.val) {
			tgtRows = append(tgtRows, item)
		}
	}
	rows2.Close()

	for _, item := range tgtRows {
		enc, err := s.Secrets.Encrypt(item.val)
		if err != nil {
			return err
		}
		if _, err := s.DB.Exec(`UPDATE targets SET ssh_secret = ? WHERE id = ?`, enc, item.id); err != nil {
			return err
		}
	}
	return nil
}

func GenerateSecureToken(prefix string) (raw string, hash string, shortPrefix string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", "", err
	}
	raw = prefix + "_" + hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(raw))
	hash = hex.EncodeToString(sum[:])
	shortPrefix = raw
	if len(shortPrefix) > 14 {
		shortPrefix = shortPrefix[:14] + "..."
	}
	return raw, hash, shortPrefix, nil
}

func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateRandomPassword returns an alphanumeric random password of length n using crypto/rand.
func GenerateRandomPassword(n int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	if n < 12 {
		n = 24
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i, v := range b {
		out[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(out), nil
}

// EnsureBootstrapAdmin creates the initial admin user if no users exist yet.
// If password is empty or the legacy placeholder "changeme123", a random password is generated
// and must_change_password is enabled for the first login.
func (s *Store) EnsureBootstrapAdmin(username, password string) (bool, error) {
	created, _, err := s.EnsureBootstrapAdminWithGenerated(username, password)
	return created, err
}

func (s *Store) EnsureBootstrapAdminWithGenerated(username, password string) (created bool, generatedPassword string, err error) {
	var count int
	if err := s.DB.QueryRow(`SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return false, "", err
	}
	if count > 0 {
		return false, "", nil
	}
	if username == "" {
		username = "admin"
	}
	mustChange := false
	if strings.TrimSpace(password) == "" || password == "changeme123" {
		gen, err := GenerateRandomPassword(24)
		if err != nil {
			return false, "", err
		}
		password = gen
		generatedPassword = gen
		mustChange = true
	}
	u, err := s.CreateUser(username, "Administrator", "", password, RoleAdmin, false)
	if err != nil {
		return false, "", err
	}
	if mustChange {
		_, _ = s.DB.Exec(`UPDATE users SET must_change_password = 1 WHERE id = ?`, u.ID)
	}
	return true, generatedPassword, nil
}

// --- Users & Sessions ---

func (s *Store) CreateUser(username, displayName, email, password, role string, restrict bool) (*User, error) {
	username = strings.TrimSpace(strings.ToLower(username))
	if username == "" {
		return nil, errors.New("username required")
	}
	if !IsValidRole(role, false) {
		return nil, fmt.Errorf("invalid role: %s", role)
	}
	if len(password) < 6 {
		return nil, errors.New("password must be at least 6 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	u := &User{
		ID:                         uuid.NewString(),
		Username:                   username,
		DisplayName:                displayName,
		Email:                      email,
		PasswordHash:               string(hash),
		Role:                       role,
		IsActive:                   true,
		RestrictToAssignedProjects: restrict,
		CreatedAt:                  now,
		UpdatedAt:                  now,
	}
	if u.DisplayName == "" {
		u.DisplayName = username
	}
	_, err = s.DB.Exec(`
		INSERT INTO users (id, username, display_name, email, password_hash, role, is_active, restrict_to_assigned_projects, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.DisplayName, u.Email, u.PasswordHash, u.Role, boolToInt(u.IsActive), boolToInt(u.RestrictToAssignedProjects), u.CreatedAt, u.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func (s *Store) GetUserByUsername(username string) (*User, error) {
	row := s.DB.QueryRow(`SELECT id, username, display_name, email, password_hash, role, is_active, restrict_to_assigned_projects, must_change_password, created_at, updated_at, last_login_at FROM users WHERE username = ?`, strings.TrimSpace(strings.ToLower(username)))
	return scanUser(row)
}

func (s *Store) GetUserByID(id string) (*User, error) {
	row := s.DB.QueryRow(`SELECT id, username, display_name, email, password_hash, role, is_active, restrict_to_assigned_projects, must_change_password, created_at, updated_at, last_login_at FROM users WHERE id = ?`, id)
	return scanUser(row)
}

func (s *Store) ListUsers() ([]User, error) {
	rows, err := s.DB.Query(`SELECT id, username, display_name, email, password_hash, role, is_active, restrict_to_assigned_projects, must_change_password, created_at, updated_at, last_login_at FROM users ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, nil
}

func (s *Store) UpdateUser(id, displayName, email, role string, isActive, restrict bool, newPassword string) (*User, error) {
	if !IsValidRole(role, false) {
		return nil, fmt.Errorf("invalid role: %s", role)
	}
	now := time.Now().UTC()
	if newPassword != "" {
		if len(newPassword) < 6 {
			return nil, errors.New("password must be at least 6 characters")
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
		if err != nil {
			return nil, err
		}
		_, err = s.DB.Exec(`UPDATE users SET display_name=?, email=?, role=?, is_active=?, restrict_to_assigned_projects=?, password_hash=?, must_change_password=0, updated_at=? WHERE id=?`,
			displayName, email, role, boolToInt(isActive), boolToInt(restrict), string(hash), now, id)
		if err != nil {
			return nil, err
		}
	} else {
		_, err := s.DB.Exec(`UPDATE users SET display_name=?, email=?, role=?, is_active=?, restrict_to_assigned_projects=?, updated_at=? WHERE id=?`,
			displayName, email, role, boolToInt(isActive), boolToInt(restrict), now, id)
		if err != nil {
			return nil, err
		}
	}
	if !isActive || newPassword != "" {
		_, _ = s.DB.Exec(`DELETE FROM sessions WHERE user_id = ?`, id)
	}
	return s.GetUserByID(id)
}

func (s *Store) DeleteUser(id string) error {
	_, err := s.DB.Exec(`DELETE FROM users WHERE id = ?`, id)
	return err
}

func (s *Store) CountActiveAdmins() (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM users WHERE role = 'admin' AND is_active = 1`).Scan(&n)
	return n, err
}

func (s *Store) UpdatePassword(userID, newPassword string) error {
	return s.UpdatePasswordKeepSession(userID, newPassword, "")
}

func (s *Store) UpdatePasswordKeepSession(userID, newPassword, keepRawSession string) error {
	if len(newPassword) < 6 {
		return errors.New("password must be at least 6 characters")
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	if _, err := s.DB.Exec(`UPDATE users SET password_hash=?, must_change_password=0, updated_at=? WHERE id=?`, string(hash), time.Now().UTC(), userID); err != nil {
		return err
	}
	if keepRawSession != "" {
		_, _ = s.DB.Exec(`DELETE FROM sessions WHERE user_id = ? AND id != ?`, userID, HashToken(keepRawSession))
	} else {
		_, _ = s.DB.Exec(`DELETE FROM sessions WHERE user_id = ?`, userID)
	}
	return nil
}

func (s *Store) CleanupExpiredSessions() error {
	now := time.Now().UTC()
	idleCutoff := now.Add(-SessionIdleTimeout)
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE expires_at < ? OR COALESCE(last_seen_at, created_at) < ?`, now, idleCutoff)
	return err
}

func (s *Store) CreateSession(userID, ip, ua string, ttl time.Duration) (string, error) {
	raw, hash, _, err := GenerateSecureToken("rvs")
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	_, err = s.DB.Exec(`INSERT INTO sessions (id, user_id, expires_at, created_at, ip_address, user_agent, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		hash, userID, now.Add(ttl), now, ip, ua, now)
	if err != nil {
		return "", err
	}
	_, _ = s.DB.Exec(`UPDATE users SET last_login_at = ? WHERE id = ?`, now, userID)
	return raw, nil
}

func (s *Store) GetUserBySession(rawToken string) (*User, error) {
	hash := HashToken(rawToken)
	var userID string
	var expiresAt, createdAt time.Time
	var lastSeenNT sql.NullTime
	err := s.DB.QueryRow(`SELECT user_id, expires_at, last_seen_at, created_at FROM sessions WHERE id = ?`, hash).Scan(&userID, &expiresAt, &lastSeenNT, &createdAt)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	lastSeen := createdAt.UTC()
	if lastSeenNT.Valid {
		lastSeen = lastSeenNT.Time.UTC()
	}
	if now.After(expiresAt.UTC()) || now.Sub(lastSeen) > SessionIdleTimeout {
		_, _ = s.DB.Exec(`DELETE FROM sessions WHERE id = ?`, hash)
		return nil, sql.ErrNoRows
	}
	u, err := s.GetUserByID(userID)
	if err != nil {
		return nil, err
	}
	if !u.IsActive {
		return nil, errors.New("user disabled")
	}
	return u, nil
}

func (s *Store) TouchSession(rawToken, ip string) {
	hash := HashToken(rawToken)
	now := time.Now().UTC()
	if ip != "" {
		_, _ = s.DB.Exec(`UPDATE sessions SET last_seen_at = ?, ip_address = ? WHERE id = ?`, now, ip, hash)
	} else {
		_, _ = s.DB.Exec(`UPDATE sessions SET last_seen_at = ? WHERE id = ?`, now, hash)
	}
}

func (s *Store) DeleteSession(rawToken string) error {
	_, err := s.DB.Exec(`DELETE FROM sessions WHERE id = ?`, HashToken(rawToken))
	return err
}

// TouchProxyPresence records the activity of a user signed in by the reverse proxy, so the list of
// online users works. The id is no token hash, the row can never be used as a session.
func (s *Store) TouchProxyPresence(userID, ip, ua string) {
	now := time.Now().UTC()
	_, _ = s.DB.Exec(`INSERT INTO sessions (id, user_id, expires_at, created_at, ip_address, user_agent, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET expires_at = excluded.expires_at, ip_address = excluded.ip_address, user_agent = excluded.user_agent, last_seen_at = excluded.last_seen_at`,
		"proxy:"+userID, userID, now.Add(SessionIdleTimeout), now, ip, ua, now)
	_, _ = s.DB.Exec(`UPDATE users SET last_login_at = ? WHERE id = ?`, now, userID)
}

// --- Project Permissions (RBAC overrides) ---

func (s *Store) GetUserPermissions(userID string) ([]ProjectPermission, error) {
	rows, err := s.DB.Query(`
		SELECT pp.id, pp.user_id, pp.project_id, p.slug, p.name, pp.role, pp.created_at
		FROM project_permissions pp
		JOIN projects p ON p.id = pp.project_id
		WHERE pp.user_id = ?
		ORDER BY p.name ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ProjectPermission{}
	for rows.Next() {
		var p ProjectPermission
		if err := rows.Scan(&p.ID, &p.UserID, &p.ProjectID, &p.ProjectSlug, &p.ProjectName, &p.Role, &p.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func (s *Store) SetUserPermissions(userID string, perms map[string]string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM project_permissions WHERE user_id = ?`, userID); err != nil {
		return err
	}
	now := time.Now().UTC()
	for projectID, role := range perms {
		if role == "" || role == "inherit" {
			continue
		}
		if !IsValidRole(role, true) {
			return fmt.Errorf("invalid project role %q", role)
		}
		if _, err := tx.Exec(`INSERT INTO project_permissions (id, user_id, project_id, role, created_at) VALUES (?, ?, ?, ?, ?)`,
			uuid.NewString(), userID, projectID, role, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ResolveUserProjectRole computes the effective role of a user on a specific project.
func (s *Store) ResolveUserProjectRole(u *User, projectID string) string {
	if u == nil || !u.IsActive {
		return RoleNone
	}
	if u.Role == RoleAdmin {
		return RoleAdmin
	}
	var override string
	err := s.DB.QueryRow(`SELECT role FROM project_permissions WHERE user_id = ? AND project_id = ?`, u.ID, projectID).Scan(&override)
	if err == nil {
		return override
	}
	if u.RestrictToAssignedProjects {
		return RoleNone
	}
	return u.Role
}

// --- API Tokens ---

func (s *Store) CreateAPIToken(name, role string, projectID *string, createdBy string, expiresAt *time.Time) (*APIToken, string, error) {
	if !IsValidRole(role, false) {
		return nil, "", fmt.Errorf("invalid role: %s", role)
	}
	raw, hash, prefix, err := GenerateSecureToken("rvt")
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	t := &APIToken{
		ID:          uuid.NewString(),
		Name:        strings.TrimSpace(name),
		TokenPrefix: prefix,
		Role:        role,
		ProjectID:   projectID,
		CreatedBy:   createdBy,
		ExpiresAt:   expiresAt,
		IsActive:    true,
		CreatedAt:   now,
	}
	_, err = s.DB.Exec(`
		INSERT INTO api_tokens (id, name, token_prefix, token_hash, role, project_id, created_by, expires_at, is_active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
		t.ID, t.Name, t.TokenPrefix, hash, t.Role, t.ProjectID, t.CreatedBy, t.ExpiresAt, t.CreatedAt)
	if err != nil {
		return nil, "", err
	}
	return t, raw, nil
}

func (s *Store) AuthenticateAPIToken(raw string) (*APIToken, error) {
	hash := HashToken(raw)
	row := s.DB.QueryRow(`
		SELECT t.id, t.name, t.token_prefix, t.role, t.project_id, COALESCE(p.slug, ''), t.created_by, t.last_used_at, t.expires_at, t.is_active, t.created_at
		FROM api_tokens t
		LEFT JOIN projects p ON p.id = t.project_id
		WHERE t.token_hash = ? AND t.is_active = 1`, hash)
	var t APIToken
	var isActive int
	if err := row.Scan(&t.ID, &t.Name, &t.TokenPrefix, &t.Role, &t.ProjectID, &t.ProjectSlug, &t.CreatedBy, &t.LastUsedAt, &t.ExpiresAt, &isActive, &t.CreatedAt); err != nil {
		return nil, err
	}
	t.IsActive = isActive == 1
	if t.ExpiresAt != nil && time.Now().UTC().After(*t.ExpiresAt) {
		return nil, errors.New("token expired")
	}
	_, _ = s.DB.Exec(`UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, time.Now().UTC(), t.ID)
	return &t, nil
}

func (s *Store) ListAPITokens() ([]APIToken, error) {
	rows, err := s.DB.Query(`
		SELECT t.id, t.name, t.token_prefix, t.role, t.project_id, COALESCE(p.slug, ''), t.created_by, t.last_used_at, t.expires_at, t.is_active, t.created_at
		FROM api_tokens t
		LEFT JOIN projects p ON p.id = t.project_id
		ORDER BY t.created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []APIToken{}
	for rows.Next() {
		var t APIToken
		var isActive int
		if err := rows.Scan(&t.ID, &t.Name, &t.TokenPrefix, &t.Role, &t.ProjectID, &t.ProjectSlug, &t.CreatedBy, &t.LastUsedAt, &t.ExpiresAt, &isActive, &t.CreatedAt); err != nil {
			return nil, err
		}
		t.IsActive = isActive == 1
		out = append(out, t)
	}
	return out, nil
}

func (s *Store) DeleteAPIToken(id string) error {
	_, err := s.DB.Exec(`DELETE FROM api_tokens WHERE id = ?`, id)
	return err
}

// --- Projects ---

func (s *Store) CreateProject(p *Project) error {
	now := time.Now().UTC()
	p.ID = uuid.NewString()
	p.Slug = sanitizeSlug(p.Slug)
	if p.Slug == "" {
		p.Slug = sanitizeSlug(p.Name)
	}
	if p.Slug == "" {
		return errors.New("valid project slug required")
	}
	if p.ProjectType == "" {
		p.ProjectType = "web"
	}
	if p.GitBranch == "" {
		p.GitBranch = "main"
	}
	p.CreatedAt = now
	p.UpdatedAt = now
	encToken, err := s.encryptSecret(p.GitToken)
	if err != nil {
		return err
	}
	p.HasGitToken = p.GitToken != ""
	_, err = s.DB.Exec(`
		INSERT INTO projects (id, slug, name, description, project_type, git_repo_url, git_branch, git_token, created_by, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Slug, p.Name, p.Description, p.ProjectType, p.GitRepoURL, p.GitBranch, encToken, p.CreatedBy, p.CreatedAt, p.UpdatedAt)
	return err
}

func (s *Store) GetProjectBySlug(slug string) (*Project, error) {
	row := s.DB.QueryRow(`
		SELECT id, slug, name, description, project_type, git_repo_url, git_branch, git_token, created_by, created_at, updated_at
		FROM projects WHERE slug = ?`, slug)
	return s.scanProject(row)
}

func (s *Store) GetProjectByID(id string) (*Project, error) {
	row := s.DB.QueryRow(`
		SELECT id, slug, name, description, project_type, git_repo_url, git_branch, git_token, created_by, created_at, updated_at
		FROM projects WHERE id = ?`, id)
	return s.scanProject(row)
}

func (s *Store) ListProjects() ([]Project, error) {
	rows, err := s.DB.Query(`
		SELECT p.id, p.slug, p.name, p.description, p.project_type, p.git_repo_url, p.git_branch, p.git_token, p.created_by, p.created_at, p.updated_at,
		       (SELECT COUNT(*) FROM releases r WHERE r.project_id = p.id) AS rel_count,
		       (SELECT COUNT(*) FROM targets t WHERE t.project_id = p.id) AS tgt_count,
		       COALESCE((SELECT r.version_tag FROM releases r WHERE r.project_id = p.id ORDER BY r.created_at DESC LIMIT 1), '') AS latest_ver,
		       COALESCE(
		           (SELECT r.version_tag FROM targets t JOIN releases r ON r.id = t.active_release_id WHERE t.project_id = p.id ORDER BY t.updated_at DESC LIMIT 1),
		           (SELECT r.choco_package_version FROM releases r WHERE r.project_id = p.id AND r.choco_pushed_at IS NOT NULL ORDER BY r.choco_pushed_at DESC LIMIT 1),
		           ''
		       ) AS active_ver
		FROM projects p
		ORDER BY p.updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Project{}
	for rows.Next() {
		var p Project
		var rawGitToken string
		if err := rows.Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &p.ProjectType, &p.GitRepoURL, &p.GitBranch, &rawGitToken, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt, &p.ReleaseCount, &p.TargetCount, &p.LatestVersion, &p.ActiveVersion); err != nil {
			return nil, err
		}
		p.HasGitToken = rawGitToken != ""
		if rawGitToken != "" {
			if dec, err := s.decryptSecret(rawGitToken); err == nil {
				p.GitToken = dec
			}
		}
		out = append(out, p)
	}
	return out, nil
}

func (s *Store) UpdateProject(id, name, desc, pType, gitURL, gitBranch, gitToken string, updateToken bool) (*Project, error) {
	now := time.Now().UTC()
	if updateToken {
		encToken, err := s.encryptSecret(gitToken)
		if err != nil {
			return nil, err
		}
		_, err = s.DB.Exec(`UPDATE projects SET name=?, description=?, project_type=?, git_repo_url=?, git_branch=?, git_token=?, updated_at=? WHERE id=?`,
			name, desc, pType, gitURL, gitBranch, encToken, now, id)
		if err != nil {
			return nil, err
		}
	} else {
		_, err := s.DB.Exec(`UPDATE projects SET name=?, description=?, project_type=?, git_repo_url=?, git_branch=?, updated_at=? WHERE id=?`,
			name, desc, pType, gitURL, gitBranch, now, id)
		if err != nil {
			return nil, err
		}
	}
	return s.GetProjectByID(id)
}

func (s *Store) DeleteProject(id string) error {
	_, err := s.DB.Exec(`DELETE FROM projects WHERE id = ?`, id)
	return err
}

// --- Agents ---

func (s *Store) CreateAgent(name string) (*Agent, string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, "", errors.New("agent name required")
	}
	raw, hash, prefix, err := GenerateSecureToken("rva")
	if err != nil {
		return nil, "", err
	}
	now := time.Now().UTC()
	a := &Agent{
		ID:          uuid.NewString(),
		Name:        name,
		TokenPrefix: prefix,
		IsActive:    true,
		CreatedAt:   now,
	}
	_, err = s.DB.Exec(`INSERT INTO agents (id, name, token_prefix, token_hash, is_active, created_at) VALUES (?, ?, ?, ?, 1, ?)`,
		a.ID, a.Name, a.TokenPrefix, hash, a.CreatedAt)
	if err != nil {
		return nil, "", err
	}
	return a, raw, nil
}

func (s *Store) RotateAgentToken(id string) (string, error) {
	raw, hash, prefix, err := GenerateSecureToken("rva")
	if err != nil {
		return "", err
	}
	_, err = s.DB.Exec(`UPDATE agents SET token_hash=?, token_prefix=? WHERE id=?`, hash, prefix, id)
	return raw, err
}

func (s *Store) AuthenticateAgent(raw string) (*Agent, error) {
	hash := HashToken(raw)
	row := s.DB.QueryRow(`SELECT id, name, token_prefix, os, arch, hostname, agent_version, last_seen_at, is_active, created_at FROM agents WHERE token_hash = ? AND is_active = 1`, hash)
	return scanAgent(row)
}

func (s *Store) UpdateAgentHello(id, hostname, osName, arch, version string) error {
	now := time.Now().UTC()
	_, err := s.DB.Exec(`UPDATE agents SET hostname=?, os=?, arch=?, agent_version=?, last_seen_at=? WHERE id=?`,
		hostname, osName, arch, version, now, id)
	return err
}

func (s *Store) TouchAgent(id string) error {
	_, err := s.DB.Exec(`UPDATE agents SET last_seen_at=? WHERE id=?`, time.Now().UTC(), id)
	return err
}

func (s *Store) ListAgents() ([]Agent, error) {
	rows, err := s.DB.Query(`SELECT id, name, token_prefix, os, arch, hostname, agent_version, last_seen_at, is_active, created_at FROM agents ORDER BY name ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Agent{}
	for rows.Next() {
		a, err := scanAgent(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *a)
	}
	return out, nil
}

func (s *Store) DeleteAgent(id string) error {
	_, err := s.DB.Exec(`DELETE FROM agents WHERE id = ?`, id)
	return err
}

// --- Targets ---

func (s *Store) CreateTarget(t *Target) error {
	now := time.Now().UTC()
	t.ID = uuid.NewString()
	if t.Environment == "" {
		t.Environment = "production"
	}
	if t.ConnectionType == "" {
		t.ConnectionType = "agent"
	}
	if t.Strategy == "" {
		t.Strategy = "symlink"
	}
	if t.SSHPort <= 0 {
		t.SSHPort = 22
	}
	if t.HealthcheckType == "" {
		t.HealthcheckType = "none"
	}
	if t.HealthcheckTimeout <= 0 {
		t.HealthcheckTimeout = 15
	}
	if t.HealthcheckRetries <= 0 {
		t.HealthcheckRetries = 3
	}
	if t.KeepReleases <= 0 {
		t.KeepReleases = 10
	}
	if t.ComposeFile == "" {
		t.ComposeFile = "docker-compose.yml"
	}
	t.CreatedAt = now
	t.UpdatedAt = now
	encSecret, err := s.encryptSecret(t.SSHSecret)
	if err != nil {
		return err
	}
	sharedJSON, _ := json.Marshal(nonNilSlice(t.SharedPaths))
	protJSON, _ := json.Marshal(nonNilSlice(t.ProtectedPaths))
	_, err = s.DB.Exec(`
		INSERT INTO targets (
			id, project_id, name, environment, connection_type, agent_id,
			ssh_host, ssh_port, ssh_user, ssh_auth_type, ssh_secret, ssh_host_fingerprint,
			strategy, deploy_root, shared_paths_json, protected_paths_json,
			pre_switch_cmd, post_switch_cmd, healthcheck_type, healthcheck_target,
			healthcheck_timeout, healthcheck_retries, healthcheck_insecure_tls, auto_rollback, require_web_2fa, keep_releases,
			compose_file, created_at, updated_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		t.ID, t.ProjectID, t.Name, t.Environment, t.ConnectionType, t.AgentID,
		t.SSHHost, t.SSHPort, t.SSHUser, t.SSHAuthType, encSecret, strings.TrimSpace(t.SSHHostFingerprint),
		t.Strategy, t.DeployRoot, string(sharedJSON), string(protJSON),
		t.PreSwitchCmd, t.PostSwitchCmd, t.HealthcheckType, t.HealthcheckTarget,
		t.HealthcheckTimeout, t.HealthcheckRetries, boolToInt(t.HealthcheckInsecureTLS), boolToInt(t.AutoRollback), boolToInt(t.RequireWeb2FA), t.KeepReleases,
		t.ComposeFile, t.CreatedAt, t.UpdatedAt)
	return err
}

func (s *Store) UpdateTarget(t *Target, updateSSHSecret bool) error {
	t.UpdatedAt = time.Now().UTC()
	if t.SSHPort <= 0 {
		t.SSHPort = 22
	}
	if t.HealthcheckTimeout <= 0 {
		t.HealthcheckTimeout = 15
	}
	if t.HealthcheckRetries <= 0 {
		t.HealthcheckRetries = 3
	}
	if t.KeepReleases <= 0 {
		t.KeepReleases = 10
	}
	sharedJSON, _ := json.Marshal(nonNilSlice(t.SharedPaths))
	protJSON, _ := json.Marshal(nonNilSlice(t.ProtectedPaths))
	if updateSSHSecret {
		encSecret, err := s.encryptSecret(t.SSHSecret)
		if err != nil {
			return err
		}
		_, err = s.DB.Exec(`
			UPDATE targets SET
				name=?, environment=?, connection_type=?, agent_id=?,
				ssh_host=?, ssh_port=?, ssh_user=?, ssh_auth_type=?, ssh_secret=?, ssh_host_fingerprint=?,
				strategy=?, deploy_root=?, shared_paths_json=?, protected_paths_json=?,
				pre_switch_cmd=?, post_switch_cmd=?, healthcheck_type=?, healthcheck_target=?,
				healthcheck_timeout=?, healthcheck_retries=?, healthcheck_insecure_tls=?, auto_rollback=?, require_web_2fa=?, keep_releases=?,
				compose_file=?, updated_at=?
			WHERE id=?`,
			t.Name, t.Environment, t.ConnectionType, t.AgentID,
			t.SSHHost, t.SSHPort, t.SSHUser, t.SSHAuthType, encSecret, strings.TrimSpace(t.SSHHostFingerprint),
			t.Strategy, t.DeployRoot, string(sharedJSON), string(protJSON),
			t.PreSwitchCmd, t.PostSwitchCmd, t.HealthcheckType, t.HealthcheckTarget,
			t.HealthcheckTimeout, t.HealthcheckRetries, boolToInt(t.HealthcheckInsecureTLS), boolToInt(t.AutoRollback), boolToInt(t.RequireWeb2FA), t.KeepReleases,
			t.ComposeFile, t.UpdatedAt, t.ID)
		return err
	}
	_, err := s.DB.Exec(`
		UPDATE targets SET
			name=?, environment=?, connection_type=?, agent_id=?,
			ssh_host=?, ssh_port=?, ssh_user=?, ssh_auth_type=?, ssh_host_fingerprint=?,
			strategy=?, deploy_root=?, shared_paths_json=?, protected_paths_json=?,
			pre_switch_cmd=?, post_switch_cmd=?, healthcheck_type=?, healthcheck_target=?,
			healthcheck_timeout=?, healthcheck_retries=?, healthcheck_insecure_tls=?, auto_rollback=?, require_web_2fa=?, keep_releases=?,
			compose_file=?, updated_at=?
		WHERE id=?`,
		t.Name, t.Environment, t.ConnectionType, t.AgentID,
		t.SSHHost, t.SSHPort, t.SSHUser, t.SSHAuthType, strings.TrimSpace(t.SSHHostFingerprint),
		t.Strategy, t.DeployRoot, string(sharedJSON), string(protJSON),
		t.PreSwitchCmd, t.PostSwitchCmd, t.HealthcheckType, t.HealthcheckTarget,
		t.HealthcheckTimeout, t.HealthcheckRetries, boolToInt(t.HealthcheckInsecureTLS), boolToInt(t.AutoRollback), boolToInt(t.RequireWeb2FA), t.KeepReleases,
		t.ComposeFile, t.UpdatedAt, t.ID)
	return err
}

func (s *Store) SetTargetSSHHostFingerprint(targetID, fingerprint string) error {
	_, err := s.DB.Exec(`UPDATE targets SET ssh_host_fingerprint = ?, updated_at = ? WHERE id = ?`,
		strings.TrimSpace(fingerprint), time.Now().UTC(), targetID)
	return err
}

// CanAgentAccessRelease verifies that an active agent is assigned to at least one target
// belonging to the release's project (prevents cross-project artifact downloads).
func (s *Store) CanAgentAccessRelease(agentID, releaseID string) (bool, error) {
	var n int
	err := s.DB.QueryRow(`
		SELECT COUNT(*)
		FROM releases r
		JOIN targets t ON t.project_id = r.project_id
		JOIN agents a ON a.id = t.agent_id
		WHERE r.id = ? AND a.id = ? AND a.is_active = 1`,
		releaseID, agentID).Scan(&n)
	return n > 0, err
}

func (s *Store) GetTargetByID(id string) (*Target, error) {
	row := s.DB.QueryRow(`
		SELECT t.id, t.project_id, t.name, t.environment, t.connection_type, t.agent_id, COALESCE(a.name, ''),
		       t.ssh_host, t.ssh_port, t.ssh_user, t.ssh_auth_type, t.ssh_secret, t.ssh_host_fingerprint,
		       t.strategy, t.deploy_root, t.shared_paths_json, t.protected_paths_json,
		       t.pre_switch_cmd, t.post_switch_cmd, t.healthcheck_type, t.healthcheck_target,
		       t.healthcheck_timeout, t.healthcheck_retries, t.healthcheck_insecure_tls, t.auto_rollback, t.require_web_2fa, t.keep_releases,
		       t.compose_file, t.active_release_id, COALESCE(r.version_tag, ''), t.created_at, t.updated_at
		FROM targets t
		LEFT JOIN agents a ON a.id = t.agent_id
		LEFT JOIN releases r ON r.id = t.active_release_id
		WHERE t.id = ?`, id)
	return s.scanTarget(row)
}

func (s *Store) ListTargetsByProject(projectID string) ([]Target, error) {
	rows, err := s.DB.Query(`
		SELECT t.id, t.project_id, t.name, t.environment, t.connection_type, t.agent_id, COALESCE(a.name, ''),
		       t.ssh_host, t.ssh_port, t.ssh_user, t.ssh_auth_type, t.ssh_secret, t.ssh_host_fingerprint,
		       t.strategy, t.deploy_root, t.shared_paths_json, t.protected_paths_json,
		       t.pre_switch_cmd, t.post_switch_cmd, t.healthcheck_type, t.healthcheck_target,
		       t.healthcheck_timeout, t.healthcheck_retries, t.healthcheck_insecure_tls, t.auto_rollback, t.require_web_2fa, t.keep_releases,
		       t.compose_file, t.active_release_id, COALESCE(r.version_tag, ''), t.created_at, t.updated_at
		FROM targets t
		LEFT JOIN agents a ON a.id = t.agent_id
		LEFT JOIN releases r ON r.id = t.active_release_id
		WHERE t.project_id = ?
		ORDER BY t.created_at ASC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Target{}
	for rows.Next() {
		t, err := s.scanTarget(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, nil
}

func (s *Store) SetTargetActiveRelease(targetID, releaseID string) error {
	_, err := s.DB.Exec(`UPDATE targets SET active_release_id=?, updated_at=? WHERE id=?`, releaseID, time.Now().UTC(), targetID)
	return err
}

func (s *Store) DeleteTarget(id string) error {
	_, err := s.DB.Exec(`DELETE FROM targets WHERE id = ?`, id)
	return err
}

// --- Releases ---

func (s *Store) CreateRelease(r *Release) error {
	if r.ID == "" {
		r.ID = uuid.NewString()
	}
	if r.Status == "" {
		r.Status = "draft"
	}
	r.CreatedAt = time.Now().UTC()
	if len(r.ManifestJSON) == 0 {
		r.ManifestJSON = json.RawMessage("{}")
	}
	if len(r.DiffSummaryJSON) == 0 {
		r.DiffSummaryJSON = json.RawMessage("{}")
	}
	_, err := s.DB.Exec(`
		INSERT INTO releases (
			id, project_id, version_tag, status, change_summary, change_note,
			author_name, author_type, source_type, git_commit,
			archive_filename, archive_sha256, archive_size,
			manifest_json, diff_summary_json, total_files, total_bytes, created_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		r.ID, r.ProjectID, r.VersionTag, r.Status, r.ChangeSummary, r.ChangeNote,
		r.AuthorName, r.AuthorType, r.SourceType, r.GitCommit,
		r.ArchiveFilename, r.ArchiveSHA256, r.ArchiveSize,
		string(r.ManifestJSON), string(r.DiffSummaryJSON), r.TotalFiles, r.TotalBytes, r.CreatedAt)
	if err == nil {
		_, _ = s.DB.Exec(`UPDATE projects SET updated_at=? WHERE id=?`, r.CreatedAt, r.ProjectID)
	}
	return err
}

func (s *Store) GetReleaseByID(id string) (*Release, error) {
	row := s.DB.QueryRow(`
		SELECT id, project_id, version_tag, status, change_summary, change_note,
		       author_name, author_type, source_type, git_commit,
		       archive_filename, archive_sha256, archive_size,
		       manifest_json, diff_summary_json, total_files, total_bytes,
		       choco_package_id, choco_package_version, choco_pushed_at, choco_pushed_by, created_at
		FROM releases WHERE id = ?`, id)
	return scanRelease(row)
}

func (s *Store) GetLatestRelease(projectID string) (*Release, error) {
	row := s.DB.QueryRow(`
		SELECT id, project_id, version_tag, status, change_summary, change_note,
		       author_name, author_type, source_type, git_commit,
		       archive_filename, archive_sha256, archive_size,
		       manifest_json, diff_summary_json, total_files, total_bytes,
		       choco_package_id, choco_package_version, choco_pushed_at, choco_pushed_by, created_at
		FROM releases WHERE project_id = ? ORDER BY created_at DESC LIMIT 1`, projectID)
	return scanRelease(row)
}

func (s *Store) ListReleases(projectID string) ([]Release, error) {
	rows, err := s.DB.Query(`
		SELECT id, project_id, version_tag, status, change_summary, change_note,
		       author_name, author_type, source_type, git_commit,
		       archive_filename, archive_sha256, archive_size,
		       '{}', diff_summary_json, total_files, total_bytes,
		       choco_package_id, choco_package_version, choco_pushed_at, choco_pushed_by, created_at
		FROM releases WHERE project_id = ? ORDER BY created_at DESC`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Release{}
	for rows.Next() {
		r, err := scanRelease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, nil
}

func (s *Store) MarkReleaseChocoPushed(releaseID, pkgID, pkgVersion, pushedBy string) (*Release, error) {
	now := time.Now().UTC()
	_, err := s.DB.Exec(`
		UPDATE releases
		SET status = CASE WHEN status = 'draft' THEN 'published' ELSE status END,
		    choco_package_id = ?,
		    choco_package_version = ?,
		    choco_pushed_at = ?,
		    choco_pushed_by = ?
		WHERE id = ?`,
		strings.TrimSpace(pkgID), strings.TrimSpace(pkgVersion), now, strings.TrimSpace(pushedBy), releaseID)
	if err != nil {
		return nil, err
	}
	return s.GetReleaseByID(releaseID)
}

func (s *Store) UpdateReleaseNote(id, summary, note string) (*Release, error) {
	_, err := s.DB.Exec(`UPDATE releases SET change_summary=?, change_note=? WHERE id=?`, summary, note, id)
	if err != nil {
		return nil, err
	}
	return s.GetReleaseByID(id)
}

func (s *Store) SetReleaseStatus(id, status string) error {
	_, err := s.DB.Exec(`UPDATE releases SET status=? WHERE id=?`, status, id)
	return err
}

func (s *Store) CountDeploymentsByRelease(releaseID string) (int, error) {
	var n int
	err := s.DB.QueryRow(`SELECT COUNT(*) FROM deployments WHERE release_id = ?`, releaseID).Scan(&n)
	return n, err
}

// ProtectedReleaseIDs returns the set of release IDs within a project that MUST NOT have their
// archives deleted: any target's active LIVE release, any target's immediate previous rollback
// release, and any release currently pending/running in a deployment.
func (s *Store) ProtectedReleaseIDs(projectID string) (map[string]bool, error) {
	prot := map[string]bool{}
	rows, err := s.DB.Query(`SELECT id, COALESCE(active_release_id, '') FROM targets WHERE project_id = ?`, projectID)
	if err != nil {
		return nil, err
	}
	type tAct struct{ targetID, activeRelID string }
	var targets []tAct
	for rows.Next() {
		var item tAct
		if err := rows.Scan(&item.targetID, &item.activeRelID); err != nil {
			rows.Close()
			return nil, err
		}
		if item.activeRelID != "" {
			prot[item.activeRelID] = true
			targets = append(targets, item)
		}
	}
	rows.Close()

	// Protect the immediate previous release of each target's current LIVE deployment (for 1-click / auto rollback)
	for _, t := range targets {
		var prevID sql.NullString
		_ = s.DB.QueryRow(`
			SELECT previous_release_id FROM deployments
			WHERE target_id = ? AND release_id = ? AND status = 'active'
			ORDER BY started_at DESC LIMIT 1`,
			t.targetID, t.activeRelID).Scan(&prevID)
		if prevID.Valid && prevID.String != "" {
			prot[prevID.String] = true
		}
	}

	// Protect any release currently running or pending
	rRows, err := s.DB.Query(`SELECT DISTINCT release_id FROM deployments WHERE project_id = ? AND status IN ('running', 'pending')`, projectID)
	if err == nil {
		for rRows.Next() {
			var id string
			if rRows.Scan(&id) == nil && id != "" {
				prot[id] = true
			}
		}
		rRows.Close()
	}

	// Also protect the most recently pushed Chocolatey release so it remains available for 1-click re-push/download
	var latestChocoRelID string
	if err := s.DB.QueryRow(`SELECT id FROM releases WHERE project_id = ? AND choco_pushed_at IS NOT NULL ORDER BY choco_pushed_at DESC LIMIT 1`, projectID).Scan(&latestChocoRelID); err == nil && latestChocoRelID != "" {
		prot[latestChocoRelID] = true
	}
	return prot, nil
}

// DeleteDraftRelease permanently removes an undeployed release row ( freeing its version_tag ).
func (s *Store) DeleteDraftRelease(id string) (*Release, error) {
	rel, err := s.GetReleaseByID(id)
	if err != nil {
		return nil, err
	}
	prot, err := s.ProtectedReleaseIDs(rel.ProjectID)
	if err != nil {
		return nil, err
	}
	if prot[rel.ID] {
		return nil, ErrReleaseProtected
	}
	depCount, err := s.CountDeploymentsByRelease(rel.ID)
	if err != nil {
		return nil, err
	}
	if depCount > 0 || rel.ChocoPushedAt != nil {
		return nil, errors.New("diese Version wurde bereits veröffentlicht; bitte stattdessen archivieren, damit die Historie erhalten bleibt")
	}
	if _, err := s.DB.Exec(`DELETE FROM releases WHERE id = ?`, rel.ID); err != nil {
		return nil, err
	}
	return rel, nil
}

// ArchiveRelease marks a historical release as 'archived' (zeroing its stored archive_size) while
// preserving its Change-Note, manifest metadata, and deployment audit trail.
// Returns the original Release (including ArchiveFilename and original ArchiveSize) so the caller can delete the .tar.gz.
func (s *Store) ArchiveRelease(id string) (*Release, error) {
	rel, err := s.GetReleaseByID(id)
	if err != nil {
		return nil, err
	}
	prot, err := s.ProtectedReleaseIDs(rel.ProjectID)
	if err != nil {
		return nil, err
	}
	if prot[rel.ID] {
		return nil, ErrReleaseProtected
	}
	if _, err := s.DB.Exec(`UPDATE releases SET status = 'archived', archive_size = 0 WHERE id = ?`, rel.ID); err != nil {
		return nil, err
	}
	return rel, nil
}

// PruneProjectReleases archives old published releases beyond the newest keepPublished count,
// skipping all LIVE/rollback-protected releases and unreviewed drafts.
func (s *Store) PruneProjectReleases(projectID string, keepPublished int) ([]Release, error) {
	if keepPublished < 1 {
		keepPublished = 1
	}
	prot, err := s.ProtectedReleaseIDs(projectID)
	if err != nil {
		return nil, err
	}
	all, err := s.ListReleases(projectID)
	if err != nil {
		return nil, err
	}
	publishedSeen := 0
	var pruned []Release
	for _, r := range all {
		if r.Status != "published" {
			continue
		}
		publishedSeen++
		if publishedSeen <= keepPublished {
			continue
		}
		if prot[r.ID] {
			continue
		}
		if _, err := s.DB.Exec(`UPDATE releases SET status = 'archived', archive_size = 0 WHERE id = ?`, r.ID); err != nil {
			return pruned, err
		}
		pruned = append(pruned, r)
	}
	return pruned, nil
}

// --- Deployments ---

func (s *Store) CreateDeployment(d *Deployment) error {
	if d.ID == "" {
		d.ID = uuid.NewString()
	}
	d.StartedAt = time.Now().UTC()
	if d.Status == "" {
		d.Status = "running"
	}
	driftJSON, _ := json.Marshal(nonNilSlice(d.DriftFiles))
	_, err := s.DB.Exec(`
		INSERT INTO deployments (
			id, project_id, target_id, release_id, previous_release_id,
			action, reason, status, triggered_by_name, drift_files_json, logs_text, started_at
		) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
		d.ID, d.ProjectID, d.TargetID, d.ReleaseID, d.PreviousReleaseID,
		d.Action, d.Reason, d.Status, d.TriggeredByName, string(driftJSON), d.LogsText, d.StartedAt)
	return err
}

func (s *Store) AppendDeploymentLog(id, line string) error {
	_, err := s.DB.Exec(`UPDATE deployments SET logs_text = logs_text || ? WHERE id = ?`, line+"\n", id)
	return err
}

func (s *Store) CompleteDeployment(id, status string, rolledBackTo *string, preSnap string, drift []string, errMsg string, durationMs int64) error {
	now := time.Now().UTC()
	driftJSON, _ := json.Marshal(nonNilSlice(drift))
	_, err := s.DB.Exec(`
		UPDATE deployments
		SET status=?, rolled_back_to_release_id=?, pre_snapshot_backup=?, drift_files_json=?, error_message=?, duration_ms=?, finished_at=?
		WHERE id=?`,
		status, rolledBackTo, preSnap, string(driftJSON), errMsg, durationMs, now, id)
	return err
}

func (s *Store) GetDeploymentByID(id string) (*Deployment, error) {
	row := s.DB.QueryRow(`
		SELECT d.id, d.project_id, p.slug, d.target_id, t.name, d.release_id, r.version_tag,
		       d.previous_release_id, COALESCE(pr.version_tag, ''),
		       d.action, d.reason, d.status, d.triggered_by_name,
		       d.rolled_back_to_release_id, d.pre_snapshot_backup, d.drift_files_json,
		       d.error_message, d.logs_text, d.duration_ms, d.started_at, d.finished_at
		FROM deployments d
		JOIN projects p ON p.id = d.project_id
		JOIN targets t ON t.id = d.target_id
		JOIN releases r ON r.id = d.release_id
		LEFT JOIN releases pr ON pr.id = d.previous_release_id
		WHERE d.id = ?`, id)
	return scanDeployment(row)
}

func (s *Store) ListDeploymentsByProject(projectID string, limit int) ([]Deployment, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.DB.Query(`
		SELECT d.id, d.project_id, p.slug, d.target_id, t.name, d.release_id, r.version_tag,
		       d.previous_release_id, COALESCE(pr.version_tag, ''),
		       d.action, d.reason, d.status, d.triggered_by_name,
		       d.rolled_back_to_release_id, d.pre_snapshot_backup, d.drift_files_json,
		       d.error_message, d.logs_text, d.duration_ms, d.started_at, d.finished_at
		FROM deployments d
		JOIN projects p ON p.id = d.project_id
		JOIN targets t ON t.id = d.target_id
		JOIN releases r ON r.id = d.release_id
		LEFT JOIN releases pr ON pr.id = d.previous_release_id
		WHERE d.project_id = ?
		ORDER BY d.started_at DESC LIMIT ?`, projectID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Deployment{}
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, nil
}

func (s *Store) ListOpenDeployments() ([]Deployment, error) {
	rows, err := s.DB.Query(`
		SELECT d.id, d.project_id, p.slug, d.target_id, t.name, d.release_id, r.version_tag,
		       d.previous_release_id, COALESCE(pr.version_tag, ''),
		       d.action, d.reason, d.status, d.triggered_by_name,
		       d.rolled_back_to_release_id, d.pre_snapshot_backup, d.drift_files_json,
		       d.error_message, d.logs_text, d.duration_ms, d.started_at, d.finished_at
		FROM deployments d
		JOIN projects p ON p.id = d.project_id
		JOIN targets t ON t.id = d.target_id
		JOIN releases r ON r.id = d.release_id
		LEFT JOIN releases pr ON pr.id = d.previous_release_id
		WHERE d.status IN ('running', 'pending')
		ORDER BY d.started_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Deployment
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, nil
}

func (s *Store) ListRecentDeployments(limit int) ([]Deployment, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.DB.Query(`
		SELECT d.id, d.project_id, p.slug, d.target_id, t.name, d.release_id, r.version_tag,
		       d.previous_release_id, COALESCE(pr.version_tag, ''),
		       d.action, d.reason, d.status, d.triggered_by_name,
		       d.rolled_back_to_release_id, d.pre_snapshot_backup, d.drift_files_json,
		       d.error_message, '', d.duration_ms, d.started_at, d.finished_at
		FROM deployments d
		JOIN projects p ON p.id = d.project_id
		JOIN targets t ON t.id = d.target_id
		JOIN releases r ON r.id = d.release_id
		LEFT JOIN releases pr ON pr.id = d.previous_release_id
		ORDER BY d.started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Deployment{}
	for rows.Next() {
		d, err := scanDeployment(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, nil
}

// --- Audit Logs ---

func (s *Store) AddAudit(actorType, actorID, actorName, action, resourceType, resourceID, details, ip string) {
	_, _ = s.DB.Exec(`
		INSERT INTO audit_logs (id, actor_type, actor_id, actor_name, action, resource_type, resource_id, details_json, ip_address, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		uuid.NewString(), actorType, actorID, actorName, action, resourceType, resourceID, details, ip, time.Now().UTC())
}

func (s *Store) ListAuditLogs(limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.DB.Query(`SELECT id, actor_type, actor_id, actor_name, action, resource_type, resource_id, details_json, ip_address, created_at FROM audit_logs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuditLog{}
	for rows.Next() {
		var a AuditLog
		if err := rows.Scan(&a.ID, &a.ActorType, &a.ActorID, &a.ActorName, &a.Action, &a.ResourceType, &a.ResourceID, &a.Details, &a.IPAddress, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// --- Helpers & Scanners ---

type scanner interface {
	Scan(dest ...any) error
}

func scanUser(row scanner) (*User, error) {
	var u User
	var isActive, restrict, mustChange int
	if err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.PasswordHash, &u.Role, &isActive, &restrict, &mustChange, &u.CreatedAt, &u.UpdatedAt, &u.LastLoginAt); err != nil {
		return nil, err
	}
	u.IsActive = isActive == 1
	u.RestrictToAssignedProjects = restrict == 1
	u.MustChangePassword = mustChange == 1
	return &u, nil
}

func (s *Store) scanProject(row scanner) (*Project, error) {
	var p Project
	var rawToken string
	if err := row.Scan(&p.ID, &p.Slug, &p.Name, &p.Description, &p.ProjectType, &p.GitRepoURL, &p.GitBranch, &rawToken, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt); err != nil {
		return nil, err
	}
	p.HasGitToken = rawToken != ""
	if rawToken != "" {
		dec, err := s.decryptSecret(rawToken)
		if err != nil {
			return nil, err
		}
		p.GitToken = dec
	}
	return &p, nil
}

func scanAgent(row scanner) (*Agent, error) {
	var a Agent
	var isActive int
	if err := row.Scan(&a.ID, &a.Name, &a.TokenPrefix, &a.OS, &a.Arch, &a.Hostname, &a.AgentVersion, &a.LastSeenAt, &isActive, &a.CreatedAt); err != nil {
		return nil, err
	}
	a.IsActive = isActive == 1
	return &a, nil
}

func (s *Store) scanTarget(row scanner) (*Target, error) {
	var t Target
	var rawSecret string
	var sharedJSON, protJSON string
	var hcInsecure, autoRB, req2FA int
	if err := row.Scan(
		&t.ID, &t.ProjectID, &t.Name, &t.Environment, &t.ConnectionType, &t.AgentID, &t.AgentName,
		&t.SSHHost, &t.SSHPort, &t.SSHUser, &t.SSHAuthType, &rawSecret, &t.SSHHostFingerprint,
		&t.Strategy, &t.DeployRoot, &sharedJSON, &protJSON,
		&t.PreSwitchCmd, &t.PostSwitchCmd, &t.HealthcheckType, &t.HealthcheckTarget,
		&t.HealthcheckTimeout, &t.HealthcheckRetries, &hcInsecure, &autoRB, &req2FA, &t.KeepReleases,
		&t.ComposeFile, &t.ActiveReleaseID, &t.ActiveVersionTag, &t.CreatedAt, &t.UpdatedAt,
	); err != nil {
		return nil, err
	}
	t.HasSSHSecret = rawSecret != ""
	if rawSecret != "" {
		dec, err := s.decryptSecret(rawSecret)
		if err != nil {
			return nil, err
		}
		t.SSHSecret = dec
	}
	t.HealthcheckInsecureTLS = hcInsecure == 1
	t.AutoRollback = autoRB == 1
	t.RequireWeb2FA = req2FA == 1
	_ = json.Unmarshal([]byte(sharedJSON), &t.SharedPaths)
	_ = json.Unmarshal([]byte(protJSON), &t.ProtectedPaths)
	t.SharedPaths = nonNilSlice(t.SharedPaths)
	t.ProtectedPaths = nonNilSlice(t.ProtectedPaths)
	return &t, nil
}

func scanRelease(row scanner) (*Release, error) {
	var r Release
	var mStr, dStr string
	if err := row.Scan(
		&r.ID, &r.ProjectID, &r.VersionTag, &r.Status, &r.ChangeSummary, &r.ChangeNote,
		&r.AuthorName, &r.AuthorType, &r.SourceType, &r.GitCommit,
		&r.ArchiveFilename, &r.ArchiveSHA256, &r.ArchiveSize,
		&mStr, &dStr, &r.TotalFiles, &r.TotalBytes,
		&r.ChocoPackageID, &r.ChocoPackageVersion, &r.ChocoPushedAt, &r.ChocoPushedBy, &r.CreatedAt,
	); err != nil {
		return nil, err
	}
	r.ManifestJSON = json.RawMessage(mStr)
	r.DiffSummaryJSON = json.RawMessage(dStr)
	return &r, nil
}

func scanDeployment(row scanner) (*Deployment, error) {
	var d Deployment
	var driftJSON string
	if err := row.Scan(
		&d.ID, &d.ProjectID, &d.ProjectSlug, &d.TargetID, &d.TargetName, &d.ReleaseID, &d.VersionTag,
		&d.PreviousReleaseID, &d.PreviousVersionTag,
		&d.Action, &d.Reason, &d.Status, &d.TriggeredByName,
		&d.RolledBackToID, &d.PreSnapshotBackup, &driftJSON,
		&d.ErrorMessage, &d.LogsText, &d.DurationMs, &d.StartedAt, &d.FinishedAt,
	); err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(driftJSON), &d.DriftFiles)
	d.DriftFiles = nonNilSlice(d.DriftFiles)
	return &d, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func nonNilSlice(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func sanitizeSlug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
		} else if r == '-' || r == '_' || r == ' ' || r == '.' {
			if !lastDash && b.Len() > 0 {
				b.WriteRune('-')
				lastDash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// --- SMTP & System Settings ---

type storedSMTPConfig struct {
	Enabled                 bool   `json:"enabled"`
	Host                    string `json:"host"`
	Port                    int    `json:"port"`
	TLSMode                 string `json:"tls_mode"`
	InsecureSkipVerify      bool   `json:"insecure_skip_verify"`
	Username                string `json:"username"`
	PasswordEncrypted       string `json:"password_encrypted"`
	FromAddress             string `json:"from_address"`
	FromName                string `json:"from_name"`
	DeliveryMode            string `json:"delivery_mode,omitempty"`
	DigestIntervalHours     int    `json:"digest_interval_hours,omitempty"`
	ImmediateAlertOnFailure *bool  `json:"immediate_alert_on_failure,omitempty"`
	NotifyWelcomeUser       bool   `json:"notify_welcome_user"`
	NotifyProjectAccess     bool   `json:"notify_project_access"`
	NotifyReleaseCreated    bool   `json:"notify_release_created"`
	NotifyDeploymentResult  bool   `json:"notify_deployment_result"`
}

func (s *Store) GetSMTPSettings() (*SMTPSettings, error) {
	var raw string
	var updatedAt time.Time
	err := s.DB.QueryRow(`SELECT value, updated_at FROM system_settings WHERE key = 'smtp_config'`).Scan(&raw, &updatedAt)
	if err == sql.ErrNoRows {
		// Fallback to environment variables if configured, otherwise clean defaults
		port := 587
		if p, e := strconv.Atoi(strings.TrimSpace(os.Getenv("RV_SMTP_PORT"))); e == nil && p > 0 {
			port = p
		}
		host := strings.TrimSpace(os.Getenv("RV_SMTP_HOST"))
		pass := os.Getenv("RV_SMTP_PASSWORD")
		tlsMode := strings.ToLower(strings.TrimSpace(os.Getenv("RV_SMTP_TLS_MODE")))
		if tlsMode != "starttls" && tlsMode != "tls" && tlsMode != "none" {
			if port == 465 {
				tlsMode = "tls"
			} else if port == 25 {
				tlsMode = "none"
			} else {
				tlsMode = "starttls"
			}
		}
		fromName := strings.TrimSpace(os.Getenv("RV_SMTP_FROM_NAME"))
		if fromName == "" {
			fromName = brand.Name()
		}
		lastDigest, _ := s.GetDigestLastSentAt()
		return &SMTPSettings{
			Enabled:                 host != "",
			Host:                    host,
			Port:                    port,
			TLSMode:                 tlsMode,
			InsecureSkipVerify:      strings.EqualFold(strings.TrimSpace(os.Getenv("RV_SMTP_SKIP_VERIFY")), "true") || os.Getenv("RV_SMTP_SKIP_VERIFY") == "1",
			Username:                strings.TrimSpace(os.Getenv("RV_SMTP_USER")),
			Password:                pass,
			HasPassword:             pass != "",
			FromAddress:             strings.TrimSpace(os.Getenv("RV_SMTP_FROM")),
			FromName:                fromName,
			DeliveryMode:            "digest",
			DigestIntervalHours:     4,
			ImmediateAlertOnFailure: true,
			LastDigestSentAt:        lastDigest,
			NotifyWelcomeUser:       true,
			NotifyProjectAccess:     true,
			NotifyReleaseCreated:    true,
			NotifyDeploymentResult:  true,
		}, nil
	}
	if err != nil {
		return nil, err
	}

	var sc storedSMTPConfig
	if err := json.Unmarshal([]byte(raw), &sc); err != nil {
		return nil, err
	}
	plainPass, err := s.decryptSecret(sc.PasswordEncrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt smtp password: %w", err)
	}
	if sc.Port <= 0 {
		sc.Port = 587
	}
	if sc.TLSMode == "" {
		sc.TLSMode = "starttls"
	}
	if sc.FromName == "" {
		sc.FromName = brand.Name()
	}
	deliveryMode := strings.ToLower(strings.TrimSpace(sc.DeliveryMode))
	if deliveryMode != "instant" && deliveryMode != "digest" {
		deliveryMode = "digest"
	}
	digestHours := sc.DigestIntervalHours
	if digestHours <= 0 || digestHours > 24 {
		digestHours = 4
	}
	immFailure := true
	if sc.ImmediateAlertOnFailure != nil {
		immFailure = *sc.ImmediateAlertOnFailure
	}
	lastDigest, _ := s.GetDigestLastSentAt()
	return &SMTPSettings{
		Enabled:                 sc.Enabled,
		Host:                    sc.Host,
		Port:                    sc.Port,
		TLSMode:                 sc.TLSMode,
		InsecureSkipVerify:      sc.InsecureSkipVerify,
		Username:                sc.Username,
		Password:                plainPass,
		HasPassword:             plainPass != "",
		FromAddress:             sc.FromAddress,
		FromName:                sc.FromName,
		DeliveryMode:            deliveryMode,
		DigestIntervalHours:     digestHours,
		ImmediateAlertOnFailure: immFailure,
		LastDigestSentAt:        lastDigest,
		NotifyWelcomeUser:       sc.NotifyWelcomeUser,
		NotifyProjectAccess:     sc.NotifyProjectAccess,
		NotifyReleaseCreated:    sc.NotifyReleaseCreated,
		NotifyDeploymentResult:  sc.NotifyDeploymentResult,
		UpdatedAt:               updatedAt,
	}, nil
}

func (s *Store) SaveSMTPSettings(in *SMTPSettings, newPassword string, updatePassword bool) (*SMTPSettings, error) {
	cur, err := s.GetSMTPSettings()
	if err != nil {
		return nil, err
	}
	passToStore := cur.Password
	if updatePassword {
		passToStore = newPassword
	}
	encPass, err := s.encryptSecret(passToStore)
	if err != nil {
		return nil, err
	}
	port := in.Port
	if port <= 0 || port > 65535 {
		port = 587
	}
	tlsMode := strings.ToLower(strings.TrimSpace(in.TLSMode))
	if tlsMode != "starttls" && tlsMode != "tls" && tlsMode != "none" {
		tlsMode = "starttls"
	}
	fromName := strings.TrimSpace(in.FromName)
	if fromName == "" {
		fromName = brand.Name()
	}
	deliveryMode := strings.ToLower(strings.TrimSpace(in.DeliveryMode))
	if deliveryMode != "instant" && deliveryMode != "digest" {
		deliveryMode = "digest"
	}
	digestHours := in.DigestIntervalHours
	if digestHours <= 0 || digestHours > 24 {
		digestHours = 4
	}
	immFailure := in.ImmediateAlertOnFailure
	sc := storedSMTPConfig{
		Enabled:                 in.Enabled,
		Host:                    strings.TrimSpace(in.Host),
		Port:                    port,
		TLSMode:                 tlsMode,
		InsecureSkipVerify:      in.InsecureSkipVerify,
		Username:                strings.TrimSpace(in.Username),
		PasswordEncrypted:       encPass,
		FromAddress:             strings.TrimSpace(in.FromAddress),
		FromName:                fromName,
		DeliveryMode:            deliveryMode,
		DigestIntervalHours:     digestHours,
		ImmediateAlertOnFailure: &immFailure,
		NotifyWelcomeUser:       in.NotifyWelcomeUser,
		NotifyProjectAccess:     in.NotifyProjectAccess,
		NotifyReleaseCreated:    in.NotifyReleaseCreated,
		NotifyDeploymentResult:  in.NotifyDeploymentResult,
	}
	if sc.Enabled && (sc.Host == "" || sc.FromAddress == "") {
		return nil, errors.New("bei aktiviertem E-Mail-Versand sind SMTP-Host und Absender-Adresse erforderlich")
	}
	b, err := json.Marshal(sc)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	_, err = s.DB.Exec(`
		INSERT INTO system_settings (key, value, updated_at)
		VALUES ('smtp_config', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		string(b), now,
	)
	if err != nil {
		return nil, err
	}
	return s.GetSMTPSettings()
}

type storedChocoRepoConfig struct {
	Enabled            bool   `json:"enabled"`
	RepoURL            string `json:"repo_url"`
	APIKeyEncrypted    string `json:"api_key_encrypted"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify"`
	AutoStampVersion   bool   `json:"auto_stamp_version"`
}

func (s *Store) GetChocoRepoSettings() (*ChocoRepoSettings, error) {
	var raw string
	var updatedAt time.Time
	err := s.DB.QueryRow(`SELECT value, updated_at FROM system_settings WHERE key = 'choco_repo_config'`).Scan(&raw, &updatedAt)
	if err == sql.ErrNoRows {
		repoURL := strings.TrimSpace(os.Getenv("RV_CHOCO_REPO_URL"))
		apiKey := strings.TrimSpace(os.Getenv("RV_CHOCO_API_KEY"))
		return &ChocoRepoSettings{
			Enabled:            apiKey != "",
			RepoURL:            repoURL,
			APIKey:             apiKey,
			HasAPIKey:          apiKey != "",
			InsecureSkipVerify: strings.EqualFold(strings.TrimSpace(os.Getenv("RV_CHOCO_SKIP_VERIFY")), "true") || os.Getenv("RV_CHOCO_SKIP_VERIFY") == "1",
			AutoStampVersion:   true,
		}, nil
	}
	if err != nil {
		return nil, err
	}

	var sc storedChocoRepoConfig
	if err := json.Unmarshal([]byte(raw), &sc); err != nil {
		return nil, err
	}
	plainKey, err := s.decryptSecret(sc.APIKeyEncrypted)
	if err != nil {
		return nil, fmt.Errorf("decrypt choco api key: %w", err)
	}
	return &ChocoRepoSettings{
		Enabled:            sc.Enabled,
		RepoURL:            sc.RepoURL,
		APIKey:             plainKey,
		HasAPIKey:          plainKey != "",
		InsecureSkipVerify: sc.InsecureSkipVerify,
		AutoStampVersion:   sc.AutoStampVersion,
		UpdatedAt:          &updatedAt,
	}, nil
}

func (s *Store) SaveChocoRepoSettings(in *ChocoRepoSettings, newAPIKey string, updateAPIKey bool) (*ChocoRepoSettings, error) {
	cur, err := s.GetChocoRepoSettings()
	if err != nil {
		return nil, err
	}
	keyToStore := cur.APIKey
	if updateAPIKey {
		keyToStore = strings.TrimSpace(newAPIKey)
	}
	encKey, err := s.encryptSecret(keyToStore)
	if err != nil {
		return nil, err
	}
	repoURL := strings.TrimRight(strings.TrimSpace(in.RepoURL), "/")
	if in.Enabled {
		if repoURL == "" {
			return nil, errors.New("bei aktiviertem Chocolatey-Push ist die Repository-URL erforderlich")
		}
		if !strings.HasPrefix(strings.ToLower(repoURL), "https://") && !strings.HasPrefix(strings.ToLower(repoURL), "http://") {
			return nil, errors.New("Repository-URL muss mit https:// oder http:// beginnen")
		}
		if keyToStore == "" {
			return nil, errors.New("bei aktiviertem Chocolatey-Push ist ein API-Key erforderlich")
		}
	}
	sc := storedChocoRepoConfig{
		Enabled:            in.Enabled,
		RepoURL:            repoURL,
		APIKeyEncrypted:    encKey,
		InsecureSkipVerify: in.InsecureSkipVerify,
		AutoStampVersion:   in.AutoStampVersion,
	}
	b, err := json.Marshal(sc)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	_, err = s.DB.Exec(`
		INSERT INTO system_settings (key, value, updated_at)
		VALUES ('choco_repo_config', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		string(b), now,
	)
	if err != nil {
		return nil, err
	}
	return s.GetChocoRepoSettings()
}

// ListProjectRecipients returns all active users with an email address who have at least viewer access on projectID.
func (s *Store) ListProjectRecipients(projectID string) ([]User, error) {
	users, err := s.ListUsers()
	if err != nil {
		return nil, err
	}
	out := []User{}
	seen := map[string]bool{}
	for _, u := range users {
		email := strings.ToLower(strings.TrimSpace(u.Email))
		if !u.IsActive || email == "" || !strings.Contains(email, "@") || seen[email] {
			continue
		}
		eff := s.ResolveUserProjectRole(&u, projectID)
		if RoleRank(eff) >= RoleRank(RoleViewer) {
			seen[email] = true
			out = append(out, u)
		}
	}
	return out, nil
}

// GetPreferredProjectRelease returns the active release on a production target (or any target) if not archived,
// falling back to the newest non-archived release of the project.
func (s *Store) GetPreferredProjectRelease(projectID string) (*Release, error) {
	targets, _ := s.ListTargetsByProject(projectID)
	// Prefer production target active release first
	for _, pass := range []bool{true, false} {
		for _, t := range targets {
			if pass && !strings.EqualFold(t.Environment, "production") {
				continue
			}
			if t.ActiveReleaseID != nil && *t.ActiveReleaseID != "" {
				if rel, err := s.GetReleaseByID(*t.ActiveReleaseID); err == nil && rel.Status != "archived" {
					return rel, nil
				}
			}
		}
	}
	releases, err := s.ListReleases(projectID)
	if err != nil {
		return nil, err
	}
	for _, rel := range releases {
		if rel.Status != "archived" {
			rCopy := rel
			return &rCopy, nil
		}
	}
	return nil, sql.ErrNoRows
}

// --- Sidebar Presence & Activity Queries ---

func (s *Store) TouchClientConnection(tok *APIToken, clientKind, clientVersion, clientHost, clientUser, ip string) {
	if tok == nil {
		return
	}
	if clientKind == "" {
		clientKind = "tray"
	}
	hostKey := strings.ToLower(strings.TrimSpace(clientHost))
	userKey := strings.ToLower(strings.TrimSpace(clientUser))
	ipTrim := strings.TrimSpace(ip)
	identSeed := tok.ID + "|" + clientKind + "|" + hostKey + "|" + userKey
	if hostKey == "" {
		identSeed += "|" + ipTrim
	}
	sum := sha256.Sum256([]byte(identSeed))
	id := hex.EncodeToString(sum[:12])
	now := time.Now().UTC()

	_, _ = s.DB.Exec(`
		INSERT INTO client_connections (id, token_id, token_name, token_role, client_kind, client_version, client_host, client_user, ip_address, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			token_name     = excluded.token_name,
			token_role     = excluded.token_role,
			client_kind    = excluded.client_kind,
			client_version = CASE WHEN excluded.client_version != '' THEN excluded.client_version ELSE client_connections.client_version END,
			client_host    = CASE WHEN excluded.client_host != '' THEN excluded.client_host ELSE client_connections.client_host END,
			client_user    = CASE WHEN excluded.client_user != '' THEN excluded.client_user ELSE client_connections.client_user END,
			ip_address     = CASE WHEN excluded.ip_address != '' THEN excluded.ip_address ELSE client_connections.ip_address END,
			last_seen_at   = excluded.last_seen_at`,
		id, tok.ID, tok.Name, tok.Role, clientKind, strings.TrimSpace(clientVersion), strings.TrimSpace(clientHost), strings.TrimSpace(clientUser), ipTrim, now)
}

func (s *Store) ListOnlineUsers(within time.Duration) ([]OnlineUser, error) {
	if within <= 0 {
		within = 5 * time.Minute
	}
	cutoff := time.Now().UTC().Add(-within)
	rows, err := s.DB.Query(`
		SELECT u.id, u.username, u.display_name, u.role,
		       COALESCE(MAX(s.ip_address), ''),
		       MAX(COALESCE(s.last_seen_at, s.created_at)) AS seen_at
		FROM sessions s
		JOIN users u ON u.id = s.user_id
		WHERE u.is_active = 1
		  AND s.expires_at > ?
		  AND COALESCE(s.last_seen_at, s.created_at) >= ?
		GROUP BY u.id, u.username, u.display_name, u.role
		ORDER BY seen_at DESC`,
		time.Now().UTC(), cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []OnlineUser{}
	for rows.Next() {
		var item OnlineUser
		var seenRaw any
		if err := rows.Scan(&item.UserID, &item.Username, &item.DisplayName, &item.Role, &item.IPAddress, &seenRaw); err != nil {
			continue
		}
		item.LastSeenAt = parseSQLiteTime(seenRaw)
		out = append(out, item)
	}
	return out, nil
}

func (s *Store) ListTrayConnections(maxAge time.Duration, onlineThreshold time.Duration) ([]TrayClientStatus, error) {
	if maxAge <= 0 {
		maxAge = 24 * time.Hour
	}
	if onlineThreshold <= 0 {
		onlineThreshold = 3 * time.Minute
	}
	now := time.Now().UTC()
	cutoff := now.Add(-maxAge)
	onlineCutoff := now.Add(-onlineThreshold)

	rows, err := s.DB.Query(`
		SELECT c.id, c.token_id, c.token_name, c.token_role, c.client_kind,
		       c.client_version, c.client_host, c.client_user, c.ip_address, c.last_seen_at
		FROM client_connections c
		JOIN api_tokens t ON t.id = c.token_id
		WHERE t.is_active = 1 AND c.last_seen_at >= ?
		ORDER BY c.last_seen_at DESC
		LIMIT 25`, cutoff)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TrayClientStatus{}
	for rows.Next() {
		var item TrayClientStatus
		if err := rows.Scan(
			&item.ID, &item.TokenID, &item.TokenName, &item.TokenRole, &item.ClientKind,
			&item.ClientVersion, &item.ClientHost, &item.ClientUser, &item.IPAddress, &item.LastSeenAt,
		); err != nil {
			continue
		}
		item.Online = !item.LastSeenAt.Before(onlineCutoff)
		out = append(out, item)
	}
	return out, nil
}

func (s *Store) ListRecentProjectEdits(limit int) ([]RecentProjectEdit, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.DB.Query(`
		SELECT p.id, p.slug, p.name, p.project_type,
		       COALESCE((SELECT r.version_tag FROM releases r WHERE r.project_id = p.id ORDER BY r.created_at DESC LIMIT 1), '') AS ver_tag,
		       COALESCE((SELECT r.author_name FROM releases r WHERE r.project_id = p.id ORDER BY r.created_at DESC LIMIT 1), p.created_by) AS actor,
		       COALESCE((SELECT r.created_at FROM releases r WHERE r.project_id = p.id ORDER BY r.created_at DESC LIMIT 1), p.updated_at) AS edited_at
		FROM projects p
		ORDER BY edited_at DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RecentProjectEdit{}
	for rows.Next() {
		var item RecentProjectEdit
		var rawTime any
		if err := rows.Scan(&item.ProjectID, &item.Slug, &item.Name, &item.ProjectType, &item.VersionTag, &item.EditedBy, &rawTime); err != nil {
			continue
		}
		item.EditedAt = parseSQLiteTime(rawTime)
		out = append(out, item)
	}
	return out, nil
}

func parseSQLiteTime(v any) time.Time {
	var rawStr string
	switch val := v.(type) {
	case time.Time:
		return val.UTC()
	case string:
		rawStr = val
	case []byte:
		rawStr = string(val)
	}
	if rawStr != "" {
		if idx := strings.Index(rawStr, " m="); idx > 0 {
			rawStr = rawStr[:idx]
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02 15:04:05.999999999 -0700 MST",
			"2006-01-02 15:04:05 -0700 MST",
			"2006-01-02 15:04:05.999999999-07:00",
			"2006-01-02 15:04:05.999999999Z07:00",
			"2006-01-02 15:04:05.999999999",
			"2006-01-02 15:04:05",
		} {
			if t, err := time.Parse(layout, rawStr); err == nil {
				return t.UTC()
			}
		}
	}
	return time.Now().UTC()
}

// --- 4-Hour Activity Digest (Summary Email) ---

type DigestActivity struct {
	Since    time.Time
	Until    time.Time
	Projects []DigestProjectActivity
}

type DigestProjectActivity struct {
	Project           Project
	Deployments       []Deployment
	ChocoPushes       []Release
	PublishedReleases []Release
	PendingDraft      *Release
	AddedFiles        []string
	ModifiedFiles     []string
	DeletedFiles      []string
}

func (s *Store) GetDigestLastSentAt() (*time.Time, error) {
	var raw string
	err := s.DB.QueryRow(`SELECT value FROM system_settings WHERE key = 'digest_last_sent_at'`).Scan(&raw)
	if err == sql.ErrNoRows || strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw))
	if err != nil {
		return nil, err
	}
	utc := t.UTC()
	return &utc, nil
}

func (s *Store) SetDigestLastSentAt(t time.Time) error {
	now := time.Now().UTC()
	val := t.UTC().Format(time.RFC3339Nano)
	_, err := s.DB.Exec(`
		INSERT INTO system_settings (key, value, updated_at)
		VALUES ('digest_last_sent_at', ?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		val, now,
	)
	return err
}

// CollectDigestActivity aggregates productive commits/rollbacks, Chocolatey pushes, and the latest
// open (unsuperseded) draft per project within (since, until], including net file changes.
func (s *Store) CollectDigestActivity(since, until time.Time, includeDrafts, includeDeployments bool) (*DigestActivity, error) {
	since = since.UTC()
	until = until.UTC()
	projects, err := s.ListProjects()
	if err != nil {
		return nil, err
	}
	out := &DigestActivity{
		Since:    since,
		Until:    until,
		Projects: []DigestProjectActivity{},
	}

	for _, proj := range projects {
		var winDeps []Deployment
		deployedRelIDs := map[string]bool{}
		var firstDepPrevID string

		if includeDeployments {
			deps, _ := s.ListDeploymentsByProject(proj.ID, 100)
			for i := len(deps) - 1; i >= 0; i-- {
				d := deps[i]
				if d.Status == "running" || d.Status == "pending" {
					continue
				}
				evTime := d.StartedAt.UTC()
				if d.FinishedAt != nil {
					evTime = d.FinishedAt.UTC()
				}
				if evTime.After(since) && !evTime.After(until) {
					winDeps = append(winDeps, d)
					deployedRelIDs[d.ReleaseID] = true
					if firstDepPrevID == "" && d.PreviousReleaseID != nil {
						firstDepPrevID = *d.PreviousReleaseID
					}
				}
			}
		}

		// ListReleases returns newest first (ORDER BY created_at DESC)
		allRels, _ := s.ListReleases(proj.ID)
		var latestPublishedCreated time.Time
		for _, r := range allRels {
			if r.Status == "published" && r.CreatedAt.UTC().After(latestPublishedCreated) {
				latestPublishedCreated = r.CreatedAt.UTC()
			}
		}

		var chocoPushes []Release
		var pubRels []Release
		seenPub := map[string]bool{}
		var pendingDraft *Release
		var baselineRelID string

		// Find pre-window baseline release (newest release created <= since)
		for _, r := range allRels {
			if !r.CreatedAt.UTC().After(since) {
				baselineRelID = r.ID
				break
			}
		}
		if baselineRelID == "" && firstDepPrevID != "" {
			baselineRelID = firstDepPrevID
		}

		// Walk oldest -> newest for clean chronological release summaries
		for i := len(allRels) - 1; i >= 0; i-- {
			r := allRels[i]
			createdUTC := r.CreatedAt.UTC()
			inWindow := createdUTC.After(since) && !createdUTC.After(until)

			chocoInWindow := false
			if includeDeployments && r.ChocoPushedAt != nil {
				cp := r.ChocoPushedAt.UTC()
				if cp.After(since) && !cp.After(until) {
					chocoInWindow = true
					chocoPushes = append(chocoPushes, r)
				}
			}

			if r.Status != "draft" && ((inWindow && includeDeployments) || deployedRelIDs[r.ID] || chocoInWindow) {
				if !seenPub[r.ID] {
					seenPub[r.ID] = true
					pubRels = append(pubRels, r)
				}
			}

			if includeDrafts && r.Status == "draft" && inWindow {
				// Ignore intermediate drafts that have already been superseded by a newer published release
				if latestPublishedCreated.IsZero() || createdUTC.After(latestPublishedCreated) {
					rCopy := r
					pendingDraft = &rCopy // overwrites older drafts so only the latest open draft is shown
				}
			}
		}

		if len(winDeps) == 0 && len(chocoPushes) == 0 && len(pubRels) == 0 && pendingDraft == nil {
			continue
		}

		// Determine head release for net file-level diff across the 4h window
		headID := ""
		if pendingDraft != nil {
			headID = pendingDraft.ID
		} else if len(pubRels) > 0 {
			headID = pubRels[len(pubRels)-1].ID
		} else if len(winDeps) > 0 {
			headID = winDeps[len(winDeps)-1].ReleaseID
		}

		var addedFiles, modFiles, delFiles []string
		if headID != "" && headID != baselineRelID {
			headFull, errH := s.GetReleaseByID(headID)
			if errH == nil && headFull != nil {
				headM, errHM := manifest.ParseJSON(headFull.ManifestJSON)
				var baseM *manifest.Manifest
				if baselineRelID != "" {
					if baseFull, errB := s.GetReleaseByID(baselineRelID); errB == nil && baseFull != nil {
						baseM, _ = manifest.ParseJSON(baseFull.ManifestJSON)
					}
				}
				if errHM == nil && headM != nil && len(headM.Files) > 0 {
					md := manifest.Diff(baseM, headM)
					for _, f := range md.Added {
						addedFiles = append(addedFiles, f.Path)
					}
					for _, f := range md.Modified {
						modFiles = append(modFiles, f.Path)
					}
					for _, f := range md.Deleted {
						delFiles = append(delFiles, f.Path)
					}
				} else if len(headFull.DiffSummaryJSON) > 2 {
					var fallback manifest.ManifestDiff
					if json.Unmarshal(headFull.DiffSummaryJSON, &fallback) == nil {
						for _, f := range fallback.Added {
							addedFiles = append(addedFiles, f.Path)
						}
						for _, f := range fallback.Modified {
							modFiles = append(modFiles, f.Path)
						}
						for _, f := range fallback.Deleted {
							delFiles = append(delFiles, f.Path)
						}
					}
				}
			}
		}

		out.Projects = append(out.Projects, DigestProjectActivity{
			Project:           proj,
			Deployments:       winDeps,
			ChocoPushes:       chocoPushes,
			PublishedReleases: pubRels,
			PendingDraft:      pendingDraft,
			AddedFiles:        addedFiles,
			ModifiedFiles:     modFiles,
			DeletedFiles:      delFiles,
		})
	}

	return out, nil
}
