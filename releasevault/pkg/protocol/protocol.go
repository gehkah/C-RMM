package protocol

import (
	"encoding/json"
	"time"
)

const (
	TypeHello           = "hello"
	TypeHeartbeat       = "heartbeat"
	TypeHeartbeatAck    = "heartbeat_ack"
	TypeDeployCommand   = "deploy_command"
	TypeLogChunk        = "log_chunk"
	TypeDeployResult    = "deploy_result"
	TypeDeployResultAck = "deploy_result_ack"
)

// Envelope wraps all WebSocket messages between Control Plane and Agents.
type Envelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload"`
}

func Wrap(msgType string, v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Envelope{Type: msgType, Payload: raw})
}

type HelloPayload struct {
	Hostname     string   `json:"hostname"`
	OS           string   `json:"os"`
	Arch         string   `json:"arch"`
	AgentVersion string   `json:"agent_version"`
	Capabilities []string `json:"capabilities"`
}

type HeartbeatPayload struct {
	Timestamp time.Time `json:"timestamp"`
}

type TargetConfig struct {
	Strategy               string   `json:"strategy"` // "symlink", "mirror_snapshot", "docker_compose"
	DeployRoot             string   `json:"deploy_root"`
	SharedPaths            []string `json:"shared_paths"`
	ProtectedPaths         []string `json:"protected_paths"`
	PreSwitchCmd           string   `json:"pre_switch_cmd"`
	PostSwitchCmd          string   `json:"post_switch_cmd"`
	HealthcheckType        string   `json:"healthcheck_type"` // "none", "http", "tcp", "command"
	HealthcheckTarget      string   `json:"healthcheck_target"`
	HealthcheckTimeout     int      `json:"healthcheck_timeout"` // seconds
	HealthcheckRetries     int      `json:"healthcheck_retries"`
	HealthcheckInsecureTLS bool     `json:"healthcheck_insecure_tls,omitempty"`
	AutoRollback           bool     `json:"auto_rollback"`
	KeepReleases           int      `json:"keep_releases"`
	ComposeFile            string   `json:"compose_file,omitempty"`
	UsePreSnapshotBackup   string   `json:"use_pre_snapshot_backup,omitempty"` // optional backup file for mirror restore
}

type DeployCommandPayload struct {
	DeploymentID  string       `json:"deployment_id"`
	Action        string       `json:"action"` // "deploy" or "restore"
	ProjectSlug   string       `json:"project_slug"`
	TargetID      string       `json:"target_id"`
	ReleaseID     string       `json:"release_id"`
	VersionTag    string       `json:"version_tag"`
	ArchivePath   string       `json:"archive_path"` // relative API path e.g. /api/v1/agent/artifacts/{release_id}
	ArchiveSHA256 string       `json:"archive_sha256"`
	Config        TargetConfig `json:"config"`
}

type LogChunkPayload struct {
	DeploymentID string    `json:"deployment_id"`
	Timestamp    time.Time `json:"timestamp"`
	Level        string    `json:"level"` // "info", "warn", "error", "success"
	Message      string    `json:"message"`
}

type DeployResultPayload struct {
	DeploymentID       string   `json:"deployment_id"`
	Status             string   `json:"status"` // "active", "rolled_back", "failed"
	RolledBackToID     string   `json:"rolled_back_to_id,omitempty"`
	RolledBackToTag    string   `json:"rolled_back_to_tag,omitempty"`
	ErrorMessage       string   `json:"error_message,omitempty"`
	PreSnapshotBackup  string   `json:"pre_snapshot_backup,omitempty"`
	DriftDetectedFiles []string `json:"drift_detected_files,omitempty"`
	VerifiedFiles      int      `json:"verified_files"`
	DurationMs         int64    `json:"duration_ms"`
}

type DeployResultAckPayload struct {
	DeploymentID string `json:"deployment_id"`
}
