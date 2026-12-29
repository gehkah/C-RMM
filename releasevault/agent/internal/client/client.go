package client

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/releasevault/releasevault/agent/internal/deployer"
	"github.com/releasevault/releasevault/pkg/protocol"
)

const AgentVersion = "1.1.6"

type Config struct {
	ServerURL   string `json:"server_url"`
	Token       string `json:"token"`
	InsecureTLS bool   `json:"insecure_tls"`
}

type Runner struct {
	cfg        Config
	httpClient *http.Client
	writeMu    sync.Mutex
	deployMu   sync.Mutex

	connMu         sync.RWMutex
	activeConn     *websocket.Conn
	pendingMu      sync.Mutex
	pendingResults []protocol.DeployResultPayload
}

func New(cfg Config) *Runner {
	cfg.ServerURL = strings.TrimRight(strings.TrimSpace(cfg.ServerURL), "/")
	cfg.Token = strings.Join(strings.Fields(cfg.Token), "")
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.InsecureTLS},
	}
	return &Runner{
		cfg:        cfg,
		httpClient: &http.Client{Transport: tr, Timeout: 10 * time.Minute},
	}
}

// Run maintains a resilient outbound WebSocket connection until stop is closed.
func (r *Runner) Run(stop <-chan struct{}) {
	backoff := 2 * time.Second
	for {
		select {
		case <-stop:
			return
		default:
		}

		started := time.Now()
		if err := r.connectAndServe(stop); err != nil {
			if time.Since(started) > 10*time.Second {
				backoff = 2 * time.Second
			}
			log.Printf("[agent] Verbindung unterbrochen: %v – neuer Versuch in %v", err, backoff)
		} else {
			backoff = 2 * time.Second
		}

		select {
		case <-stop:
			return
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 15*time.Second {
			backoff = 15 * time.Second
		}
	}
}

func (r *Runner) wsURL() string {
	u := r.cfg.ServerURL
	switch {
	case strings.HasPrefix(u, "https://"):
		u = "wss://" + strings.TrimPrefix(u, "https://")
	case strings.HasPrefix(u, "http://"):
		u = "ws://" + strings.TrimPrefix(u, "http://")
	}
	return u + "/ws/agent"
}

func (r *Runner) setActiveConn(c *websocket.Conn) {
	r.connMu.Lock()
	r.activeConn = c
	r.connMu.Unlock()
}

func (r *Runner) getActiveConn() *websocket.Conn {
	r.connMu.RLock()
	c := r.activeConn
	r.connMu.RUnlock()
	return c
}

func (r *Runner) connectAndServe(stop <-chan struct{}) error {
	dialer := websocket.Dialer{
		HandshakeTimeout: 15 * time.Second,
		TLSClientConfig:  &tls.Config{InsecureSkipVerify: r.cfg.InsecureTLS},
	}
	hdr := http.Header{}
	hdr.Set("Authorization", "Bearer "+r.cfg.Token)

	wsEndpoint := r.wsURL()
	log.Printf("[agent] Verbinde mit %s ...", wsEndpoint)
	conn, resp, err := dialer.Dial(wsEndpoint, hdr)
	if err != nil {
		if resp != nil {
			return fmt.Errorf("dial %s (HTTP %d): %w", wsEndpoint, resp.StatusCode, err)
		}
		return err
	}
	r.setActiveConn(conn)
	defer func() {
		r.connMu.Lock()
		if r.activeConn == conn {
			r.activeConn = nil
		}
		r.connMu.Unlock()
		conn.Close()
	}()
	log.Printf("[agent] Verbunden mit Control Plane (%s/%s)", runtime.GOOS, runtime.GOARCH)

	hostname, _ := os.Hostname()
	if err := r.sendJSON(conn, protocol.TypeHello, protocol.HelloPayload{
		Hostname:     hostname,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		AgentVersion: AgentVersion,
		Capabilities: []string{"symlink", "mirror_snapshot", "docker_compose", "auto_rollback"},
	}); err != nil {
		return err
	}

	// Flush any deployment results that finished while the ReleaseVault container was restarting itself!
	r.flushPendingResults(conn)

	done := make(chan struct{})
	defer close(done)

	// Heartbeat loop + stop watcher
	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if err := r.sendJSON(conn, protocol.TypeHeartbeat, protocol.HeartbeatPayload{Timestamp: time.Now().UTC()}); err != nil {
					_ = conn.Close()
					return
				}
			case <-stop:
				_ = conn.Close()
				return
			case <-done:
				return
			}
		}
	}()

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return err
		}
		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			continue
		}
		switch env.Type {
		case protocol.TypeDeployCommand:
			var cmd protocol.DeployCommandPayload
			if err := json.Unmarshal(env.Payload, &cmd); err != nil {
				log.Printf("[agent] Ungültiger Deploy-Befehl: %v", err)
				continue
			}
			go r.handleDeploy(cmd)
		case protocol.TypeDeployResultAck:
			var ack protocol.DeployResultAckPayload
			if err := json.Unmarshal(env.Payload, &ack); err == nil && ack.DeploymentID != "" {
				r.ackPendingResult(ack.DeploymentID)
			}
		}
	}
}

func (r *Runner) queuePendingResult(res protocol.DeployResultPayload) {
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	for i := range r.pendingResults {
		if r.pendingResults[i].DeploymentID == res.DeploymentID {
			r.pendingResults[i] = res
			return
		}
	}
	r.pendingResults = append(r.pendingResults, res)
}

func (r *Runner) ackPendingResult(deploymentID string) {
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	if len(r.pendingResults) == 0 {
		return
	}
	filtered := r.pendingResults[:0]
	for _, item := range r.pendingResults {
		if item.DeploymentID != deploymentID {
			filtered = append(filtered, item)
		} else {
			log.Printf("[agent] Deployment-Ergebnis (%s -> %s) vom Server bestätigt (ACK).", item.DeploymentID, item.Status)
		}
	}
	r.pendingResults = filtered
}

func (r *Runner) flushPendingResults(conn *websocket.Conn) {
	r.pendingMu.Lock()
	snapshot := append([]protocol.DeployResultPayload(nil), r.pendingResults...)
	r.pendingMu.Unlock()
	for _, res := range snapshot {
		if err := r.sendJSON(conn, protocol.TypeDeployResult, res); err == nil {
			log.Printf("[agent] Gepuffertes Deployment-Ergebnis (%s -> %s) nach Reconnect gesendet (warte auf ACK).", res.DeploymentID, res.Status)
		}
	}
}

func (r *Runner) handleDeploy(cmd protocol.DeployCommandPayload) {
	// Serialize deployments on this host so concurrent jobs never collide
	r.deployMu.Lock()
	defer r.deployMu.Unlock()

	logf := func(level, msg string) {
		log.Printf("[deploy:%s] [%s] %s", cmd.DeploymentID[:min(8, len(cmd.DeploymentID))], strings.ToUpper(level), msg)
		if c := r.getActiveConn(); c != nil {
			_ = r.sendJSON(c, protocol.TypeLogChunk, protocol.LogChunkPayload{
				DeploymentID: cmd.DeploymentID,
				Timestamp:    time.Now().UTC(),
				Level:        level,
				Message:      msg,
			})
		}
	}

	downloadFn := func(archivePath, dstFile string) error {
		url := r.cfg.ServerURL + archivePath
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+r.cfg.Token)
		resp, err := r.httpClient.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		out, err := os.Create(dstFile)
		if err != nil {
			return err
		}
		defer out.Close()
		_, err = io.Copy(out, resp.Body)
		return err
	}

	res := deployer.Execute(cmd, downloadFn, logf)
	// Always retain in pendingResults until explicit TypeDeployResultAck arrives from Control Plane
	// (prevents silent TCP-buffer loss if the Control Plane container restarts right at this moment!)
	r.queuePendingResult(res)
	if c := r.getActiveConn(); c == nil || r.sendJSON(c, protocol.TypeDeployResult, res) != nil {
		log.Printf("[agent] Control Plane wird gerade neu gestartet – Ergebnis für %s bleibt bis zum Reconnect-ACK gepuffert...", cmd.DeploymentID)
	}
}

func (r *Runner) sendJSON(conn *websocket.Conn, msgType string, payload any) error {
	if conn == nil {
		return errors.New("keine aktive WebSocket-Verbindung")
	}
	raw, err := protocol.Wrap(msgType, payload)
	if err != nil {
		return err
	}
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return conn.WriteMessage(websocket.TextMessage, raw)
}
