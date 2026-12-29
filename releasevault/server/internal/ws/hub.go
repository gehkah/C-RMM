package ws

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/releasevault/releasevault/pkg/protocol"
)

type DeploymentEventHandler interface {
	OnAgentHello(agentID string, hello protocol.HelloPayload)
	OnAgentHeartbeat(agentID string)
	OnDeployLog(chunk protocol.LogChunkPayload)
	OnDeployResult(res protocol.DeployResultPayload)
}

type AgentConn struct {
	AgentID string
	Conn    *websocket.Conn
	sendCh  chan []byte
	closeCh chan struct{}
	once    sync.Once
}

func (ac *AgentConn) Send(data []byte) error {
	select {
	case ac.sendCh <- data:
		return nil
	case <-ac.closeCh:
		return errors.New("agent connection closed")
	case <-time.After(5 * time.Second):
		return errors.New("agent send timeout")
	}
}

func (ac *AgentConn) Close() {
	ac.once.Do(func() {
		close(ac.closeCh)
		_ = ac.Conn.Close()
	})
}

type LogEvent struct {
	Type string `json:"type"` // "log" or "done"
	Line string `json:"line,omitempty"`
	Done bool   `json:"done,omitempty"`
}

type Hub struct {
	mu      sync.RWMutex
	agents  map[string]*AgentConn
	logSubs map[string]map[chan LogEvent]struct{}
	handler DeploymentEventHandler
}

func NewHub(handler DeploymentEventHandler) *Hub {
	return &Hub{
		agents:  make(map[string]*AgentConn),
		logSubs: make(map[string]map[chan LogEvent]struct{}),
		handler: handler,
	}
}

func (h *Hub) IsOnline(agentID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.agents[agentID]
	return ok
}

func (h *Hub) DisconnectAgent(agentID string) {
	h.mu.Lock()
	ac, ok := h.agents[agentID]
	if ok {
		delete(h.agents, agentID)
	}
	h.mu.Unlock()
	if ok && ac != nil {
		ac.Close()
	}
}

func (h *Hub) OnlineAgentIDs() map[string]bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string]bool, len(h.agents))
	for id := range h.agents {
		out[id] = true
	}
	return out
}

func (h *Hub) RegisterAgent(agentID string, conn *websocket.Conn) *AgentConn {
	ac := &AgentConn{
		AgentID: agentID,
		Conn:    conn,
		sendCh:  make(chan []byte, 64),
		closeCh: make(chan struct{}),
	}

	h.mu.Lock()
	if prev, ok := h.agents[agentID]; ok {
		prev.Close()
	}
	h.agents[agentID] = ac
	h.mu.Unlock()

	go h.writeLoop(ac)
	go h.readLoop(ac)
	return ac
}

func (h *Hub) unregister(ac *AgentConn) {
	h.mu.Lock()
	if cur, ok := h.agents[ac.AgentID]; ok && cur == ac {
		delete(h.agents, ac.AgentID)
	}
	h.mu.Unlock()
	ac.Close()
}

func (h *Hub) SendDeployCommand(agentID string, cmd protocol.DeployCommandPayload) error {
	h.mu.RLock()
	ac, ok := h.agents[agentID]
	h.mu.RUnlock()
	if !ok {
		return fmt.Errorf("agent %s is offline", agentID)
	}
	msg, err := protocol.Wrap(protocol.TypeDeployCommand, cmd)
	if err != nil {
		return err
	}
	return ac.Send(msg)
}

func (h *Hub) writeLoop(ac *AgentConn) {
	pingTicker := time.NewTicker(30 * time.Second)
	defer pingTicker.Stop()
	defer h.unregister(ac)

	for {
		select {
		case msg := <-ac.sendCh:
			_ = ac.Conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
			if err := ac.Conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-pingTicker.C:
			_ = ac.Conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := ac.Conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		case <-ac.closeCh:
			return
		}
	}
}

func (h *Hub) readLoop(ac *AgentConn) {
	defer h.unregister(ac)
	ac.Conn.SetReadLimit(16 * 1024 * 1024)
	_ = ac.Conn.SetReadDeadline(time.Now().Add(90 * time.Second))
	ac.Conn.SetPongHandler(func(string) error {
		_ = ac.Conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		return nil
	})

	for {
		_, data, err := ac.Conn.ReadMessage()
		if err != nil {
			return
		}
		_ = ac.Conn.SetReadDeadline(time.Now().Add(90 * time.Second))

		var env protocol.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			log.Printf("[ws] invalid envelope from agent %s: %v", ac.AgentID, err)
			continue
		}
		switch env.Type {
		case protocol.TypeHello:
			var p protocol.HelloPayload
			if err := json.Unmarshal(env.Payload, &p); err == nil && h.handler != nil {
				h.handler.OnAgentHello(ac.AgentID, p)
			}
		case protocol.TypeHeartbeat:
			if h.handler != nil {
				h.handler.OnAgentHeartbeat(ac.AgentID)
			}
			if ack, err := protocol.Wrap(protocol.TypeHeartbeatAck, protocol.HeartbeatPayload{Timestamp: time.Now().UTC()}); err == nil {
				_ = ac.Send(ack)
			}
		case protocol.TypeLogChunk:
			var p protocol.LogChunkPayload
			if err := json.Unmarshal(env.Payload, &p); err == nil && h.handler != nil {
				h.handler.OnDeployLog(p)
			}
		case protocol.TypeDeployResult:
			var p protocol.DeployResultPayload
			if err := json.Unmarshal(env.Payload, &p); err == nil && h.handler != nil {
				h.handler.OnDeployResult(p)
				if ack, err := protocol.Wrap(protocol.TypeDeployResultAck, protocol.DeployResultAckPayload{DeploymentID: p.DeploymentID}); err == nil {
					_ = ac.Send(ack)
				}
			}
		}
	}
}

// --- Live deployment log pub/sub for SSE ---

func (h *Hub) SubscribeLogs(deploymentID string) (chan LogEvent, func()) {
	ch := make(chan LogEvent, 128)
	h.mu.Lock()
	if h.logSubs[deploymentID] == nil {
		h.logSubs[deploymentID] = make(map[chan LogEvent]struct{})
	}
	h.logSubs[deploymentID][ch] = struct{}{}
	h.mu.Unlock()

	cancel := func() {
		h.mu.Lock()
		if subs, ok := h.logSubs[deploymentID]; ok {
			delete(subs, ch)
			if len(subs) == 0 {
				delete(h.logSubs, deploymentID)
			}
		}
		h.mu.Unlock()
	}
	return ch, cancel
}

func (h *Hub) BroadcastLog(deploymentID, line string) {
	h.mu.RLock()
	subs := h.logSubs[deploymentID]
	for ch := range subs {
		select {
		case ch <- LogEvent{Type: "log", Line: line}:
		default:
		}
	}
	h.mu.RUnlock()
}

func (h *Hub) BroadcastDone(deploymentID string) {
	h.mu.RLock()
	subs := h.logSubs[deploymentID]
	for ch := range subs {
		select {
		case ch <- LogEvent{Type: "done", Done: true}:
		default:
		}
	}
	h.mu.RUnlock()
}
