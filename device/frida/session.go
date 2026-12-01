package frida

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"
)

const (
	messageCap = 5000
	// drainTimeout bounds one message pull from the driver.
	drainTimeout = 5 * time.Second
)

// Session is one attached process with oracle.js loaded. Safe for concurrent use.
type Session struct {
	m          *Manager
	serial     string
	pkg        string
	id         int // driver-side session id
	pid        int
	spawned    bool
	port       int
	startedAt  time.Time
	javaBridge bool // the agent was loaded with the Java bridge

	mu      sync.Mutex
	closed  bool
	calls   int
	lastSeq int // highest message seq already drained from the driver
	msgs    []Message
}

// Call performs one RPC round trip against the agent's rpc.exports.
func (s *Session) Call(ctx context.Context, export string, args []any) (any, error) {
	if export == "" {
		return nil, errors.New("frida: export is empty")
	}
	if args == nil {
		args = []any{}
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errors.New("frida: session closed")
	}
	s.calls++
	s.mu.Unlock()
	res, err := s.m.driverFor(s.serial).call(ctx, opCall, map[string]any{"session": s.id, "export": export, "args": args})
	if err != nil {
		return nil, err
	}
	var out any
	if err := json.Unmarshal(res, &out); err != nil {
		return nil, errors.New("frida call: malformed driver reply")
	}
	return out, nil
}

// Messages returns the messages with Seq > since, oldest first. The page is cut
// where its JSON size would pass maxBytes, but never left empty: the caller
// continues with the last Seq it received. maxBytes <= 0 means no bound.
func (s *Session) Messages(since, maxBytes int) []Message {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if !closed {
		s.drain()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Message{}
	size := 2
	for _, msg := range s.msgs {
		if msg.Seq <= since {
			continue
		}
		cost := messageSize(msg)
		if maxBytes > 0 && len(out) > 0 && size+cost > maxBytes {
			break
		}
		out = append(out, msg)
		size += cost + 1
	}
	return out
}

// messageSize is the length of msg as JSON.
func messageSize(msg Message) int {
	b, _ := json.Marshal(msg)
	return len(b)
}

// drain pulls new agent messages from the driver into the local buffer. The round
// trip runs without the session lock and under its own deadline: a driver stuck in
// an agent call must never keep Close waiting on the lock. Concurrent drains merge
// idempotently, each skipping what another already took.
func (s *Session) drain() {
	s.mu.Lock()
	last := s.lastSeq
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), drainTimeout)
	defer cancel()
	res, err := s.m.driverFor(s.serial).call(ctx, opMessages, map[string]any{"session": s.id, "since": last})
	if err != nil {
		return // the next Messages call retries
	}
	var batch []struct {
		Seq  int             `json:"seq"`
		Time float64         `json:"time"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(res, &batch); err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range batch {
		b := &batch[i]
		if b.Seq <= s.lastSeq {
			continue
		}
		var data any
		_ = json.Unmarshal(b.Data, &data)
		s.lastSeq = b.Seq
		s.msgs = append(s.msgs, Message{Seq: b.Seq, Time: time.UnixMilli(int64(b.Time * 1000)), Data: data})
	}
	if len(s.msgs) > messageCap {
		s.msgs = append([]Message(nil), s.msgs[len(s.msgs)-messageCap:]...)
	}
}

// Info describes the session.
func (s *Session) Info() SessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return SessionInfo{Serial: s.serial, Pkg: s.pkg, Pid: s.pid, Spawned: s.spawned, Port: s.port, JavaBridge: s.javaBridge, StartedAt: s.startedAt, Calls: s.calls}
}

// Close detaches the session. It is idempotent and always releases the manager slot.
func (s *Session) Close() error {
	s.mu.Lock()
	already := s.closed
	s.closed = true
	s.mu.Unlock()
	s.m.mu.Lock()
	if s.m.sessions[sessionKey{s.serial, s.pkg}] == s {
		delete(s.m.sessions, sessionKey{s.serial, s.pkg})
	}
	s.m.mu.Unlock()
	if already {
		return nil
	}
	return s.detach()
}

// abandon closes the session without a detach request: for one that lost an Attach
// race, or when its driver is being stopped (EOF detaches its sessions itself).
func (s *Session) abandon() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// detach asks the driver to detach; the python side treats an unknown session as
// detached. The deadline keeps a stuck driver from holding the caller.
func (s *Session) detach() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err := s.m.driverFor(s.serial).call(ctx, opDetach, map[string]any{"session": s.id})
	return err
}

func (s *Session) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}
