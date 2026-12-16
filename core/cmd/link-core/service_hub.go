package main

import (
	"context"
	"sync"
	"time"
)

// Service-level states reported to the desktop client. The core's own event
// vocabulary (status/certificate/connected/traffic/error/stopped) travels
// unchanged as event frames; these states describe the session around them.
const (
	hubStateIdle           = "idle"
	hubStateConnecting     = "connecting"
	hubStateConnected      = "connected"
	hubStateRetryWait      = "retry_wait"
	hubStateRetryExhausted = "retry_exhausted"
	hubStateError          = "error"
)

// serviceHub owns the single tunnel session of the resident Windows service:
// one connection at a time, in-process retries on the shared backoff schedule,
// and every state change broadcast to pipe clients. State is memory-only: a
// service restart begins a fresh window and nothing sensitive reaches disk.
type serviceHub struct {
	rootCtx   context.Context
	connectFn func(ctx context.Context, req Request, onConnected func()) error
	emitFn    func(event string, fields map[string]any)

	mu            sync.Mutex
	broadcast     func(frame map[string]any)
	state         string
	retry         serviceRetryState
	lastErrorCode string
	sessionCancel context.CancelFunc
	sessions      sync.WaitGroup
}

func newServiceHub(rootCtx context.Context, connectFn func(ctx context.Context, req Request, onConnected func()) error) *serviceHub {
	return &serviceHub{rootCtx: rootCtx, connectFn: connectFn, emitFn: emit, state: hubStateIdle}
}

// setBroadcast wires the hub to its transport. It is called once during
// startup, before any goroutine can emit or connect.
func (h *serviceHub) setBroadcast(broadcast func(frame map[string]any)) {
	h.broadcast = broadcast
}

// sink forwards every core event to clients and remembers the last error code
// so the retry loop can tell permanent failures from transient ones.
func (h *serviceHub) sink(fields map[string]any) {
	if event, _ := fields["event"].(string); event == "error" {
		code, _ := fields["code"].(string)
		h.mu.Lock()
		h.lastErrorCode = code
		h.mu.Unlock()
	}
	frame := make(map[string]any, len(fields)+2)
	frame["v"] = 1
	frame["type"] = "event"
	for key, value := range fields {
		frame[key] = value
	}
	h.mu.Lock()
	broadcast := h.broadcast
	h.mu.Unlock()
	if broadcast != nil {
		broadcast(frame)
	}
}

// statusSnapshot renders the current state for a status command reply.
func (h *serviceHub) statusSnapshot() map[string]any {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.statusFrameLocked()
}

func (h *serviceHub) statusFrameLocked() map[string]any {
	frame := map[string]any{"v": 1, "type": "status", "state": h.state, "attempt": h.retry.Attempts}
	if (h.state == hubStateError || h.state == hubStateRetryExhausted) && h.lastErrorCode != "" {
		frame["code"] = h.lastErrorCode
	}
	return frame
}

// transition moves the state machine and broadcasts the new status. Extras
// merge into the frame (for example the retry_wait seconds countdown).
func (h *serviceHub) transition(state string, extras map[string]any) {
	h.mu.Lock()
	h.state = state
	frame := h.statusFrameLocked()
	for key, value := range extras {
		frame[key] = value
	}
	broadcast := h.broadcast
	h.mu.Unlock()
	if broadcast != nil {
		broadcast(frame)
	}
}

// startConnect begins a session. Every connect frame is an explicit user
// intent: it opens a fresh retry window instead of inheriting a previous
// session's backoff or exhaustion. It reports false while a session already
// occupies the tunnel.
func (h *serviceHub) startConnect(req Request) bool {
	h.mu.Lock()
	if h.rootCtx.Err() != nil {
		// The service is stopping; no new session may outlive it.
		h.mu.Unlock()
		return false
	}
	switch h.state {
	case hubStateConnecting, hubStateConnected, hubStateRetryWait:
		h.mu.Unlock()
		return false
	}
	h.state = hubStateConnecting
	h.retry = serviceRetryState{}
	h.lastErrorCode = ""
	ctx, cancel := context.WithCancel(h.rootCtx)
	h.sessionCancel = cancel
	h.mu.Unlock()
	h.transition(hubStateConnecting, nil)
	h.sessions.Add(1)
	go h.runSession(ctx, req)
	return true
}

// disconnect cancels the active session; runRequest unwinds and removes its
// routes before the session goroutine exits.
func (h *serviceHub) disconnect() {
	h.mu.Lock()
	cancel := h.sessionCancel
	h.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (h *serviceHub) waitSessions() { h.sessions.Wait() }

func (h *serviceHub) runSession(ctx context.Context, req Request) {
	defer h.sessions.Done()
	defer func() {
		h.mu.Lock()
		h.sessionCancel = nil
		h.mu.Unlock()
	}()
	for {
		h.mu.Lock()
		wait, allowed := h.retry.plan(time.Now(), 0)
		h.mu.Unlock()
		if !allowed {
			h.failSessionExhausted()
			return
		}
		if wait > 0 {
			h.transition(hubStateRetryWait, map[string]any{"seconds": int(wait.Seconds())})
			if waitForServiceRetry(ctx, wait) != nil {
				h.transition(hubStateIdle, nil)
				return
			}
		}
		h.mu.Lock()
		if h.retry.Until.IsZero() {
			h.retry.Until = time.Now().Add(serviceRetryWindow)
		} else {
			if !time.Now().Before(h.retry.Until) {
				h.mu.Unlock()
				h.failSessionExhausted()
				return
			}
			h.retry.Attempts++
		}
		h.lastErrorCode = ""
		h.mu.Unlock()
		err := h.connectFn(ctx, req, func() {
			h.mu.Lock()
			h.retry = serviceRetryState{}
			h.lastErrorCode = ""
			h.mu.Unlock()
			h.transition(hubStateConnected, nil)
		})
		if err == nil || ctx.Err() != nil {
			// The session context was cancelled: explicit disconnect or service stop.
			h.transition(hubStateIdle, nil)
			return
		}
		h.mu.Lock()
		permanent := permanentServiceError(h.lastErrorCode)
		firstAttempt := h.retry.Attempts == 0
		h.mu.Unlock()
		if permanent {
			h.transition(hubStateError, nil)
			return
		}
		if firstAttempt {
			// Mirror the Linux service: a failed first attempt or a lost tunnel
			// restarts the one-hour window from the failure moment.
			h.mu.Lock()
			h.retry.Until = time.Now().Add(serviceRetryWindow)
			h.mu.Unlock()
		}
		// Transient failure: loop around to the next backoff slot.
	}
}

func (h *serviceHub) failSessionExhausted() {
	h.mu.Lock()
	attempts := h.retry.Attempts
	h.mu.Unlock()
	h.emitFn("error", map[string]any{"code": "retry_exhausted", "attempts": attempts, "window_seconds": int(serviceRetryWindow.Seconds())})
	h.transition(hubStateRetryExhausted, nil)
}
