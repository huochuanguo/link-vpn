package main

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type hubRecorder struct {
	mu     sync.Mutex
	frames []map[string]any
}

func (r *hubRecorder) record(frame map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.frames = append(r.frames, frame)
}

func (r *hubRecorder) snapshot() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]map[string]any(nil), r.frames...)
}

// states lists the state carried by every status frame, in order.
func (r *hubRecorder) states() []string {
	var states []string
	for _, frame := range r.snapshot() {
		if frame["type"] == "status" {
			if state, ok := frame["state"].(string); ok {
				states = append(states, state)
			}
		}
	}
	return states
}

func (r *hubRecorder) containsState(state string) bool {
	for _, current := range r.states() {
		if current == state {
			return true
		}
	}
	return false
}

func newTestHub(t *testing.T, connectFn func(ctx context.Context, req Request, onConnected func()) error) (*serviceHub, *hubRecorder) {
	t.Helper()
	previousSink := emitSink
	t.Cleanup(func() { emitSink = previousSink })
	recorder := &hubRecorder{}
	hub := newServiceHub(context.Background(), connectFn)
	hub.setBroadcast(recorder.record)
	setEmitSink(hub.sink)
	return hub, recorder
}

func testRequest() Request {
	return Request{Server: "vpn.example:443", Username: "synthetic-user", Password: "synthetic-secret", Fingerprint: strings.Repeat("a", 64)}
}

// waitForFrames polls the recorder until predicate matches or timeout.
func waitForFrames(recorder *hubRecorder, timeout time.Duration, predicate func(map[string]any) bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, frame := range recorder.snapshot() {
			if predicate(frame) {
				return true
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

func statusIs(state string) func(map[string]any) bool {
	return func(frame map[string]any) bool {
		return frame["type"] == "status" && frame["state"] == state
	}
}

func blockingConnector(t *testing.T) func(ctx context.Context, req Request, onConnected func()) error {
	t.Helper()
	return func(ctx context.Context, req Request, onConnected func()) error {
		onConnected()
		<-ctx.Done()
		return nil
	}
}

func TestHubConnectsThenDisconnects(t *testing.T) {
	hub, recorder := newTestHub(t, blockingConnector(t))
	if !hub.startConnect(testRequest()) {
		t.Fatal("first connect was rejected")
	}
	if !waitForFrames(recorder, 2*time.Second, statusIs(hubStateConnected)) {
		t.Fatalf("connected state never broadcast; states=%v", recorder.states())
	}
	if snapshot := hub.statusSnapshot(); snapshot["state"] != hubStateConnected || snapshot["attempt"] != 0 {
		t.Fatalf("status snapshot = %v", snapshot)
	}
	hub.disconnect()
	if !waitForFrames(recorder, 2*time.Second, statusIs(hubStateIdle)) {
		t.Fatalf("idle state never broadcast after disconnect; states=%v", recorder.states())
	}
	if !hub.startConnect(testRequest()) {
		t.Fatal("reconnect after disconnect was rejected")
	}
	if !waitForFrames(recorder, 2*time.Second, statusIs(hubStateConnected)) {
		t.Fatalf("second connect never reached connected; states=%v", recorder.states())
	}
	hub.disconnect()
}

func TestHubBusyConnectRejectedWhileActive(t *testing.T) {
	hub, recorder := newTestHub(t, blockingConnector(t))
	hub.startConnect(testRequest())
	if !waitForFrames(recorder, 2*time.Second, statusIs(hubStateConnected)) {
		t.Fatal("connect never completed")
	}
	if hub.startConnect(testRequest()) {
		t.Fatal("a second connect was accepted while the tunnel is active")
	}
	hub.disconnect()
	if !waitForFrames(recorder, 2*time.Second, statusIs(hubStateIdle)) {
		t.Fatal("disconnect never settled")
	}
}

func TestHubRetriesTransientFailuresWithBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		hub, recorder := newTestHub(t, func(ctx context.Context, req Request, onConnected func()) error {
			attempts.Add(1)
			return errors.New("synthetic tunnel failure")
		})
		hub.startConnect(testRequest())
		synctest.Wait()
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts after start = %d, want 1", got)
		}
		// The in-process schedule waits the full interval: 30s, 1m, 2m, 5m.
		for _, step := range []struct {
			sleep time.Duration
			want  int32
		}{
			{30 * time.Second, 2},
			{time.Minute, 3},
			{2 * time.Minute, 4},
			{5 * time.Minute, 5},
		} {
			time.Sleep(step.sleep)
			synctest.Wait()
			if got := attempts.Load(); got != step.want {
				t.Fatalf("attempts after %v backoff = %d, want %d", step.sleep, got, step.want)
			}
		}
		var waits []int
		for _, frame := range recorder.snapshot() {
			if frame["type"] == "status" && frame["state"] == hubStateRetryWait {
				if seconds, ok := frame["seconds"].(int); ok {
					waits = append(waits, seconds)
				}
			}
		}
		// The fifth retry_wait (after attempt 5) is already queued when the
		// test stops driving the clock.
		want := []int{30, 60, 120, 300, 300}
		if len(waits) != len(want) {
			t.Fatalf("retry_wait frames = %v, want %v", waits, want)
		}
		for i := range want {
			if waits[i] != want[i] {
				t.Fatalf("retry_wait frames = %v, want %v", waits, want)
			}
		}
		// Stop the session so its retry timer does not outlive the bubble.
		hub.disconnect()
		synctest.Wait()
	})
}

func TestHubPermanentErrorStopsRetrying(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		hub, recorder := newTestHub(t, func(ctx context.Context, req Request, onConnected func()) error {
			attempts.Add(1)
			emit("error", map[string]any{"code": "authentication_failed"})
			return errors.New("synthetic authentication failure")
		})
		hub.startConnect(testRequest())
		synctest.Wait()
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}
		time.Sleep(serviceRetryWindow + time.Minute)
		synctest.Wait()
		if got := attempts.Load(); got != 1 {
			t.Fatalf("permanent error was retried: attempts = %d", got)
		}
		if !recorder.containsState(hubStateError) {
			t.Fatalf("error state never broadcast; states=%v", recorder.states())
		}
		snapshot := hub.statusSnapshot()
		if snapshot["state"] != hubStateError || snapshot["code"] != "authentication_failed" {
			t.Fatalf("status snapshot = %v", snapshot)
		}
	})
}

func TestHubDisconnectDuringBackoffStopsSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		hub, _ := newTestHub(t, func(ctx context.Context, req Request, onConnected func()) error {
			attempts.Add(1)
			return errors.New("synthetic tunnel failure")
		})
		hub.startConnect(testRequest())
		synctest.Wait()
		if got := attempts.Load(); got != 1 {
			t.Fatalf("attempts = %d, want 1", got)
		}
		hub.disconnect()
		synctest.Wait()
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		if got := attempts.Load(); got != 1 {
			t.Fatalf("cancelled session kept retrying: attempts = %d", got)
		}
		if snapshot := hub.statusSnapshot(); snapshot["state"] != hubStateIdle {
			t.Fatalf("state after cancelled backoff = %v", snapshot)
		}
	})
}

func TestHubManualReconnectAfterExhaustion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var attempts atomic.Int32
		hub, recorder := newTestHub(t, func(ctx context.Context, req Request, onConnected func()) error {
			attempts.Add(1)
			return errors.New("synthetic tunnel failure")
		})
		hub.startConnect(testRequest())
		// Burn through the one-hour window: five-minute intervals dominate.
		for i := 0; i < 13; i++ {
			time.Sleep(6 * time.Minute)
			synctest.Wait()
		}
		if !recorder.containsState(hubStateRetryExhausted) {
			t.Fatalf("retry_exhausted never reached; states=%v", recorder.states())
		}
		attemptsBeforeReconnect := attempts.Load()
		if !hub.startConnect(testRequest()) {
			t.Fatal("manual connect was rejected after exhaustion")
		}
		synctest.Wait()
		// The fresh window runs exactly one attempt before it parks on the
		// first backoff interval; the point is that exhaustion did not block
		// a manual reconnect.
		if got := attempts.Load(); got != attemptsBeforeReconnect+1 {
			t.Fatalf("manual reconnect attempts = %d, want %d (one fresh attempt)", got, attemptsBeforeReconnect+1)
		}
		if !recorder.containsState(hubStateConnecting) {
			t.Fatalf("connecting state never broadcast after manual reconnect; states=%v", recorder.states())
		}
		// Stop the session so its retry timer does not outlive the bubble.
		hub.disconnect()
		synctest.Wait()
	})
}

func TestHubSinkForwardsCoreEventsAsFrames(t *testing.T) {
	_, recorder := newTestHub(t, func(ctx context.Context, req Request, onConnected func()) error { return nil })
	emit("traffic", map[string]any{"sent": 7, "received": 9})
	found := false
	for _, frame := range recorder.snapshot() {
		if frame["type"] == "event" && frame["event"] == "traffic" && frame["sent"] == 7 && frame["received"] == 9 && frame["v"] == 1 {
			found = true
		}
	}
	if !found {
		t.Fatalf("traffic event was not forwarded as an event frame: %v", recorder.snapshot())
	}
}
