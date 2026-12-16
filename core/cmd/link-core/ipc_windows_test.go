package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

var errEmptyFrame = errors.New("empty frame")

func testPipeName(t *testing.T) string {
	t.Helper()
	safe := strings.NewReplacer("/", "_", " ", "_", `\`, "_").Replace(t.Name())
	return `\\.\pipe\LinkVPN.Test.` + safe + `.` + strconv.FormatInt(time.Now().UnixNano(), 10)
}

// startTestIpc wires a hub to a real pipe server on a unique test name and
// runs the accept loop in the background.
func startTestIpc(t *testing.T, connectFn func(ctx context.Context, req Request, onConnected func()) error, sid string) (*serviceHub, *ipcServer) {
	t.Helper()
	hub := newServiceHub(context.Background(), connectFn)
	server := newIpcServer(testPipeName(t), hub)
	server.sidFunc = func(windows.Handle) (string, error) { return sid, nil }
	hub.setBroadcast(server.broadcast)
	go func() { _ = server.serve(context.Background()) }()
	t.Cleanup(server.close)
	return hub, server
}

func useHubSink(t *testing.T, hub *serviceHub) {
	t.Helper()
	previousSink := emitSink
	t.Cleanup(func() { emitSink = previousSink })
	setEmitSink(hub.sink)
}

type testClient struct {
	file *os.File
}

func dialTestClient(t *testing.T, server *ipcServer) *testClient {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		file, err := os.OpenFile(server.name, os.O_RDWR, 0)
		if err == nil {
			t.Cleanup(func() { file.Close() })
			// A client pipe handle defaults to byte read mode; switch it to
			// message mode so each Read returns exactly one framed message.
			messageMode := uint32(windows.PIPE_READMODE_MESSAGE | windows.PIPE_WAIT)
			if err := windows.SetNamedPipeHandleState(windows.Handle(file.Fd()), &messageMode, nil, nil); err != nil {
				file.Close()
				t.Fatalf("cannot set message read mode: %v", err)
			}
			return &testClient{file: file}
		}
		if time.Now().After(deadline) {
			t.Fatalf("cannot connect to the test pipe: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (c *testClient) write(t *testing.T, frame map[string]any) {
	t.Helper()
	data, err := json.Marshal(frame)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.file.Write(data); err != nil {
		t.Fatal(err)
	}
}

// expectFrame reads frames until one matches; unrelated frames (broadcasts
// and earlier replies) are skipped. The reader goroutine exits as soon as a
// match or error arrives: a synchronous pipe handle deadlocks if a ReadFile is
// pending while a WriteFile runs on it, so the client must never read
// concurrently with writing. Keeping exactly one short-lived reader per call
// preserves the write/read alternation the protocol tests rely on.
func (c *testClient) expectFrame(t *testing.T, timeout time.Duration, match func(map[string]any) bool) map[string]any {
	t.Helper()
	type readResult struct {
		frame map[string]any
		err   error
	}
	done := make(chan readResult, 1)
	go func() {
		buffer := make([]byte, maxIpcFrame)
		for {
			n, err := c.file.Read(buffer)
			if err != nil {
				done <- readResult{nil, err}
				return
			}
			if n == 0 {
				done <- readResult{nil, errEmptyFrame}
				return
			}
			var frame map[string]any
			if json.Unmarshal(buffer[:n], &frame) != nil {
				continue
			}
			if match(frame) {
				done <- readResult{frame, nil}
				return
			}
		}
	}()
	select {
	case result := <-done:
		if result.err != nil {
			t.Fatalf("pipe read failed: %v", result.err)
		}
		return result.frame
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for a matching frame")
	}
	// Unreachable: both cases above terminate (return or t.Fatalf's Goexit).
	// Present only so every path through the function returns.
	return nil
}

func isStatusFor(state string) func(map[string]any) bool {
	return func(frame map[string]any) bool {
		return frame["type"] == "status" && frame["state"] == state
	}
}

func TestIpcHelloBindsAndReportsIdentity(t *testing.T) {
	_, server := startTestIpc(t, func(ctx context.Context, req Request, onConnected func()) error { return nil }, "S-1-5-21-TEST")
	client := dialTestClient(t, server)
	client.write(t, map[string]any{"v": 1, "type": "hello"})
	frame := client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "hello_ok" })
	if frame["service"] != "link-vpn" || frame["version"] != version || frame["pid"] != float64(os.Getpid()) {
		t.Fatalf("hello_ok = %v", frame)
	}
}

func TestIpcForbiddenClientAfterBinding(t *testing.T) {
	_, server := startTestIpc(t, func(ctx context.Context, req Request, onConnected func()) error { return nil }, "S-1-5-21-TEST")
	server.mu.Lock()
	server.boundSid = "S-1-5-21-OTHER-USER"
	server.mu.Unlock()
	client := dialTestClient(t, server)
	client.write(t, map[string]any{"v": 1, "type": "hello"})
	frame := client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "error" })
	if frame["code"] != "forbidden_client" {
		t.Fatalf("forbidden reply = %v", frame)
	}
}

func TestIpcSameIdentityAllowedAfterBinding(t *testing.T) {
	const sid = "S-1-5-21-SAME-USER"
	_, server := startTestIpc(t, func(ctx context.Context, req Request, onConnected func()) error { return nil }, sid)
	server.mu.Lock()
	server.boundSid = sid
	server.mu.Unlock()
	client := dialTestClient(t, server)
	client.write(t, map[string]any{"v": 1, "type": "hello"})
	if frame := client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "hello_ok" }); frame == nil {
		t.Fatal("bound identity was rejected")
	}
}

func TestIpcStrictParsingRejectsUnknownFieldsAndVersions(t *testing.T) {
	for _, test := range []struct {
		name  string
		frame map[string]any
	}{
		{"unknown field", map[string]any{"v": 1, "type": "hello", "extra": true}},
		{"wrong version", map[string]any{"v": 2, "type": "hello"}},
		{"unknown type", map[string]any{"v": 1, "type": "reboot"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, server := startTestIpc(t, func(ctx context.Context, req Request, onConnected func()) error { return nil }, "S-1-5-21-TEST")
			client := dialTestClient(t, server)
			client.write(t, test.frame)
			frame := client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "error" })
			if frame["code"] != "protocol" {
				t.Fatalf("reply = %v, want protocol", frame)
			}
		})
	}
}

func TestIpcCommandBeforeHelloRejected(t *testing.T) {
	_, server := startTestIpc(t, func(ctx context.Context, req Request, onConnected func()) error { return nil }, "S-1-5-21-TEST")
	client := dialTestClient(t, server)
	client.write(t, map[string]any{"v": 1, "type": "status"})
	frame := client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "error" })
	if frame["code"] != "protocol" {
		t.Fatalf("reply = %v, want protocol", frame)
	}
}

func TestIpcStatusCommand(t *testing.T) {
	_, server := startTestIpc(t, func(ctx context.Context, req Request, onConnected func()) error { return nil }, "S-1-5-21-TEST")
	client := dialTestClient(t, server)
	client.write(t, map[string]any{"v": 1, "type": "hello"})
	client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "hello_ok" })
	client.write(t, map[string]any{"v": 1, "type": "status"})
	frame := client.expectFrame(t, 5*time.Second, isStatusFor(hubStateIdle))
	if frame["attempt"] != float64(0) {
		t.Fatalf("status frame = %v", frame)
	}
}

func TestIpcConnectRunsSessionAndDisconnects(t *testing.T) {
	_, server := startTestIpc(t, blockingConnector(t), "S-1-5-21-TEST")
	client := dialTestClient(t, server)
	client.write(t, map[string]any{"v": 1, "type": "hello"})
	client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "hello_ok" })
	client.write(t, map[string]any{"v": 1, "type": "connect", "request": map[string]any{
		"server": "vpn.example:443", "username": "u", "password": "p", "fingerprint": strings.Repeat("a", 64),
	}})
	client.expectFrame(t, 5*time.Second, isStatusFor(hubStateConnected))
	client.write(t, map[string]any{"v": 1, "type": "disconnect"})
	client.expectFrame(t, 5*time.Second, isStatusFor(hubStateIdle))
}

func TestIpcConnectValidationRejectsBadFingerprint(t *testing.T) {
	_, server := startTestIpc(t, blockingConnector(t), "S-1-5-21-TEST")
	client := dialTestClient(t, server)
	client.write(t, map[string]any{"v": 1, "type": "hello"})
	client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "hello_ok" })
	client.write(t, map[string]any{"v": 1, "type": "connect", "request": map[string]any{
		"server": "vpn.example:443", "username": "u", "password": "p", "fingerprint": "not-a-fingerprint",
	}})
	frame := client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "error" })
	if frame["code"] != "invalid_request" {
		t.Fatalf("reply = %v, want invalid_request", frame)
	}
	// The session never started: a valid connect still works afterwards.
	client.write(t, map[string]any{"v": 1, "type": "connect", "request": map[string]any{
		"server": "vpn.example:443", "username": "u", "password": "p", "fingerprint": strings.Repeat("a", 64),
	}})
	client.expectFrame(t, 5*time.Second, isStatusFor(hubStateConnected))
}

// The OS only exposes a pipe client's identity after the server has read data
// from that pipe, so the identity must be resolved after the first frame. This
// test runs the real sidFunc (no stub) end to end, which is what production
// does; stubbed tests cannot catch ordering mistakes here.
func TestIpcRealImpersonationBindsAfterFirstFrame(t *testing.T) {
	hub := newServiceHub(context.Background(), func(ctx context.Context, req Request, onConnected func()) error { return nil })
	server := newIpcServer(testPipeName(t), hub)
	hub.setBroadcast(server.broadcast)
	go func() { _ = server.serve(context.Background()) }()
	t.Cleanup(server.close)
	client := dialTestClient(t, server)
	client.write(t, map[string]any{"v": 1, "type": "hello"})
	frame := client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "hello_ok" })
	if frame["service"] != "link-vpn" {
		t.Fatalf("hello_ok = %v", frame)
	}
}

func TestIpcBroadcastForwardsCoreEvents(t *testing.T) {
	hub := newServiceHub(context.Background(), func(ctx context.Context, req Request, onConnected func()) error { return nil })
	useHubSink(t, hub)
	server := newIpcServer(testPipeName(t), hub)
	server.sidFunc = func(windows.Handle) (string, error) { return "S-1-5-21-TEST", nil }
	hub.setBroadcast(server.broadcast)
	go func() { _ = server.serve(context.Background()) }()
	t.Cleanup(server.close)
	client := dialTestClient(t, server)
	client.write(t, map[string]any{"v": 1, "type": "hello"})
	client.expectFrame(t, 5*time.Second, func(f map[string]any) bool { return f["type"] == "hello_ok" })
	emit("traffic", map[string]any{"sent": 11, "received": 13})
	frame := client.expectFrame(t, 5*time.Second, func(f map[string]any) bool {
		return f["type"] == "event" && f["event"] == "traffic"
	})
	if frame["sent"] != float64(11) || frame["received"] != float64(13) {
		t.Fatalf("event frame = %v", frame)
	}
}
