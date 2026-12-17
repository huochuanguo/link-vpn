package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func serviceCredential(t *testing.T) (string, []byte, []byte) {
	t.Helper()
	directory := t.TempDir()
	request := Request{Server: "vpn.example:443", Username: "synthetic-user", Password: "synthetic-secret", Fingerprint: strings.Repeat("a", 64)}
	data, err := json.MarshalIndent(request, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "master.key"), key, 0400); err != nil {
		t.Fatal(err)
	}
	return directory, data, key
}

func sealTestCredential(t *testing.T, data, key []byte) []byte {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	return aead.Seal(append([]byte(credentialMagic), nonce...), nonce, data, []byte(credentialMagic))
}

func TestServiceReadsOnlyStrictProtectedCredential(t *testing.T) {
	directory, data, key := serviceCredential(t)
	path := filepath.Join(directory, "connection.cred")
	if err := os.WriteFile(path, sealTestCredential(t, data, key), 0600); err != nil {
		t.Fatal(err)
	}
	request, err := readServiceRequest(directory)
	if err != nil || request.Server != "vpn.example:443" || request.Password != "synthetic-secret" {
		t.Fatal("valid encrypted systemd credential was not loaded")
	}
	for _, value := range []string{string(data) + "{}", `{"password":"synthetic-secret","exec":"bad"}`, strings.Repeat("x", 12001)} {
		if err := os.WriteFile(path, sealTestCredential(t, []byte(value), key), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readServiceRequest(directory); err == nil || strings.Contains(err.Error(), "synthetic-secret") {
			t.Fatal("invalid credential accepted or disclosed in error")
		}
	}
	if _, err := readServiceRequest("relative/path"); err == nil {
		t.Fatal("relative credential directory accepted")
	}
}

func TestServiceRejectsTamperingOrUnencryptedCredential(t *testing.T) {
	directory, data, key := serviceCredential(t)
	encrypted := sealTestCredential(t, data, key)
	for _, index := range []int{0, len(credentialMagic) - 1, len(credentialMagic), len(encrypted) - 1} {
		damaged := append([]byte(nil), encrypted...)
		damaged[index] ^= 1
		os.WriteFile(filepath.Join(directory, "connection.cred"), damaged, 0600)
		if _, err := readServiceRequest(directory); err == nil {
			t.Fatal("tampered credential accepted")
		}
	}
	for _, value := range [][]byte{data, encrypted[:len(credentialMagic)+12], {}} {
		os.WriteFile(filepath.Join(directory, "connection.cred"), value, 0600)
		if _, err := readServiceRequest(directory); err == nil {
			t.Fatal("plaintext or truncated credential accepted")
		}
	}
	os.WriteFile(filepath.Join(directory, "connection.cred"), encrypted, 0600)
	os.Chmod(filepath.Join(directory, "master.key"), 0600)
	for _, wrongKey := range [][]byte{make([]byte, 32), make([]byte, 31), make([]byte, 33)} {
		os.WriteFile(filepath.Join(directory, "master.key"), wrongKey, 0600)
		if _, err := readServiceRequest(directory); err == nil {
			t.Fatal("wrong or invalid key accepted")
		}
	}
	os.Remove(filepath.Join(directory, "master.key"))
	if _, err := readServiceRequest(directory); err == nil {
		t.Fatal("missing key accepted")
	}
}

func TestServiceRejectsReadableOrSymlinkCredential(t *testing.T) {
	for _, name := range []string{"connection.cred", "master.key"} {
		t.Run(name, func(t *testing.T) {
			directory, data, key := serviceCredential(t)
			os.WriteFile(filepath.Join(directory, "connection.cred"), sealTestCredential(t, data, key), 0600)
			path := filepath.Join(directory, name)
			for _, mode := range []os.FileMode{0644, 0440} {
				if err := os.Chmod(path, mode); err != nil {
					t.Fatal(err)
				}
				if _, err := readServiceRequest(directory); err == nil {
					t.Fatalf("credential with unprotected mode %04o accepted", mode)
				}
			}
			other := filepath.Join(directory, "other")
			os.Rename(path, other)
			os.Symlink(other, path)
			if _, err := readServiceRequest(directory); err == nil {
				t.Fatal("symlink credential accepted")
			}
		})
	}
}

func TestSystemdCredentialACL(t *testing.T) {
	// The layout produced by systemd 255 for a synthetic DynamicUser (UID 64132).
	acl, err := hex.DecodeString("0200000001000400ffffffff0200040084fa000004000000ffffffff10000400ffffffff20000000ffffffff")
	if err != nil || !isSystemdCredentialACL(acl, 64132) {
		t.Fatal("systemd's per-user read ACL was rejected")
	}
	if isSystemdCredentialACL(acl, 64133) || isSystemdCredentialACL(acl, 0) {
		t.Fatal("ACL for another account was accepted")
	}
	for _, test := range []struct {
		name   string
		offset int
		value  byte
	}{
		{"unsupported format", 0, 3},
		{"named user can write", 14, 6},
		{"root group can read", 22, 4},
		{"mask allows write", 30, 6},
		{"others can read", 38, 4},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := bytes.Clone(acl)
			changed[test.offset] = test.value
			if isSystemdCredentialACL(changed, 64132) {
				t.Fatal("unexpected ACL was accepted")
			}
		})
	}
	if isSystemdCredentialACL(acl[:len(acl)-1], 64132) || isSystemdCredentialACL(append(acl, make([]byte, 8)...), 64132) {
		t.Fatal("truncated ACL or an additional grant was accepted")
	}
}

// The Python suite supplies real cryptography output, including Unicode data,
// and invokes the pure Go test binary on the target distribution.
func TestServicePythonCredential(t *testing.T) {
	directory := os.Getenv("LINK_VPN_TEST_CREDENTIALS")
	if directory == "" {
		t.Skip("run through the Python interoperability test")
	}
	req, err := readServiceRequest(directory)
	if err != nil || req.Server != "vpn.example:8443" || req.Username != "synthetic-user" || req.Password != "synthetic-password-测试" || req.Fingerprint != strings.Repeat("a", 64) || req.AllowLegacy {
		t.Fatal("Python-to-Go credential interoperability failed")
	}
}

func TestSystemdReadyNotification(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify.sock")
	listener, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	notifySystemd("READY=1\nSTATUS=VPN connected")
	listener.SetReadDeadline(time.Now().Add(time.Second))
	buffer := make([]byte, 256)
	n, _, err := listener.ReadFromUnix(buffer)
	if err != nil || string(buffer[:n]) != "READY=1\nSTATUS=VPN connected" {
		t.Fatal("readiness notification was not delivered")
	}
}

func TestServiceEmitSuppressesTrafficAndStopsRetryingUntrustedIdentity(t *testing.T) {
	previousExit := serviceExitCode
	previousOutput := os.Stdout
	previousSink := emitSink
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		os.Stdout = previousOutput
		serviceExitCode = previousExit
		emitSink = previousSink
		reader.Close()
		writer.Close()
	}()
	serviceExitCode, os.Stdout, emitSink = 1, writer, serviceEmit
	emit("traffic", map[string]any{"sent": 42})
	emit("error", map[string]any{"code": "certificate_changed"})
	writer.Close()
	output, _ := io.ReadAll(reader)
	if strings.Contains(string(output), "traffic") || serviceExitCode != 78 {
		t.Fatal("service journal flooded or certificate change would be retried")
	}
	if permanentServiceError("resolve_failed") || permanentServiceError("connection_lost") || !permanentServiceError("authentication_failed") {
		t.Fatal("incorrect retry policy")
	}
}

func TestSystemdRetryIntervalsAndWindow(t *testing.T) {
	start := time.Date(2026, 12, 3, 1, 56, 36, 0, time.UTC)
	state := serviceRetryState{Until: start.Add(serviceRetryWindow)}
	failed := start
	attempts := []time.Duration{
		30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute,
		5 * time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute,
		5 * time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute, 5 * time.Minute,
	}
	for _, interval := range attempts {
		boot := failed.Add(serviceRestartDelay)
		wait, restart := state.planSystemd(boot)
		if restart || wait+serviceRestartDelay != interval {
			t.Fatalf("attempt %d: wait=%v, restart=%v, want %v between attempts", state.Attempts+1, wait, restart, interval)
		}
		state.Attempts++
		failed = boot.Add(wait).Add(10 * time.Second)
	}
	boot := failed.Add(serviceRestartDelay)
	if wait, restart := state.planSystemd(boot); !restart || !boot.Add(wait+serviceRestartDelay).Equal(state.Until) {
		t.Fatalf("full restart not scheduled at window boundary: wait=%v restart=%v", wait, restart)
	}
	if wait, restart := state.planSystemd(state.Until); !restart || wait != 0 {
		t.Fatal("expired retry window did not trigger restart")
	}
}

func TestServiceRetryKeepsWindowUntilConnected(t *testing.T) {
	path := setupRetryTest(t)
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("synthetic connection failure")
		fail := func(*serviceRetryState, func()) error {
			time.Sleep(10 * time.Second)
			return failure
		}
		ctx := context.Background()
		if code := runServiceConnection(ctx, fail); code != 1 {
			t.Fatalf("initial failure exit=%d", code)
		}
		until := time.Now().Add(serviceRetryWindow)
		assertRetryState(t, path, until, 0)
		time.Sleep(serviceRestartDelay)
		if code := runServiceConnection(ctx, fail); code != 1 {
			t.Fatalf("first retry exit=%d", code)
		}
		assertRetryState(t, path, until, 1)
		time.Sleep(serviceRestartDelay)
		secondBoot := time.Now()
		code := runServiceConnection(ctx, func(_ *serviceRetryState, connected func()) error {
			if elapsed := time.Since(secondBoot); elapsed != 30*time.Second {
				t.Fatalf("second retry supplemental wait=%v", elapsed)
			}
			assertRetryState(t, path, until, 2)
			connected()
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("ready connection did not clear retry state: %v", err)
			}
			time.Sleep(2 * time.Hour)
			return failure
		})
		if code != 1 {
			t.Fatalf("connection lost exit=%d", code)
		}
		assertRetryState(t, path, time.Now().Add(serviceRetryWindow), 0)
	})
}

func TestServiceRetryRestartsOnceThenKeepsTryingUntilConnected(t *testing.T) {
	path := setupRetryTest(t)
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		failure := errors.New("synthetic failure")
		start := time.Now()
		state := serviceRetryState{Until: start.Add(time.Hour)}
		if err := writeServiceRetry(path, state); err != nil {
			t.Fatal(err)
		}
		// 复现实际故障：一次解析占用 10 秒，首小时共重试 13 次。
		var attempts, restarts int
		for i := 0; i < 32; i++ {
			time.Sleep(serviceRestartDelay)
			called := false
			code := runServiceConnection(ctx, func(s *serviceRetryState, connected func()) error {
				called = true
				attempts++
				if attempts > 13 {
					want := time.Hour + time.Duration(attempts-14)*(30*time.Minute+10*time.Second)
					if !s.Slow || s.Attempts != attempts-13 || time.Since(start) != want || s.LastDNSFailure != "key" {
						t.Fatalf("attempt %d at %v, want %v: %+v", attempts, time.Since(start), want, s)
					}
				}
				if attempts == 31 {
					connected()
					if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("slow state not cleared on connection: %v", err)
					}
					time.Sleep(2 * time.Hour)
				} else {
					s.LastDNSFailure = "key"
					time.Sleep(10 * time.Second)
				}
				return failure
			})
			if code != 1 {
				t.Fatalf("unexpected exit %d", code)
			}
			if !called {
				restarts++
				if attempts != 13 || time.Since(start) != time.Hour-serviceRestartDelay {
					t.Fatal("restart triggered out of sequence")
				}
			}
		}
		if attempts != 31 || restarts != 1 {
			t.Fatalf("attempts=%d restarts=%d", attempts, restarts)
		}
		assertRetryState(t, path, time.Now().Add(time.Hour), 0)
	})
}

func TestServiceRetryCanBeCanceledDuringBackoff(t *testing.T) {
	path := setupRetryTest(t)
	synctest.Test(t, func(t *testing.T) {
		for _, state := range []serviceRetryState{
			{Until: time.Now().Add(serviceRetryWindow), Attempts: 3},
			{Until: time.Now().Add(2 * time.Minute), Attempts: 13},
			{Slow: true, Attempts: 1},
		} {
			if err := writeServiceRetry(path, state); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() {
				time.Sleep(time.Second)
				cancel()
			}()
			code := runServiceConnection(ctx, func(*serviceRetryState, func()) error {
				t.Fatal("attempted a connection after cancellation")
				return nil
			})
			if code != 0 {
				t.Fatalf("canceled retry exit=%d", code)
			}
			assertRetryState(t, path, state.Until, state.Attempts)
		}
	})
}

func TestServiceRetryKeepsExistingPermanentExit(t *testing.T) {
	for _, reason := range []string{"authentication_failed", "certificate_changed", "certificate_expired", "invalid_request"} {
		t.Run(reason, func(t *testing.T) {
			path := setupRetryTest(t)
			if err := writeServiceRetry(path, serviceRetryState{Slow: true}); err != nil {
				t.Fatal(err)
			}
			code := runServiceConnection(context.Background(), func(*serviceRetryState, func()) error {
				emit("error", map[string]any{"code": reason})
				return errors.New("synthetic permanent failure")
			})
			if code != 78 {
				t.Fatalf("permanent failure exit=%d, want 78", code)
			}
		})
	}
}

func setupRetryTest(t *testing.T) string {
	t.Helper()
	previousSink, previousExit := emitSink, serviceExitCode
	t.Cleanup(func() { emitSink, serviceExitCode = previousSink, previousExit })
	emitSink, serviceExitCode = serviceEmit, 1
	dir := t.TempDir()
	t.Setenv("RUNTIME_DIRECTORY", dir)
	t.Setenv("NOTIFY_SOCKET", "")
	return filepath.Join(dir, "retry.json")
}

func assertRetryState(t *testing.T, path string, until time.Time, attempts int) {
	t.Helper()
	actual, err := readServiceRetry(path)
	if err != nil || !actual.Until.Equal(until) || actual.Attempts != attempts {
		t.Fatalf("retry state=%+v, error=%v, want until=%v attempts=%d", actual, err, until, attempts)
	}
}
