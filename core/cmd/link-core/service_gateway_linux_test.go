package main

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestGatewayFallbackAcrossServiceRestarts(t *testing.T) {
	path := setupRetryTest(t)
	cache := t.TempDir()
	t.Setenv("CACHE_DIRECTORY", cache)
	const server = "vpn.example:443"
	var state serviceRetryState
	pin := strings.Repeat("a", 64)
	peer := net.ParseIP("192.0.2.10")
	fresh := net.ParseIP("192.0.2.11")
	synctest.Test(t, func(t *testing.T) {
		state.saveGateway(server, pin, peer)
		file := filepath.Join(cache, "gateway.json")
		info, err := os.Stat(file)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("cache missing or readable by others: %v", err)
		}
		data, err := os.ReadFile(file)
		if err != nil || strings.Contains(string(data), "vpn.example") || strings.Contains(string(data), pin) {
			t.Fatal("unexpected cache contents")
		}
		ctx := context.Background()
		// 模拟重启、缓存拨号失败、DNS 恢复、再次解析失败，确认每次优先使用 DNS。
		lookups := 0
		lookup := func(ctx context.Context, host string) ([]net.IPAddr, error) {
			if host != "vpn.example" {
				t.Fatal("gateway hostname changed")
			}
			lookups++
			if lookups == 3 {
				return []net.IPAddr{{IP: fresh}}, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}
		for i := 1; i <= 5; i++ {
			called := false
			code := runServiceConnection(ctx, func(s *serviceRetryState, connected func()) error {
				called = true
				ips, cached, err := resolveGateway(ctx, server, pin, s, lookup)
				switch i {
				case 1, 4:
					if err == nil || cached || len(ips) > 0 {
						t.Fatal("fallback on first failure")
					}
					return err
				case 2, 5:
					if err != nil || !cached || len(ips) != 1 || !ips[0].Equal(peer) || routeAllowed("192.0.2.0/24", ips) {
						t.Fatal("missing or unprotected cached gateway")
					}
				case 3:
					if err != nil || cached || len(ips) != 1 || !ips[0].Equal(fresh) {
						t.Fatal("fresh DNS answer did not take precedence")
					}
				}
				if i == 5 {
					connected()
				}
				return errors.New("synthetic failure")
			})
			if code != 1 || !called || lookups != i {
				t.Fatalf("attempt %d: code=%d lookups=%d", i, code, lookups)
			}
			time.Sleep(serviceRestartDelay)
		}
		if s, err := readServiceRetry(path); err != nil || s.LastDNSFailure != "" || s.Attempts != 0 {
			t.Fatal("connection success did not clear DNS history")
		}
	})
}

func TestGatewayCacheBoundToEndpointAndCertificate(t *testing.T) {
	cache := t.TempDir()
	t.Setenv("CACHE_DIRECTORY", cache)
	const server = "vpn.example:443"
	var state serviceRetryState
	pin := strings.Repeat("b", 64)
	ip := net.ParseIP("192.0.2.42")
	key := gatewayKey(server, pin)
	state.saveGateway(server, pin, ip)
	for _, wrong := range []string{
		gatewayKey("other.example:443", pin), gatewayKey("vpn.example:8443", pin),
		gatewayKey(server, strings.Repeat("c", 64)),
	} {
		if cachedGateway(wrong) != nil {
			t.Fatal("cache reused for a different gateway or certificate")
		}
	}
	path := filepath.Join(cache, "gateway.json")
	for _, entry := range []gatewayEntry{
		{Key: key, IP: ip, SavedAt: time.Now().Add(-gatewayCacheTTL)},
		{Key: key, IP: ip, SavedAt: time.Now().Add(time.Hour)},
		{Key: key, IP: net.ParseIP("127.0.0.1"), SavedAt: time.Now()},
		{Key: key, IP: net.ParseIP("169.254.169.254"), SavedAt: time.Now()},
		{Key: key, IP: net.IPv6unspecified, SavedAt: time.Now()},
	} {
		if err := writePrivateJSON(path, entry); err != nil {
			t.Fatal(err)
		}
		if cachedGateway(key) != nil {
			t.Fatal("unsafe or stale cache used")
		}
	}
	state.saveGateway(server, pin, ip)
	valid, err := os.ReadFile(path)
	if err != nil || !cachedGateway(key).Equal(ip) {
		t.Fatalf("expected a valid cache before corrupting it: %v", err)
	}
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if cachedGateway(key) != nil {
		t.Fatal("world-readable cache accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	for _, data := range []string{"{", string(valid) + strings.Repeat(" ", 1024)} {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if cachedGateway(key) != nil {
			t.Fatal("invalid cache accepted")
		}
	}
	state.saveGateway(server, pin, ip)
	if err := os.Rename(path, path+".other"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".other", path); err != nil {
		t.Fatal(err)
	}
	if cachedGateway(key) != nil {
		t.Fatal("cache followed a symlink")
	}
}

func TestInterruptedAttemptDoesNotPersistPreviousDNSFailure(t *testing.T) {
	path := setupRetryTest(t)
	state := serviceRetryState{Until: time.Now().Add(time.Hour), LastDNSFailure: "key"}
	if err := writeServiceRetry(path, state); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code := runServiceConnection(ctx, func(s *serviceRetryState, _ func()) error {
		pending, err := readServiceRetry(path)
		if err != nil || pending.Attempts != 1 || pending.LastDNSFailure != "" || s.LastDNSFailure != "key" {
			t.Fatalf("unexpected in-flight state: memory=%+v disk=%+v error=%v", s, pending, err)
		}
		cancel()
		return ctx.Err()
	})
	if code != 0 {
		t.Fatalf("canceled connection exit=%d", code)
	}
}

func TestLookupFailureReasonRedactsDetails(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want string
	}{
		{nil, "empty"},
		{context.DeadlineExceeded, "timeout"},
		{&net.DNSError{IsTimeout: true, Name: "private.example"}, "timeout"},
		{&net.DNSError{IsNotFound: true, Name: "private.example"}, "not_found"},
		{&net.DNSError{IsTemporary: true, Server: "192.0.2.42"}, "temporary"},
		{errors.New("private.example"), "lookup_error"},
	} {
		if got := lookupFailureReason(tc.err); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
	}
}

func TestGatewayResolutionCancellationAndDesktopIsolation(t *testing.T) {
	t.Setenv("CACHE_DIRECTORY", t.TempDir())
	const server = "vpn.example:443"
	var state serviceRetryState
	pin := strings.Repeat("a", 64)
	state.saveGateway(server, pin, net.ParseIP("192.0.2.1"))
	fail := func(context.Context, string) ([]net.IPAddr, error) {
		return nil, &net.DNSError{IsTimeout: true}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	state.LastDNSFailure = gatewayKey(server, pin)
	if _, used, err := resolveGateway(ctx, server, pin, &state, fail); used || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled connection used cached gateway")
	}
	for range 2 {
		if _, used, err := resolveGateway(context.Background(), server, pin, nil, fail); used || err == nil {
			t.Fatal("desktop used server fallback")
		}
	}
}
