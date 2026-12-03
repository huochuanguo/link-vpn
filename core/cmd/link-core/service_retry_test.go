package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

func TestServiceRetryIntervalsAndWindow(t *testing.T) {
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
		wait, allowed := state.plan(boot)
		if !allowed || wait+serviceRestartDelay != interval {
			t.Fatalf("attempt %d: wait=%v, allowed=%v, want %v between attempts", state.Attempts+1, wait, allowed, interval)
		}
		state.Attempts++
		failed = boot.Add(wait).Add(10 * time.Second)
	}
	if _, allowed := state.plan(failed.Add(serviceRestartDelay)); allowed {
		t.Fatal("retry was allowed after the one-hour window")
	}
	if _, allowed := (serviceRetryState{Until: start.Add(serviceRestartDelay)}).plan(start.Add(serviceRestartDelay)); allowed {
		t.Fatal("retry was allowed exactly at its deadline")
	}
}

func TestServiceRetryKeepsWindowUntilConnected(t *testing.T) {
	path := setupRetryTest(t)
	synctest.Test(t, func(t *testing.T) {
		failure := errors.New("synthetic connection failure")
		fail := func(func()) error {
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
		code := runServiceConnection(ctx, func(connected func()) error {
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

func TestServiceRetryExpirationStopsWithoutConnecting(t *testing.T) {
	path := setupRetryTest(t)
	state := serviceRetryState{Until: time.Now().Add(time.Minute), Attempts: 3}
	if err := writeServiceRetry(path, state); err != nil {
		t.Fatal(err)
	}
	code := runServiceConnection(context.Background(), func(func()) error {
		t.Fatal("attempted a connection after waiting beyond the deadline")
		return nil
	})
	if code != serviceRetryStopped {
		t.Fatalf("exhausted retry exit=%d", code)
	}
}

func TestServiceRetryCanBeCanceledDuringBackoff(t *testing.T) {
	path := setupRetryTest(t)
	synctest.Test(t, func(t *testing.T) {
		state := serviceRetryState{Until: time.Now().Add(serviceRetryWindow), Attempts: 3}
		if err := writeServiceRetry(path, state); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			time.Sleep(time.Second)
			cancel()
		}()
		code := runServiceConnection(ctx, func(func()) error {
			t.Fatal("attempted a connection after cancellation")
			return nil
		})
		if code != 0 {
			t.Fatalf("canceled retry exit=%d", code)
		}
		assertRetryState(t, path, state.Until, state.Attempts)
	})
}

func TestServiceRetryKeepsExistingPermanentExit(t *testing.T) {
	setupRetryTest(t)
	code := runServiceConnection(context.Background(), func(func()) error {
		emit("error", map[string]any{"code": "authentication_failed"})
		return errors.New("synthetic login failure")
	})
	if code != 78 {
		t.Fatalf("authentication failure exit=%d, want 78", code)
	}
}

func setupRetryTest(t *testing.T) string {
	t.Helper()
	previousMode, previousExit := serviceMode, serviceExitCode
	t.Cleanup(func() { serviceMode, serviceExitCode = previousMode, previousExit })
	serviceMode, serviceExitCode = true, 1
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
