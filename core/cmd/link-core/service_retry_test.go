package main

import (
	"testing"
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
		wait, allowed := state.plan(boot, serviceRestartDelay)
		if !allowed || wait+serviceRestartDelay != interval {
			t.Fatalf("attempt %d: wait=%v, allowed=%v, want %v between attempts", state.Attempts+1, wait, allowed, interval)
		}
		state.Attempts++
		failed = boot.Add(wait).Add(10 * time.Second)
	}
	if _, allowed := state.plan(failed.Add(serviceRestartDelay), serviceRestartDelay); allowed {
		t.Fatal("retry was allowed after the one-hour window")
	}
	if _, allowed := (serviceRetryState{Until: start.Add(serviceRestartDelay)}).plan(start.Add(serviceRestartDelay), serviceRestartDelay); allowed {
		t.Fatal("retry was allowed exactly at its deadline")
	}
}

// Windows retries run inside the resident service process: nothing has waited
// between attempts, so the full interval is the supplemental wait.
func TestWindowsRetryPlanWaitsFullInterval(t *testing.T) {
	now := time.Date(2026, 12, 3, 1, 56, 36, 0, time.UTC)
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute, 5 * time.Minute}
	for attempts, interval := range want {
		state := serviceRetryState{Until: now.Add(time.Hour), Attempts: attempts}
		wait, allowed := state.plan(now, 0)
		if !allowed || wait != interval {
			t.Fatalf("attempt %d: wait=%v allowed=%v, want %v", attempts+1, wait, allowed, interval)
		}
	}
	exhausted := serviceRetryState{Until: now.Add(time.Minute), Attempts: 2}
	if _, allowed := exhausted.plan(now.Add(2*time.Minute), 0); allowed {
		t.Fatal("retry was allowed after the one-hour window")
	}
}
