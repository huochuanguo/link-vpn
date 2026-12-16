package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

const (
	serviceRetryWindow   = time.Hour
	serviceRestartDelay  = 30 * time.Second
	serviceStartupBudget = 90 * time.Second
	serviceRetryStopped  = 75
)

// Certificate, configuration and login failures require an operator's decision.
// Do not repeatedly submit a bad password or silently trust a new certificate.
func permanentServiceError(code any) bool {
	switch code {
	case "invalid_request", "isolation_failed", "certificate_changed", "certificate_expired",
		"legacy_confirmation_required", "authentication_failed", "interface_in_use",
		"interface_failed", "no_routes", "privilege_drop_failed":
		return true
	}
	return false
}

// 仅保留本轮重连的截止时间和次数，不保存连接地址或凭据。
type serviceRetryState struct {
	Until    time.Time `json:"until"`
	Attempts int       `json:"attempts"`
}

func readServiceRetry(path string) (serviceRetryState, error) {
	var state serviceRetryState
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return state, err
	}
	if state.Until.IsZero() || state.Attempts < 0 {
		return state, errors.New("invalid retry state")
	}
	return state, nil
}

func writeServiceRetry(path string, state serviceRetryState) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".retry-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	writeErr := json.NewEncoder(file).Encode(state)
	closeErr := file.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func (state serviceRetryState) plan(now time.Time, restartDelay time.Duration) (wait time.Duration, allowed bool) {
	if state.Until.IsZero() {
		return 0, true
	}
	intervals := [...]time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}
	interval := intervals[min(state.Attempts, len(intervals)-1)]
	// systemd 在两次进程启动之间已等待 restartDelay，这里只补足剩余间隔；
	// Windows 进程内重试传 0，自行等待完整间隔。
	wait = interval - restartDelay
	return wait, now.Add(wait).Before(state.Until)
}

func waitForServiceRetry(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return ctx.Err()
	}
}
