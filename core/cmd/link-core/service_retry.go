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

func (state serviceRetryState) plan(now time.Time) (wait time.Duration, allowed bool) {
	if state.Until.IsZero() {
		return 0, true
	}
	// systemd 已在两次进程启动之间等待 30 秒，这里只补足剩余间隔。
	intervals := [...]time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute}
	interval := intervals[min(state.Attempts, len(intervals)-1)]
	wait = interval - serviceRestartDelay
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
