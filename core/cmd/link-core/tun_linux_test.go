package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Run the CGO_ENABLED=0 test binary with unshare -Ur and LINK_CAP_TEST=1.
// Namespace-local capabilities let this test detect partially privileged threads
// without granting any capabilities over the host network or files.
func TestDropCapabilitiesAllThreads(t *testing.T) {
	if os.Getenv("LINK_CAP_TEST") != "1" {
		t.Skip("requires the isolated user-namespace integration test")
	}
	before, err := os.ReadFile("/proc/self/status")
	if err != nil || !strings.Contains(string(before), "CapEff:") || strings.Contains(string(before), "CapEff:\t0000000000000000") {
		t.Fatal("test needs namespace-local initial capabilities")
	}
	var started sync.WaitGroup
	release := make(chan struct{})
	defer close(release)
	for i := 0; i < 8; i++ {
		started.Add(1)
		go func() {
			runtime.LockOSThread()
			defer runtime.UnlockOSThread()
			started.Done()
			<-release
		}()
	}
	started.Wait()
	if err := dropCapabilities(); err != nil {
		t.Fatal(err)
	}
	statuses, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil || len(statuses) < 9 {
		t.Fatal("expected multiple OS threads")
	}
	for _, path := range statuses {
		status, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"CapInh", "CapPrm", "CapEff", "CapAmb"} {
			if !strings.Contains(string(status), field+":\t0000000000000000") {
				t.Errorf("%s retains %s", path, field)
			}
		}
	}
}
