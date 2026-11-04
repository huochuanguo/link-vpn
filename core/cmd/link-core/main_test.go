package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ec "github.com/mythologyli/zju-connect/client/easyconnect"
	"github.com/mythologyli/zju-connect/internal/certpin"
)

func TestServerValidationAndRequestSelection(t *testing.T) {
	for input, want := range map[string]string{"vpn.example:8443": "vpn.example:8443", "VPN.EXAMPLE.:443": "vpn.example:443", "10.20.30.40:8443": "10.20.30.40:8443", "[2001:db8::1]:443": "[2001:db8::1]:443"} {
		got, err := normalizeServer(input)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v", input, got, err)
		}
		request := Request{Server: input, Username: "canary-user", Password: "canary-password", Fingerprint: strings.Repeat("a", 64)}
		encoded, _ := json.Marshal(request)
		parsed, err := readRequest(bufio.NewReaderSize(strings.NewReader(string(encoded)+"\n"), 16384))
		if err != nil || parsed.Server != want {
			t.Errorf("selected server lost: %v", err)
		}
	}
	for _, input := range []string{"", "https://vpn.example:443", "user@vpn.example:443", "vpn.example/path:443", "vpn.example:0", "vpn.example:65536", "vpn.example:0443", "vpn.example:443\n", "bad_host:443", "-bad.example:443", "vpn..example:443", "[fe80::1%lo]:443"} {
		if _, err := normalizeServer(input); err == nil {
			t.Errorf("unsafe endpoint accepted: %q", input)
		}
	}
}

func TestResolvedGatewayAddressesDriveUnderlay(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	dialer := &directUnderlay{Dialer: net.Dialer{Timeout: time.Second}, server: "arbitrary.example:" + port, addresses: []net.IP{net.ParseIP("127.0.0.1")}}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	connection, err := dialer.DialContext(ctx, "tcp", dialer.server)
	if err != nil {
		t.Fatal(err)
	}
	connection.Close()
}

func TestLoginEntryReachesTLSAndRejectsWrongCertificate(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()
	verify, err := certpin.Verifier(strings.Repeat("0", 64))
	if err != nil {
		t.Fatal(err)
	}
	c := newProtocolClient(ec.Options{Server: strings.TrimPrefix(server.URL, "https://"), VerifyPeerCertificate: verify, NonInteractive: true, Auth: ec.AuthOptions{Username: "test", Password: "canary"}})
	defer c.Close()
	if err := c.Setup(); err == nil || !strings.Contains(err.Error(), "certificate pin mismatch") {
		t.Fatalf("login did not reach pinned TLS verification: %v", err)
	}
	if requests.Load() != 0 {
		t.Fatal("HTTP request reached an unverified server")
	}
}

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

func TestRoutesDoNotReplaceDefaultOrCaptureGateway(t *testing.T) {
	protected := []net.IP{net.ParseIP("219.224.171.1"), net.ParseIP("192.168.101.10")}
	for _, cidr := range []string{"0.0.0.0/0", "219.224.171.0/24", "192.168.101.0/24", "127.0.0.0/8", "224.0.0.0/4", "::/0", "invalid"} {
		if routeAllowed(cidr, protected) {
			t.Errorf("unsafe route accepted: %s", cidr)
		}
	}
	if !routeAllowed("192.168.3.0/24", protected) {
		t.Fatal("expected internal route rejected")
	}
}

func TestControlInputRejectsUntrustedFieldsAndOversize(t *testing.T) {
	inputs := []string{
		"{\"username\":\"u\",\"password\":\"p\",\"fingerprint\":\"\"}\n",
		"{\"username\":\"u\",\"password\":\"p\",\"exec\":\"bad\"}\n",
		strings.Repeat("x", 20000) + "\n",
	}
	for _, input := range inputs {
		if _, err := readRequest(bufio.NewReaderSize(strings.NewReader(input), 16384)); err == nil {
			t.Fatal("invalid request accepted")
		}
	}
}
