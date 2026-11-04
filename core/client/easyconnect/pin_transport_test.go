package easyconnect

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mythologyli/zju-connect/internal/certpin"
)

func TestHTTPRejectsUntrustedPeerBeforeSendingCredential(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1); w.WriteHeader(200) }))
	defer server.Close()
	verify, _ := certpin.Verifier(strings.Repeat("00", 32))
	c := NewClient(Options{VerifyPeerCertificate: verify})
	defer c.Close()
	c.setHTTPTransport(&tls.Config{InsecureSkipVerify: true})
	_, err := c.httpClient.Post(server.URL, "text/plain", strings.NewReader("test-password-not-to-be-transmitted"))
	if err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("credentials sent before certificate verification")
	}
}

func TestMissingVerifierFailsClosed(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests.Add(1) }))
	defer server.Close()
	c := NewClient(Options{})
	defer c.Close()
	if _, err := c.httpClient.Get(server.URL); err == nil {
		t.Fatal("missing verifier accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("HTTP request reached unverified endpoint")
	}
}

func TestPinnedPeerWorksButDowngradeRedirectIsNotFollowed(t *testing.T) {
	var plainRequests atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plainRequests.Add(1) }))
	defer plain.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	sum := sha256.Sum256(server.Certificate().Raw)
	verify, _ := certpin.Verifier(hex.EncodeToString(sum[:]))
	c := NewClient(Options{VerifyPeerCertificate: verify})
	defer c.Close()
	response, err := c.httpClient.Post(server.URL, "text/plain", strings.NewReader("test-password"))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	io.Copy(io.Discard, response.Body)
	if response.StatusCode != 307 {
		t.Fatalf("unexpected status %d", response.StatusCode)
	}
	if plainRequests.Load() != 0 {
		t.Fatal("credential-bearing redirect downgraded to HTTP")
	}
}
