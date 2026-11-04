package certpin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"
)

func certificate(t *testing.T, from, until time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: from, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestPinRejectsImpostorAndInvalidCertificates(t *testing.T) {
	now := time.Now()
	trusted := certificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	sum := sha256.Sum256(trusted)
	verify, err := Verifier(hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	if err := verify([][]byte{trusted}, nil); err != nil {
		t.Fatal(err)
	}
	other := certificate(t, now.Add(-time.Hour), now.Add(time.Hour))
	if err := verify([][]byte{other}, nil); !errors.Is(err, ErrMismatch) {
		t.Fatalf("impostor was not rejected: %v", err)
	}
	if err := verify(nil, nil); err == nil {
		t.Fatal("missing certificate accepted")
	}
	for _, bad := range []string{"", "00", "not-a-fingerprint"} {
		if _, err := Verifier(bad); err == nil {
			t.Fatal("invalid pin accepted")
		}
	}
}

func TestPinnedExpiredCertificateIsRejected(t *testing.T) {
	now := time.Now()
	der := certificate(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	sum := sha256.Sum256(der)
	verify, _ := Verifier(hex.EncodeToString(sum[:]))
	if err := verify([][]byte{der}, nil); err == nil {
		t.Fatal("expired certificate accepted")
	}
}
