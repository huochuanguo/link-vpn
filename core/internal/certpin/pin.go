// Package certpin implements explicit identity verification for private VPN gateways.
package certpin

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"time"
)

var ErrMismatch = errors.New("certificate pin mismatch")

func Verifier(fingerprint string) (func([][]byte, [][]*x509.Certificate) error, error) {
	expected, err := hex.DecodeString(fingerprint)
	if err != nil || len(expected) != sha256.Size {
		return nil, errors.New("a trusted SHA-256 certificate fingerprint is required")
	}
	return func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("server did not provide a certificate")
		}
		actual := sha256.Sum256(raw[0])
		if subtle.ConstantTimeCompare(actual[:], expected) != 1 {
			return ErrMismatch
		}
		cert, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return errors.New("invalid server certificate")
		}
		now := time.Now()
		if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
			return errors.New("server certificate is outside its validity period")
		}
		return nil
	}, nil
}
