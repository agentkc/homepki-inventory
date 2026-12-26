package ucm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

func makeDERIntegrityFixture(
	t *testing.T,
	serial *big.Int,
) []byte {
	t.Helper()

	key, err := ecdsa.GenerateKey(
		elliptic.P256(),
		rand.Reader,
	)

	if err != nil {
		t.Fatal(err)
	}

	before := time.Date(
		2026, 12, 15, 0, 0, 0, 0,
		time.UTC,
	)

	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: "der-integrity.lab.example",
		},
		NotBefore:          before,
		NotAfter:           before.Add(90 * 24 * time.Hour),
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		DNSNames: []string{
			"der-integrity.lab.example",
		},
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&key.PublicKey,
		key,
	)

	if err != nil {
		t.Fatal("DER fixture generation failed:", err)
	}

	return der
}

func encodeDERIntegrityFixture(
	der []byte,
) (string, string) {
	digest := sha256.Sum256(der)

	certificate := pem.EncodeToMemory(
		&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		},
	)

	return string(certificate),
		hex.EncodeToString(digest[:])
}

func TestDERIntegritySerialLimits(t *testing.T) {
	maximum := new(big.Int).Sub(
		new(big.Int).Lsh(
			big.NewInt(1), maxSerialBits,
		),
		big.NewInt(1),
	)

	oversized := new(big.Int).Lsh(
		big.NewInt(1), maxSerialBits,
	)

	tests := []struct {
		name     string
		serial   *big.Int
		accepted bool
	}{
		{"normal", big.NewInt(12345), true},
		{"minimum_positive", big.NewInt(1), true},
		{"maximum_supported", maximum, true},
		{"one_bit_too_large", oversized, false},
		{"zero", big.NewInt(0), false},
		{
			"large_integer",
			new(big.Int).Lsh(big.NewInt(1), 8192),
			false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			der := makeDERIntegrityFixture(
				t, tc.serial,
			)

			certificate, fingerprint :=
				encodeDERIntegrityFixture(der)

			result, err := InspectCertificate(
				certificate,
				fingerprint,
			)

			if tc.accepted {
				if err != nil {
					t.Fatal(err)
				}

				if !result.X509Parsed ||
					!result.FingerprintVerified {

					t.Fatal("Valid certificate not inspected")
				}

				expected := strings.ToUpper(
					tc.serial.Text(16),
				)

				if result.SerialNumber != expected {
					t.Fatal("Incorrect DER serial extraction")
				}

				return
			}

			if !errors.Is(
				err,
				ErrInvalidCertificateDER,
			) {
				t.Fatal("Invalid serial accepted")
			}

			if result.Status != InspectionInvalid ||
				result.SerialNumber != "" ||
				result.X509Parsed {

				t.Fatal("Invalid serial produced usable inspection")
			}
		})
	}
}

func TestDERIntegritySignatureAlgorithm(t *testing.T) {
	der := makeDERIntegrityFixture(
		t, big.NewInt(12345),
	)

	// ECDSA-with-SHA256 signature algorithm OID.
	//
	// The public-key algorithm uses a different OID,
	// allowing both signature identifiers to be replaced
	// without modifying the subject public key.

	knownOID := []byte{
		0x06, 0x08, 0x2a, 0x86,
		0x48, 0xce, 0x3d, 0x04,
		0x03, 0x02,
	}

	unknownOID := append(
		[]byte(nil), knownOID...,
	)

	unknownOID[len(unknownOID)-1] = 0x7f

	if bytes.Count(der, knownOID) != 2 {
		t.Fatal("Unexpected signature OID fixture structure")
	}

	unknownDER := bytes.ReplaceAll(
		der, knownOID, unknownOID,
	)

	parsed, err := x509.ParseCertificate(
		unknownDER,
	)

	if err != nil {
		t.Fatal("Unknown algorithm fixture did not parse")
	}

	if parsed.SignatureAlgorithm !=
		x509.UnknownSignatureAlgorithm {

		t.Fatal("Fixture signature algorithm is recognized")
	}

	tests := []struct {
		name     string
		der      []byte
		expected string
		warning  bool
	}{
		{
			"recognized",
			der,
			x509.ECDSAWithSHA256.String(),
			false,
		},
		{
			"unknown",
			unknownDER,
			"",
			true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certificate, fingerprint :=
				encodeDERIntegrityFixture(tc.der)

			result, err := InspectCertificate(
				certificate,
				fingerprint,
			)

			if err != nil {
				t.Fatal(err)
			}

			if !result.X509Parsed ||
				!result.FingerprintVerified ||
				!result.NativeKeySupported {

				t.Fatal("Other DER properties were lost")
			}

			if result.SignatureAlgorithm != tc.expected {
				t.Fatal("Incorrect signature classification")
			}

			warning := slices.Contains(
				result.Warnings,
				"Certificate signature algorithm is unknown or unsupported",
			)

			if warning != tc.warning {
				t.Fatal("Incorrect signature warning state")
			}

			if result.Status == InspectionMetadataVerified {
				t.Fatal("Inspection overstated verification")
			}

			for _, claim := range []string{
				"ECDSA-SHA256",
				"0",
				"unknown",
				"unsupported",
			} {
				comparison := CompareCertificateMetadata(
					Certificate{
						SignatureAlgorithm: claim,
					},
					result,
				)

				found := false

				for _, property := range comparison.Properties {
					if property.Property !=
						"signature_algorithm" {

						continue
					}

					found = true

					if tc.warning &&
						property.Status != ComparisonUnavailable {

						t.Fatal("Unknown signature compared as available")
					}
				}

				if !found {
					t.Fatal("Signature comparison missing")
				}
			}
		})
	}
}
