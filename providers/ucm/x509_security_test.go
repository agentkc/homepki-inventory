package ucm

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"
)

func makeSecurityCertificate(
	t *testing.T,
	extensions []pkix.Extension,
) (string, string) {

	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)

	if err != nil {
		t.Fatal(err)
	}

	before := time.Date(
		2026, 12, 15, 3, 0, 0, 0, time.UTC,
	)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(100),
		Subject: pkix.Name{
			CommonName: "security.lab.example",
		},
		NotBefore: before,
		NotAfter:  before.Add(90 * 24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageClientAuth,
		},
		BasicConstraintsValid: true,
		ExtraExtensions:       extensions,
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		public,
		private,
	)

	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(der)

	return string(pem.EncodeToMemory(
		&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		},
	)), hex.EncodeToString(digest[:])
}

func TestInspectionSpecificErrors(t *testing.T) {
	certificate, fingerprint :=
		makeSecurityCertificate(t, nil)

	block, _ := pem.Decode([]byte(certificate))

	if block == nil {
		t.Fatal("Could not decode test certificate")
	}

	withHeaders := string(pem.EncodeToMemory(
		&pem.Block{
			Type: "CERTIFICATE",
			Headers: map[string]string{
				"Comment": "unexpected-header",
			},
			Bytes: block.Bytes,
		},
	))

	trailingDER := append(
		append([]byte(nil), block.Bytes...),
		0x00,
	)

	trailingDigest := sha256.Sum256(trailingDER)

	trailingPEM := string(pem.EncodeToMemory(
		&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: trailingDER,
		},
	))

	cases := []struct {
		name        string
		pem         string
		fingerprint string
		want        error
	}{
		{
			"oversized-pem",
			strings.Repeat("A", maxCertificatePEMSize+1),
			fingerprint,
			ErrInvalidCertificatePEM,
		},
		{
			"pem-headers",
			withHeaders,
			fingerprint,
			ErrInvalidCertificatePEM,
		},
		{
			"invalid-fingerprint",
			certificate,
			"invalid",
			ErrInvalidCertificateFingerprint,
		},
		{
			"fingerprint-mismatch",
			certificate,
			strings.Repeat("00", 32),
			ErrCertificateFingerprintMismatch,
		},
		{
			"der-trailing-data",
			trailingPEM,
			hex.EncodeToString(trailingDigest[:]),
			ErrInvalidCertificateDER,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := InspectCertificate(
				tc.pem, tc.fingerprint,
			)

			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}

			if result.Status != InspectionInvalid {
				t.Fatal("Incorrect inspection status")
			}
		})
	}
}

func TestInspectionUnhandledCriticalExtension(t *testing.T) {
	oid := asn1.ObjectIdentifier{
		1, 3, 6, 1, 4, 1, 99999, 20,
	}

	certificate, fingerprint := makeSecurityCertificate(
		t,
		[]pkix.Extension{
			{
				Id:       oid,
				Critical: true,
				Value:    []byte{0x05, 0x00},
			},
		},
	)

	result, err := InspectCertificate(
		certificate, fingerprint,
	)

	if err != nil {
		t.Fatal(err)
	}

	if !result.X509Parsed ||
		!result.FingerprintVerified {

		t.Fatal("Certificate inspection failed")
	}

	if !slices.Contains(
		result.UnhandledCriticalExtensions,
		oid.String(),
	) {
		t.Fatal("Critical extension was not reported")
	}

	if len(result.Warnings) == 0 {
		t.Fatal("Missing critical extension warning")
	}

	if result.Status == InspectionMetadataVerified {
		t.Fatal("Verification status overstated")
	}
}

func TestInspectionEmbeddedUPN(t *testing.T) {
	principal := "client01@lab.example"

	upn := makeTestOtherName(
		t,
		oidMicrosoftUPN,
		makeTestUPNValue(t, principal),
	)

	dns := marshalUPNTest(
		t,
		asn1.RawValue{
			Class: asn1.ClassContextSpecific,
			Tag:   2,
			Bytes: []byte("security.lab.example"),
		},
	)

	certificate, fingerprint := makeSecurityCertificate(
		t,
		[]pkix.Extension{
			{
				Id: oidSubjectAltName,
				Value: makeTestSANSequence(
					t, dns, upn,
				),
			},
		},
	)

	result, err := InspectCertificate(
		certificate, fingerprint,
	)

	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(
		result.UPNs,
		[]string{principal},
	) {
		t.Fatal("Embedded UPN was not extracted")
	}

	if !slices.Equal(
		result.DNSNames,
		[]string{"security.lab.example"},
	) {
		t.Fatal("DNS SAN was not preserved")
	}

	if !slices.Contains(
		result.ExtendedKeyUsage,
		"client_auth",
	) {
		t.Fatal("Client authentication EKU missing")
	}

	comparison := CompareCertificateMetadata(
		Certificate{
			UPNs: []string{principal},
		},
		result,
	)

	for _, property := range comparison.Properties {
		if property.Property == "upn_sans" {
			if property.Status != ComparisonMatch {
				t.Fatal("UPN metadata comparison failed")
			}

			return
		}
	}

	t.Fatal("UPN comparison result missing")
}
