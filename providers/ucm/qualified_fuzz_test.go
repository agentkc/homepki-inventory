package ucm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

func qualifiedASN1(
	tb testing.TB,
	value any,
) []byte {
	tb.Helper()

	encoded, err := asn1.Marshal(value)

	if err != nil {
		tb.Fatal("ASN.1 fixture generation failed")
	}

	return encoded
}

func qualifiedUPNFixture(
	tb testing.TB,
	principal string,
) []byte {
	tb.Helper()

	oid := qualifiedASN1(
		tb,
		oidMicrosoftUPN,
	)

	value := qualifiedASN1(
		tb,
		asn1.RawValue{
			Class: asn1.ClassUniversal,
			Tag:   asn1.TagUTF8String,
			Bytes: []byte(principal),
		},
	)

	wrapper := qualifiedASN1(
		tb,
		asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      value,
		},
	)

	otherName := qualifiedASN1(
		tb,
		asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      append(oid, wrapper...),
		},
	)

	return qualifiedASN1(
		tb,
		asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSequence,
			IsCompound: true,
			Bytes:      otherName,
		},
	)
}

func qualifiedCertificateFixture(
	tb testing.TB,
	mode string,
) []byte {
	tb.Helper()

	// Fixed synthetic test key.
	// Never used for actual certificate issuance.

	private := ed25519.NewKeyFromSeed(
		bytes.Repeat(
			[]byte{0x42},
			ed25519.SeedSize,
		),
	)

	public := private.Public()

	before := time.Date(
		2026, 12, 15, 0, 0, 0, 0,
		time.UTC,
	)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(123456),
		Subject: pkix.Name{
			CommonName: "fuzz.lab.example",
			Organization: []string{
				"HomePKI Test Laboratory",
			},
			Country: []string{"CA"},
		},
		NotBefore:             before,
		NotAfter:              before.Add(90 * 24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
	}

	switch mode {
	case "ordinary":
		template.DNSNames = []string{
			"fuzz.lab.example",
			"*.fuzz.lab.example",
		}

		template.IPAddresses = []net.IP{
			net.ParseIP("192.0.2.10"),
			net.ParseIP("2001:db8::10"),
		}

		template.EmailAddresses = []string{
			"client@lab.example",
		}

		template.URIs = []*url.URL{
			{
				Scheme: "spiffe",
				Host:   "lab.example",
				Path:   "/workload/fuzz",
			},
		}

	case "upn":
		template.ExtraExtensions = []pkix.Extension{
			{
				Id: asn1.ObjectIdentifier{2, 5, 29, 17},
				Value: qualifiedUPNFixture(
					tb,
					"client@lab.example",
				),
			},
		}

	case "no_common_name":
		template.Subject.CommonName = ""
		template.DNSNames = []string{
			"san-only.lab.example",
		}

	case "ca":
		template.IsCA = true
		template.KeyUsage =
			x509.KeyUsageCertSign |
				x509.KeyUsageCRLSign

		template.ExtKeyUsage = nil

	default:
		tb.Fatal("Unknown certificate fixture mode")
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		public,
		private,
	)

	if err != nil {
		tb.Fatal("Certificate fixture generation failed")
	}

	certificate, fingerprint :=
		qualifiedCertificateEncoding(der)

	inspection, err := InspectCertificate(
		certificate,
		fingerprint,
	)

	if err != nil || !inspection.hasUsableDER() {
		tb.Fatal("Valid certificate seed rejected")
	}

	return der
}

func qualifiedCertificateEncoding(
	der []byte,
) (string, string) {
	digest := sha256.Sum256(der)

	encoded := pem.EncodeToMemory(
		&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		},
	)

	return string(encoded),
		hex.EncodeToString(digest[:])
}

func FuzzQualifiedCertificateDER(f *testing.F) {
	for _, mode := range []string{
		"ordinary",
		"upn",
		"no_common_name",
		"ca",
	} {
		f.Add(
			qualifiedCertificateFixture(f, mode),
		)
	}

	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 65536 {
			return
		}

		certificate, fingerprint :=
			qualifiedCertificateEncoding(der)

		inspection, err := InspectCertificate(
			certificate,
			fingerprint,
		)

		if err != nil {
			if inspection.hasUsableDER() {
				t.Fatal(
					"Rejected certificate produced usable DER state",
				)
			}

			return
		}

		if !inspection.hasUsableDER() ||
			!inspection.FingerprintVerified ||
			!inspection.X509Parsed {

			t.Fatal("Successful inspection has inconsistent state")
		}

		if inspection.Fingerprint != fingerprint ||
			inspection.DERSize != len(der) {

			t.Fatal("Fingerprint or DER size inconsistent")
		}

		if inspection.SerialNumber == "" ||
			len(inspection.SerialNumber) >
				maxSerialBits/4 {

			t.Fatal("Invalid serial escaped inspection")
		}

		if inspection.NativeKeySupported &&
			!inspection.AlgorithmIdentified {

			t.Fatal("Native algorithm lacks identification")
		}

		if inspection.NotBefore == nil ||
			inspection.NotAfter == nil {

			t.Fatal("Missing DER validity timestamps")
		}
	})
}

func FuzzQualifiedUPNSAN(f *testing.F) {
	for _, principal := range []string{
		"client@lab.example",
		"administrator@lab.example",
		"Montréal@lab.example",
		"client+service@lab.example",
	} {
		seed := qualifiedUPNFixture(
			f, principal,
		)

		names, err := decodeUPNSAN(seed)

		if err != nil ||
			len(names) != 1 ||
			names[0] != principal {

			f.Fatal("Valid UPN seed rejected")
		}

		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 65536 {
			return
		}

		names, err := decodeUPNSAN(input)

		if err != nil {
			if names != nil {
				t.Fatal("Partial UPN result returned")
			}

			return
		}

		for _, principal := range names {
			if strings.TrimSpace(principal) == "" ||
				strings.ContainsAny(
					principal, "\x00\r\n",
				) {

				t.Fatal("Invalid UPN escaped validation")
			}
		}
	})
}

func FuzzQualifiedInventoryJSON(f *testing.F) {
	fingerprint := strings.Repeat("ab", 32)

	certificate, actualFingerprint :=
		qualifiedCertificateEncoding(
			qualifiedCertificateFixture(
				f, "ordinary",
			),
		)

	for _, row := range []map[string]any{
		{
			"id":                   1,
			"common_name":          "server.lab.example",
			"thumbprint_sha256":    fingerprint,
			"revoked":              false,
			"has_private_key":      true,
			"private_key_location": "stored",
			"san_dns": []string{
				"server.lab.example",
			},
			"key_algorithm": "RSA",
			"key_size":      2048,
		},
		{
			"id":                2,
			"common_name":       "pqc.lab.example",
			"thumbprint_sha256": fingerprint,
			"key_algorithm":     "ML-DSA-65",
			"post_quantum":      true,
			"security_level":    3,
			"san_upn":           nil,
		},
		{
			"id":                3,
			"common_name":       "encoded.lab.example",
			"thumbprint_sha256": fingerprint,
			"san_dns":           `["encoded.lab.example"]`,
			"san_ip":            `["192.0.2.10"]`,
		},
		{
			"id":                4,
			"common_name":       "fuzz.lab.example",
			"thumbprint_sha256": actualFingerprint,
			"pem":               certificate,
			"key_algorithm":     "Ed25519",
		},
	} {
		envelope := map[string]any{
			"data": []map[string]any{row},
			"meta": map[string]int{
				"total":    1,
				"page":     1,
				"per_page": 100,
			},
		}

		encoded, err := json.Marshal(envelope)

		if err != nil {
			f.Fatal("Inventory seed generation failed")
		}

		if err := validateInventoryJSON(
			context.Background(),
			encoded,
		); err != nil {
			f.Fatal("Valid inventory seed rejected")
		}

		f.Add(encoded)
	}

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 65536 {
			return
		}

		err := validateInventoryJSON(
			context.Background(),
			input,
		)

		if err == nil && !json.Valid(input) {
			t.Fatal("Invalid JSON escaped validation")
		}

		if err == nil &&
			!validJSONUnicode(input) {

			t.Fatal("Invalid Unicode escaped validation")
		}
	})
}
