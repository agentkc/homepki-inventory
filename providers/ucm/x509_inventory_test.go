package ucm

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func makeInspectionFixture(
	t *testing.T,
) map[string]any {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)

	if err != nil {
		t.Fatal(err)
	}

	before := time.Date(
		2026, 12, 15, 3, 0, 0, 0, time.UTC,
	)

	after := before.Add(90 * 24 * time.Hour)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject: pkix.Name{
			CommonName: "inspection.lab.example",
		},
		NotBefore: before,
		NotAfter:  after,
		DNSNames: []string{
			"inspection.lab.example",
		},
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		BasicConstraintsValid: true,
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

	encoded := pem.EncodeToMemory(
		&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		},
	)

	return map[string]any{
		"id":                  2,
		"common_name":         "inspection.lab.example",
		"serial_number":       "12345",
		"thumbprint_sha256":   hex.EncodeToString(digest[:]),
		"pem":                 string(encoded),
		"valid_from":          before.Format(time.RFC3339),
		"valid_to":            after.Format(time.RFC3339),
		"san_dns":             []string{"inspection.lab.example"},
		"san_ip":              []string{},
		"san_email":           []string{},
		"san_uri":             []string{},
		"san_upn":             []string{},
		"key_type":            "Ed25519",
		"key_algorithm":       "Ed25519",
		"signature_algorithm": "Ed25519",

		// These must never propagate into the inventory.
		"prv": "PRIVATE-KEY-LEAK-TEST",
		"inspection": map[string]any{
			"status": "forged-status",
		},
		"metadata_comparison": map[string]any{
			"matched": 999,
		},
	}
}

func fetchInspectionInventory(
	t *testing.T,
	row map[string]any,
) ([]Certificate, error) {
	t.Helper()

	s := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{
						"id":                1,
						"thumbprint_sha256": strings.Repeat("ab", 32),
					},
					row,
				},
				"meta": map[string]int{
					"page":     1,
					"per_page": 100,
					"total":    2,
				},
			})
		},
	))

	defer s.Close()

	c := trusted(t, s)

	return c.Certificates(context.Background())
}

func TestInventoryCertificateInspection(t *testing.T) {
	row := makeInspectionFixture(t)

	rows, err := fetchInspectionInventory(t, row)

	if err != nil || len(rows) != 2 {
		t.Fatalf("count=%d error=%v", len(rows), err)
	}

	cert := rows[1]

	if cert.Inspection == nil ||
		!cert.Inspection.FingerprintVerified ||
		!cert.Inspection.X509Parsed ||
		!cert.Inspection.NativeKeySupported ||
		!cert.Inspection.AlgorithmIdentified {

		t.Fatal("Incomplete certificate inspection")
	}

	if cert.Inspection.PublicKeyAlgorithm != "Ed25519" {
		t.Fatal("Incorrect public key identification")
	}

	if cert.Inspection.CommonName !=
		"inspection.lab.example" {

		t.Fatal("Incorrect DER common name")
	}

	if cert.MetadataComparison == nil ||
		cert.MetadataComparison.Mismatched != 0 ||
		cert.MetadataComparison.Matched == 0 ||
		cert.MetadataComparison.Matched == 999 {

		t.Fatal("Invalid metadata comparison")
	}

	if cert.Inspection.Status != InspectionX509Parsed {
		t.Fatal("Incomplete comparison overstated verification")
	}

	if rows[0].Inspection == nil ||
		rows[0].Inspection.Status != InspectionMetadataOnly ||
		rows[0].MetadataComparison != nil {

		t.Fatal("Incorrect metadata-only classification")
	}

	encoded, err := json.Marshal(rows)

	if err != nil {
		t.Fatal(err)
	}

	for _, forbidden := range []string{
		"PRIVATE-KEY-LEAK-TEST",
		"BEGIN CERTIFICATE",
		"forged-status",
	} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatal("Forbidden upstream material propagated")
		}
	}
}

func TestInventoryCertificateMetadataMismatch(t *testing.T) {
	row := makeInspectionFixture(t)

	row["common_name"] = "incorrect.lab.example"
	row["san_dns"] = []string{"incorrect.lab.example"}

	rows, err := fetchInspectionInventory(t, row)

	if err != nil || len(rows) != 2 {
		t.Fatalf("count=%d error=%v", len(rows), err)
	}

	cert := rows[1]

	if cert.Inspection == nil ||
		cert.Inspection.Status != InspectionMetadataMismatch {

		t.Fatal("Metadata discrepancy not classified")
	}

	if cert.MetadataComparison == nil ||
		cert.MetadataComparison.Mismatched != 2 {

		t.Fatal("Incorrect metadata mismatch accounting")
	}

	if cert.CommonName != "incorrect.lab.example" ||
		cert.Inspection.CommonName !=
			"inspection.lab.example" {

		t.Fatal("Original and inspected metadata not preserved")
	}
}

func TestInventoryCertificateIntegrityFailures(t *testing.T) {
	cases := []struct {
		name   string
		modify func(map[string]any)
	}{
		{
			"fingerprint-mismatch",
			func(row map[string]any) {
				row["thumbprint_sha256"] =
					strings.Repeat("cd", 32)
			},
		},
		{
			"malformed-pem",
			func(row map[string]any) {
				row["pem"] = "not a certificate"
			},
		},
		{
			"whitespace-only-pem",
			func(row map[string]any) {
				row["pem"] = " \n\t "
			},
		},
		{
			"trailing-data",
			func(row map[string]any) {
				row["pem"] = row["pem"].(string) + "extra"
			},
		},
		{
			"leading-data",
			func(row map[string]any) {
				row["pem"] = "extra\n" + row["pem"].(string)
			},
		},
		{
			"certificate-bundle",
			func(row map[string]any) {
				value := row["pem"].(string)
				row["pem"] = value + value
			},
		},
		{
			"private-key-block",
			func(row map[string]any) {
				row["pem"] = string(pem.EncodeToMemory(
					&pem.Block{
						Type:  "PRIVATE KEY",
						Bytes: []byte{1, 2, 3},
					},
				))
			},
		},
		{
			"invalid-der-matching-fingerprint",
			func(row map[string]any) {
				der := []byte{1, 2, 3, 4}

				digest := sha256.Sum256(der)

				row["thumbprint_sha256"] =
					hex.EncodeToString(digest[:])

				row["pem"] = string(pem.EncodeToMemory(
					&pem.Block{
						Type:  "CERTIFICATE",
						Bytes: der,
					},
				))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := makeInspectionFixture(t)

			tc.modify(row)

			rows, err := fetchInspectionInventory(t, row)

			if err == nil || rows != nil {
				t.Fatal("Invalid certificate inventory accepted")
			}
		})
	}
}

func TestInventoryInspectionCannotBeForged(t *testing.T) {
	row := makeInspectionFixture(t)

	delete(row, "pem")

	row["inspection"] = map[string]any{
		"status":               "metadata_verified",
		"fingerprint_verified": true,
		"x509_parsed":          true,
		"native_key_supported": true,
	}

	row["metadata_comparison"] = map[string]any{
		"compared": 999,
		"matched":  999,
	}

	rows, err := fetchInspectionInventory(t, row)

	if err != nil || len(rows) != 2 {
		t.Fatalf("count=%d error=%v", len(rows), err)
	}

	cert := rows[1]

	if cert.Inspection == nil ||
		cert.Inspection.Status != InspectionMetadataOnly ||
		cert.Inspection.FingerprintVerified ||
		cert.Inspection.X509Parsed ||
		cert.Inspection.NativeKeySupported ||
		cert.MetadataComparison != nil {

		t.Fatal("Upstream verification spoofing succeeded")
	}
}
