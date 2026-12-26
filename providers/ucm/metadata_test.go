package ucm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCertificateMetadata(t *testing.T) {
	rows := []map[string]any{
		{
			"id":              1,
			"common_name":     "rsa.lab.example",
			"cert_type":       "server",
			"key_algorithm":   "RSA",
			"key_size":        2048,
			"post_quantum":    false,
			"has_private_key": true,
			"prv":             "PRIVATE-KEY-MUST-NOT-LEAK",
		},
		{
			"id":            2,
			"common_name":   "ecc.lab.example",
			"key_algorithm": "EC",
			"key_type":      "EC secp256r1",
			"key_size":      0,
		},
		{
			"id":             3,
			"common_name":    "pqc.lab.example",
			"key_algorithm":  "ML-DSA-65",
			"key_size":       nil,
			"post_quantum":   true,
			"security_level": 3,
			"hybrid_role":    nil,
		},
		{
			"id":                   4,
			"common_name":          "csr.lab.example",
			"cert_type":            "server_cert",
			"source":               "upload",
			"has_private_key":      false,
			"private_key_location": "stored",
		},
		{
			"id":               5,
			"common_name":      "revoked.lab.example",
			"revoked":          true,
			"status":           "revoked",
			"revoked_at":       "2026-12-14T22:42:08Z",
			"revoke_reason":    "cessationOfOperation",
			"days_remaining":   90,
			"compliance_score": 0,
			"renewed_times":    0,
		},
	}

	for _, row := range rows {
		row["thumbprint_sha256"] = strings.Repeat("ab", 32)
	}

	s := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]any{
				"data": rows,
				"meta": map[string]int{
					"page":     1,
					"per_page": 100,
					"total":    len(rows),
				},
			})
		},
	))
	defer s.Close()

	c := trusted(t, s)
	inventory, err := c.Certificates(context.Background())

	if err != nil || len(inventory) != 5 {
		t.Fatalf("inventory count=%d error=%v", len(inventory), err)
	}

	rsa, ecc, pqc := inventory[0], inventory[1], inventory[2]
	csr, revoked := inventory[3], inventory[4]

	if rsa.KeySize == nil || *rsa.KeySize != 2048 {
		t.Fatal("RSA key size not preserved")
	}

	if rsa.PostQuantum == nil || *rsa.PostQuantum {
		t.Fatal("Explicit false PQC flag not preserved")
	}

	if ecc.KeySize == nil || *ecc.KeySize != 0 {
		t.Fatal("ECC zero key size not preserved")
	}

	if ecc.HasPrivateKey != nil {
		t.Fatal("Missing private key metadata not preserved")
	}

	if pqc.KeySize != nil ||
		pqc.PostQuantum == nil || !*pqc.PostQuantum ||
		pqc.SecurityLevel == nil || *pqc.SecurityLevel != 3 {
		t.Fatal("PQC nullable metadata incorrect")
	}

	if pqc.KeyAlgorithm != "ML-DSA-65" {
		t.Fatal("PQC algorithm not preserved")
	}

	if csr.HasPrivateKey == nil || *csr.HasPrivateKey {
		t.Fatal("External private key status incorrect")
	}

	if csr.PrivateKeyLocation != "stored" ||
		csr.CertificateType != "server_cert" {
		t.Fatal("CSR upstream metadata not preserved")
	}

	if !revoked.Revoked ||
		revoked.RevokeReason == nil ||
		*revoked.RevokeReason != "cessationOfOperation" ||
		revoked.RevokedAt == nil {
		t.Fatal("Revocation metadata incorrect")
	}

	if revoked.ComplianceScore == nil ||
		*revoked.ComplianceScore != 0 ||
		revoked.RenewedTimes == nil ||
		*revoked.RenewedTimes != 0 {
		t.Fatal("Explicit zero values not preserved")
	}

	encoded, err := json.Marshal(inventory)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(encoded), "PRIVATE-KEY-MUST-NOT-LEAK") {
		t.Fatal("Private key material propagated")
	}
}
