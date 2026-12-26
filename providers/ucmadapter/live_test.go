package ucmadapter

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

type liveInventorySummary struct {
	Certificates int

	Properties    int
	Matched       int
	Mismatched    int
	Unavailable   int
	NotApplicable int

	NativeSupported      int
	AlgorithmsIdentified int
	DERValidity          int

	StoredKeys       int
	InconsistentKeys int
	KeyCandidates    int

	Revoked          int
	TrustedEndpoints int

	MissingAPIUPN int
	URIFixtures   int
	UPNFixtures   int
	PQCFixtures   int
}

func TestLiveCanonicalUCM(t *testing.T) {
	if os.Getenv("UCM_CANONICAL_LAB_TEST") != "1" {
		t.Skip("Isolated UCM canonical laboratory test disabled")
	}

	key := os.Getenv("UCM_LAB_KEY")
	certFile := os.Getenv("UCM_LAB_CERT")

	if key == "" || certFile == "" {
		t.Fatal("Missing laboratory configuration")
	}

	pem, err := os.ReadFile(certFile)

	if err != nil {
		t.Fatal("Cannot read laboratory trust certificate")
	}

	roots := x509.NewCertPool()

	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("Invalid laboratory trust certificate")
	}

	// The integration test is deliberately restricted
	// to the isolated laboratory's loopback SSH tunnel.
	client, err := ucm.New(
		"https://localhost:8443",
		key,
		roots,
	)

	if err != nil {
		t.Fatal("Cannot initialize laboratory client")
	}

	defer client.Close()

	adapter, err := New(
		"ucm-lab",
		client,
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal("Cannot initialize canonical adapter")
	}

	var provider providers.CapabilityProvider = adapter

	if provider.Identity() != testIdentity() {
		t.Fatal("Incorrect laboratory provider identity")
	}

	capabilities := provider.Capabilities()

	if err := capabilities.Validate(); err != nil {
		t.Fatal("Invalid adapter capabilities")
	}

	if len(capabilities) != 7 {
		t.Fatal("Unexpected capability count")
	}

	if capabilities.Supports("renew") ||
		capabilities.Supports("issue") ||
		capabilities.Supports("revoke") ||
		capabilities.Supports("private_key_export") ||
		capabilities.Supports(providers.CapabilityTrustAssessment) {

		t.Fatal("Unsupported capabilities advertised")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		90*time.Second,
	)
	defer cancel()

	records, err := provider.Inventory(ctx)

	if err != nil {
		t.Fatalf("Canonical inventory failed: %v", err)
	}

	if len(records) != 13 {
		t.Fatalf(
			"Expected 13 laboratory certificates; received %d",
			len(records),
		)
	}

	summary := liveInventorySummary{
		Certificates: len(records),
	}

	seen := make(map[providers.RecordIdentity]bool)

	var evaluatedAt time.Time

	for _, record := range records {
		if err := record.Validate(); err != nil {
			t.Fatalf(
				"Invalid canonical record %s: %v",
				record.Identity.RecordID,
				err,
			)
		}

		if record.Identity.ProviderID != "ucm-lab" ||
			record.Source != providers.SourceCAInventory {

			t.Fatal("Certificate provenance changed")
		}

		if seen[record.Identity] {
			t.Fatal("Duplicate canonical certificate identity")
		}

		seen[record.Identity] = true

		d := record.Details

		if d == nil ||
			d.Reported == nil ||
			d.Inspected == nil ||
			d.Inspection == nil ||
			d.Health == nil ||
			d.PrivateKey == nil ||
			d.Comparison == nil ||
			d.Trust == nil {

			t.Fatal("Required canonical assessment missing")
		}

		if d.Observed != nil {
			t.Fatal("CA inventory fabricated TLS observation")
		}

		if !d.Inspection.UsableDER() {
			t.Fatal("Expected usable DER inspection")
		}

		if d.Reported.Fingerprint == nil ||
			d.Inspected.Fingerprint == nil ||
			*d.Reported.Fingerprint != *d.Inspected.Fingerprint {

			t.Fatal("Fingerprint evidence changed")
		}

		if evaluatedAt.IsZero() {
			evaluatedAt = d.Health.EvaluatedAt
		}

		if !d.Health.EvaluatedAt.Equal(evaluatedAt) {
			t.Fatal("Inventory evaluation clocks differ")
		}

		if d.Validity != nil &&
			d.Validity.Evidence == providers.EvidenceCertificateDER &&
			d.Health.ValiditySource == providers.EvidenceCertificateDER {

			summary.DERValidity++
		}

		if d.Trust.EndpointTrusted() {
			summary.TrustedEndpoints++
		}

		if d.Trust.Evidence != providers.EvidenceUnknown ||
			d.Trust.Chain != providers.VerificationNotEvaluated ||
			d.Trust.Hostname != providers.VerificationNotEvaluated {

			t.Fatal("Inventory established unsupported trust")
		}

		if d.PrivateKey.Possession != providers.VerificationNotEvaluated ||
			d.PrivateKey.Exportable != nil ||
			d.PrivateKey.RenewalEligibility != providers.VerificationNotEvaluated {

			t.Fatal("Unsupported private key conclusion")
		}

		switch d.PrivateKey.Status {
		case providers.PrivateKeyStored:
			summary.StoredKeys++

		case providers.PrivateKeyInconsistent:
			summary.InconsistentKeys++
		}

		if d.PrivateKey.ProviderKeyCandidate {
			summary.KeyCandidates++
		}

		if d.Health.Status == providers.HealthRevoked {
			summary.Revoked++

			if d.PrivateKey.ProviderKeyCandidate {
				t.Fatal("Revoked certificate qualified as key candidate")
			}

			if d.Health.Revocation == nil ||
				d.Health.Revocation.Revoked == nil ||
				!*d.Health.Revocation.Revoked ||
				d.Health.Revocation.ReportedAt == nil {

				t.Fatal("Reported revocation evidence lost")
			}
		}

		reported := d.Reported.Cryptography
		inspected := d.Inspected.Cryptography

		if reported == nil || inspected == nil {
			t.Fatal("Cryptographic translation missing")
		}

		if reported.NativeKeySupported != nil ||
			reported.AlgorithmIdentified != nil {

			t.Fatal("Provider claims promoted to native support")
		}

		if inspected.NativeKeySupported != nil &&
			*inspected.NativeKeySupported {

			summary.NativeSupported++
		}

		if inspected.AlgorithmIdentified != nil &&
			*inspected.AlgorithmIdentified {

			summary.AlgorithmsIdentified++
		}

		if inspected.Family == providers.AlgorithmMLDSA {
			summary.PQCFixtures++

			if inspected.Algorithm == nil ||
				*inspected.Algorithm != "ML-DSA-65" ||
				inspected.PublicKeyBits != nil ||
				inspected.EncodedKeyBits == nil ||
				*inspected.EncodedKeyBits != 15616 {

				t.Fatal("ML-DSA structural metadata changed")
			}

			if inspected.NativeKeySupported == nil ||
				*inspected.NativeKeySupported {

				t.Fatal("Unsupported PQ algorithm promoted")
			}

			if reported.PostQuantum == nil ||
				!*reported.PostQuantum ||
				reported.SecurityCategory == nil ||
				*reported.SecurityCategory != 3 {

				t.Fatal("Reported PQ metadata lost")
			}
		}

		if d.Reported.SANs.UPNs == nil &&
			len(d.Inspected.SANs.UPNs) > 0 {

			summary.MissingAPIUPN++
		}

		if slices.Contains(
			d.Inspected.SANs.URIs,
			"https://uri.lab.example/service",
		) {
			summary.URIFixtures++

			if !slices.Contains(
				d.Inspected.SANs.URIs,
				"spiffe://lab.example/workload/uri-fixture",
			) {
				t.Fatal("SPIFFE URI lost during translation")
			}

			if len(d.Inspected.SANs.URIs) != 2 {
				t.Fatal("URI fixture count changed")
			}
		}

		if slices.Contains(
			d.Inspected.SANs.UPNs,
			"upn-fixture@lab.example",
		) {
			summary.UPNFixtures++

			if d.Reported.SANs.UPNs != nil {
				t.Fatal("Missing API UPN fabricated")
			}
		}

		comparison := d.Comparison

		summary.Properties += len(comparison.Properties)
		summary.Matched += comparison.Matched
		summary.Mismatched += comparison.Mismatched
		summary.Unavailable += comparison.Unavailable
		summary.NotApplicable += comparison.NotApplicable

		t.Logf(
			"Record=%s health=%s family=%s inspection=%s matched=%d mismatch=%d unavailable=%d not_applicable=%d key=%s",
			record.Identity.RecordID,
			d.Health.Status,
			inspected.Family,
			d.Inspection.Status,
			comparison.Matched,
			comparison.Mismatched,
			comparison.Unavailable,
			comparison.NotApplicable,
			d.PrivateKey.Status,
		)
	}

	expected := liveInventorySummary{
		Certificates: 13,

		Properties:    195,
		Matched:       162,
		Mismatched:    0,
		Unavailable:   20,
		NotApplicable: 13,

		NativeSupported:      12,
		AlgorithmsIdentified: 13,
		DERValidity:          13,

		StoredKeys:       10,
		InconsistentKeys: 3,
		KeyCandidates:    9,

		Revoked:          1,
		TrustedEndpoints: 0,

		MissingAPIUPN: 1,
		URIFixtures:   1,
		UPNFixtures:   1,
		PQCFixtures:   1,
	}

	t.Logf("Canonical inventory summary: %+v", summary)

	if summary != expected {
		t.Fatalf(
			"Laboratory baseline changed:\nactual:   %+v\nexpected: %+v",
			summary,
			expected,
		)
	}

	applicable := summary.Matched +
		summary.Mismatched +
		summary.Unavailable

	coverage := 100 * float64(summary.Matched) /
		float64(applicable)

	if math.Abs(
		coverage-100.0*162.0/182.0,
	) > 0.000001 {
		t.Fatal("Incorrect aggregate comparison coverage")
	}

	t.Logf(
		"Applicable property match coverage: %.2f%%",
		coverage,
	)

	// Exercise the canonical JSON representation without
	// writing the complete inventory into test reports.
	encoded, err := json.Marshal(records)

	if err != nil {
		t.Fatal("Canonical inventory serialization failed")
	}

	var decoded []providers.CertificateRecord

	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal("Canonical inventory deserialization failed")
	}

	if !reflect.DeepEqual(records, decoded) {
		t.Fatal("Canonical inventory JSON round-trip changed data")
	}

	for _, record := range decoded {
		if err := record.Validate(); err != nil {
			t.Fatal("Deserialized canonical inventory invalid")
		}
	}

	t.Logf("Canonical JSON size: %d bytes", len(encoded))
	t.Log("Provider identity isolation: PASS")
	t.Log("Common inventory evaluation clock: PASS")
	t.Log("DER and API provenance: PASS")
	t.Log("URI and UPN preservation: PASS")
	t.Log("Post-quantum metadata isolation: PASS")
	t.Log("Private key authorization isolation: PASS")
	t.Log("Trust isolation: PASS")
	t.Log("Canonical JSON round-trip: PASS")
	t.Log("LIVE CANONICAL UCM BASELINE: PASS")
}
