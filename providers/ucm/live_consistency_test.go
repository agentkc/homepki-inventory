package ucm

import (
	"reflect"
	"testing"
	"time"
)

func verifyInventoryConsistency(
	t *testing.T,
	baseline []Certificate,
	extended map[string]Certificate,
) {
	t.Helper()

	inventory := append(
		[]Certificate(nil),
		baseline...,
	)

	for _, row := range extended {
		inventory = append(inventory, row)
	}

	var matched int
	var mismatched int
	var unavailable int
	var notApplicable int
	var properties int

	var derHealth int
	var storedKeys int
	var inconsistentKeys int
	var keyCandidates int
	var nativeKeys int
	var identifiedAlgorithms int

	missingUPNWithDER := 0

	reference := time.Date(
		2026, 12, 15, 11, 0, 0, 0, time.UTC,
	)

	for _, row := range inventory {
		actual := row.Inspection

		if actual == nil ||
			!actual.FingerprintVerified ||
			!actual.X509Parsed {

			t.Fatalf(
				"ID=%d incomplete inspection",
				row.ID,
			)
		}

		if actual.NativeKeySupported {
			nativeKeys++
		}

		if actual.AlgorithmIdentified {
			identifiedAlgorithms++
		}

		if row.MetadataComparison == nil {
			t.Fatalf(
				"ID=%d missing comparison",
				row.ID,
			)
		}

		comparison := row.MetadataComparison

		recomputed := CompareCertificateMetadata(
			row,
			*actual,
		)

		if !reflect.DeepEqual(
			*comparison,
			recomputed,
		) {
			t.Fatalf(
				"ID=%d inconsistent comparison result",
				row.ID,
			)
		}

		if comparison.Compared !=
			comparison.Matched+comparison.Mismatched {

			t.Fatal("Compared accounting mismatch")
		}

		if len(comparison.Properties) !=
			comparison.Compared+
				comparison.Unavailable+
				comparison.NotApplicable {

			t.Fatal("Property accounting mismatch")
		}

		matched += comparison.Matched
		mismatched += comparison.Mismatched
		unavailable += comparison.Unavailable
		notApplicable += comparison.NotApplicable
		properties += len(comparison.Properties)

		health, err := row.HealthAt(
			reference,
			DefaultHealthPolicy(),
		)

		if err != nil {
			t.Fatal(err)
		}

		if health.ValiditySource != ValiditySourceDER ||
			health.ValidityConsistency != ComparisonMatch ||
			health.TrustVerified {

			t.Fatalf(
				"ID=%d inconsistent health provenance",
				row.ID,
			)
		}

		derHealth++

		key := row.PrivateKey()

		if key.PossessionVerified ||
			key.Exportable != nil ||
			key.RenewalEligibility != "not_evaluated" {

			t.Fatalf(
				"ID=%d overstated key capability",
				row.ID,
			)
		}

		switch key.Status {
		case PrivateKeyStored:
			storedKeys++

		case PrivateKeyInconsistent:
			inconsistentKeys++

			if key.ProviderKeyCandidate {
				t.Fatal(
					"Inconsistent private key marked as candidate",
				)
			}
		}

		if key.ProviderKeyCandidate {
			keyCandidates++
		}

		if row.Revoked {
			if health.Status != HealthRevoked ||
				key.ProviderKeyCandidate {

				t.Fatal("Revocation precedence violated")
			}
		}

		if row.UPNs == nil && len(actual.UPNs) > 0 {
			missingUPNWithDER++

			found := false

			for _, property := range comparison.Properties {
				if property.Property == "upn_sans" &&
					property.Status == ComparisonUnavailable {

					found = true
				}
			}

			if !found {
				t.Fatal("Missing API UPN provenance lost")
			}
		}
	}

	expected := len(inventory)
	extensionCount := len(extended)

	if properties != expected*15 ||
		matched != 140+11*extensionCount ||
		mismatched != 0 ||
		unavailable != 14+3*extensionCount ||
		notApplicable != 11+extensionCount {

		t.Fatal("Unexpected aggregate comparison distribution")
	}

	if derHealth != expected ||
		nativeKeys != expected-1 ||
		identifiedAlgorithms != expected {

		t.Fatal("Incomplete aggregate inspection coverage")
	}

	if storedKeys != 10 ||
		inconsistentKeys != 1+extensionCount ||
		keyCandidates != 9 {

		t.Fatal("Unexpected aggregate key classification")
	}

	expectedMissingUPN := 0

	if _, exists := extended["upn.lab.example"]; exists {
		expectedMissingUPN = 1
	}

	if missingUPNWithDER != expectedMissingUPN {
		t.Fatal("Unexpected missing UPN distribution")
	}

	coverage := float64(matched+mismatched) /
		float64(properties-notApplicable) * 100

	t.Logf(
		"INVENTORY SUMMARY: certificates=%d properties=%d",
		expected, properties,
	)

	t.Logf(
		"COMPARISON SUMMARY: matched=%d mismatched=%d unavailable=%d not_applicable=%d coverage=%.2f%%",
		matched,
		mismatched,
		unavailable,
		notApplicable,
		coverage,
	)

	t.Logf(
		"INSPECTION SUMMARY: native=%d identified=%d der_health=%d",
		nativeKeys,
		identifiedAlgorithms,
		derHealth,
	)

	t.Logf(
		"KEY SUMMARY: stored=%d inconsistent=%d candidates=%d",
		storedKeys,
		inconsistentKeys,
		keyCandidates,
	)

	t.Logf(
		"PROVENANCE SUMMARY: der_upn_missing_api=%d",
		missingUPNWithDER,
	)

	t.Log("LIVE UCM INVENTORY CONSISTENCY: PASS")
}
