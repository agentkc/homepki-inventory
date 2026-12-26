package providers

import (
	"encoding/json"
	"errors"
	"testing"
)

func canonicalKeyFixture() PrivateKeyAssessment {
	return PrivateKeyAssessment{
		Evidence:              EvidenceProviderAPI,
		Status:                PrivateKeyStored,
		Availability:          KeyAvailable,
		Storage:               KeyStorageStored,
		Consistency:           KeyMetadataConsistent,
		ReportedHasPrivateKey: cryptoTestPointer(true),
		ReportedLocation:      cryptoTestPointer("stored"),
		Archived:              cryptoTestPointer(false),
		Revoked:               cryptoTestPointer(false),
		ProviderKeyCandidate:  true,
		Possession:            VerificationNotEvaluated,
		RenewalEligibility:    VerificationNotEvaluated,
	}
}

func TestCanonicalPrivateKeyCandidate(t *testing.T) {
	assessment := canonicalKeyFixture()

	if err := assessment.Validate(); err != nil {
		t.Fatal(err)
	}

	assessment.ProviderKeyCandidate = false

	if err := assessment.Validate(); err != nil {
		t.Fatal("Conservative candidate rejection not permitted")
	}
}

func TestCanonicalPrivateKeyInvalidClaims(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*PrivateKeyAssessment)
	}{
		{"wrong_evidence", func(a *PrivateKeyAssessment) {
			a.Evidence = EvidenceCertificateDER
		}},
		{"revoked_candidate", func(a *PrivateKeyAssessment) {
			a.Revoked = cryptoTestPointer(true)
		}},
		{"archived_candidate", func(a *PrivateKeyAssessment) {
			a.Archived = cryptoTestPointer(true)
		}},
		{"unknown_revocation", func(a *PrivateKeyAssessment) {
			a.Revoked = nil
		}},
		{"unknown_archival", func(a *PrivateKeyAssessment) {
			a.Archived = nil
		}},
		{"external_candidate", func(a *PrivateKeyAssessment) {
			a.Storage = KeyStorageExternal
		}},
		{"inconsistent_candidate", func(a *PrivateKeyAssessment) {
			a.Consistency = KeyMetadataInconsistent
			a.Status = PrivateKeyInconsistent
		}},
		{"unavailable_candidate", func(a *PrivateKeyAssessment) {
			a.Availability = KeyUnavailable
			a.ReportedHasPrivateKey = cryptoTestPointer(false)
		}},
		{"unknown_availability", func(a *PrivateKeyAssessment) {
			a.Availability = KeyUnknown
			a.ReportedHasPrivateKey = nil
		}},
		{"availability_contradiction", func(a *PrivateKeyAssessment) {
			a.ReportedHasPrivateKey = cryptoTestPointer(false)
		}},
		{"fabricated_possession", func(a *PrivateKeyAssessment) {
			a.Possession = VerificationPassed
		}},
		{"fabricated_exportability", func(a *PrivateKeyAssessment) {
			a.Exportable = cryptoTestPointer(true)
		}},
		{"fabricated_nonexportability", func(a *PrivateKeyAssessment) {
			a.Exportable = cryptoTestPointer(false)
		}},
		{"fabricated_renewal", func(a *PrivateKeyAssessment) {
			a.RenewalEligibility = VerificationPassed
		}},
		{"invalid_storage", func(a *PrivateKeyAssessment) {
			a.Storage = "invalid"
		}},
		{"invalid_consistency", func(a *PrivateKeyAssessment) {
			a.Consistency = "invalid"
		}},
		{"invalid_status", func(a *PrivateKeyAssessment) {
			a.Status = "invalid"
		}},
		{"invalid_availability", func(a *PrivateKeyAssessment) {
			a.Availability = "invalid"
		}},
		{"inconsistent_status", func(a *PrivateKeyAssessment) {
			a.Status = PrivateKeyInconsistent
		}},
		{"invalid_location", func(a *PrivateKeyAssessment) {
			a.ReportedLocation = cryptoTestPointer("stored\n")
		}},
		{"missing_availability_claim", func(a *PrivateKeyAssessment) {
			a.ReportedHasPrivateKey = nil
			a.ProviderKeyCandidate = false
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assessment := canonicalKeyFixture()
			tc.modify(&assessment)

			if err := assessment.Validate(); err == nil {
				t.Fatal("Invalid private key assessment accepted")
			}
		})
	}
}

func TestCanonicalPrivateKeyInconsistentMetadata(t *testing.T) {
	assessment := canonicalKeyFixture()

	assessment.Status = PrivateKeyInconsistent
	assessment.Consistency = KeyMetadataInconsistent
	assessment.Availability = KeyUnavailable
	assessment.ReportedHasPrivateKey = cryptoTestPointer(false)
	assessment.ProviderKeyCandidate = false

	if err := assessment.Validate(); err != nil {
		t.Fatal("Contradictory provider metadata cannot be represented")
	}
}

func TestCanonicalPrivateKeyUnknown(t *testing.T) {
	assessment := PrivateKeyAssessment{
		Evidence:           EvidenceProviderAPI,
		Status:             PrivateKeyUnknown,
		Availability:       KeyUnknown,
		Storage:            KeyStorageUnknown,
		Consistency:        KeyMetadataIndeterminate,
		Possession:         VerificationNotEvaluated,
		RenewalEligibility: VerificationNotEvaluated,
	}

	if err := assessment.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalPrivateKeyProvenance(t *testing.T) {
	assessment := canonicalKeyFixture()

	details := CertificateDetails{
		PrivateKey: &assessment,
	}

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Key assessment accepted without reported evidence")
	}

	details.Reported = &CertificateMetadata{
		Evidence: EvidenceProviderAPI,
	}

	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}

	details.Health = &HealthAssessment{
		Status:         HealthRevoked,
		Severity:       SeverityCritical,
		EvaluatedAt:    assessmentTime(),
		ValiditySource: EvidenceUnknown,
		Revocation: &RevocationAssessment{
			Evidence: EvidenceProviderAPI,
			Revoked:  cryptoTestPointer(true),
		},
	}

	if !errors.Is(
		details.Validate(),
		ErrInvalidPrivateKeyAssessment,
	) {
		t.Fatal("Revocation contradiction accepted")
	}

	assessment.Revoked = cryptoTestPointer(true)
	assessment.ProviderKeyCandidate = false

	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}

	details.Health.Archived = cryptoTestPointer(true)

	if !errors.Is(
		details.Validate(),
		ErrInvalidPrivateKeyAssessment,
	) {
		t.Fatal("Archival contradiction accepted")
	}

	assessment.Archived = cryptoTestPointer(true)

	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalPrivateKeyJSON(t *testing.T) {
	original := canonicalKeyFixture()

	encoded, err := json.Marshal(original)

	if err != nil {
		t.Fatal(err)
	}

	var decoded PrivateKeyAssessment

	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}

	if decoded.Exportable != nil ||
		decoded.Possession != VerificationNotEvaluated ||
		decoded.RenewalEligibility != VerificationNotEvaluated {

		t.Fatal("Unverified capabilities changed")
	}

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}
}
