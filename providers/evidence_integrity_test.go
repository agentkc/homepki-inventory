package providers

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestEvidenceIntegrityRawValidityProvenance(t *testing.T) {
	details := CertificateDetails{
		ReportedValidityText: &ReportedValidityText{
			NotBefore: "malformed-before",
			NotAfter:  "malformed-after",
		},
	}

	if details.Validate() == nil {
		t.Fatal("Raw validity accepted without reported metadata")
	}

	details.Reported = &CertificateMetadata{
		Evidence: EvidenceProviderAPI,
	}

	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}

	if details.Validity != nil {
		t.Fatal("Raw timestamps promoted to effective validity")
	}
}

func TestEvidenceIntegrityRawRevocationProvenance(t *testing.T) {
	raw := "malformed-revocation-time"

	assessment := RevocationAssessment{
		Evidence:       EvidenceUnknown,
		ReportedAtText: &raw,
	}

	if assessment.Validate() == nil {
		t.Fatal("Raw revocation accepted without API provenance")
	}

	assessment.Evidence = EvidenceProviderAPI

	if assessment.Validate() == nil {
		t.Fatal("Raw revocation accepted without reported status")
	}

	assessment.Revoked = cryptoTestPointer(false)

	if err := assessment.Validate(); err != nil {
		t.Fatal(err)
	}

	if assessment.ReportedAt != nil {
		t.Fatal("Raw revocation promoted to parsed timestamp")
	}
}

func TestEvidenceIntegrityMissingInspection(t *testing.T) {
	details := CertificateDetails{
		Inspected: &CertificateMetadata{
			Evidence: EvidenceCertificateDER,
		},
	}

	if details.ValidateAssessmentIntegrity() == nil {
		t.Fatal("Inspected metadata accepted without inspection")
	}
}

func TestEvidenceIntegrityConcealedMismatch(t *testing.T) {
	for _, status := range []InspectionStatus{
		InspectionX509Parsed,
		InspectionAlgorithmUnsupported,
		InspectionMetadataVerified,
		InspectionMetadataMismatch,
	} {
		t.Run(string(status), func(t *testing.T) {
			details := comparisonIntegrityFixture()

			details.Comparison.Matched = 0
			details.Comparison.Mismatched = 1

			details.Comparison.Properties[0].Status =
				ComparisonMismatch

			details.Inspection.Status = status

			err := details.ValidateAssessmentIntegrity()

			if status == InspectionMetadataMismatch {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil {
				t.Fatal("Metadata mismatch concealed")
			}
		})
	}
}

func TestEvidenceIntegrityUnsupportedProviderKind(t *testing.T) {
	provider := dispatchFixture("future-provider")

	provider.identity.Kind = ProviderKind("future-provider")

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"future-provider",
	)

	if records != nil ||
		!errors.Is(err, ErrInvalidInventoryRecord) {

		t.Fatal("Unsupported provider source policy accepted")
	}
}

func TestEvidenceIntegrityRawTimestampResourceLimits(t *testing.T) {
	record := resourceFixture()

	record.Details.ReportedValidityText =
		&ReportedValidityText{
			NotBefore: strings.Repeat(
				"x",
				MaxCanonicalStringBytes+1,
			),
		}

	if _, err := CanonicalRecordSize(record); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Raw timestamp bypassed resource limits")
	}
}

func TestEvidenceIntegrityRawJSONPreservation(t *testing.T) {
	record := resourceFixture()

	record.Details.ReportedValidityText =
		&ReportedValidityText{
			NotBefore: " invalid timestamp ",
			NotAfter:  "",
		}

	encoded, err := json.Marshal(record)

	if err != nil {
		t.Fatal(err)
	}

	var decoded CertificateRecord

	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}

	if decoded.Details.ReportedValidityText == nil ||
		decoded.Details.ReportedValidityText.NotBefore !=
			" invalid timestamp " ||
		decoded.Details.ReportedValidityText.NotAfter != "" {

		t.Fatal("Raw timestamp evidence changed")
	}

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}
}
