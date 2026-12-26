package providers

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func assessmentTime() time.Time {
	return time.Date(
		2026, 12, 15, 12, 0, 0, 0,
		time.UTC,
	)
}

func TestCanonicalHealthSeverity(t *testing.T) {
	tests := map[HealthStatus]HealthSeverity{
		HealthValid:       SeverityHealthy,
		HealthExpiring:    SeverityWarning,
		HealthCritical:    SeverityCritical,
		HealthExpired:     SeverityCritical,
		HealthRevoked:     SeverityCritical,
		HealthNotYetValid: SeverityCritical,
		HealthUnknown:     SeverityUnknown,
	}

	for status, expected := range tests {
		result, err := status.Severity()

		if err != nil || result != expected {
			t.Fatal("Incorrect health severity")
		}
	}

	if _, err := HealthStatus("trusted").Severity(); !errors.Is(err, ErrInvalidHealthAssessment) {

		t.Fatal("Trust incorrectly accepted as health")
	}
}

func TestCanonicalHealthAssessments(t *testing.T) {
	tests := []struct {
		status   HealthStatus
		severity HealthSeverity
	}{
		{HealthValid, SeverityHealthy},
		{HealthExpiring, SeverityWarning},
		{HealthCritical, SeverityCritical},
		{HealthExpired, SeverityCritical},
		{HealthNotYetValid, SeverityCritical},
	}

	for _, tc := range tests {
		t.Run(string(tc.status), func(t *testing.T) {
			assessment := HealthAssessment{
				Status:         tc.status,
				Severity:       tc.severity,
				EvaluatedAt:    assessmentTime(),
				ValiditySource: EvidenceCertificateDER,
			}

			if err := assessment.Validate(); err != nil {
				t.Fatal("Valid health assessment rejected")
			}
		})
	}
}

func TestCanonicalHealthInvalidAssessment(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*HealthAssessment)
	}{
		{
			"invalid_status",
			func(h *HealthAssessment) {
				h.Status = "trusted"
			},
		},
		{
			"incorrect_severity",
			func(h *HealthAssessment) {
				h.Severity = SeverityCritical
			},
		},
		{
			"missing_clock",
			func(h *HealthAssessment) {
				h.EvaluatedAt = time.Time{}
			},
		},
		{
			"missing_validity_evidence",
			func(h *HealthAssessment) {
				h.ValiditySource = EvidenceUnknown
			},
		},
		{
			"unknown_validity_with_days",
			func(h *HealthAssessment) {
				h.Status = HealthUnknown
				h.Severity = SeverityUnknown
				h.ValiditySource = EvidenceUnknown
				h.DaysRemaining = cryptoTestPointer(30)
			},
		},
		{
			"revocation_without_evidence",
			func(h *HealthAssessment) {
				h.Status = HealthRevoked
				h.Severity = SeverityCritical
			},
		},
		{
			"revocation_ignored",
			func(h *HealthAssessment) {
				h.Revocation = &RevocationAssessment{
					Evidence: EvidenceProviderAPI,
					Revoked:  cryptoTestPointer(true),
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := HealthAssessment{
				Status:         HealthValid,
				Severity:       SeverityHealthy,
				EvaluatedAt:    assessmentTime(),
				ValiditySource: EvidenceCertificateDER,
			}

			tc.modify(&h)

			if !errors.Is(
				h.Validate(),
				ErrInvalidHealthAssessment,
			) {
				t.Fatal("Invalid health assessment accepted")
			}
		})
	}
}

func TestCanonicalHealthRevocationEvidence(t *testing.T) {
	for _, value := range []bool{true, false} {
		assessment := RevocationAssessment{
			Evidence: EvidenceProviderAPI,
			Revoked:  cryptoTestPointer(value),
		}

		if err := assessment.Validate(); err != nil {
			t.Fatal("Provider revocation metadata rejected")
		}
	}

	for _, source := range []EvidenceSource{
		EvidenceCertificateDER,
		EvidenceTLSObservation,
		EvidenceUnknown,
	} {
		assessment := RevocationAssessment{
			Evidence: source,
			Revoked:  cryptoTestPointer(false),
		}

		if !errors.Is(
			assessment.Validate(),
			ErrInvalidProvenance,
		) {
			t.Fatal("Unsupported revocation evidence accepted")
		}
	}

	unknown := RevocationAssessment{
		Evidence: EvidenceUnknown,
	}

	if err := unknown.Validate(); err != nil {
		t.Fatal("Unknown revocation state rejected")
	}

	unknown.Evidence = EvidenceProviderAPI

	if !errors.Is(
		unknown.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Unavailable claim treated as evidence")
	}
}

func TestCanonicalHealthRevokedWithoutValidity(t *testing.T) {
	h := HealthAssessment{
		Status:         HealthRevoked,
		Severity:       SeverityCritical,
		EvaluatedAt:    assessmentTime(),
		ValiditySource: EvidenceUnknown,
		Revocation: &RevocationAssessment{
			Evidence: EvidenceProviderAPI,
			Revoked:  cryptoTestPointer(true),
		},
	}

	if err := h.Validate(); err != nil {
		t.Fatal("Reported revocation lost with missing validity")
	}
}

func TestCanonicalHealthUnknown(t *testing.T) {
	h := HealthAssessment{
		Status:         HealthUnknown,
		Severity:       SeverityUnknown,
		EvaluatedAt:    assessmentTime(),
		ValiditySource: EvidenceUnknown,
	}

	if err := h.Validate(); err != nil {
		t.Fatal("Unknown certificate health rejected")
	}
}

func TestCanonicalHealthProvenance(t *testing.T) {
	now := assessmentTime()

	details := CertificateDetails{
		Inspected: &CertificateMetadata{
			Evidence: EvidenceCertificateDER,
		},
		Validity: &CertificateValidity{
			Evidence:  EvidenceCertificateDER,
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(90 * 24 * time.Hour),
		},
		Health: &HealthAssessment{
			Status:         HealthValid,
			Severity:       SeverityHealthy,
			EvaluatedAt:    now,
			ValiditySource: EvidenceCertificateDER,
		},
	}

	if err := details.Validate(); err != nil {
		t.Fatal("Supported health assessment rejected")
	}

	details.Health.ValiditySource = EvidenceProviderAPI

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Incorrect health evidence accepted")
	}

	details.Health.ValiditySource = EvidenceCertificateDER

	details.Health.Revocation = &RevocationAssessment{
		Evidence: EvidenceProviderAPI,
		Revoked:  cryptoTestPointer(false),
	}

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Revocation claim lacks supporting metadata")
	}

	details.Reported = &CertificateMetadata{
		Evidence: EvidenceProviderAPI,
	}

	if err := details.Validate(); err != nil {
		t.Fatal("Supported revocation claim rejected")
	}
}

func TestCanonicalHealthJSON(t *testing.T) {
	original := HealthAssessment{
		Status:         HealthValid,
		Severity:       SeverityHealthy,
		EvaluatedAt:    assessmentTime(),
		ValiditySource: EvidenceProviderAPI,
		DaysRemaining:  cryptoTestPointer(89),
		Archived:       cryptoTestPointer(false),
		Revocation: &RevocationAssessment{
			Evidence: EvidenceProviderAPI,
			Revoked:  cryptoTestPointer(false),
		},
	}

	data, err := json.Marshal(original)

	if err != nil {
		t.Fatal(err)
	}

	var decoded HealthAssessment

	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}

	if decoded.Archived == nil ||
		*decoded.Archived ||
		decoded.Revocation == nil ||
		decoded.Revocation.Revoked == nil ||
		*decoded.Revocation.Revoked {

		t.Fatal("Explicit false metadata lost")
	}

	if decoded.DaysRemaining == nil ||
		*decoded.DaysRemaining != 89 {

		t.Fatal("Remaining days changed")
	}

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}
}
