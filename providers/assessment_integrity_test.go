package providers

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func integrityFixture() CertificateDetails {
	now := assessmentTime()

	fingerprint := FingerprintSHA256(
		strings.Repeat("ab", 32),
	)

	reportedFingerprint := fingerprint
	inspectedFingerprint := fingerprint

	reportedValidity := CertificateValidity{
		Evidence:  EvidenceProviderAPI,
		NotBefore: now.Add(-time.Hour),
		NotAfter:  now.Add(90 * 24 * time.Hour),
	}

	inspectedValidity := reportedValidity
	inspectedValidity.Evidence = EvidenceCertificateDER

	effective := inspectedValidity

	size := 1024
	days := 90

	return CertificateDetails{
		Reported: &CertificateMetadata{
			Evidence:    EvidenceProviderAPI,
			Fingerprint: &reportedFingerprint,
		},

		Inspected: &CertificateMetadata{
			Evidence:    EvidenceCertificateDER,
			Fingerprint: &inspectedFingerprint,
		},

		Inspection: &InspectionAssessment{
			Status:              InspectionX509Parsed,
			FingerprintVerified: true,
			X509Parsed:          true,
			DERSize:             &size,
		},

		ReportedValidity:  &reportedValidity,
		InspectedValidity: &inspectedValidity,
		Validity:          &effective,

		Health: &HealthAssessment{
			Status:         HealthValid,
			Severity:       SeverityHealthy,
			EvaluatedAt:    now,
			ValiditySource: EvidenceCertificateDER,
			DaysRemaining:  &days,

			Thresholds: &HealthThresholds{
				Warning:  30 * 24 * time.Hour,
				Critical: 7 * 24 * time.Hour,
			},
		},
	}
}

func TestAssessmentIntegrityValid(t *testing.T) {
	details := integrityFixture()

	if err := details.ValidateAssessmentIntegrity(); err != nil {
		t.Fatal(err)
	}
}

func TestAssessmentIntegrityInvalidInspection(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*CertificateDetails)
	}{
		{
			"fingerprint_mismatch",
			func(d *CertificateDetails) {
				fingerprint := FingerprintSHA256(
					strings.Repeat("cd", 32),
				)

				d.Inspected.Fingerprint = &fingerprint
			},
		},
		{
			"missing_reported_fingerprint",
			func(d *CertificateDetails) {
				d.Reported.Fingerprint = nil
			},
		},
		{
			"missing_inspected_fingerprint",
			func(d *CertificateDetails) {
				d.Inspected.Fingerprint = nil
			},
		},
		{
			"missing_der_size",
			func(d *CertificateDetails) {
				d.Inspection.DERSize = nil
			},
		},
		{
			"zero_der_size",
			func(d *CertificateDetails) {
				*d.Inspection.DERSize = 0
			},
		},
		{
			"negative_der_size",
			func(d *CertificateDetails) {
				*d.Inspection.DERSize = -1
			},
		},
		{
			"missing_inspected_validity",
			func(d *CertificateDetails) {
				d.InspectedValidity = nil
			},
		},
		{
			"missing_inspection",
			func(d *CertificateDetails) {
				d.Inspection = nil
			},
		},
		{
			"api_overrides_inspected_certificate",
			func(d *CertificateDetails) {
				d.InspectedValidity = nil

				effective := *d.ReportedValidity
				d.Validity = &effective

				d.Health.ValiditySource = EvidenceProviderAPI
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			details := integrityFixture()

			tc.modify(&details)

			if details.ValidateAssessmentIntegrity() == nil {
				t.Fatal("Contradictory inspection accepted")
			}
		})
	}
}

func TestAssessmentIntegrityInvalidHealth(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*CertificateDetails)
	}{
		{
			"missing_days_remaining",
			func(d *CertificateDetails) {
				d.Health.DaysRemaining = nil
			},
		},
		{
			"incorrect_days_remaining",
			func(d *CertificateDetails) {
				*d.Health.DaysRemaining = 999
			},
		},
		{
			"false_expired_status",
			func(d *CertificateDetails) {
				d.Health.Status = HealthExpired
				d.Health.Severity = SeverityCritical
			},
		},
		{
			"false_future_status",
			func(d *CertificateDetails) {
				d.Health.Status = HealthNotYetValid
				d.Health.Severity = SeverityCritical
			},
		},
		{
			"false_warning_status",
			func(d *CertificateDetails) {
				d.Health.Status = HealthExpiring
				d.Health.Severity = SeverityWarning
			},
		},
		{
			"false_critical_status",
			func(d *CertificateDetails) {
				d.Health.Status = HealthCritical
				d.Health.Severity = SeverityCritical
			},
		},
		{
			"false_unknown_status",
			func(d *CertificateDetails) {
				d.Health.Status = HealthUnknown
				d.Health.Severity = SeverityUnknown
			},
		},
		{
			"invalid_warning_threshold",
			func(d *CertificateDetails) {
				d.Health.Thresholds.Warning = 0
			},
		},
		{
			"invalid_critical_threshold",
			func(d *CertificateDetails) {
				d.Health.Thresholds.Critical = 0
			},
		},
		{
			"reversed_thresholds",
			func(d *CertificateDetails) {
				d.Health.Thresholds.Critical =
					60 * 24 * time.Hour
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			details := integrityFixture()

			tc.modify(&details)

			if details.ValidateAssessmentIntegrity() == nil {
				t.Fatal("Contradictory health accepted")
			}
		})
	}
}

func TestAssessmentIntegrityHealthBoundaries(t *testing.T) {
	tests := []struct {
		name   string
		before time.Duration
		after  time.Duration
		days   int
		status HealthStatus
	}{
		{
			"valid",
			-time.Hour,
			90 * 24 * time.Hour,
			90,
			HealthValid,
		},
		{
			"warning_exact",
			-time.Hour,
			30 * 24 * time.Hour,
			30,
			HealthExpiring,
		},
		{
			"critical_exact",
			-time.Hour,
			7 * 24 * time.Hour,
			7,
			HealthCritical,
		},
		{
			"critical_subday",
			-time.Hour,
			time.Second,
			0,
			HealthCritical,
		},
		{
			"expiration_exact",
			-time.Hour,
			0,
			0,
			HealthExpired,
		},
		{
			"expiration_negative_fraction",
			-time.Hour,
			-time.Second,
			-1,
			HealthExpired,
		},
		{
			"future_certificate",
			time.Hour,
			90 * 24 * time.Hour,
			90,
			HealthNotYetValid,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			details := integrityFixture()

			now := details.Health.EvaluatedAt

			for _, validity := range []*CertificateValidity{
				details.ReportedValidity,
				details.InspectedValidity,
				details.Validity,
			} {
				validity.NotBefore = now.Add(tc.before)
				validity.NotAfter = now.Add(tc.after)
			}

			details.Health.Status = tc.status

			severity, err := tc.status.Severity()

			if err != nil {
				t.Fatal(err)
			}

			details.Health.Severity = severity
			*details.Health.DaysRemaining = tc.days

			if err := details.ValidateAssessmentIntegrity(); err != nil {
				t.Fatal(err)
			}

			// Forge a different classification while
			// retaining the actual interval.
			forged := HealthValid

			if tc.status == HealthValid {
				forged = HealthExpired
			}

			details.Health.Status = forged
			details.Health.Severity, _ = forged.Severity()

			if details.ValidateAssessmentIntegrity() == nil {
				t.Fatal("Forged boundary classification accepted")
			}
		})
	}
}

func TestAssessmentIntegrityRevocationPrecedence(t *testing.T) {
	details := integrityFixture()

	revoked := true

	details.Health.Status = HealthRevoked
	details.Health.Severity = SeverityCritical

	details.Health.Revocation = &RevocationAssessment{
		Evidence: EvidenceProviderAPI,
		Revoked:  &revoked,
	}

	if err := details.ValidateAssessmentIntegrity(); err != nil {
		t.Fatal(err)
	}

	// Preserve explicit revocation when validity
	// cannot be established.
	details.Validity = nil
	details.InspectedValidity = nil
	details.Health.ValiditySource = EvidenceUnknown
	details.Health.DaysRemaining = nil

	if err := details.ValidateAssessmentIntegrity(); err != nil {
		t.Fatal(err)
	}
}

func TestAssessmentIntegrityMetadataOnly(t *testing.T) {
	details := integrityFixture()

	details.Inspected = nil
	details.InspectedValidity = nil
	details.Inspection = nil

	effective := *details.ReportedValidity

	details.Validity = &effective
	details.Health.ValiditySource = EvidenceProviderAPI

	if err := details.ValidateAssessmentIntegrity(); err != nil {
		t.Fatal(err)
	}

	details.ReportedValidity = nil

	if details.ValidateAssessmentIntegrity() == nil {
		t.Fatal("Effective API validity accepted without evidence")
	}
}

func TestAssessmentIntegrityWithoutPolicy(t *testing.T) {
	details := integrityFixture()

	details.Health.Thresholds = nil

	if err := details.ValidateAssessmentIntegrity(); err != nil {
		t.Fatal(err)
	}

	details.Health.Status = HealthExpired
	details.Health.Severity = SeverityCritical

	if details.ValidateAssessmentIntegrity() == nil {
		t.Fatal("Invalid health accepted without policy")
	}
}

func TestAssessmentIntegrityDispatchRejection(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	provider.capabilities = CapabilitySet{
		CapabilityInventory,
		CapabilityDERInspection,
		CapabilityHealthAssessment,
	}

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		valid := integrityFixture()
		invalid := integrityFixture()

		*invalid.Health.DaysRemaining = 999

		first := dispatchRecord("ucm-lab", "1")
		first.Details = &valid

		second := dispatchRecord("ucm-lab", "2")
		second.Details = &invalid

		return []CertificateRecord{
			first,
			second,
		}, nil
	}

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if records != nil ||
		!errors.Is(err, ErrInvalidInventoryRecord) {

		t.Fatal("Contradictory assessment returned partial inventory")
	}

	if len(service.slots) != 0 ||
		len(service.providerSlots["ucm-lab"]) != 0 {

		t.Fatal("Integrity rejection leaked dispatch resources")
	}
}
