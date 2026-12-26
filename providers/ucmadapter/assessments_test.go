package ucmadapter

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

func assessmentClock() time.Time {
	return time.Date(
		2026, 12, 15, 12, 0, 0, 0,
		time.UTC,
	)
}

func completeFixture() ucm.Certificate {
	certificate := derFixture()

	certificate.KeyType = "RSA"
	certificate.KeyAlgorithm = "RSA"
	certificate.KeySize = pointer(2048)

	certificate.HasPrivateKey = pointer(true)
	certificate.PrivateKeyLocation = "stored"
	certificate.Source = "issued"
	certificate.UpstreamStatus = "valid"

	actual := certificate.Inspection

	actual.PublicKeyAlgorithm = "RSA"
	actual.PublicKeyBits = pointer(2048)
	actual.AlgorithmIdentified = true
	actual.NativeKeySupported = true

	comparison := ucm.CompareCertificateMetadata(
		certificate,
		*actual,
	)

	certificate.MetadataComparison = &comparison

	return certificate
}

func TestAssessmentCompleteTranslation(t *testing.T) {
	certificate := completeFixture()

	record, err := translateCompleteCertificate(
		testIdentity(),
		certificate,
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	d := record.Details

	if d.Health == nil ||
		d.PrivateKey == nil ||
		d.Comparison == nil ||
		d.Trust == nil {

		t.Fatal("Complete assessment missing")
	}

	if d.Health.Status != providers.HealthValid ||
		d.Health.Severity != providers.SeverityHealthy ||
		d.Health.ValiditySource != providers.EvidenceCertificateDER {

		t.Fatal("Incorrect health assessment")
	}

	if !d.Health.EvaluatedAt.Equal(
		assessmentClock(),
	) {
		t.Fatal("Evaluation clock changed")
	}

	if d.Health.ValidityConsistency == nil ||
		*d.Health.ValidityConsistency != providers.ComparisonMatch {

		t.Fatal("Validity consistency lost")
	}

	if d.Health.Reason == nil ||
		*d.Health.Reason == "" {

		t.Fatal("Assessment reason lost")
	}

	if d.PrivateKey.Status != providers.PrivateKeyStored ||
		!d.PrivateKey.ProviderKeyCandidate {

		t.Fatal("Stored key metadata changed")
	}

	if d.PrivateKey.Possession != providers.VerificationNotEvaluated ||
		d.PrivateKey.Exportable != nil ||
		d.PrivateKey.RenewalEligibility != providers.VerificationNotEvaluated {

		t.Fatal("Privileged key assessment fabricated")
	}

	if d.Trust.Chain != providers.VerificationNotEvaluated ||
		d.Trust.Hostname != providers.VerificationNotEvaluated ||
		d.Trust.EndpointTrusted() {

		t.Fatal("Unverified certificate established trust")
	}

	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAssessmentHealthScenarios(t *testing.T) {
	now := assessmentClock()

	tests := []struct {
		name     string
		before   time.Duration
		after    time.Duration
		revoked  bool
		expected providers.HealthStatus
	}{
		{"valid", -time.Hour, 90 * 24 * time.Hour,
			false, providers.HealthValid},

		{"warning", -time.Hour, 30 * 24 * time.Hour,
			false, providers.HealthExpiring},

		{"critical", -time.Hour, 7 * 24 * time.Hour,
			false, providers.HealthCritical},

		{"expired", -48 * time.Hour, -time.Hour,
			false, providers.HealthExpired},

		{"exact_expiration", -time.Hour, 0,
			false, providers.HealthExpired},

		{"future", time.Hour, 90 * 24 * time.Hour,
			false, providers.HealthNotYetValid},

		{"revoked", -time.Hour, 90 * 24 * time.Hour,
			true, providers.HealthRevoked},

		{"revoked_expired", -48 * time.Hour, -time.Hour,
			true, providers.HealthRevoked},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certificate := metadataFixture()

			certificate.ValidFrom = now.Add(
				tc.before,
			).Format(time.RFC3339)

			certificate.ValidTo = now.Add(
				tc.after,
			).Format(time.RFC3339)

			certificate.Revoked = tc.revoked

			// Deliberately misleading upstream status.
			certificate.UpstreamStatus = "valid"

			record, err := translateCompleteCertificate(
				testIdentity(),
				certificate,
				now,
				ucm.DefaultHealthPolicy(),
			)

			if err != nil {
				t.Fatal(err)
			}

			if record.Details.Health.Status !=
				tc.expected {

				t.Fatal("Incorrect health translation")
			}
		})
	}
}

func TestAssessmentUnavailableValidity(t *testing.T) {
	for _, revoked := range []bool{false, true} {
		certificate := derFixture()

		certificate.Inspection.NotAfter = nil
		certificate.Revoked = revoked

		record, err := translateCompleteCertificate(
			testIdentity(),
			certificate,
			assessmentClock(),
			ucm.DefaultHealthPolicy(),
		)

		if err != nil {
			t.Fatal(err)
		}

		d := record.Details

		expected := providers.HealthUnknown

		if revoked {
			expected = providers.HealthRevoked
		}

		if d.Health.Status != expected ||
			d.Validity != nil ||
			d.Health.DaysRemaining != nil ||
			d.Health.ValiditySource != providers.EvidenceUnknown {

			t.Fatal("Unavailable validity was fabricated")
		}

		if len(d.Health.Warnings) == 0 {
			t.Fatal("Validity warning lost")
		}
	}
}

func TestAssessmentValidityMismatch(t *testing.T) {
	certificate := derFixture()

	certificate.ValidTo = "2028-01-01T00:00:00Z"

	record, err := translateCompleteCertificate(
		testIdentity(),
		certificate,
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	health := record.Details.Health

	if health.ValidityConsistency == nil ||
		*health.ValidityConsistency != providers.ComparisonMismatch ||
		health.ValiditySource != providers.EvidenceCertificateDER ||
		len(health.Warnings) == 0 {

		t.Fatal("Validity discrepancy lost")
	}
}

func TestAssessmentCustomHealthPolicy(t *testing.T) {
	certificate := metadataFixture()
	now := assessmentClock()

	certificate.ValidFrom = now.Add(
		-time.Hour,
	).Format(time.RFC3339)

	certificate.ValidTo = now.Add(
		15 * 24 * time.Hour,
	).Format(time.RFC3339)

	policy := ucm.HealthPolicy{
		WarningThreshold:  10 * 24 * time.Hour,
		CriticalThreshold: 3 * 24 * time.Hour,
	}

	record, err := translateCompleteCertificate(
		testIdentity(),
		certificate,
		now,
		policy,
	)

	if err != nil {
		t.Fatal(err)
	}

	if record.Details.Health.Status != providers.HealthValid {
		t.Fatal("Explicit health policy ignored")
	}
}

func TestAssessmentRevocationDetails(t *testing.T) {
	certificate := metadataFixture()

	certificate.Revoked = true
	certificate.RevokedAt = pointer(
		"2026-12-14T22:42:08.833153Z",
	)
	certificate.RevokeReason = pointer(
		"cessationOfOperation",
	)

	result := translateRevocation(certificate)

	expected, err := certificate.RevocationTime()

	if err != nil {
		t.Fatal(err)
	}

	if result.ReportedAt == nil ||
		!result.ReportedAt.Equal(expected) ||
		result.ReportedReason == nil ||
		*result.ReportedReason != "cessationOfOperation" ||
		result.Revoked == nil ||
		!*result.Revoked {

		t.Fatal("Revocation details changed")
	}

	if err := result.Validate(); err != nil {
		t.Fatal(err)
	}

	certificate.Revoked = false
	certificate.RevokedAt = pointer("invalid")

	result = translateRevocation(certificate)

	if result.ReportedAt != nil ||
		len(result.Warnings) != 2 ||
		result.Revoked == nil ||
		*result.Revoked {

		t.Fatal("Contradictory revocation metadata mishandled")
	}

	if err := result.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAssessmentPrivateKeyMatrix(t *testing.T) {
	for _, available := range []*bool{
		nil,
		pointer(true),
		pointer(false),
	} {
		for _, location := range []string{
			"",
			"stored",
			"external",
			"hsm",
			"unknown",
			"unexpected",
			" stored ",
			"stored\n",
		} {
			for _, archived := range []bool{false, true} {
				for _, revoked := range []bool{false, true} {
					certificate := metadataFixture()

					certificate.HasPrivateKey = available
					certificate.PrivateKeyLocation = location
					certificate.Archived = archived
					certificate.Revoked = revoked

					expected := certificate.PrivateKey()

					actual, err := translatePrivateKey(
						certificate,
					)

					if err != nil {
						t.Fatal(err)
					}

					if string(actual.Status) !=
						string(expected.Status) ||
						string(actual.Availability) !=
							string(expected.Availability) ||
						string(actual.Storage) !=
							string(expected.Storage) ||
						string(actual.Consistency) !=
							string(expected.Consistency) ||
						actual.ProviderKeyCandidate !=
							expected.ProviderKeyCandidate {

						t.Fatal("Qualified key assessment changed")
					}

					if actual.Possession !=
						providers.VerificationNotEvaluated ||
						actual.Exportable != nil ||
						actual.RenewalEligibility !=
							providers.VerificationNotEvaluated {

						t.Fatal("Privileged conclusion fabricated")
					}
				}
			}
		}
	}

	t.Log("Private key combinations verified: 96")
}

func TestAssessmentComparisonPreservation(t *testing.T) {
	certificate := completeFixture()

	source := certificate.MetadataComparison

	result, err := translateComparison(source)

	if err != nil {
		t.Fatal(err)
	}

	if result.Compared != source.Compared ||
		result.Matched != source.Matched ||
		result.Mismatched != source.Mismatched ||
		result.Unavailable != source.Unavailable ||
		result.NotApplicable != source.NotApplicable ||
		len(result.Properties) != len(source.Properties) {

		t.Fatal("Comparison accounting changed")
	}

	for index, property := range source.Properties {
		if result.Properties[index].Property !=
			property.Property ||
			string(result.Properties[index].Status) !=
				string(property.Status) {

			t.Fatal("Property comparison changed")
		}
	}

	original := source.Properties[0]

	result.Properties[0].Property = "changed"

	if source.Properties[0] != original {
		t.Fatal("Comparison source mutated")
	}
}

func TestAssessmentInvalidComparison(t *testing.T) {
	certificate := completeFixture()

	certificate.MetadataComparison.Matched++

	record, err := translateCompleteCertificate(
		testIdentity(),
		certificate,
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if !errors.Is(err, ErrInvalidCertificateRecord) ||
		record.Details != nil {

		t.Fatal("Invalid comparison returned partial record")
	}
}

func TestAssessmentComparisonWithoutDER(t *testing.T) {
	certificate := completeFixture()

	certificate.Inspection = nil

	record, err := translateCompleteCertificate(
		testIdentity(),
		certificate,
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if !errors.Is(err, ErrInvalidCertificateRecord) ||
		record.Details != nil {

		t.Fatal("Comparison accepted without DER evidence")
	}
}

func TestAssessmentInvalidParameters(t *testing.T) {
	tests := []struct {
		now    time.Time
		policy ucm.HealthPolicy
	}{
		{
			time.Time{},
			ucm.DefaultHealthPolicy(),
		},
		{
			assessmentClock(),
			ucm.HealthPolicy{},
		},
		{
			assessmentClock(),
			ucm.HealthPolicy{
				WarningThreshold:  time.Hour,
				CriticalThreshold: 2 * time.Hour,
			},
		},
	}

	for _, tc := range tests {
		record, err := translateCompleteCertificate(
			testIdentity(),
			completeFixture(),
			tc.now,
			tc.policy,
		)

		if !errors.Is(
			err,
			ErrInvalidAssessmentParameters,
		) || record.Details != nil {

			t.Fatal("Invalid parameters accepted")
		}
	}
}

func TestAssessmentOwnership(t *testing.T) {
	certificate := completeFixture()

	certificate.RevokeReason = pointer("original")

	record, err := translateCompleteCertificate(
		testIdentity(),
		certificate,
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	*record.Details.PrivateKey.ReportedHasPrivateKey = false

	*record.Details.Health.Revocation.ReportedReason = "changed"

	if !*certificate.HasPrivateKey ||
		*certificate.RevokeReason != "original" {

		t.Fatal("Canonical assessment modified upstream data")
	}
}

func TestAssessmentJSONRoundTrip(t *testing.T) {
	record, err := translateCompleteCertificate(
		testIdentity(),
		completeFixture(),
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	data, err := json.Marshal(record)

	if err != nil {
		t.Fatal(err)
	}

	var decoded providers.CertificateRecord

	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(
		record.Details.Comparison,
		decoded.Details.Comparison,
	) {
		t.Fatal("Comparison changed during serialization")
	}

	if decoded.Details.Trust.EndpointTrusted() ||
		decoded.Details.PrivateKey.Exportable != nil {

		t.Fatal("Serialization promoted unverified assessments")
	}
}
