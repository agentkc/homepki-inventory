package ucm

import (
	"testing"
	"time"
)

func TestDERBackedHealth(t *testing.T) {
	now := time.Date(
		2026, 12, 15, 3, 0, 0, 0, time.UTC,
	)

	day := 24 * time.Hour
	before := now.Add(-day)
	after := now.Add(3 * day)

	base := func() Certificate {
		return Certificate{
			ValidFrom: before.Format(time.RFC3339Nano),
			ValidTo:   after.Format(time.RFC3339Nano),

			Inspection: &CertificateInspection{
				Status:              InspectionX509Parsed,
				FingerprintVerified: true,
				X509Parsed:          true,
				NativeKeySupported:  true,
				AlgorithmIdentified: true,
				NotBefore:           &before,
				NotAfter:            &after,
			},
		}
	}

	cases := []struct {
		name        string
		modify      func(*Certificate)
		source      ValiditySource
		consistency ComparisonStatus
		status      HealthStatus
	}{
		{
			"matching-der",
			func(c *Certificate) {},
			ValiditySourceDER,
			ComparisonMatch,
			HealthCritical,
		},
		{
			"fractional-api-timestamps",
			func(c *Certificate) {
				c.ValidTo = after.Add(
					800 * time.Millisecond,
				).Format(time.RFC3339Nano)
			},
			ValiditySourceDER,
			ComparisonMatch,
			HealthCritical,
		},
		{
			"misleading-api-expiration",
			func(c *Certificate) {
				c.ValidTo = now.Add(
					365 * day,
				).Format(time.RFC3339Nano)
			},
			ValiditySourceDER,
			ComparisonMismatch,
			HealthCritical,
		},
		{
			"malformed-api-validity",
			func(c *Certificate) {
				c.ValidTo = "invalid"
			},
			ValiditySourceDER,
			ComparisonMismatch,
			HealthCritical,
		},
		{
			"missing-api-validity",
			func(c *Certificate) {
				c.ValidFrom = ""
				c.ValidTo = ""
			},
			ValiditySourceDER,
			ComparisonUnavailable,
			HealthCritical,
		},
		{
			"unsupported-native-key",
			func(c *Certificate) {
				c.Inspection.Status =
					InspectionAlgorithmUnsupported

				c.Inspection.NativeKeySupported = false

				c.Inspection.PublicKeyAlgorithm =
					"ML-DSA-65"
			},
			ValiditySourceDER,
			ComparisonMatch,
			HealthCritical,
		},
		{
			"metadata-mismatch-status",
			func(c *Certificate) {
				c.Inspection.Status =
					InspectionMetadataMismatch
			},
			ValiditySourceDER,
			ComparisonMatch,
			HealthCritical,
		},
		{
			"metadata-only",
			func(c *Certificate) {
				c.Inspection = &CertificateInspection{
					Status: InspectionMetadataOnly,
				}
			},
			ValiditySourceAPI,
			ComparisonUnavailable,
			HealthCritical,
		},
		{
			"no-inspection",
			func(c *Certificate) {
				c.Inspection = nil
			},
			ValiditySourceAPI,
			ComparisonUnavailable,
			HealthCritical,
		},
		{
			"invalid-inspection-no-fallback",
			func(c *Certificate) {
				c.Inspection.Status = InspectionInvalid
			},
			ValiditySourceUnknown,
			ComparisonUnavailable,
			HealthUnknown,
		},
		{
			"unverified-fingerprint-no-fallback",
			func(c *Certificate) {
				c.Inspection.FingerprintVerified = false
			},
			ValiditySourceUnknown,
			ComparisonUnavailable,
			HealthUnknown,
		},
		{
			"missing-der-date-no-fallback",
			func(c *Certificate) {
				c.Inspection.NotAfter = nil
			},
			ValiditySourceUnknown,
			ComparisonUnavailable,
			HealthUnknown,
		},
		{
			"reversed-der-validity",
			func(c *Certificate) {
				c.Inspection.NotAfter = &before
			},
			ValiditySourceUnknown,
			ComparisonUnavailable,
			HealthUnknown,
		},
		{
			"der-expiration-overrides-api",
			func(c *Certificate) {
				expired := now.Add(-time.Hour)

				c.Inspection.NotAfter = &expired
			},
			ValiditySourceDER,
			ComparisonMismatch,
			HealthExpired,
		},
		{
			"revocation-overrides-der",
			func(c *Certificate) {
				c.Revoked = true
			},
			ValiditySourceDER,
			ComparisonMatch,
			HealthRevoked,
		},
		{
			"revocation-overrides-invalid-inspection",
			func(c *Certificate) {
				c.Revoked = true
				c.Inspection.Status = InspectionInvalid
			},
			ValiditySourceUnknown,
			ComparisonUnavailable,
			HealthRevoked,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cert := base()
			tc.modify(&cert)

			originalFrom := cert.ValidFrom
			originalTo := cert.ValidTo

			health, err := cert.HealthAt(
				now, DefaultHealthPolicy(),
			)

			if err != nil {
				t.Fatal(err)
			}

			if health.ValiditySource != tc.source {
				t.Errorf("source=%s want=%s",
					health.ValiditySource, tc.source)
			}

			if health.ValidityConsistency != tc.consistency {
				t.Errorf("consistency=%s want=%s",
					health.ValidityConsistency, tc.consistency)
			}

			if health.Status != tc.status {
				t.Errorf("status=%s want=%s",
					health.Status, tc.status)
			}

			if health.TrustVerified {
				t.Error("Inspection overstated cryptographic trust")
			}

			if health.RevocationSource != "ucm_api" {
				t.Error("Incorrect revocation source")
			}

			if cert.ValidFrom != originalFrom ||
				cert.ValidTo != originalTo {

				t.Error("Original API metadata mutated")
			}

			if tc.source == ValiditySourceUnknown &&
				(health.NotBefore != nil ||
					health.NotAfter != nil ||
					health.DaysRemaining != nil) {

				t.Error("Unusable validity data propagated")
			}

			if tc.consistency == ComparisonMismatch &&
				len(health.Warnings) == 0 {

				t.Error("Missing validity discrepancy warning")
			}
		})
	}
}

func TestDERExpirationPrecision(t *testing.T) {
	now := time.Date(
		2026, 12, 15, 3, 0, 0, 0, time.UTC,
	)

	before := now.Add(-24 * time.Hour)

	cert := Certificate{
		ValidFrom: before.Format(time.RFC3339Nano),

		ValidTo: now.Add(
			800 * time.Millisecond,
		).Format(time.RFC3339Nano),

		Inspection: &CertificateInspection{
			Status:              InspectionX509Parsed,
			FingerprintVerified: true,
			X509Parsed:          true,
			NotBefore:           &before,
			NotAfter:            &now,
		},
	}

	health, err := cert.HealthAt(
		now, DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	if health.Status != HealthExpired ||
		health.ValiditySource != ValiditySourceDER ||
		health.ValidityConsistency != ComparisonMatch {

		t.Fatal("DER expiration precision was not respected")
	}
}
