package providers

import (
	"errors"
	"testing"
	"time"
)

func validityEvidenceFixture() CertificateDetails {
	now := assessmentTime()

	return CertificateDetails{
		Reported: &CertificateMetadata{
			Evidence: EvidenceProviderAPI,
		},

		Inspected: &CertificateMetadata{
			Evidence: EvidenceCertificateDER,
		},

		Inspection: &InspectionAssessment{
			Status:              InspectionMetadataMismatch,
			FingerprintVerified: true,
			X509Parsed:          true,
		},

		ReportedValidity: &CertificateValidity{
			Evidence:  EvidenceProviderAPI,
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(120 * 24 * time.Hour),
		},

		InspectedValidity: &CertificateValidity{
			Evidence:  EvidenceCertificateDER,
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(90 * 24 * time.Hour),
		},

		Validity: &CertificateValidity{
			Evidence:  EvidenceCertificateDER,
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(90 * 24 * time.Hour),
		},
	}
}

func TestValidityEvidenceDisagreement(t *testing.T) {
	details := validityEvidenceFixture()

	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}

	if details.ReportedValidity.NotAfter.Equal(
		details.InspectedValidity.NotAfter,
	) {
		t.Fatal("Conflicting evidence was lost")
	}

	if !equalValidity(
		details.Validity,
		details.InspectedValidity,
	) {
		t.Fatal("DER precedence lost")
	}
}

func TestValidityEvidenceInvalidStates(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*CertificateDetails)
	}{
		{
			"reported_wrong_source",
			func(d *CertificateDetails) {
				d.ReportedValidity.Evidence =
					EvidenceCertificateDER
			},
		},
		{
			"inspected_wrong_source",
			func(d *CertificateDetails) {
				d.InspectedValidity.Evidence =
					EvidenceProviderAPI
			},
		},
		{
			"reported_missing_metadata",
			func(d *CertificateDetails) {
				d.Reported = nil
			},
		},
		{
			"inspected_missing_metadata",
			func(d *CertificateDetails) {
				d.Inspected = nil
			},
		},
		{
			"invalid_reported_interval",
			func(d *CertificateDetails) {
				d.ReportedValidity.NotAfter =
					d.ReportedValidity.NotBefore
			},
		},
		{
			"invalid_inspected_interval",
			func(d *CertificateDetails) {
				d.InspectedValidity.NotAfter =
					time.Time{}
			},
		},
		{
			"api_overrides_der",
			func(d *CertificateDetails) {
				d.Validity = d.ReportedValidity
			},
		},
		{
			"effective_der_missing",
			func(d *CertificateDetails) {
				d.Validity = nil
			},
		},
		{
			"effective_der_changed",
			func(d *CertificateDetails) {
				d.Validity.NotAfter =
					d.Validity.NotAfter.Add(time.Hour)
			},
		},
		{
			"invalid_inspection",
			func(d *CertificateDetails) {
				d.Inspection.Status =
					InspectionInvalid
			},
		},
		{
			"observed_missing_metadata",
			func(d *CertificateDetails) {
				d.ObservedValidity =
					&CertificateValidity{
						Evidence:  EvidenceTLSObservation,
						NotBefore: assessmentTime(),
						NotAfter:  assessmentTime().Add(time.Hour),
					}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			details := validityEvidenceFixture()

			tc.modify(&details)

			if err := details.Validate(); err == nil {
				t.Fatal("Contradictory validity evidence accepted")
			}
		})
	}
}

func TestValidityEvidenceReportedOnly(t *testing.T) {
	details := validityEvidenceFixture()

	details.Inspected = nil
	details.InspectedValidity = nil
	details.Inspection = nil

	effective := *details.ReportedValidity
	details.Validity = &effective

	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}

	details.Validity.NotAfter =
		details.Validity.NotAfter.Add(time.Hour)

	if !errors.Is(
		details.Validate(),
		ErrInvalidValidity,
	) {
		t.Fatal("Changed API effective interval accepted")
	}
}

func TestValidityEvidenceInvalidDERNoFallback(t *testing.T) {
	details := validityEvidenceFixture()

	details.Inspected = nil
	details.InspectedValidity = nil

	details.Inspection =
		&InspectionAssessment{
			Status: InspectionInvalid,
		}

	details.Validity = nil

	// The API interval remains useful evidence
	// even when it must not become effective.
	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}

	details.Validity = details.ReportedValidity

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Invalid DER allowed API fallback")
	}
}

func TestValidityEvidenceTLSObservation(t *testing.T) {
	now := assessmentTime()

	details := CertificateDetails{
		Observed: &CertificateMetadata{
			Evidence: EvidenceTLSObservation,
		},

		ObservedValidity: &CertificateValidity{
			Evidence:  EvidenceTLSObservation,
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(time.Hour),
		},
	}

	effective := *details.ObservedValidity
	details.Validity = &effective

	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}

	details.Validity.NotAfter =
		details.Validity.NotAfter.Add(time.Hour)

	if !errors.Is(
		details.Validate(),
		ErrInvalidValidity,
	) {
		t.Fatal("Changed observed interval accepted")
	}
}

func TestValidityEvidenceTimezones(t *testing.T) {
	details := validityEvidenceFixture()

	zone := time.FixedZone("test-zone", -5*60*60)

	details.Validity.NotBefore =
		details.Validity.NotBefore.In(zone)

	details.Validity.NotAfter =
		details.Validity.NotAfter.In(zone)

	if err := details.Validate(); err != nil {
		t.Fatal("Equivalent timestamps rejected")
	}

	if !equalValidity(nil, nil) {
		t.Fatal("Absent intervals differ")
	}

	if equalValidity(nil, details.Validity) ||
		equalValidity(details.Validity, nil) {

		t.Fatal("Absent and available intervals match")
	}
}
