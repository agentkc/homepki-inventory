package ucm

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestInspectionStateSecurityMatrix(t *testing.T) {
	states := []struct {
		status InspectionStatus
		usable bool
	}{
		{InspectionMetadataOnly, false},
		{InspectionFingerprintVerified, false},
		{InspectionX509Parsed, true},
		{InspectionMetadataVerified, true},
		{InspectionMetadataMismatch, true},
		{InspectionAlgorithmUnsupported, true},
		{InspectionInvalid, false},
		{InspectionStatus("future_state"), false},
		{InspectionStatus(""), false},
	}

	before := time.Date(
		2026, 12, 15, 0, 0, 0,
		0, time.UTC,
	)

	after := before.Add(90 * 24 * time.Hour)

	for _, state := range states {
		for _, fingerprint := range []bool{false, true} {
			for _, parsed := range []bool{false, true} {
				name := fmt.Sprintf(
					"%s/fingerprint=%t/parsed=%t",
					state.status,
					fingerprint,
					parsed,
				)

				t.Run(name, func(t *testing.T) {
					inspection := CertificateInspection{
						Status:              state.status,
						FingerprintVerified: fingerprint,
						X509Parsed:          parsed,
						CommonName:          "state.lab.example",
						NotBefore:           &before,
						NotAfter:            &after,
					}

					expected := state.usable &&
						fingerprint &&
						parsed

					if inspection.hasUsableDER() != expected {
						t.Fatal("Incorrect shared state classification")
					}

					cert := Certificate{
						CommonName: "state.lab.example",
						ValidFrom:  before.Format(time.RFC3339),
						ValidTo:    after.Format(time.RFC3339),
						Inspection: &inspection,
					}

					comparison := CompareCertificateMetadata(
						cert, inspection,
					)

					if expected {
						found := false

						for _, property := range comparison.Properties {
							if property.Property == "common_name" &&
								property.Status == ComparisonMatch {

								found = true
							}
						}

						if !found {
							t.Fatal("Usable inspection was not compared")
						}
					} else {
						if comparison.Compared != 0 ||
							comparison.Matched != 0 ||
							comparison.Mismatched != 0 ||
							comparison.Unavailable != 1 ||
							len(comparison.Properties) != 1 {

							t.Fatal("Unusable inspection was compared")
						}

						property := comparison.Properties[0]

						if property.Property != "certificate_inspection" ||
							property.Status != ComparisonUnavailable {

							t.Fatal("Incorrect unavailable inspection classification")
						}
					}

					validity, err := cert.EffectiveValidity()

					metadataOnly := state.status ==
						InspectionMetadataOnly &&
						!fingerprint &&
						!parsed

					switch {
					case expected:
						if err != nil ||
							validity.Source != ValiditySourceDER ||
							validity.Period == nil {

							t.Fatal("Usable DER validity rejected")
						}

					case metadataOnly:
						if err != nil ||
							validity.Source != ValiditySourceAPI ||
							validity.Period == nil {

							t.Fatal("Metadata-only fallback broken")
						}

					default:
						if !errors.Is(err, ErrUnusableInspection) ||
							validity.Source != ValiditySourceUnknown ||
							validity.Period != nil {

							t.Fatal("Invalid inspection allowed validity assessment")
						}
					}
				})
			}
		}
	}

	t.Log("All 36 inspection-state combinations qualified")
}

func TestInspectionStateSecurityTimestampRequirements(t *testing.T) {
	before := time.Date(
		2026, 12, 15, 0, 0, 0,
		0, time.UTC,
	)

	after := before.Add(90 * 24 * time.Hour)
	zero := time.Time{}

	tests := []struct {
		name   string
		before *time.Time
		after  *time.Time
	}{
		{"missing_before", nil, &after},
		{"missing_after", &before, nil},
		{"both_missing", nil, nil},
		{"zero_before", &zero, &after},
		{"zero_after", &before, &zero},
		{"equal_timestamps", &before, &before},
		{"reversed_interval", &after, &before},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			inspection := CertificateInspection{
				Status:              InspectionX509Parsed,
				FingerprintVerified: true,
				X509Parsed:          true,
				NotBefore:           tc.before,
				NotAfter:            tc.after,
			}

			if !inspection.hasUsableDER() {
				t.Fatal("Shared state validation conflates timestamps")
			}

			cert := Certificate{
				Inspection: &inspection,
				ValidFrom:  before.Format(time.RFC3339),
				ValidTo:    after.Format(time.RFC3339),
			}

			validity, err := cert.EffectiveValidity()

			if !errors.Is(err, ErrInvalidValidity) ||
				validity.Source != ValiditySourceUnknown ||
				validity.Period != nil {

				t.Fatal("Invalid DER timestamps accepted or API fallback used")
			}
		})
	}
}

func TestInspectionStateSecurityNilInspection(t *testing.T) {
	cert := Certificate{
		ValidFrom: "2026-12-15T00:00:00Z",
		ValidTo:   "2027-03-15T00:00:00Z",
	}

	validity, err := cert.EffectiveValidity()

	if err != nil ||
		validity.Source != ValiditySourceAPI ||
		validity.Period == nil {

		t.Fatal("Absent inspection API fallback broken")
	}
}
