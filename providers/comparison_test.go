package providers

import (
	"errors"
	"math"
	"testing"
)

func canonicalComparisonFixture() MetadataComparison {
	return MetadataComparison{
		Compared:      2,
		Matched:       1,
		Mismatched:    1,
		Unavailable:   1,
		NotApplicable: 1,
		Properties: []PropertyComparison{
			{"common_name", ComparisonMatch},
			{"serial_number", ComparisonMismatch},
			{"upns", ComparisonUnavailable},
			{"curve", ComparisonNotApplicable},
		},
	}
}

func TestCanonicalComparisonStatus(t *testing.T) {
	for _, status := range []ComparisonStatus{
		ComparisonMatch,
		ComparisonMismatch,
		ComparisonUnavailable,
		ComparisonNotApplicable,
	} {
		if err := status.Validate(); err != nil {
			t.Fatal("Valid comparison status rejected")
		}
	}

	for _, status := range []ComparisonStatus{
		"",
		"trusted",
		"verified",
		"future_unknown",
	} {
		if !errors.Is(
			status.Validate(),
			ErrInvalidComparison,
		) {
			t.Fatal("Invalid comparison status accepted")
		}
	}
}

func TestCanonicalComparisonAccounting(t *testing.T) {
	comparison := canonicalComparisonFixture()

	if err := comparison.Validate(); err != nil {
		t.Fatal(err)
	}

	coverage := comparison.MatchCoverage()

	if coverage == nil ||
		math.Abs(*coverage-100.0/3.0) > 0.000001 {

		t.Fatal("Incorrect applicable property coverage")
	}
}

func TestCanonicalComparisonInvalidAccounting(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*MetadataComparison)
	}{
		{"incorrect_compared", func(m *MetadataComparison) {
			m.Compared++
		}},
		{"incorrect_matched", func(m *MetadataComparison) {
			m.Matched++
		}},
		{"incorrect_mismatched", func(m *MetadataComparison) {
			m.Mismatched++
		}},
		{"incorrect_unavailable", func(m *MetadataComparison) {
			m.Unavailable++
		}},
		{"incorrect_not_applicable", func(m *MetadataComparison) {
			m.NotApplicable++
		}},
		{"negative_count", func(m *MetadataComparison) {
			m.Matched = -1
		}},
		{"duplicate_property", func(m *MetadataComparison) {
			m.Properties[1].Property = m.Properties[0].Property
		}},
		{"empty_property", func(m *MetadataComparison) {
			m.Properties[0].Property = ""
		}},
		{"invalid_status", func(m *MetadataComparison) {
			m.Properties[0].Status = "trusted"
		}},
		{"oversized_properties", func(m *MetadataComparison) {
			m.Properties = make(
				[]PropertyComparison,
				maxComparisonProperties+1,
			)
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			comparison := canonicalComparisonFixture()
			tc.modify(&comparison)

			if !errors.Is(
				comparison.Validate(),
				ErrInvalidComparison,
			) {
				t.Fatal("Invalid comparison accepted")
			}

			if comparison.MatchCoverage() != nil {
				t.Fatal("Invalid comparison produced coverage")
			}
		})
	}
}

func TestCanonicalComparisonEmptyCoverage(t *testing.T) {
	comparison := MetadataComparison{
		NotApplicable: 1,
		Properties: []PropertyComparison{
			{"curve", ComparisonNotApplicable},
		},
	}

	if err := comparison.Validate(); err != nil {
		t.Fatal(err)
	}

	if comparison.MatchCoverage() != nil {
		t.Fatal("No applicable properties produced a percentage")
	}
}

func TestCanonicalComparisonUnavailableCoverage(t *testing.T) {
	comparison := MetadataComparison{
		Unavailable: 1,
		Properties: []PropertyComparison{
			{"upns", ComparisonUnavailable},
		},
	}

	if err := comparison.Validate(); err != nil {
		t.Fatal(err)
	}

	coverage := comparison.MatchCoverage()

	if coverage == nil || *coverage != 0 {
		t.Fatal("Unavailable property inflated coverage")
	}
}

func TestCanonicalComparisonProvenance(t *testing.T) {
	comparison := canonicalComparisonFixture()

	details := CertificateDetails{
		Comparison: &comparison,
	}

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Comparison accepted without reported metadata")
	}

	details.Reported = &CertificateMetadata{
		Evidence: EvidenceProviderAPI,
	}

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Comparison accepted without DER metadata")
	}

	details.Inspected = &CertificateMetadata{
		Evidence: EvidenceCertificateDER,
	}

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Comparison accepted without inspection evidence")
	}

	details.Inspection = &InspectionAssessment{
		Status:              InspectionMetadataMismatch,
		FingerprintVerified: true,
		X509Parsed:          true,
	}

	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}

	details.Inspection.Status = InspectionInvalid

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Invalid inspection supported comparison")
	}
}
