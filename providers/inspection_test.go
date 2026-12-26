package providers

import (
	"errors"
	"testing"
	"time"
)

func TestCanonicalInspectionStateMatrix(t *testing.T) {
	statuses := []InspectionStatus{
		InspectionMetadataOnly,
		InspectionFingerprintVerified,
		InspectionX509Parsed,
		InspectionMetadataVerified,
		InspectionAlgorithmUnsupported,
		InspectionMetadataMismatch,
		InspectionInvalid,
		"",
		"future_unknown",
	}

	count := 0

	for _, status := range statuses {
		for _, verified := range []bool{false, true} {
			for _, parsed := range []bool{false, true} {
				count++

				assessment := InspectionAssessment{
					Status:              status,
					FingerprintVerified: verified,
					X509Parsed:          parsed,
				}

				valid := false
				usable := false

				switch status {
				case InspectionMetadataOnly:
					valid = !verified && !parsed

				case InspectionFingerprintVerified:
					valid = verified && !parsed

				case InspectionX509Parsed,
					InspectionMetadataVerified,
					InspectionAlgorithmUnsupported,
					InspectionMetadataMismatch:

					valid = verified && parsed
					usable = valid

				case InspectionInvalid:
					valid = !parsed || verified
				}

				if (assessment.Validate() == nil) != valid {
					t.Fatalf(
						"Incorrect state validation: %s/%t/%t",
						status, verified, parsed,
					)
				}

				if assessment.UsableDER() != usable {
					t.Fatalf(
						"Incorrect usable DER: %s/%t/%t",
						status, verified, parsed,
					)
				}
			}
		}
	}

	t.Logf("Inspection state combinations verified: %d", count)
}

func TestCanonicalInspectionDERSize(t *testing.T) {
	for _, size := range []int{-1, 0} {
		assessment := InspectionAssessment{
			Status:              InspectionX509Parsed,
			FingerprintVerified: true,
			X509Parsed:          true,
			DERSize:             cryptoTestPointer(size),
		}

		if !errors.Is(
			assessment.Validate(),
			ErrInvalidInspection,
		) {
			t.Fatal("Invalid DER size accepted")
		}
	}

	assessment := InspectionAssessment{
		Status:              InspectionX509Parsed,
		FingerprintVerified: true,
		X509Parsed:          true,
		DERSize:             cryptoTestPointer(1024),
	}

	if err := assessment.Validate(); err != nil {
		t.Fatal("Valid DER size rejected")
	}

	assessment.Status = InspectionMetadataOnly
	assessment.FingerprintVerified = false
	assessment.X509Parsed = false

	if !errors.Is(
		assessment.Validate(),
		ErrInvalidInspection,
	) {
		t.Fatal("Metadata-only inspection claimed DER size")
	}
}

func TestCanonicalInspectionProvenance(t *testing.T) {
	details := CertificateDetails{
		Inspection: &InspectionAssessment{
			Status:              InspectionX509Parsed,
			FingerprintVerified: true,
			X509Parsed:          true,
		},
	}

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Usable DER accepted without inspected metadata")
	}

	details.Inspected = &CertificateMetadata{
		Evidence: EvidenceCertificateDER,
	}

	if err := details.Validate(); err != nil {
		t.Fatal(err)
	}

	details.Inspection.Status = InspectionInvalid

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Invalid DER promoted to inspected metadata")
	}

	details.Inspected = nil

	if err := details.Validate(); err != nil {
		t.Fatal("Invalid inspection cannot be represented")
	}
}

func TestCanonicalInspectionNoInvalidFallback(t *testing.T) {
	now := assessmentTime()

	details := CertificateDetails{
		Reported: &CertificateMetadata{
			Evidence: EvidenceProviderAPI,
		},
		Validity: &CertificateValidity{
			Evidence:  EvidenceProviderAPI,
			NotBefore: now.Add(-time.Hour),
			NotAfter:  now.Add(time.Hour),
		},
		Inspection: &InspectionAssessment{
			Status: InspectionInvalid,
		},
	}

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Invalid inspection permitted API validity fallback")
	}

	details.Inspection.Status = InspectionFingerprintVerified
	details.Inspection.FingerprintVerified = true

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Incomplete inspection permitted API validity fallback")
	}

	details.Inspection.Status = InspectionMetadataOnly
	details.Inspection.FingerprintVerified = false

	if err := details.Validate(); err != nil {
		t.Fatal("Metadata-only fallback rejected")
	}

	details.Inspection = nil

	if err := details.Validate(); err != nil {
		t.Fatal("Absent-inspection fallback rejected")
	}
}
