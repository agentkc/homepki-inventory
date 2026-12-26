package providers

import "errors"

var ErrInvalidInspection = errors.New(
	"invalid certificate inspection assessment",
)

type InspectionStatus string

const (
	InspectionMetadataOnly InspectionStatus = "metadata_only"

	InspectionFingerprintVerified InspectionStatus = "fingerprint_verified"

	InspectionX509Parsed InspectionStatus = "x509_parsed"

	InspectionMetadataVerified InspectionStatus = "metadata_verified"

	InspectionAlgorithmUnsupported InspectionStatus = "algorithm_unsupported"

	InspectionMetadataMismatch InspectionStatus = "metadata_mismatch"

	InspectionInvalid InspectionStatus = "invalid"
)

// InspectionAssessment records the outcome of independent
// examination of public certificate material.
//
// Fingerprint consistency is not signature verification,
// chain validation or proof of private key possession.
type InspectionAssessment struct {
	Status InspectionStatus `json:"status"`

	FingerprintVerified bool `json:"fingerprint_verified"`

	X509Parsed bool `json:"x509_parsed"`

	DERSize *int `json:"der_size,omitempty"`

	Warnings []string `json:"warnings,omitempty"`
}

func (a InspectionAssessment) UsableDER() bool {
	if !a.FingerprintVerified || !a.X509Parsed {
		return false
	}

	switch a.Status {
	case InspectionX509Parsed,
		InspectionMetadataVerified,
		InspectionAlgorithmUnsupported,
		InspectionMetadataMismatch:

		return true

	default:
		return false
	}
}

func (a InspectionAssessment) Validate() error {
	if a.DERSize != nil && *a.DERSize <= 0 {
		return ErrInvalidInspection
	}

	if a.X509Parsed && !a.FingerprintVerified {
		return ErrInvalidInspection
	}

	switch a.Status {
	case InspectionMetadataOnly:
		if a.FingerprintVerified ||
			a.X509Parsed ||
			a.DERSize != nil {

			return ErrInvalidInspection
		}

	case InspectionFingerprintVerified:
		if !a.FingerprintVerified || a.X509Parsed {
			return ErrInvalidInspection
		}

	case InspectionX509Parsed,
		InspectionMetadataVerified,
		InspectionAlgorithmUnsupported,
		InspectionMetadataMismatch:

		if !a.UsableDER() {
			return ErrInvalidInspection
		}

	case InspectionInvalid:
		// A later parsing failure may occur after
		// fingerprint verification has succeeded.

	default:
		return ErrInvalidInspection
	}

	return nil
}
