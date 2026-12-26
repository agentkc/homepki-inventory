package ucm

import "errors"

type ValiditySource string

const (
	ValiditySourceAPI     ValiditySource = "ucm_api"
	ValiditySourceDER     ValiditySource = "x509_der"
	ValiditySourceUnknown ValiditySource = "unknown"
)

var ErrUnusableInspection = errors.New(
	"certificate inspection is not usable for validity assessment",
)

// ValidityAssessment identifies the selected validity
// interval and its consistency with upstream timestamps.
//
// A DER-derived interval does not establish certificate
// signature validity or cryptographic trust.
type ValidityAssessment struct {
	Source      ValiditySource   `json:"source"`
	Consistency ComparisonStatus `json:"consistency"`
	Period      *Validity        `json:"period,omitempty"`
}

// EffectiveValidity prefers inspected DER timestamps.
//
// API fallback is permitted only when certificate
// inspection is absent or explicitly metadata-only.
func (c Certificate) EffectiveValidity() (
	ValidityAssessment, error,
) {
	result := ValidityAssessment{
		Source:      ValiditySourceUnknown,
		Consistency: ComparisonUnavailable,
	}

	inspection := c.Inspection

	if inspection == nil ||
		(inspection.Status == InspectionMetadataOnly &&
			!inspection.X509Parsed &&
			!inspection.FingerprintVerified) {

		validity, err := c.ValidityPeriod()

		if err != nil {
			return result, err
		}

		result.Source = ValiditySourceAPI
		result.Period = &validity

		return result, nil
	}

	if !inspection.hasUsableDER() {
		return result, ErrUnusableInspection
	}

	if inspection.NotBefore == nil ||
		inspection.NotAfter == nil {

		return result, ErrInvalidValidity
	}

	before := inspection.NotBefore.UTC()
	after := inspection.NotAfter.UTC()

	if before.IsZero() ||
		after.IsZero() ||
		!after.After(before) {

		return result, ErrInvalidValidity
	}

	result.Source = ValiditySourceDER

	result.Period = &Validity{
		NotBefore: before,
		NotAfter:  after,
	}

	beforeStatus := compareTimestamp(
		c.ValidFrom, &before,
	)

	afterStatus := compareTimestamp(
		c.ValidTo, &after,
	)

	switch {
	case beforeStatus == ComparisonMismatch ||
		afterStatus == ComparisonMismatch:

		result.Consistency = ComparisonMismatch

	case beforeStatus == ComparisonMatch &&
		afterStatus == ComparisonMatch:

		result.Consistency = ComparisonMatch

	default:
		result.Consistency = ComparisonUnavailable
	}

	return result, nil
}
