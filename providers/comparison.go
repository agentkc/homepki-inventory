package providers

import "errors"

var ErrInvalidComparison = errors.New(
	"invalid certificate metadata comparison",
)

type ComparisonStatus string

const (
	ComparisonMatch ComparisonStatus = "match"

	ComparisonMismatch ComparisonStatus = "mismatch"

	ComparisonUnavailable ComparisonStatus = "unavailable"

	ComparisonNotApplicable ComparisonStatus = "not_applicable"
)

func (s ComparisonStatus) Validate() error {
	switch s {
	case ComparisonMatch,
		ComparisonMismatch,
		ComparisonUnavailable,
		ComparisonNotApplicable:

		return nil

	default:
		return ErrInvalidComparison
	}
}

type PropertyComparison struct {
	Property string `json:"property"`

	Status ComparisonStatus `json:"status"`
}

// MetadataComparison summarizes provider claims compared
// against independently extracted certificate metadata.
//
// The summary must agree exactly with its property list.
// A matching property does not establish certificate trust.
type MetadataComparison struct {
	Compared int `json:"compared"`

	Matched int `json:"matched"`

	Mismatched int `json:"mismatched"`

	Unavailable int `json:"unavailable"`

	NotApplicable int `json:"not_applicable"`

	Properties []PropertyComparison `json:"properties"`
}

const maxComparisonProperties = 256

func (m MetadataComparison) Validate() error {
	if len(m.Properties) > maxComparisonProperties {
		return ErrInvalidComparison
	}

	seen := make(map[string]bool, len(m.Properties))

	var matched, mismatched, unavailable, notApplicable int

	for _, property := range m.Properties {
		if !identifierPattern.MatchString(property.Property) ||
			seen[property.Property] {

			return ErrInvalidComparison
		}

		seen[property.Property] = true

		switch property.Status {
		case ComparisonMatch:
			matched++

		case ComparisonMismatch:
			mismatched++

		case ComparisonUnavailable:
			unavailable++

		case ComparisonNotApplicable:
			notApplicable++

		default:
			return ErrInvalidComparison
		}
	}

	if m.Compared != matched+mismatched ||
		m.Matched != matched ||
		m.Mismatched != mismatched ||
		m.Unavailable != unavailable ||
		m.NotApplicable != notApplicable {

		return ErrInvalidComparison
	}

	return nil
}

// MatchCoverage returns the percentage of applicable
// properties independently matched.
//
// Unavailable properties remain in the denominator.
// Not-applicable properties are excluded.
//
// A nil result indicates that no applicable properties exist.
func (m MetadataComparison) MatchCoverage() *float64 {
	if m.Validate() != nil {
		return nil
	}

	applicable := m.Compared + m.Unavailable

	if applicable == 0 {
		return nil
	}

	result := 100 * float64(m.Matched) / float64(applicable)

	return &result
}
