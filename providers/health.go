package providers

import (
	"errors"
	"time"
)

var ErrInvalidHealthAssessment = errors.New(
	"invalid certificate health assessment",
)

// HealthStatus describes certificate lifecycle health.
// It does not describe certificate trust.
type HealthStatus string

const (
	HealthValid       HealthStatus = "valid"
	HealthExpiring    HealthStatus = "expiring"
	HealthCritical    HealthStatus = "critical"
	HealthExpired     HealthStatus = "expired"
	HealthRevoked     HealthStatus = "revoked"
	HealthNotYetValid HealthStatus = "not_yet_valid"
	HealthUnknown     HealthStatus = "unknown"
)

type HealthSeverity string

const (
	SeverityHealthy  HealthSeverity = "healthy"
	SeverityWarning  HealthSeverity = "warning"
	SeverityCritical HealthSeverity = "critical"
	SeverityUnknown  HealthSeverity = "unknown"
)

func (s HealthStatus) Severity() (HealthSeverity, error) {
	switch s {
	case HealthValid:
		return SeverityHealthy, nil

	case HealthExpiring:
		return SeverityWarning, nil

	case HealthCritical,
		HealthExpired,
		HealthRevoked,
		HealthNotYetValid:

		return SeverityCritical, nil

	case HealthUnknown:
		return SeverityUnknown, nil

	default:
		return SeverityUnknown, ErrInvalidHealthAssessment
	}
}

// RevocationAssessment describes available revocation
// evidence. Nil Revoked means status is unavailable.
//
// Provider-reported revocation is not an independent
// OCSP or CRL verification.
type RevocationAssessment struct {
	ReportedAtText *string `json:"reported_at_text,omitempty"`

	Evidence EvidenceSource `json:"evidence"`

	Revoked *bool `json:"revoked,omitempty"`

	ReportedAt     *time.Time `json:"reported_at,omitempty"`
	ReportedReason *string    `json:"reported_reason,omitempty"`
	Warnings       []string   `json:"warnings,omitempty"`
}

func (r RevocationAssessment) Validate() error {

	if r.ReportedAt != nil ||
		r.ReportedReason != nil ||
		r.ReportedAtText != nil {
		if r.Evidence != EvidenceProviderAPI ||
			r.Revoked == nil {

			return ErrInvalidProvenance
		}
	}

	if r.ReportedAt != nil && r.ReportedAt.IsZero() {
		return ErrInvalidHealthAssessment
	}

	if r.Revoked == nil {
		if r.Evidence != EvidenceUnknown {
			return ErrInvalidProvenance
		}

		return nil
	}

	// Independent OCSP and CRL evidence will require
	// additional explicit evidence sources.
	if r.Evidence != EvidenceProviderAPI {
		return ErrInvalidProvenance
	}

	return nil
}

// HealthAssessment records an evaluation at a specified
// time. It does not authorize lifecycle operations.
type HealthAssessment struct {
	Status HealthStatus `json:"status"`

	Severity HealthSeverity `json:"severity"`

	EvaluatedAt time.Time `json:"evaluated_at"`

	ValiditySource EvidenceSource `json:"validity_source"`

	DaysRemaining *int `json:"days_remaining,omitempty"`

	UpstreamStatus *string `json:"upstream_status,omitempty"`

	Archived *bool `json:"archived,omitempty"`

	Revocation *RevocationAssessment `json:"revocation,omitempty"`

	ValidityConsistency *ComparisonStatus `json:"validity_consistency,omitempty"`
	Reason              *string           `json:"reason,omitempty"`
	Warnings            []string          `json:"warnings,omitempty"`
	Thresholds          *HealthThresholds `json:"thresholds,omitempty"`
}

func (h HealthAssessment) Validate() error {

	if h.ValidityConsistency != nil {
		switch *h.ValidityConsistency {
		case ComparisonMatch, ComparisonMismatch:
			if h.ValiditySource != EvidenceCertificateDER {
				return ErrInvalidProvenance
			}

		case ComparisonUnavailable:

		default:
			return ErrInvalidHealthAssessment
		}
	}

	expected, err := h.Status.Severity()

	if err != nil ||
		h.Severity != expected ||
		h.EvaluatedAt.IsZero() {

		return ErrInvalidHealthAssessment
	}

	if err := h.ValiditySource.Validate(); err != nil {
		return err
	}

	if h.ValiditySource == EvidenceUnknown {
		if h.DaysRemaining != nil {
			return ErrInvalidHealthAssessment
		}

		switch h.Status {
		case HealthUnknown, HealthRevoked:
		default:
			return ErrInvalidHealthAssessment
		}
	}

	revoked := false

	if h.Revocation != nil {
		if err := h.Revocation.Validate(); err != nil {
			return err
		}

		revoked = h.Revocation.Revoked != nil &&
			*h.Revocation.Revoked
	}

	if revoked != (h.Status == HealthRevoked) {
		return ErrInvalidHealthAssessment
	}

	return nil
}
