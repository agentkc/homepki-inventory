package ucm

import (
	"errors"
	"math"
	"time"
)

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

var ErrInvalidHealthPolicy = errors.New(
	"invalid certificate health policy",
)

type HealthPolicy struct {
	WarningThreshold  time.Duration
	CriticalThreshold time.Duration
}

func DefaultHealthPolicy() HealthPolicy {
	return HealthPolicy{
		WarningThreshold:  30 * 24 * time.Hour,
		CriticalThreshold: 7 * 24 * time.Hour,
	}
}

func (p HealthPolicy) Validate() error {
	if p.WarningThreshold <= 0 ||
		p.CriticalThreshold <= 0 ||
		p.CriticalThreshold > p.WarningThreshold {
		return ErrInvalidHealthPolicy
	}

	return nil
}

// CertificateHealth represents an assessment using DER
// validity when available, otherwise upstream timestamps,
// and a caller-supplied clock.
// It does not establish cryptographic trust.
type CertificateHealth struct {
	ValiditySource      ValiditySource   `json:"validity_source"`
	ValidityConsistency ComparisonStatus `json:"validity_consistency"`
	RevocationSource    string           `json:"revocation_source"`
	TrustVerified       bool             `json:"trust_verified"`
	Warnings            []string         `json:"warnings,omitempty"`

	Status         HealthStatus   `json:"status"`
	Severity       HealthSeverity `json:"severity"`
	EvaluatedAt    time.Time      `json:"evaluated_at"`
	NotBefore      *time.Time     `json:"not_before,omitempty"`
	NotAfter       *time.Time     `json:"not_after,omitempty"`
	DaysRemaining  *int           `json:"days_remaining,omitempty"`
	UpstreamStatus string         `json:"upstream_status,omitempty"`
	Archived       bool           `json:"archived"`
	Revoked        bool           `json:"revoked"`
	Reason         string         `json:"reason"`
}

// HealthAt evaluates certificate health independently of
// the upstream status and remaining-days calculation.
func (c Certificate) HealthAt(
	now time.Time,
	policy HealthPolicy,
) (CertificateHealth, error) {

	if err := policy.Validate(); err != nil {
		return CertificateHealth{}, err
	}

	if now.IsZero() {
		return CertificateHealth{}, ErrMissingTimestamp
	}

	now = now.UTC()

	result := CertificateHealth{
		Status:         HealthUnknown,
		Severity:       SeverityUnknown,
		EvaluatedAt:    now,
		UpstreamStatus: c.UpstreamStatus,
		Archived:       c.Archived,
		Revoked:        c.Revoked,
	}

	assessment, err := c.EffectiveValidity()

	result.ValiditySource = assessment.Source
	result.ValidityConsistency = assessment.Consistency
	result.RevocationSource = "ucm_api"

	var validity Validity

	if err == nil {
		validity = *assessment.Period
	}

	if assessment.Source == ValiditySourceDER &&
		assessment.Consistency == ComparisonMismatch {

		result.Warnings = append(
			result.Warnings,
			"API validity differs from inspected certificate",
		)
	}

	if assessment.Source == ValiditySourceDER &&
		assessment.Consistency == ComparisonUnavailable {

		result.Warnings = append(
			result.Warnings,
			"API validity comparison is incomplete",
		)
	}

	if err != nil {
		result.Warnings = append(
			result.Warnings,
			"Certificate validity could not be established",
		)
	}

	if err == nil {
		result.NotBefore = &validity.NotBefore
		result.NotAfter = &validity.NotAfter

		remaining := validity.NotAfter.Sub(now)

		days := int(math.Floor(
			remaining.Hours() / 24,
		))

		result.DaysRemaining = &days
	}

	// Explicit revocation takes precedence even if
	// validity metadata is missing or malformed.
	if c.Revoked {
		result.Status = HealthRevoked
		result.Severity = SeverityCritical
		result.Reason = "Certificate has been revoked"
		return result, nil
	}

	if err != nil {
		result.Reason = "Certificate validity metadata is unavailable or invalid"
		return result, nil
	}

	remaining := validity.NotAfter.Sub(now)

	switch {
	case now.Before(validity.NotBefore):
		result.Status = HealthNotYetValid
		result.Severity = SeverityCritical
		result.Reason = "Certificate validity has not started"

	case !now.Before(validity.NotAfter):
		result.Status = HealthExpired
		result.Severity = SeverityCritical
		result.Reason = "Certificate has reached its expiration"

	case remaining <= policy.CriticalThreshold:
		result.Status = HealthCritical
		result.Severity = SeverityCritical
		result.Reason = "Certificate is within the critical expiration threshold"

	case remaining <= policy.WarningThreshold:
		result.Status = HealthExpiring
		result.Severity = SeverityWarning
		result.Reason = "Certificate is within the warning expiration threshold"

	default:
		result.Status = HealthValid
		result.Severity = SeverityHealthy
		result.Reason = "Certificate is outside the expiration warning threshold"
	}

	return result, nil
}
