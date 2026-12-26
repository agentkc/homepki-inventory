package providers

import (
	"errors"
	"math"
	"time"
)

var ErrInvalidAssessmentIntegrity = errors.New(
	"contradictory certificate assessment evidence",
)

// HealthThresholds records the policy actually used
// when evaluating certificate expiration.
//
// Durations are serialized as nanoseconds.
type HealthThresholds struct {
	Warning time.Duration `json:"warning_ns"`

	Critical time.Duration `json:"critical_ns"`
}

func (p HealthThresholds) Validate() error {
	if p.Warning <= 0 ||
		p.Critical <= 0 ||
		p.Critical > p.Warning {

		return ErrInvalidHealthAssessment
	}

	return nil
}

// ValidateAssessmentIntegrity supplements structural
// validation at the completed inventory boundary.
//
// It does not independently verify certificates,
// signatures, trust chains or private key possession.
func (d CertificateDetails) ValidateAssessmentIntegrity() error {
	if err := d.Validate(); err != nil {
		return err
	}

	if err := d.validateInspectionIntegrity(); err != nil {
		return err
	}

	if err := d.validateEffectiveEvidence(); err != nil {
		return err
	}

	if err := d.validateHealthIntegrity(); err != nil {
		return err
	}

	if err := d.validateKeyIntegrity(); err != nil {
		return err
	}

	return d.validateComparisonIntegrity()
}

func (d CertificateDetails) validateInspectionIntegrity() error {
	if d.Inspection == nil {
		if d.Inspected != nil {
			return ErrInvalidAssessmentIntegrity
		}

		return nil
	}

	if !d.Inspection.UsableDER() {
		return nil
	}

	// Usable DER must be backed by a concrete
	// inspection size and matching fingerprint evidence.
	if d.Inspection.DERSize == nil ||
		*d.Inspection.DERSize <= 0 ||
		d.Inspected == nil ||
		d.Inspected.Fingerprint == nil {

		return ErrInvalidAssessmentIntegrity
	}

	// A provider-backed DER inspection verifies the
	// supplied certificate against the reported digest.
	if d.Reported != nil {
		if d.Reported.Fingerprint == nil ||
			*d.Reported.Fingerprint !=
				*d.Inspected.Fingerprint {

			return ErrInvalidAssessmentIntegrity
		}
	}

	return nil
}

func (d CertificateDetails) validateEffectiveEvidence() error {
	if d.Validity == nil {
		return nil
	}

	var source *CertificateValidity

	switch d.Validity.Evidence {
	case EvidenceProviderAPI:
		source = d.ReportedValidity

		// An attempted DER inspection must not
		// silently fall back to API validity.
		if d.Inspection != nil &&
			d.Inspection.Status != InspectionMetadataOnly {

			return ErrInvalidAssessmentIntegrity
		}

		if d.Inspected != nil {
			return ErrInvalidAssessmentIntegrity
		}

	case EvidenceCertificateDER:
		source = d.InspectedValidity

		if d.Inspection == nil ||
			!d.Inspection.UsableDER() {

			return ErrInvalidAssessmentIntegrity
		}

	case EvidenceTLSObservation:
		source = d.ObservedValidity

	default:
		return ErrInvalidProvenance
	}

	if source == nil ||
		!equalValidity(d.Validity, source) {

		return ErrInvalidAssessmentIntegrity
	}

	return nil
}

func (d CertificateDetails) validateHealthIntegrity() error {
	h := d.Health

	if h == nil {
		return nil
	}

	if h.Thresholds != nil {
		if err := h.Thresholds.Validate(); err != nil {
			return err
		}
	}

	if d.Validity == nil {
		// Structural validation already restricts
		// this case to unknown or revoked health.
		return nil
	}

	v := d.Validity

	remaining := v.NotAfter.Sub(
		h.EvaluatedAt,
	)

	expectedDays := int(math.Floor(
		remaining.Hours() / 24,
	))

	if h.DaysRemaining == nil ||
		*h.DaysRemaining != expectedDays {

		return ErrInvalidAssessmentIntegrity
	}

	// Revocation takes precedence over validity.
	if h.Status == HealthRevoked {
		return nil
	}

	switch {
	case h.EvaluatedAt.Before(v.NotBefore):
		if h.Status != HealthNotYetValid {
			return ErrInvalidAssessmentIntegrity
		}

	case !h.EvaluatedAt.Before(v.NotAfter):
		if h.Status != HealthExpired {
			return ErrInvalidAssessmentIntegrity
		}

	default:
		switch h.Status {
		case HealthValid,
			HealthExpiring,
			HealthCritical:

		default:
			return ErrInvalidAssessmentIntegrity
		}

		// Older providers may not yet expose their
		// thresholds. Do not invent a policy.
		if h.Thresholds == nil {
			return nil
		}

		expected := HealthValid

		switch {
		case remaining <= h.Thresholds.Critical:
			expected = HealthCritical

		case remaining <= h.Thresholds.Warning:
			expected = HealthExpiring
		}

		if h.Status != expected {
			return ErrInvalidAssessmentIntegrity
		}
	}

	return nil
}
