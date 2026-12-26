package providers

import (
	"errors"
	"time"
)

var ErrInvalidTrustAssessment = errors.New(
	"invalid certificate trust assessment",
)

// VerificationResult explicitly separates a failed
// verification from one that was never performed.
type VerificationResult string

const (
	VerificationNotEvaluated VerificationResult = "not_evaluated"

	VerificationPassed VerificationResult = "passed"

	VerificationFailed VerificationResult = "failed"
)

func (r VerificationResult) Validate() error {
	switch r {
	case VerificationNotEvaluated,
		VerificationPassed,
		VerificationFailed:

		return nil

	default:
		return ErrInvalidTrustAssessment
	}
}

// TrustAssessment records independent local verification.
//
// Fingerprint consistency, successful certificate parsing,
// and provider-reported validity are not trust verification.
type TrustAssessment struct {
	Evidence EvidenceSource `json:"evidence"`

	Chain VerificationResult `json:"chain"`

	Hostname VerificationResult `json:"hostname"`

	ReferenceHostname *string `json:"reference_hostname,omitempty"`

	EvaluatedAt *time.Time `json:"evaluated_at,omitempty"`
}

// EndpointTrusted is true only when both endpoint trust
// checks passed and the assessment is structurally valid.
//
// It does not independently perform those checks.
func (t TrustAssessment) EndpointTrusted() bool {
	return t.Validate() == nil &&
		t.Evidence == EvidenceTLSObservation &&
		t.Chain == VerificationPassed &&
		t.Hostname == VerificationPassed
}

func (t TrustAssessment) Validate() error {
	if err := t.Chain.Validate(); err != nil {
		return err
	}

	if err := t.Hostname.Validate(); err != nil {
		return err
	}

	evaluated :=
		t.Chain != VerificationNotEvaluated ||
			t.Hostname != VerificationNotEvaluated

	if !evaluated {
		if t.Evidence != EvidenceUnknown ||
			t.EvaluatedAt != nil ||
			t.ReferenceHostname != nil {

			return ErrInvalidTrustAssessment
		}

		return nil
	}

	switch t.Evidence {
	case EvidenceCertificateDER, EvidenceTLSObservation:
	default:
		return ErrInvalidProvenance
	}

	if t.EvaluatedAt == nil ||
		t.EvaluatedAt.IsZero() {

		return ErrInvalidTrustAssessment
	}

	if t.Hostname != VerificationNotEvaluated {
		if t.Evidence != EvidenceTLSObservation {
			return ErrInvalidProvenance
		}

		if t.ReferenceHostname == nil ||
			!validCryptographicText(t.ReferenceHostname) {

			return ErrInvalidTrustAssessment
		}
	} else if t.ReferenceHostname != nil {
		return ErrInvalidTrustAssessment
	}

	return nil
}
