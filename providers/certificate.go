package providers

import (
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

var (
	ErrInvalidFingerprint = errors.New(
		"invalid SHA-256 certificate fingerprint",
	)

	ErrInvalidProvenance = errors.New(
		"invalid certificate metadata provenance",
	)

	ErrInvalidValidity = errors.New(
		"invalid certificate validity interval",
	)
)

// EvidenceSource identifies where information was
// obtained. It does not establish cryptographic trust.
type EvidenceSource string

const (
	EvidenceUnknown EvidenceSource = "unknown"

	EvidenceProviderAPI EvidenceSource = "provider_api"

	EvidenceCertificateDER EvidenceSource = "certificate_der"

	EvidenceTLSObservation EvidenceSource = "tls_observation"
)

func (s EvidenceSource) Validate() error {
	switch s {
	case EvidenceUnknown,
		EvidenceProviderAPI,
		EvidenceCertificateDER,
		EvidenceTLSObservation:

		return nil

	default:
		return ErrInvalidProvenance
	}
}

// FingerprintSHA256 is the lowercase hexadecimal
// representation of a SHA-256 certificate digest.
//
// A fingerprint alone does not establish certificate
// authenticity or trust.
type FingerprintSHA256 string

func (f FingerprintSHA256) Validate() error {
	value := string(f)

	if len(value) != 64 ||
		strings.ToLower(value) != value {

		return ErrInvalidFingerprint
	}

	decoded, err := hex.DecodeString(value)

	if err != nil || len(decoded) != 32 {
		return ErrInvalidFingerprint
	}

	return nil
}

// SubjectAlternativeNames preserves absent values
// separately from explicitly empty collections.
//
// Nil: information unavailable.
// Empty non-nil slice: no entries reported.
type SubjectAlternativeNames struct {
	DNSNames       []string `json:"dns_names"`
	IPAddresses    []string `json:"ip_addresses"`
	EmailAddresses []string `json:"email_addresses"`
	URIs           []string `json:"uris"`
	UPNs           []string `json:"upns"`
}

// CertificateMetadata contains public certificate
// information from one identified evidence source.
//
// Reported and independently extracted metadata
// must remain separate.
type CertificateMetadata struct {
	Evidence EvidenceSource `json:"evidence"`

	CommonName   *string `json:"common_name,omitempty"`
	Subject      *string `json:"subject,omitempty"`
	Issuer       *string `json:"issuer,omitempty"`
	SerialNumber *string `json:"serial_number,omitempty"`

	Fingerprint *FingerprintSHA256 `json:"fingerprint_sha256,omitempty"`

	SANs SubjectAlternativeNames `json:"sans"`

	Cryptography *CryptographicMetadata `json:"cryptography,omitempty"`
}

func (m CertificateMetadata) Validate() error {
	switch m.Evidence {
	case EvidenceProviderAPI,
		EvidenceCertificateDER,
		EvidenceTLSObservation:
	default:
		return ErrInvalidProvenance
	}

	if m.Fingerprint != nil {
		if err := m.Fingerprint.Validate(); err != nil {
			return err
		}
	}

	if m.Cryptography != nil {
		if err := m.Cryptography.Validate(); err != nil {
			return err
		}

		// Native support and local algorithm identification
		// must not originate from provider API claims.
		if m.Evidence == EvidenceProviderAPI &&
			(m.Cryptography.NativeKeySupported != nil ||
				m.Cryptography.AlgorithmIdentified != nil) {

			return ErrInvalidProvenance
		}
	}

	if m.Cryptography != nil &&
		m.Evidence != EvidenceProviderAPI {

		if m.Cryptography.OriginalKeyType != nil ||
			m.Cryptography.OriginalKeyAlgorithm != nil ||
			m.Cryptography.ReportedNormalizationRecognized != nil ||
			len(m.Cryptography.Conflicts) != 0 {

			return ErrInvalidProvenance
		}
	}

	return nil
}

// CertificateValidity represents an available,
// chronologically valid certificate interval.
type CertificateValidity struct {
	Evidence EvidenceSource `json:"evidence"`

	NotBefore time.Time `json:"not_before"`

	NotAfter time.Time `json:"not_after"`
}

func (v CertificateValidity) Validate() error {
	switch v.Evidence {
	case EvidenceProviderAPI,
		EvidenceCertificateDER,
		EvidenceTLSObservation:
	default:
		return ErrInvalidProvenance
	}

	if v.NotBefore.IsZero() ||
		v.NotAfter.IsZero() ||
		!v.NotBefore.Before(v.NotAfter) {

		return ErrInvalidValidity
	}

	return nil
}

// CertificateDetails keeps provider claims,
// certificate extraction and endpoint observations
// separate to prevent accidental provenance promotion.
//
// Nil metadata or validity means unavailable.
type ReportedValidityText struct {
	NotBefore string `json:"not_before"`
	NotAfter  string `json:"not_after"`
}

type CertificateDetails struct {
	// Original provider timestamp strings are diagnostic
	// evidence only, not independently validated validity.
	ReportedValidityText *ReportedValidityText `json:"reported_validity_text,omitempty"`

	Reported *CertificateMetadata `json:"reported,omitempty"`

	Inspected *CertificateMetadata `json:"inspected,omitempty"`

	Observed *CertificateMetadata `json:"observed,omitempty"`

	Validity *CertificateValidity `json:"validity,omitempty"`

	Health *HealthAssessment `json:"health,omitempty"`
	Trust  *TrustAssessment  `json:"trust,omitempty"`

	Inspection *InspectionAssessment `json:"inspection,omitempty"`
	PrivateKey *PrivateKeyAssessment `json:"private_key,omitempty"`
	Comparison *MetadataComparison   `json:"comparison,omitempty"`

	// Independently retained source-specific intervals.
	// Validity remains the selected effective interval.
	ReportedValidity  *CertificateValidity `json:"reported_validity,omitempty"`
	InspectedValidity *CertificateValidity `json:"inspected_validity,omitempty"`
	ObservedValidity  *CertificateValidity `json:"observed_validity,omitempty"`
}

func (d CertificateDetails) Validate() error {
	metadata := []struct {
		value    *CertificateMetadata
		expected EvidenceSource
	}{
		{d.Reported, EvidenceProviderAPI},
		{d.Inspected, EvidenceCertificateDER},
		{d.Observed, EvidenceTLSObservation},
	}

	for _, item := range metadata {
		if item.value == nil {
			continue
		}

		if item.value.Evidence != item.expected {
			return ErrInvalidProvenance
		}

		if err := item.value.Validate(); err != nil {
			return err
		}
	}

	if d.Validity != nil {
		if err := d.Validity.Validate(); err != nil {
			return err
		}

		switch d.Validity.Evidence {
		case EvidenceProviderAPI:
			if d.Reported == nil {
				return ErrInvalidProvenance
			}

		case EvidenceCertificateDER:
			if d.Inspected == nil {
				return ErrInvalidProvenance
			}

		case EvidenceTLSObservation:
			if d.Observed == nil {
				return ErrInvalidProvenance
			}
		}
	}

	if d.Health != nil {
		if err := d.Health.Validate(); err != nil {
			return err
		}

		if d.Health.ValiditySource == EvidenceUnknown {
			if d.Validity != nil {
				return ErrInvalidProvenance
			}
		} else {
			if d.Validity == nil ||
				d.Validity.Evidence != d.Health.ValiditySource {

				return ErrInvalidProvenance
			}
		}

		if d.Health.Revocation != nil &&
			d.Health.Revocation.Evidence == EvidenceProviderAPI &&
			d.Reported == nil {

			return ErrInvalidProvenance
		}

		if (d.Health.Archived != nil ||
			d.Health.UpstreamStatus != nil) &&
			d.Reported == nil {

			return ErrInvalidProvenance
		}
	}

	if d.Trust != nil {
		if err := d.Trust.Validate(); err != nil {
			return err
		}

		switch d.Trust.Evidence {
		case EvidenceCertificateDER:
			if d.Inspected == nil {
				return ErrInvalidProvenance
			}

		case EvidenceTLSObservation:
			if d.Observed == nil {
				return ErrInvalidProvenance
			}
		}
	}

	if d.Inspection != nil {
		if err := d.Inspection.Validate(); err != nil {
			return err
		}

		if d.Inspection.UsableDER() {
			if d.Inspected == nil {
				return ErrInvalidProvenance
			}
		} else if d.Inspected != nil {
			return ErrInvalidProvenance
		}

		if d.Inspection.Status == InspectionInvalid ||
			d.Inspection.Status == InspectionFingerprintVerified {

			if d.Validity != nil &&
				d.Validity.Evidence == EvidenceProviderAPI {

				return ErrInvalidProvenance
			}
		}
	}

	if d.PrivateKey != nil {
		if err := d.PrivateKey.Validate(); err != nil {
			return err
		}

		if d.Reported == nil {
			return ErrInvalidProvenance
		}

		if d.Health != nil {
			if d.Health.Archived != nil &&
				d.PrivateKey.Archived != nil &&
				*d.Health.Archived != *d.PrivateKey.Archived {

				return ErrInvalidPrivateKeyAssessment
			}

			if d.Health.Revocation != nil &&
				d.Health.Revocation.Revoked != nil &&
				d.PrivateKey.Revoked != nil &&
				*d.Health.Revocation.Revoked != *d.PrivateKey.Revoked {

				return ErrInvalidPrivateKeyAssessment
			}

			if d.Health.Status == HealthRevoked &&
				d.PrivateKey.ProviderKeyCandidate {

				return ErrInvalidPrivateKeyAssessment
			}
		}
	}

	if d.Comparison != nil {
		if err := d.Comparison.Validate(); err != nil {
			return err
		}

		if d.Reported == nil {
			return ErrInvalidProvenance
		}

		if d.Comparison.Compared > 0 {
			if d.Inspected == nil ||
				d.Inspection == nil ||
				!d.Inspection.UsableDER() {

				return ErrInvalidProvenance
			}
		}
	}

	if err := d.validateValidityEvidence(); err != nil {
		return err
	}

	return nil
}
