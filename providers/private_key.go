package providers

import "errors"

var ErrInvalidPrivateKeyAssessment = errors.New(
	"invalid private key assessment",
)

type KeyAvailability string

const (
	KeyAvailable   KeyAvailability = "available"
	KeyUnavailable KeyAvailability = "unavailable"
	KeyUnknown     KeyAvailability = "unknown"
)

type KeyStorage string

const (
	KeyStorageStored       KeyStorage = "stored"
	KeyStorageExternal     KeyStorage = "external"
	KeyStorageHardware     KeyStorage = "hardware_backed"
	KeyStorageUnknown      KeyStorage = "unknown"
	KeyStorageUnrecognized KeyStorage = "unrecognized"
)

type KeyMetadataConsistency string

const (
	KeyMetadataConsistent    KeyMetadataConsistency = "consistent"
	KeyMetadataInconsistent  KeyMetadataConsistency = "inconsistent"
	KeyMetadataIndeterminate KeyMetadataConsistency = "indeterminate"
)

type PrivateKeyStatus string

const (
	PrivateKeyStored       PrivateKeyStatus = "stored"
	PrivateKeyExternal     PrivateKeyStatus = "external"
	PrivateKeyHardware     PrivateKeyStatus = "hardware_backed"
	PrivateKeyAvailable    PrivateKeyStatus = "available"
	PrivateKeyUnavailable  PrivateKeyStatus = "unavailable"
	PrivateKeyUnknown      PrivateKeyStatus = "unknown"
	PrivateKeyInconsistent PrivateKeyStatus = "inconsistent"
)

// PrivateKeyAssessment contains metadata only.
//
// No private key, key handle, password or export
// credential may be embedded in this representation.
//
// Possession and exportability verification are not
// implemented by the read-only provider contract.
type PrivateKeyAssessment struct {
	Evidence EvidenceSource `json:"evidence"`

	Status PrivateKeyStatus `json:"status"`

	Availability KeyAvailability `json:"availability"`

	Storage KeyStorage `json:"storage"`

	Consistency KeyMetadataConsistency `json:"consistency"`

	ReportedHasPrivateKey *bool `json:"reported_has_private_key,omitempty"`

	ReportedLocation *string `json:"reported_location,omitempty"`

	Archived *bool `json:"archived,omitempty"`

	Revoked *bool `json:"revoked,omitempty"`

	ProviderKeyCandidate bool `json:"provider_key_candidate"`

	Possession VerificationResult `json:"possession"`

	Exportable *bool `json:"exportable,omitempty"`

	RenewalEligibility VerificationResult `json:"renewal_eligibility"`

	Warnings []string `json:"warnings,omitempty"`

	ReportedSource *string `json:"reported_source,omitempty"`
}

func (a PrivateKeyAssessment) Validate() error {
	if a.Evidence != EvidenceProviderAPI {
		return ErrInvalidProvenance
	}

	switch a.Availability {
	case KeyAvailable, KeyUnavailable, KeyUnknown:
	default:
		return ErrInvalidPrivateKeyAssessment
	}

	switch a.Storage {
	case KeyStorageStored,
		KeyStorageExternal,
		KeyStorageHardware,
		KeyStorageUnknown,
		KeyStorageUnrecognized:
	default:
		return ErrInvalidPrivateKeyAssessment
	}

	switch a.Consistency {
	case KeyMetadataConsistent,
		KeyMetadataInconsistent,
		KeyMetadataIndeterminate:
	default:
		return ErrInvalidPrivateKeyAssessment
	}

	switch a.Status {
	case PrivateKeyStored,
		PrivateKeyExternal,
		PrivateKeyHardware,
		PrivateKeyAvailable,
		PrivateKeyUnavailable,
		PrivateKeyUnknown,
		PrivateKeyInconsistent:
	default:
		return ErrInvalidPrivateKeyAssessment
	}

	if (a.Status == PrivateKeyInconsistent) !=
		(a.Consistency == KeyMetadataInconsistent) {

		return ErrInvalidPrivateKeyAssessment
	}

	if !validCryptographicText(a.ReportedLocation) {
		return ErrInvalidPrivateKeyAssessment
	}

	if a.ReportedHasPrivateKey != nil {
		expected := KeyUnavailable

		if *a.ReportedHasPrivateKey {
			expected = KeyAvailable
		}

		if a.Availability != expected {
			return ErrInvalidPrivateKeyAssessment
		}
	} else if a.Availability != KeyUnknown {
		return ErrInvalidPrivateKeyAssessment
	}

	// Read-only inventory cannot establish these
	// privileged-operation conclusions.
	if a.Possession != VerificationNotEvaluated ||
		a.Exportable != nil ||
		a.RenewalEligibility != VerificationNotEvaluated {

		return ErrInvalidPrivateKeyAssessment
	}

	if a.ProviderKeyCandidate {
		if a.Availability != KeyAvailable ||
			a.Storage != KeyStorageStored ||
			a.Consistency != KeyMetadataConsistent ||
			a.Status != PrivateKeyStored ||
			a.ReportedHasPrivateKey == nil ||
			!*a.ReportedHasPrivateKey ||
			a.Archived == nil ||
			*a.Archived ||
			a.Revoked == nil ||
			*a.Revoked {

			return ErrInvalidPrivateKeyAssessment
		}
	}

	return nil
}
