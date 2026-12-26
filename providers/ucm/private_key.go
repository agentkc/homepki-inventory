package ucm

import "strings"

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

// PrivateKeyAssessment describes reported availability.
// It never establishes cryptographic key possession,
// exportability, or authorization to perform operations.
type PrivateKeyAssessment struct {
	Status       PrivateKeyStatus       `json:"status"`
	Availability KeyAvailability        `json:"availability"`
	Storage      KeyStorage             `json:"storage"`
	Consistency  KeyMetadataConsistency `json:"consistency"`

	ReportedHasPrivateKey *bool `json:"reported_has_private_key,omitempty"`

	ReportedLocation string `json:"reported_location"`
	Source           string `json:"source,omitempty"`

	Archived bool `json:"archived"`
	Revoked  bool `json:"revoked"`

	ProviderKeyCandidate bool `json:"provider_key_candidate"`

	PossessionVerified bool  `json:"possession_verified"`
	Exportable         *bool `json:"exportable,omitempty"`

	RenewalEligibility string `json:"renewal_eligibility"`

	Warnings []string `json:"warnings,omitempty"`
}

// normalizeKeyStorage recognizes observed and explicitly
// supported storage labels.
//
// Unknown labels must never imply provider key possession.
func normalizeKeyStorage(value string) KeyStorage {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "stored":
		return KeyStorageStored

	case "external":
		return KeyStorageExternal

	case "hsm", "hardware_backed", "hardware-backed":
		return KeyStorageHardware

	case "", "unknown":
		return KeyStorageUnknown

	default:
		return KeyStorageUnrecognized
	}
}

// PrivateKey evaluates upstream key availability metadata.
//
// ProviderKeyCandidate is only a preliminary metadata
// indicator. It must never authorize renewal or export.
func (c Certificate) PrivateKey() PrivateKeyAssessment {
	result := PrivateKeyAssessment{
		Status:       PrivateKeyUnknown,
		Availability: KeyUnknown,
		Storage: normalizeKeyStorage(
			c.PrivateKeyLocation,
		),
		Consistency: KeyMetadataIndeterminate,

		ReportedLocation: c.PrivateKeyLocation,
		Source:           c.Source,

		Archived: c.Archived,
		Revoked:  c.Revoked,

		RenewalEligibility: "not_evaluated",
	}

	warn := func(message string) {
		result.Warnings = append(
			result.Warnings, message,
		)
	}

	if c.HasPrivateKey != nil {
		reported := *c.HasPrivateKey
		result.ReportedHasPrivateKey = &reported

		if reported {
			result.Availability = KeyAvailable
		} else {
			result.Availability = KeyUnavailable
		}
	}

	if result.Storage == KeyStorageUnrecognized {
		warn("Unrecognized upstream private key storage location")
	}

	switch result.Availability {
	case KeyAvailable:
		switch result.Storage {
		case KeyStorageStored:
			result.Status = PrivateKeyStored
			result.Consistency = KeyMetadataConsistent

		case KeyStorageExternal:
			result.Status = PrivateKeyExternal
			result.Consistency = KeyMetadataIndeterminate

		case KeyStorageHardware:
			result.Status = PrivateKeyHardware
			result.Consistency = KeyMetadataIndeterminate

		default:
			result.Status = PrivateKeyAvailable
			warn("Private key storage location is not established")
		}

	case KeyUnavailable:
		switch result.Storage {
		case KeyStorageStored:
			result.Status = PrivateKeyInconsistent
			result.Consistency = KeyMetadataInconsistent
			warn("Private key reported unavailable but location is stored")

		case KeyStorageExternal:
			result.Status = PrivateKeyExternal
			result.Consistency = KeyMetadataConsistent

		default:
			result.Status = PrivateKeyUnavailable
		}

	case KeyUnknown:
		warn("Private key availability is not reported")
	}

	// Only the observed, internally consistent stored-key
	// combination qualifies as a preliminary candidate.
	result.ProviderKeyCandidate =
		result.Status == PrivateKeyStored &&
			result.Availability == KeyAvailable &&
			result.Consistency == KeyMetadataConsistent &&
			!c.Archived &&
			!c.Revoked

	if c.Archived {
		warn("Certificate is archived")
	}

	if c.Revoked {
		warn("Certificate is revoked")
	}

	return result
}
