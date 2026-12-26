package providers

import "errors"

var ErrInvalidCapability = errors.New(
	"invalid or unsupported provider capability",
)

var ErrInvalidCapabilitySet = errors.New(
	"invalid provider capability set",
)

// Capability identifies an operation or assessment
// implemented by a provider adapter.
//
// A capability is not a credential permission or
// authorization to perform an operation.
type Capability string

const (
	CapabilityInventory Capability = "inventory"

	CapabilityEndpointInspection Capability = "endpoint_inspection"

	CapabilityDERInspection Capability = "der_inspection"

	CapabilityMetadataComparison Capability = "metadata_comparison"

	CapabilityCryptographicMetadata Capability = "cryptographic_metadata"

	CapabilityHealthAssessment Capability = "health_assessment"

	CapabilityTrustAssessment Capability = "trust_assessment"

	CapabilityRevocationMetadata Capability = "revocation_metadata"

	CapabilityPrivateKeyMetadata Capability = "private_key_metadata"
)

// Validate permits only explicitly implemented
// read-only capability identifiers.
//
// Privileged operations are intentionally excluded.
func (c Capability) Validate() error {
	switch c {
	case CapabilityInventory,
		CapabilityEndpointInspection,
		CapabilityDERInspection,
		CapabilityMetadataComparison,
		CapabilityCryptographicMetadata,
		CapabilityHealthAssessment,
		CapabilityTrustAssessment,
		CapabilityRevocationMetadata,
		CapabilityPrivateKeyMetadata:

		return nil

	default:
		return ErrInvalidCapability
	}
}

// CapabilitySet describes supported adapter features.
// It does not establish upstream API permissions.
type CapabilitySet []Capability

const maxProviderCapabilities = 9

func (s CapabilitySet) Validate() error {
	if len(s) == 0 ||
		len(s) > maxProviderCapabilities {

		return ErrInvalidCapabilitySet
	}

	seen := make(map[Capability]bool, len(s))

	for _, capability := range s {
		if err := capability.Validate(); err != nil {
			return err
		}

		if seen[capability] {
			return ErrInvalidCapabilitySet
		}

		seen[capability] = true
	}

	// Every provider participating in this contract
	// must implement inventory access.
	if !seen[CapabilityInventory] {
		return ErrInvalidCapabilitySet
	}

	// Comparing reported metadata with DER requires
	// independent certificate inspection.
	if seen[CapabilityMetadataComparison] &&
		!seen[CapabilityDERInspection] {

		return ErrInvalidCapabilitySet
	}

	// Trust assessment requires certificate evidence.
	if seen[CapabilityTrustAssessment] &&
		!seen[CapabilityEndpointInspection] &&
		!seen[CapabilityDERInspection] {

		return ErrInvalidCapabilitySet
	}

	return nil
}

// Supports reports whether a valid capability set
// contains the requested capability.
//
// Invalid capability sets fail closed.
func (s CapabilitySet) Supports(
	capability Capability,
) bool {
	if s.Validate() != nil ||
		capability.Validate() != nil {

		return false
	}

	for _, supported := range s {
		if supported == capability {
			return true
		}
	}

	return false
}

// Clone returns an independent capability collection.
func (s CapabilitySet) Clone() CapabilitySet {
	if s == nil {
		return nil
	}

	result := make(CapabilitySet, len(s))
	copy(result, s)

	return result
}

// CapabilityProvider extends the read-only inventory
// contract with adapter capability discovery.
//
// Capabilities must return an independent collection.
// It must not make network requests or disclose secrets.
//
// Capability discovery is descriptive, not an
// authorization decision.
type CapabilityProvider interface {
	InventoryProvider

	Capabilities() CapabilitySet
}
