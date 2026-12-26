package providers

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestProviderCapabilityIdentifiers(t *testing.T) {
	supported := []Capability{
		CapabilityInventory,
		CapabilityEndpointInspection,
		CapabilityDERInspection,
		CapabilityMetadataComparison,
		CapabilityCryptographicMetadata,
		CapabilityHealthAssessment,
		CapabilityTrustAssessment,
		CapabilityRevocationMetadata,
		CapabilityPrivateKeyMetadata,
	}

	if len(supported) != maxProviderCapabilities {
		t.Fatal("Capability limit differs from allowlist")
	}

	for _, capability := range supported {
		t.Run(string(capability), func(t *testing.T) {
			if err := capability.Validate(); err != nil {
				t.Fatal("Read-only capability rejected")
			}
		})
	}
}

func TestProviderCapabilityPrivilegedRejection(t *testing.T) {
	rejected := []Capability{
		"",
		"issue",
		"renew",
		"revoke",
		"delete",
		"archive",
		"deploy",
		"rollback",
		"export",
		"private_key_export",
		"key_generation",
		"credential_management",
		"ca_management",
		"admin",
		"write",
		"INVENTORY",
		"inventory ",
		"inventory\n",
		"future_unknown",
	}

	for _, capability := range rejected {
		t.Run(string(capability), func(t *testing.T) {
			if !errors.Is(
				capability.Validate(),
				ErrInvalidCapability,
			) {
				t.Fatal("Unsupported capability accepted")
			}

			set := CapabilitySet{
				CapabilityInventory,
				capability,
			}

			if set.Validate() == nil {
				t.Fatal("Unsupported capability entered set")
			}

			if set.Supports(capability) ||
				set.Supports(CapabilityInventory) {

				t.Fatal("Invalid capability set failed open")
			}
		})
	}
}

func TestProviderCapabilityValidSets(t *testing.T) {
	tests := []struct {
		name         string
		capabilities CapabilitySet
	}{
		{
			"minimum",
			CapabilitySet{
				CapabilityInventory,
			},
		},
		{
			"ucm",
			CapabilitySet{
				CapabilityInventory,
				CapabilityDERInspection,
				CapabilityMetadataComparison,
				CapabilityCryptographicMetadata,
				CapabilityHealthAssessment,
				CapabilityRevocationMetadata,
				CapabilityPrivateKeyMetadata,
			},
		},
		{
			"tls_inventory",
			CapabilitySet{
				CapabilityInventory,
				CapabilityEndpointInspection,
				CapabilityDERInspection,
				CapabilityCryptographicMetadata,
				CapabilityHealthAssessment,
				CapabilityTrustAssessment,
			},
		},
		{
			"offline_chain_assessment",
			CapabilitySet{
				CapabilityInventory,
				CapabilityDERInspection,
				CapabilityTrustAssessment,
			},
		},
		{
			"endpoint_trust",
			CapabilitySet{
				CapabilityInventory,
				CapabilityEndpointInspection,
				CapabilityTrustAssessment,
			},
		},
		{
			"complete_readonly_set",
			CapabilitySet{
				CapabilityInventory,
				CapabilityEndpointInspection,
				CapabilityDERInspection,
				CapabilityMetadataComparison,
				CapabilityCryptographicMetadata,
				CapabilityHealthAssessment,
				CapabilityTrustAssessment,
				CapabilityRevocationMetadata,
				CapabilityPrivateKeyMetadata,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.capabilities.Validate(); err != nil {
				t.Fatal("Valid capability set rejected")
			}

			for _, capability := range tc.capabilities {
				if !tc.capabilities.Supports(capability) {
					t.Fatal("Implemented capability unavailable")
				}
			}

			if tc.capabilities.Supports("renew") {
				t.Fatal("Renewal unexpectedly supported")
			}
		})
	}
}

func TestProviderCapabilityInvalidSets(t *testing.T) {
	oversized := make(
		CapabilitySet,
		maxProviderCapabilities+1,
	)

	tests := []struct {
		name         string
		capabilities CapabilitySet
	}{
		{
			"nil",
			nil,
		},
		{
			"empty",
			CapabilitySet{},
		},
		{
			"missing_inventory",
			CapabilitySet{
				CapabilityDERInspection,
			},
		},
		{
			"duplicate_inventory",
			CapabilitySet{
				CapabilityInventory,
				CapabilityInventory,
			},
		},
		{
			"duplicate_inspection",
			CapabilitySet{
				CapabilityInventory,
				CapabilityDERInspection,
				CapabilityDERInspection,
			},
		},
		{
			"comparison_without_der",
			CapabilitySet{
				CapabilityInventory,
				CapabilityMetadataComparison,
			},
		},
		{
			"trust_without_inspection",
			CapabilitySet{
				CapabilityInventory,
				CapabilityTrustAssessment,
			},
		},
		{
			"oversized",
			oversized,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !errors.Is(
				tc.capabilities.Validate(),
				ErrInvalidCapabilitySet,
			) {
				t.Fatal("Invalid capability set accepted")
			}

			if tc.capabilities.Supports(
				CapabilityInventory,
			) {
				t.Fatal("Invalid capability set failed open")
			}
		})
	}
}

func TestProviderCapabilityUnavailable(t *testing.T) {
	capabilities := CapabilitySet{
		CapabilityInventory,
	}

	if capabilities.Supports(
		CapabilityDERInspection,
	) {
		t.Fatal("Unimplemented capability reported")
	}

	if capabilities.Supports("renew") {
		t.Fatal("Privileged capability reported")
	}
}

func TestProviderCapabilityClone(t *testing.T) {
	original := CapabilitySet{
		CapabilityInventory,
		CapabilityDERInspection,
	}

	cloned := original.Clone()

	if !reflect.DeepEqual(original, cloned) {
		t.Fatal("Clone changed capabilities")
	}

	cloned[0] = "renew"

	if original[0] != CapabilityInventory {
		t.Fatal("Clone modified original capability set")
	}

	if cloned.Validate() == nil {
		t.Fatal("Mutated clone accepted")
	}

	var absent CapabilitySet

	if absent.Clone() != nil {
		t.Fatal("Nil capability set changed")
	}

	empty := CapabilitySet{}

	if empty.Clone() == nil {
		t.Fatal("Explicit empty set changed")
	}
}

func TestProviderCapabilityJSON(t *testing.T) {
	original := CapabilitySet{
		CapabilityInventory,
		CapabilityDERInspection,
		CapabilityMetadataComparison,
	}

	data, err := json.Marshal(original)

	if err != nil {
		t.Fatal(err)
	}

	const expected = `["inventory","der_inspection","metadata_comparison"]`

	if string(data) != expected {
		t.Fatal("Unexpected capability JSON")
	}

	var decoded CapabilitySet

	if err := json.Unmarshal(
		data, &decoded,
	); err != nil {
		t.Fatal(err)
	}

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(original, decoded) {
		t.Fatal("Capability serialization changed values")
	}
}

func TestProviderCapabilityForgedJSON(t *testing.T) {
	var decoded CapabilitySet

	if err := json.Unmarshal(
		[]byte(`["inventory","renew"]`),
		&decoded,
	); err != nil {
		t.Fatal(err)
	}

	if decoded.Validate() == nil {
		t.Fatal("Forged privileged capability accepted")
	}

	if decoded.Supports(CapabilityInventory) ||
		decoded.Supports("renew") {

		t.Fatal("Forged capability set failed open")
	}
}

type capabilityTestProvider struct {
	testInventoryProvider

	supported CapabilitySet
}

var _ CapabilityProvider = capabilityTestProvider{}

func (p capabilityTestProvider) Capabilities() CapabilitySet {
	return p.supported.Clone()
}

func TestProviderCapabilityContract(t *testing.T) {
	implementation := capabilityTestProvider{
		supported: CapabilitySet{
			CapabilityInventory,
			CapabilityDERInspection,
		},
	}

	var provider CapabilityProvider = implementation

	if err := provider.Identity().Validate(); err != nil {
		t.Fatal(err)
	}

	capabilities := provider.Capabilities()

	if err := capabilities.Validate(); err != nil {
		t.Fatal(err)
	}

	capabilities[0] = "renew"

	fresh := provider.Capabilities()

	if !fresh.Supports(CapabilityInventory) ||
		fresh.Supports("renew") {

		t.Fatal("Caller modified adapter capability declaration")
	}
}
