package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type registryTestProvider struct {
	identity ProviderIdentity

	capabilities CapabilitySet

	inventoryCalls atomic.Int32
}

func (p *registryTestProvider) Identity() ProviderIdentity {
	return p.identity
}

func (p *registryTestProvider) Capabilities() CapabilitySet {
	return p.capabilities
}

func (p *registryTestProvider) Inventory(
	ctx context.Context,
) ([]CertificateRecord, error) {
	p.inventoryCalls.Add(1)

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return []CertificateRecord{}, nil
}

var _ CapabilityProvider = (*registryTestProvider)(nil)

func registryFixture(
	id string,
	kind ProviderKind,
) *registryTestProvider {
	return &registryTestProvider{
		identity: ProviderIdentity{
			InstanceID: id,
			Kind:       kind,
		},

		capabilities: CapabilitySet{
			CapabilityInventory,
		},
	}
}

func TestRegistryMultipleProviders(t *testing.T) {
	first := registryFixture(
		"ucm-primary",
		KindUCM,
	)

	second := registryFixture(
		"ucm-secondary",
		KindUCM,
	)

	third := registryFixture(
		"step-ca-lab",
		KindSmallstep,
	)

	fourth := registryFixture(
		"endpoint-inventory",
		KindInventory,
	)

	registry, err := NewRegistry(
		first, second, third, fourth,
	)

	if err != nil {
		t.Fatal(err)
	}

	if registry.Len() != 4 {
		t.Fatal("Incorrect provider count")
	}

	expected := []string{
		"endpoint-inventory",
		"step-ca-lab",
		"ucm-primary",
		"ucm-secondary",
	}

	descriptors := registry.List()

	for index, descriptor := range descriptors {
		if descriptor.Identity.InstanceID != expected[index] {
			t.Fatal("Registry ordering changed")
		}

		if err := descriptor.Validate(); err != nil {
			t.Fatal(err)
		}
	}

	for _, provider := range []*registryTestProvider{
		first, second, third, fourth,
	} {
		actual, err := registry.Lookup(
			provider.identity.InstanceID,
		)

		if err != nil || actual != provider {
			t.Fatal("Incorrect provider lookup")
		}

		if provider.inventoryCalls.Load() != 0 {
			t.Fatal("Registration contacted provider inventory")
		}
	}
}

func TestRegistryDuplicateInstances(t *testing.T) {
	for _, kind := range []ProviderKind{
		KindUCM,
		KindInventory,
		KindSmallstep,
	} {
		registry, err := NewRegistry(
			registryFixture("duplicate", KindUCM),
			registryFixture("duplicate", kind),
		)

		if registry != nil ||
			!errors.Is(err, ErrDuplicateProvider) {

			t.Fatal("Duplicate provider accepted")
		}
	}
}

func TestRegistryInvalidProviders(t *testing.T) {
	var typedNil *registryTestProvider

	invalidIdentity := registryFixture(
		"../invalid",
		KindUCM,
	)

	invalidKind := registryFixture(
		"invalid-kind",
		"",
	)

	invalidCapabilities := registryFixture(
		"invalid-capabilities",
		KindUCM,
	)

	invalidCapabilities.capabilities = CapabilitySet{
		CapabilityInventory,
		"renew",
	}

	missingCapabilities := registryFixture(
		"missing-capabilities",
		KindUCM,
	)

	missingCapabilities.capabilities = nil

	tests := []struct {
		name     string
		provider CapabilityProvider
	}{
		{"nil_interface", nil},
		{"typed_nil", typedNil},
		{"invalid_identity", invalidIdentity},
		{"invalid_kind", invalidKind},
		{"privileged_capability", invalidCapabilities},
		{"missing_capabilities", missingCapabilities},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			registry, err := NewRegistry(
				registryFixture("valid-first", KindUCM),
				tc.provider,
			)

			if registry != nil ||
				!errors.Is(err, ErrInvalidProvider) {

				t.Fatal("Invalid provider entered registry")
			}
		})
	}
}

func TestRegistryCapacity(t *testing.T) {
	implementations := make(
		[]CapabilityProvider,
		MaxRegisteredProviders,
	)

	for index := range implementations {
		implementations[index] = registryFixture(
			fmt.Sprintf("provider-%03d", index),
			KindUCM,
		)
	}

	registry, err := NewRegistry(
		implementations...,
	)

	if err != nil ||
		registry.Len() != MaxRegisteredProviders {

		t.Fatal("Valid registry capacity rejected")
	}

	implementations = append(
		implementations,
		registryFixture("overflow", KindUCM),
	)

	registry, err = NewRegistry(
		implementations...,
	)

	if registry != nil ||
		!errors.Is(err, ErrRegistryLimit) {

		t.Fatal("Registry capacity exceeded")
	}
}

func TestRegistryDescriptorOwnership(t *testing.T) {
	provider := registryFixture(
		"ucm-lab",
		KindUCM,
	)

	registry, err := NewRegistry(provider)

	if err != nil {
		t.Fatal(err)
	}

	// Simulate a provider retaining its original
	// capability slice.
	provider.capabilities[0] = "renew"

	descriptor, err := registry.Describe(
		"ucm-lab",
	)

	if err != nil {
		t.Fatal(err)
	}

	if !descriptor.Capabilities.Supports(
		CapabilityInventory,
	) {
		t.Fatal("Provider mutation changed registry snapshot")
	}

	descriptor.Capabilities[0] = "revoke"
	descriptor.Identity.InstanceID = "changed"

	listed := registry.List()
	listed[0].Capabilities[0] = "export"
	listed[0].Identity.InstanceID = "changed"

	fresh, err := registry.Describe(
		"ucm-lab",
	)

	if err != nil {
		t.Fatal(err)
	}

	if fresh.Identity.InstanceID != "ucm-lab" ||
		!fresh.Capabilities.Supports(CapabilityInventory) {

		t.Fatal("Caller mutated registry snapshot")
	}
}

func TestRegistryMissingProvider(t *testing.T) {
	registry, err := NewRegistry(
		registryFixture("ucm-lab", KindUCM),
	)

	if err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{
		"",
		"missing",
		"UCM-LAB",
		"../ucm-lab",
		"ucm-lab ",
	} {
		provider, err := registry.Lookup(id)

		if provider != nil ||
			!errors.Is(err, ErrProviderNotFound) {

			t.Fatal("Unexpected provider lookup")
		}

		if _, err := registry.Describe(id); !errors.Is(err, ErrProviderNotFound) {

			t.Fatal("Unexpected provider descriptor")
		}
	}
}

func TestRegistryEmptyAndZeroValue(t *testing.T) {
	empty, err := NewRegistry()

	if err != nil {
		t.Fatal(err)
	}

	var absent *Registry
	var zero Registry

	for _, registry := range []*Registry{
		empty, absent, &zero,
	} {
		if registry.Len() != 0 {
			t.Fatal("Empty registry reported providers")
		}

		listed := registry.List()

		if listed == nil || len(listed) != 0 {
			t.Fatal("Incorrect empty registry representation")
		}

		data, err := json.Marshal(listed)

		if err != nil || string(data) != "[]" {
			t.Fatal("Incorrect empty registry JSON")
		}

		if _, err := registry.Lookup("missing"); !errors.Is(err, ErrProviderNotFound) {

			t.Fatal("Empty registry lookup failed open")
		}

		if _, err := registry.Describe("missing"); !errors.Is(err, ErrProviderNotFound) {

			t.Fatal("Empty registry descriptor failed open")
		}
	}
}

func TestRegistryDescriptorJSON(t *testing.T) {
	provider := registryFixture(
		"ucm-lab",
		KindUCM,
	)

	registry, err := NewRegistry(provider)

	if err != nil {
		t.Fatal(err)
	}

	original := registry.List()

	data, err := json.Marshal(original)

	if err != nil {
		t.Fatal(err)
	}

	var decoded []ProviderDescriptor

	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(original, decoded) {
		t.Fatal("Descriptor serialization changed")
	}

	for _, descriptor := range decoded {
		if err := descriptor.Validate(); err != nil {
			t.Fatal(err)
		}
	}

	for _, forbidden := range []string{
		"credential",
		"password",
		"api_key",
		"token",
		"private_key",
	} {
		if strings.Contains(string(data), forbidden) {
			t.Fatal("Unexpected descriptor information")
		}
	}
}

func TestRegistryConcurrentDiscovery(t *testing.T) {
	registry, err := NewRegistry(
		registryFixture("ucm-lab", KindUCM),
		registryFixture("step-ca", KindSmallstep),
	)

	if err != nil {
		t.Fatal(err)
	}

	var workers sync.WaitGroup

	const count = 32

	for i := 0; i < count; i++ {
		workers.Add(1)

		go func() {
			defer workers.Done()

			for iteration := 0; iteration < 100; iteration++ {
				listed := registry.List()

				if len(listed) != 2 {
					t.Error("Incorrect concurrent listing")
					return
				}

				descriptor, err := registry.Describe(
					"ucm-lab",
				)

				if err != nil {
					t.Error("Concurrent description failed")
					return
				}

				descriptor.Capabilities[0] = "renew"
				listed[0].Capabilities[0] = "revoke"

				provider, err := registry.Lookup(
					"ucm-lab",
				)

				if err != nil ||
					provider.Identity().InstanceID != "ucm-lab" {

					t.Error("Concurrent lookup failed")
					return
				}
			}
		}()
	}

	workers.Wait()

	descriptor, err := registry.Describe("ucm-lab")

	if err != nil ||
		!descriptor.Capabilities.Supports(CapabilityInventory) {

		t.Fatal("Concurrent mutation corrupted registry")
	}

	t.Logf(
		"Concurrent discovery workers: %d; iterations: %d",
		count,
		count*100,
	)
}

func TestRegistryProviderInventoryContract(t *testing.T) {
	provider := registryFixture(
		"ucm-lab",
		KindUCM,
	)

	registry, err := NewRegistry(provider)

	if err != nil {
		t.Fatal(err)
	}

	implementation, err := registry.Lookup(
		"ucm-lab",
	)

	if err != nil {
		t.Fatal(err)
	}

	records, err := implementation.Inventory(
		context.Background(),
	)

	if err != nil || records == nil {
		t.Fatal("Registered inventory unavailable")
	}

	if provider.inventoryCalls.Load() != 1 {
		t.Fatal("Incorrect inventory dispatch")
	}
}
