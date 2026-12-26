package providers

import (
	"errors"
	"reflect"
	"sort"
)

var (
	ErrInvalidProvider = errors.New(
		"invalid registry provider",
	)

	ErrDuplicateProvider = errors.New(
		"duplicate provider instance identifier",
	)

	ErrProviderNotFound = errors.New(
		"provider instance not found",
	)

	ErrRegistryLimit = errors.New(
		"provider registry limit exceeded",
	)
)

const MaxRegisteredProviders = 64

// ProviderDescriptor contains public, non-secret
// provider identity and capability information.
type ProviderDescriptor struct {
	Identity ProviderIdentity `json:"identity"`

	Capabilities CapabilitySet `json:"capabilities"`
}

func (d ProviderDescriptor) Validate() error {
	if err := d.Identity.Validate(); err != nil {
		return err
	}

	return d.Capabilities.Validate()
}

func (d ProviderDescriptor) clone() ProviderDescriptor {
	return ProviderDescriptor{
		Identity:     d.Identity,
		Capabilities: d.Capabilities.Clone(),
	}
}

type registryEntry struct {
	provider CapabilityProvider

	descriptor ProviderDescriptor
}

// Registry is an immutable collection of trusted,
// server-configured provider implementations.
//
// Registration does not establish credential
// permissions or lifecycle-operation authorization.
//
// The registry does not own provider connections.
type Registry struct {
	entries map[string]registryEntry

	ordered []string
}

func nilProvider(provider CapabilityProvider) bool {
	if provider == nil {
		return true
	}

	value := reflect.ValueOf(provider)

	switch value.Kind() {
	case reflect.Chan,
		reflect.Func,
		reflect.Interface,
		reflect.Map,
		reflect.Pointer,
		reflect.Slice:

		return value.IsNil()

	default:
		return false
	}
}

// NewRegistry validates and snapshots provider
// identity and capabilities during construction.
//
// A failed registration never returns a partially
// initialized registry.
func NewRegistry(
	implementations ...CapabilityProvider,
) (*Registry, error) {
	if len(implementations) > MaxRegisteredProviders {
		return nil, ErrRegistryLimit
	}

	result := &Registry{
		entries: make(
			map[string]registryEntry,
			len(implementations),
		),

		ordered: make(
			[]string,
			0,
			len(implementations),
		),
	}

	for _, provider := range implementations {
		if nilProvider(provider) {
			return nil, ErrInvalidProvider
		}

		descriptor := ProviderDescriptor{
			Identity: provider.Identity(),

			Capabilities: provider.Capabilities().Clone(),
		}

		if err := descriptor.Validate(); err != nil {
			return nil, ErrInvalidProvider
		}

		id := descriptor.Identity.InstanceID

		if _, exists := result.entries[id]; exists {
			return nil, ErrDuplicateProvider
		}

		result.entries[id] = registryEntry{
			provider:   provider,
			descriptor: descriptor,
		}

		result.ordered = append(
			result.ordered, id,
		)
	}

	sort.Strings(result.ordered)

	return result, nil
}

// Len returns the number of registered providers.
func (r *Registry) Len() int {
	if r == nil {
		return 0
	}

	return len(r.entries)
}

// Describe returns an independently owned descriptor.
func (r *Registry) Describe(
	instanceID string,
) (ProviderDescriptor, error) {
	if r == nil {
		return ProviderDescriptor{}, ErrProviderNotFound
	}

	entry, exists := r.entries[instanceID]

	if !exists {
		return ProviderDescriptor{}, ErrProviderNotFound
	}

	return entry.descriptor.clone(), nil
}

// List returns provider descriptors sorted by instance
// identifier. The caller cannot mutate registry metadata.
func (r *Registry) List() []ProviderDescriptor {
	result := make(
		[]ProviderDescriptor,
		0,
		r.Len(),
	)

	if r == nil {
		return result
	}

	for _, id := range r.ordered {
		result = append(
			result,
			r.entries[id].descriptor.clone(),
		)
	}

	return result
}

// Lookup returns a registered read-only provider.
//
// This is an internal server-side discovery mechanism,
// not an API authorization decision.
func (r *Registry) Lookup(
	instanceID string,
) (CapabilityProvider, error) {
	if r == nil {
		return nil, ErrProviderNotFound
	}

	entry, exists := r.entries[instanceID]

	if !exists {
		return nil, ErrProviderNotFound
	}

	return entry.provider, nil
}
