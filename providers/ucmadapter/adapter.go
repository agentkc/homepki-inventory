package ucmadapter

import (
	"context"
	"errors"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

var (
	ErrInvalidAdapterConfiguration = errors.New(
		"invalid UCM adapter configuration",
	)

	ErrInventoryUnavailable = errors.New(
		"UCM inventory unavailable",
	)

	ErrInventoryLimit = errors.New(
		"UCM canonical inventory limit exceeded",
	)

	ErrDuplicateRecord = errors.New(
		"duplicate UCM certificate record",
	)

	ErrInvalidInventoryContext = errors.New(
		"invalid inventory context",
	)
)

const (
	maxInventoryRecords = 10000

	maxConcurrentInventories = 4

	inventoryTimeout = 75 * time.Second
)

// inventorySource is deliberately restricted to
// certificate inventory retrieval.
//
// It allows isolated adapter testing without exposing
// a general-purpose HTTP client or privileged operations.
type inventorySource interface {
	Certificates(context.Context) ([]ucm.Certificate, error)
}

var _ inventorySource = (*ucm.Client)(nil)

// Adapter implements the provider-neutral read-only
// inventory and capability contracts.
//
// The caller retains ownership of the underlying
// qualified UCM client and its connection lifecycle.
type Adapter struct {
	identity providers.ProviderIdentity

	source inventorySource

	policy ucm.HealthPolicy

	clock func() time.Time

	slots chan struct{}
}

var _ providers.InventoryProvider = (*Adapter)(nil)
var _ providers.CapabilityProvider = (*Adapter)(nil)

// New constructs an adapter using an existing qualified
// UCM client. It performs no network requests.
//
// Configuration must originate from trusted server-side
// code, not browser-supplied provider enrollment.
func New(
	instanceID string,
	client *ucm.Client,
	policy ucm.HealthPolicy,
) (*Adapter, error) {
	if client == nil {
		return nil, ErrInvalidAdapterConfiguration
	}

	return newAdapter(
		instanceID,
		client,
		policy,
		time.Now,
	)
}

func newAdapter(
	instanceID string,
	source inventorySource,
	policy ucm.HealthPolicy,
	clock func() time.Time,
) (*Adapter, error) {
	identity := providers.ProviderIdentity{
		InstanceID: instanceID,
		Kind:       providers.KindUCM,
	}

	if identity.Validate() != nil ||
		source == nil ||
		policy.Validate() != nil ||
		clock == nil {

		return nil, ErrInvalidAdapterConfiguration
	}

	return &Adapter{
		identity: identity,
		source:   source,
		policy:   policy,
		clock:    clock,
		slots: make(
			chan struct{},
			maxConcurrentInventories,
		),
	}, nil
}

// Identity returns the configured provider identity.
func (a *Adapter) Identity() providers.ProviderIdentity {
	if a == nil {
		return providers.ProviderIdentity{}
	}

	return a.identity
}

// Capabilities describes implemented read-only adapter
// features. It makes no network requests and does not
// establish upstream credential permissions.
func (a *Adapter) Capabilities() providers.CapabilitySet {
	if a == nil ||
		a.source == nil ||
		a.identity.Validate() != nil {

		return nil
	}

	return providers.CapabilitySet{
		providers.CapabilityInventory,
		providers.CapabilityDERInspection,
		providers.CapabilityMetadataComparison,
		providers.CapabilityCryptographicMetadata,
		providers.CapabilityHealthAssessment,
		providers.CapabilityRevocationMetadata,
		providers.CapabilityPrivateKeyMetadata,
	}
}

// Inventory returns a complete canonical inventory.
//
// Provider errors, cancellation, malformed records,
// duplicate identities and resource-limit failures
// never produce partial inventory results.
func (a *Adapter) Inventory(
	ctx context.Context,
) ([]providers.CertificateRecord, error) {
	if ctx == nil {
		return nil, ErrInvalidInventoryContext
	}

	if a == nil ||
		a.source == nil ||
		a.clock == nil ||
		a.slots == nil ||
		a.identity.Validate() != nil ||
		a.policy.Validate() != nil {

		return nil, ErrInvalidAdapterConfiguration
	}

	ctx, cancel := context.WithTimeout(
		ctx,
		inventoryTimeout,
	)
	defer cancel()

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()

	case <-ctx.Done():
		return nil, ctx.Err()
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	upstream, err := a.source.Certificates(ctx)

	if contextErr := ctx.Err(); contextErr != nil {
		return nil, contextErr
	}

	// Never expose arbitrary upstream error messages.
	if err != nil {
		return nil, ErrInventoryUnavailable
	}

	if len(upstream) > maxInventoryRecords {
		return nil, ErrInventoryLimit
	}

	// Evaluate every record against the same clock.
	now := a.clock().UTC()

	if now.IsZero() {
		return nil, ErrInvalidAssessmentParameters
	}

	result := make(
		[]providers.CertificateRecord,
		0,
		len(upstream),
	)

	seen := make(
		map[providers.RecordIdentity]struct{},
		len(upstream),
	)

	var budget providers.InventoryBudget

	for _, certificate := range upstream {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		record, err := translateCompleteCertificate(
			a.identity,
			certificate,
			now,
			a.policy,
		)

		if err != nil {
			return nil, ErrInvalidCertificateRecord
		}

		if record.Identity.ProviderID !=
			a.identity.InstanceID {

			return nil, ErrInvalidCertificateRecord
		}

		if _, duplicate := seen[record.Identity]; duplicate {
			return nil, ErrDuplicateRecord
		}

		seen[record.Identity] = struct{}{}

		if err := budget.Add(record); err != nil {
			return nil, err
		}

		result = append(result, record)
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return result, nil
}
