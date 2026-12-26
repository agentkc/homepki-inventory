package providers

import (
	"context"
	"errors"
	"time"
)

var (
	ErrInvalidInventoryService = errors.New(
		"invalid inventory service",
	)

	ErrInventoryContext = errors.New(
		"invalid inventory request context",
	)

	ErrProviderInventoryFailure = errors.New(
		"provider inventory failed",
	)

	ErrProviderIdentityDrift = errors.New(
		"provider identity changed after registration",
	)

	ErrProviderCapabilityDrift = errors.New(
		"provider capabilities changed after registration",
	)

	ErrInventoryRecordLimit = errors.New(
		"provider inventory record limit exceeded",
	)

	ErrInvalidInventoryRecord = errors.New(
		"invalid provider inventory record",
	)

	ErrInventoryDuplicateRecord = errors.New(
		"duplicate provider inventory record",
	)

	ErrInventoryCapabilityViolation = errors.New(
		"inventory record exceeds declared provider capabilities",
	)
)

const (
	MaxInventoryRecords = 10000

	MaxConcurrentProviderScans = 4

	InventoryRequestTimeout = 90 * time.Second
)

// InventoryService provides guarded read-only dispatch
// to trusted, registered provider implementations.
//
// Limits apply to this service instance. Construct one
// shared service for the application's inventory layer.
type InventoryService struct {
	registry *Registry

	slots chan struct{}

	providerSlots map[string]chan struct{}
}

func NewInventoryService(
	registry *Registry,
) (*InventoryService, error) {
	if registry == nil {
		return nil, ErrInvalidInventoryService
	}

	service := &InventoryService{
		registry: registry,

		slots: make(
			chan struct{},
			MaxConcurrentProviderScans,
		),

		providerSlots: make(
			map[string]chan struct{},
			registry.Len(),
		),
	}

	for _, descriptor := range registry.List() {
		service.providerSlots[descriptor.Identity.InstanceID] = make(chan struct{}, 1)
	}

	return service, nil
}

func acquireInventorySlot(
	ctx context.Context,
	slots chan struct{},
) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	select {
	case slots <- struct{}{}:
		if err := ctx.Err(); err != nil {
			<-slots
			return err
		}

		return nil

	case <-ctx.Done():
		return ctx.Err()
	}
}

// verifyProviderSnapshot prevents identity or capability
// changes from silently altering registered metadata.
//
// Capability ordering is not semantically significant.
func verifyProviderSnapshot(
	provider CapabilityProvider,
	descriptor ProviderDescriptor,
) error {
	if provider.Identity() != descriptor.Identity {
		return ErrProviderIdentityDrift
	}

	actual := provider.Capabilities()

	if actual.Validate() != nil ||
		len(actual) != len(descriptor.Capabilities) {

		return ErrProviderCapabilityDrift
	}

	for _, expected := range descriptor.Capabilities {
		if !actual.Supports(expected) {
			return ErrProviderCapabilityDrift
		}
	}

	return nil
}

// validateInventoryCapabilities checks that the returned
// record does not contain unsupported assessment claims.
//
// An explicit not-evaluated trust assessment is allowed
// even when trust verification is not implemented.
func validateInventoryCapabilities(
	record CertificateRecord,
	capabilities CapabilitySet,
) error {
	if record.Source == SourceTLSEndpoint &&
		!capabilities.Supports(
			CapabilityEndpointInspection,
		) {

		return ErrInventoryCapabilityViolation
	}

	d := record.Details

	if d == nil {
		return nil
	}

	if (d.Inspected != nil || d.Inspection != nil) &&
		!capabilities.Supports(
			CapabilityDERInspection,
		) {

		return ErrInventoryCapabilityViolation
	}

	if d.Observed != nil &&
		!capabilities.Supports(
			CapabilityEndpointInspection,
		) {

		return ErrInventoryCapabilityViolation
	}

	if d.Health != nil &&
		!capabilities.Supports(
			CapabilityHealthAssessment,
		) {

		return ErrInventoryCapabilityViolation
	}

	if d.Health != nil &&
		d.Health.Revocation != nil &&
		d.Health.Revocation.Revoked != nil &&
		!capabilities.Supports(
			CapabilityRevocationMetadata,
		) {

		return ErrInventoryCapabilityViolation
	}

	if d.PrivateKey != nil &&
		!capabilities.Supports(
			CapabilityPrivateKeyMetadata,
		) {

		return ErrInventoryCapabilityViolation
	}

	if d.Comparison != nil &&
		!capabilities.Supports(
			CapabilityMetadataComparison,
		) {

		return ErrInventoryCapabilityViolation
	}

	if d.Trust != nil &&
		(d.Trust.Chain != VerificationNotEvaluated ||
			d.Trust.Hostname != VerificationNotEvaluated) &&
		!capabilities.Supports(
			CapabilityTrustAssessment,
		) {

		return ErrInventoryCapabilityViolation
	}

	for _, metadata := range []*CertificateMetadata{
		d.Reported,
		d.Inspected,
		d.Observed,
	} {
		if metadata != nil &&
			metadata.Cryptography != nil &&
			!capabilities.Supports(
				CapabilityCryptographicMetadata,
			) {

			return ErrInventoryCapabilityViolation
		}
	}

	// Revocation metadata may also be present in
	// a private key assessment.
	if d.PrivateKey != nil &&
		d.PrivateKey.Revoked != nil &&
		!capabilities.Supports(CapabilityRevocationMetadata) {

		return ErrInventoryCapabilityViolation
	}

	return nil
}

func validateInventoryRecord(
	record CertificateRecord,
	descriptor ProviderDescriptor,
) error {
	if err := record.Validate(); err != nil {
		return ErrInvalidInventoryRecord
	}

	if record.Identity.ProviderID !=
		descriptor.Identity.InstanceID {

		return ErrInvalidInventoryRecord
	}

	switch descriptor.Identity.Kind {
	case KindUCM, KindSmallstep:
		if record.Source != SourceCAInventory {
			return ErrInvalidInventoryRecord
		}

	case KindInventory:
		if record.Source != SourceTLSEndpoint {
			return ErrInvalidInventoryRecord
		}

	default:
		// Future provider kinds need an explicit
		// source and provenance policy.
		return ErrInvalidInventoryRecord
	}

	if err := validateInventoryCapabilities(
		record,
		descriptor.Capabilities,
	); err != nil {
		return err
	}

	if record.Details != nil {
		if err := record.Details.ValidateAssessmentIntegrity(); err != nil {
			return ErrInvalidInventoryRecord
		}
	}

	return nil
}

// Inventory retrieves a complete inventory from one
// registered provider.
//
// Provider implementations must honor context cancellation
// and return independently owned certificate records.
//
// No partial result is returned on failure.
func (s *InventoryService) Inventory(
	ctx context.Context,
	instanceID string,
) ([]CertificateRecord, error) {
	if ctx == nil {
		return nil, ErrInventoryContext
	}

	if s == nil ||
		s.registry == nil ||
		s.slots == nil ||
		s.providerSlots == nil {

		return nil, ErrInvalidInventoryService
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	descriptor, err := s.registry.Describe(
		instanceID,
	)

	if err != nil {
		return nil, err
	}

	provider, err := s.registry.Lookup(
		instanceID,
	)

	if err != nil {
		return nil, err
	}

	providerSlot, exists := s.providerSlots[instanceID]

	if !exists {
		return nil, ErrInvalidInventoryService
	}

	ctx, cancel := context.WithTimeout(
		ctx,
		InventoryRequestTimeout,
	)
	defer cancel()

	// Acquire the provider-specific slot first.
	// Queued requests to one provider must not occupy
	// every global inventory slot.
	if err := acquireInventorySlot(
		ctx,
		providerSlot,
	); err != nil {
		return nil, err
	}

	defer func() {
		<-providerSlot
	}()

	if err := acquireInventorySlot(
		ctx,
		s.slots,
	); err != nil {
		return nil, err
	}

	defer func() {
		<-s.slots
	}()

	if err := verifyProviderSnapshot(
		provider,
		descriptor,
	); err != nil {
		return nil, err
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	records, err := provider.Inventory(ctx)

	if contextErr := ctx.Err(); contextErr != nil {
		return nil, contextErr
	}

	// Do not expose provider-controlled error text.
	if err != nil {
		return nil, ErrProviderInventoryFailure
	}

	if err := verifyProviderSnapshot(
		provider,
		descriptor,
	); err != nil {
		return nil, err
	}

	if len(records) > MaxInventoryRecords {
		return nil, ErrInventoryRecordLimit
	}

	seen := make(
		map[RecordIdentity]struct{},
		len(records),
	)

	var budget InventoryBudget

	for _, record := range records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if err := budget.Add(record); err != nil {
			return nil, err
		}

		if err := validateInventoryRecord(
			record,
			descriptor,
		); err != nil {
			return nil, err
		}

		if _, duplicate := seen[record.Identity]; duplicate {
			return nil, ErrInventoryDuplicateRecord
		}

		seen[record.Identity] = struct{}{}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if records == nil {
		return []CertificateRecord{}, nil
	}

	return records, nil
}
