package providers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type dispatchTestProvider struct {
	identity ProviderIdentity

	capabilities CapabilitySet

	retrieve func(context.Context) (
		[]CertificateRecord, error,
	)

	calls atomic.Int32
}

func (p *dispatchTestProvider) Identity() ProviderIdentity {
	return p.identity
}

func (p *dispatchTestProvider) Capabilities() CapabilitySet {
	return p.capabilities.Clone()
}

func (p *dispatchTestProvider) Inventory(
	ctx context.Context,
) ([]CertificateRecord, error) {
	p.calls.Add(1)
	return p.retrieve(ctx)
}

func dispatchRecord(
	providerID string,
	recordID string,
) CertificateRecord {
	return CertificateRecord{
		Identity: RecordIdentity{
			ProviderID: providerID,
			RecordID:   recordID,
		},
		Source: SourceCAInventory,
	}
}

func dispatchFixture(id string) *dispatchTestProvider {
	return &dispatchTestProvider{
		identity: ProviderIdentity{
			InstanceID: id,
			Kind:       KindUCM,
		},

		capabilities: CapabilitySet{
			CapabilityInventory,
		},

		retrieve: func(context.Context) (
			[]CertificateRecord, error,
		) {
			return []CertificateRecord{
				dispatchRecord(id, "42"),
			}, nil
		},
	}
}

func dispatchService(
	t *testing.T,
	implementations ...CapabilityProvider,
) *InventoryService {
	t.Helper()

	registry, err := NewRegistry(
		implementations...,
	)

	if err != nil {
		t.Fatal(err)
	}

	service, err := NewInventoryService(
		registry,
	)

	if err != nil {
		t.Fatal(err)
	}

	return service
}

func TestInventoryDispatchIsolation(t *testing.T) {
	first := dispatchFixture("ucm-primary")
	second := dispatchFixture("ucm-secondary")

	service := dispatchService(
		t,
		first,
		second,
	)

	for _, id := range []string{
		"ucm-primary",
		"ucm-secondary",
	} {
		records, err := service.Inventory(
			context.Background(),
			id,
		)

		if err != nil || len(records) != 1 {
			t.Fatal("Inventory dispatch failed")
		}

		if records[0].Identity.ProviderID != id ||
			records[0].Identity.RecordID != "42" {

			t.Fatal("Provider identity isolation failed")
		}
	}

	if first.calls.Load() != 1 ||
		second.calls.Load() != 1 {

		t.Fatal("Incorrect provider dispatch")
	}
}

func TestInventoryDispatchInvalidResults(t *testing.T) {
	tests := []struct {
		name     string
		records  []CertificateRecord
		expected error
	}{
		{
			"foreign_provider",
			[]CertificateRecord{
				dispatchRecord("ucm-lab", "1"),
				dispatchRecord("ucm-other", "2"),
			},
			ErrInvalidInventoryRecord,
		},
		{
			"duplicate_record",
			[]CertificateRecord{
				dispatchRecord("ucm-lab", "1"),
				dispatchRecord("ucm-lab", "1"),
			},
			ErrInventoryDuplicateRecord,
		},
		{
			"invalid_record_id",
			[]CertificateRecord{
				dispatchRecord("ucm-lab", "1"),
				dispatchRecord("ucm-lab", ""),
			},
			ErrInvalidInventoryRecord,
		},
		{
			"oversized_inventory",
			make(
				[]CertificateRecord,
				MaxInventoryRecords+1,
			),
			ErrInventoryRecordLimit,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			provider := dispatchFixture("ucm-lab")

			provider.retrieve = func(context.Context) (
				[]CertificateRecord, error,
			) {
				return tc.records, nil
			}

			service := dispatchService(
				t, provider,
			)

			records, err := service.Inventory(
				context.Background(),
				"ucm-lab",
			)

			if !errors.Is(err, tc.expected) ||
				records != nil {

				t.Fatal("Invalid inventory returned records")
			}

			if len(service.slots) != 0 ||
				len(service.providerSlots["ucm-lab"]) != 0 {

				t.Fatal("Failed inventory leaked slots")
			}
		})
	}
}

func TestInventoryDispatchIdentityDrift(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	service := dispatchService(t, provider)

	provider.identity.InstanceID = "changed"

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if !errors.Is(err, ErrProviderIdentityDrift) ||
		records != nil ||
		provider.calls.Load() != 0 {

		t.Fatal("Changed identity permitted inventory")
	}
}

func TestInventoryDispatchCapabilityDrift(t *testing.T) {
	for _, capabilities := range []CapabilitySet{
		nil,
		{CapabilityInventory, "renew"},
		{CapabilityInventory, CapabilityDERInspection},
	} {
		provider := dispatchFixture("ucm-lab")

		service := dispatchService(t, provider)

		provider.capabilities = capabilities

		records, err := service.Inventory(
			context.Background(),
			"ucm-lab",
		)

		if !errors.Is(err, ErrProviderCapabilityDrift) ||
			records != nil ||
			provider.calls.Load() != 0 {

			t.Fatal("Changed capabilities permitted inventory")
		}
	}
}

func TestInventoryDispatchCapabilityOrdering(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	provider.capabilities = CapabilitySet{
		CapabilityInventory,
		CapabilityDERInspection,
	}

	service := dispatchService(t, provider)

	provider.capabilities = CapabilitySet{
		CapabilityDERInspection,
		CapabilityInventory,
	}

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if err != nil || len(records) != 1 {
		t.Fatal("Capability ordering changed semantics")
	}
}

func TestInventoryDispatchPostRetrievalDrift(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		provider.identity.InstanceID = "changed"

		return []CertificateRecord{
			dispatchRecord("ucm-lab", "42"),
		}, nil
	}

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if !errors.Is(err, ErrProviderIdentityDrift) ||
		records != nil {

		t.Fatal("Identity drift during retrieval accepted")
	}
}

func TestInventoryDispatchErrorRedaction(t *testing.T) {
	const secret = "SYNTHETIC-API-SECRET"

	provider := dispatchFixture("ucm-lab")

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		return []CertificateRecord{
			dispatchRecord("ucm-lab", "42"),
		}, errors.New(secret)
	}

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if !errors.Is(err, ErrProviderInventoryFailure) ||
		records != nil ||
		strings.Contains(err.Error(), secret) {

		t.Fatal("Provider failure not isolated")
	}
}

func TestInventoryDispatchSourceIsolation(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	provider.capabilities = CapabilitySet{
		CapabilityInventory,
		CapabilityEndpointInspection,
	}

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		record := dispatchRecord("ucm-lab", "42")
		record.Source = SourceTLSEndpoint

		return []CertificateRecord{record}, nil
	}

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if !errors.Is(err, ErrInvalidInventoryRecord) ||
		records != nil {

		t.Fatal("CA provider fabricated endpoint records")
	}
}

func TestInventoryDispatchCapabilityEnforcement(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*CertificateDetails)
	}{
		{
			"der_inspection",
			func(d *CertificateDetails) {
				d.Inspected = &CertificateMetadata{
					Evidence: EvidenceCertificateDER,
				}
			},
		},
		{
			"health",
			func(d *CertificateDetails) {
				d.Health = &HealthAssessment{
					Status:         HealthUnknown,
					Severity:       SeverityUnknown,
					EvaluatedAt:    time.Now(),
					ValiditySource: EvidenceUnknown,
				}
			},
		},
		{
			"private_key",
			func(d *CertificateDetails) {
				key := canonicalKeyFixture()
				d.PrivateKey = &key
			},
		},
		{
			"cryptography",
			func(d *CertificateDetails) {
				d.Reported.Cryptography =
					&CryptographicMetadata{
						Family: AlgorithmRSA,
					}
			},
		},
		{
			"comparison",
			func(d *CertificateDetails) {
				d.Comparison = &MetadataComparison{
					Unavailable: 1,
					Properties: []PropertyComparison{
						{
							Property: "certificate_inspection",
							Status:   ComparisonUnavailable,
						},
					},
				}
			},
		},
		{
			"trust",
			func(d *CertificateDetails) {
				now := time.Now()

				d.Inspected = &CertificateMetadata{
					Evidence: EvidenceCertificateDER,
				}

				d.Trust = &TrustAssessment{
					Evidence:    EvidenceCertificateDER,
					Chain:       VerificationPassed,
					Hostname:    VerificationNotEvaluated,
					EvaluatedAt: &now,
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			provider := dispatchFixture("ucm-lab")

			if tc.name == "trust" {
				provider.capabilities = append(
					provider.capabilities,
					CapabilityDERInspection,
				)
			}

			record := dispatchRecord("ucm-lab", "42")

			record.Details = &CertificateDetails{
				Reported: &CertificateMetadata{
					Evidence: EvidenceProviderAPI,
				},
			}

			tc.modify(record.Details)

			if err := record.Validate(); err != nil {
				t.Fatalf("Invalid test fixture: %v", err)
			}

			provider.retrieve = func(context.Context) (
				[]CertificateRecord, error,
			) {
				return []CertificateRecord{
					record,
				}, nil
			}

			service := dispatchService(t, provider)

			records, err := service.Inventory(
				context.Background(),
				"ucm-lab",
			)

			if !errors.Is(
				err,
				ErrInventoryCapabilityViolation,
			) || records != nil {

				t.Fatal("Unsupported assessment accepted")
			}
		})
	}
}

func TestInventoryDispatchUnevaluatedTrust(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		record := dispatchRecord("ucm-lab", "42")

		record.Details = &CertificateDetails{
			Trust: &TrustAssessment{
				Evidence: EvidenceUnknown,
				Chain:    VerificationNotEvaluated,
				Hostname: VerificationNotEvaluated,
			},
		}

		return []CertificateRecord{record}, nil
	}

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if err != nil || len(records) != 1 {
		t.Fatal("Explicit unevaluated trust rejected")
	}
}

func TestInventoryDispatchEmptyAndMissing(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		return nil, nil
	}

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if err != nil || records == nil || len(records) != 0 {
		t.Fatal("Empty inventory not normalized")
	}

	records, err = service.Inventory(
		context.Background(),
		"missing",
	)

	if !errors.Is(err, ErrProviderNotFound) ||
		records != nil {

		t.Fatal("Unknown provider dispatched")
	}
}

func TestInventoryDispatchInvalidService(t *testing.T) {
	if _, err := NewInventoryService(nil); !errors.Is(err, ErrInvalidInventoryService) {

		t.Fatal("Nil registry accepted")
	}

	var absent *InventoryService
	var zero InventoryService

	for _, service := range []*InventoryService{
		absent,
		&zero,
	} {
		records, err := service.Inventory(
			context.Background(),
			"ucm-lab",
		)

		if !errors.Is(
			err,
			ErrInvalidInventoryService,
		) || records != nil {

			t.Fatal("Invalid service dispatched inventory")
		}
	}

	service := dispatchService(t)

	if _, err := service.Inventory(nil, "ucm-lab"); !errors.Is(err, ErrInventoryContext) {

		t.Fatal("Nil context accepted")
	}
}

func TestInventoryDispatchCancellation(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	service := dispatchService(t, provider)

	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	cancel()

	records, err := service.Inventory(
		ctx,
		"ucm-lab",
	)

	if !errors.Is(err, context.Canceled) ||
		records != nil ||
		provider.calls.Load() != 0 {

		t.Fatal("Cancelled request reached provider")
	}

	ctx, cancel = context.WithCancel(
		context.Background(),
	)
	defer cancel()

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		cancel()

		return []CertificateRecord{
			dispatchRecord("ucm-lab", "42"),
		}, nil
	}

	records, err = service.Inventory(
		ctx,
		"ucm-lab",
	)

	if !errors.Is(err, context.Canceled) ||
		records != nil {

		t.Fatal("Cancelled provider returned inventory")
	}
}

func TestInventoryDispatchQueuedCancellation(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	service := dispatchService(t, provider)

	slot := service.providerSlots["ucm-lab"]

	slot <- struct{}{}

	defer func() {
		<-slot
	}()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Millisecond,
	)
	defer cancel()

	records, err := service.Inventory(
		ctx,
		"ucm-lab",
	)

	if !errors.Is(err, context.DeadlineExceeded) ||
		records != nil ||
		provider.calls.Load() != 0 {

		t.Fatal("Queued request cancellation failed")
	}

	if len(service.slots) != 0 {
		t.Fatal("Queued provider occupied global slot")
	}
}

func TestInventoryDispatchConcurrency(t *testing.T) {
	var globalActive atomic.Int32
	var globalPeak atomic.Int32
	var completed atomic.Int32

	const providerCount = 8
	const requestsPerProvider = 4

	implementations := make(
		[]CapabilityProvider,
		0,
		providerCount,
	)

	for i := 0; i < providerCount; i++ {
		id := fmt.Sprintf("ucm-%d", i)

		provider := dispatchFixture(id)

		localActive := new(atomic.Int32)

		provider.retrieve = func(
			ctx context.Context,
		) ([]CertificateRecord, error) {
			local := localActive.Add(1)
			defer localActive.Add(-1)

			if local > 1 {
				t.Error("Provider concurrency limit exceeded")
			}

			active := globalActive.Add(1)
			defer globalActive.Add(-1)

			for {
				previous := globalPeak.Load()

				if active <= previous ||
					globalPeak.CompareAndSwap(
						previous, active,
					) {
					break
				}
			}

			timer := time.NewTimer(
				15 * time.Millisecond,
			)
			defer timer.Stop()

			select {
			case <-ctx.Done():
				return nil, ctx.Err()

			case <-timer.C:
			}

			return []CertificateRecord{
				dispatchRecord(id, "42"),
			}, nil
		}

		implementations = append(
			implementations,
			provider,
		)
	}

	service := dispatchService(
		t,
		implementations...,
	)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	var workers sync.WaitGroup

	for _, implementation := range implementations {
		id := implementation.Identity().InstanceID

		for i := 0; i < requestsPerProvider; i++ {
			workers.Add(1)

			go func(id string) {
				defer workers.Done()

				records, err := service.Inventory(
					ctx,
					id,
				)

				if err != nil ||
					len(records) != 1 ||
					records[0].Identity.ProviderID != id {

					t.Error("Concurrent dispatch failed")
					return
				}

				completed.Add(1)
			}(id)
		}
	}

	workers.Wait()

	if completed.Load() !=
		providerCount*requestsPerProvider {

		t.Fatal("Concurrent inventories incomplete")
	}

	if globalPeak.Load() > MaxConcurrentProviderScans {
		t.Fatal("Global concurrency limit exceeded")
	}

	if globalActive.Load() != 0 ||
		len(service.slots) != 0 {

		t.Fatal("Global inventory resources leaked")
	}

	for _, slot := range service.providerSlots {
		if len(slot) != 0 {
			t.Fatal("Provider inventory slot leaked")
		}
	}

	t.Logf(
		"Completed=%d providers=%d peak_global=%d",
		completed.Load(),
		providerCount,
		globalPeak.Load(),
	)
}
