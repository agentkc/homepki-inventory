package ucmadapter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

type inventorySourceFunc func(
	context.Context,
) ([]ucm.Certificate, error)

func (f inventorySourceFunc) Certificates(
	ctx context.Context,
) ([]ucm.Certificate, error) {
	return f(ctx)
}

func newTestAdapter(
	t *testing.T,
	source inventorySource,
) *Adapter {
	t.Helper()

	adapter, err := newAdapter(
		"ucm-lab",
		source,
		ucm.DefaultHealthPolicy(),
		assessmentClock,
	)

	if err != nil {
		t.Fatal(err)
	}

	return adapter
}

func TestAdapterConstruction(t *testing.T) {
	client, err := ucm.New(
		"https://localhost:8443",
		"synthetic-test-key",
		nil,
	)

	if err != nil {
		t.Fatal(err)
	}

	defer client.Close()

	adapter, err := New(
		"ucm-lab",
		client,
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	if adapter.Identity() != testIdentity() {
		t.Fatal("Unexpected provider identity")
	}

	if err := adapter.Capabilities().Validate(); err != nil {
		t.Fatal(err)
	}

	if _, err := New(
		"ucm-lab",
		nil,
		ucm.DefaultHealthPolicy(),
	); !errors.Is(err, ErrInvalidAdapterConfiguration) {
		t.Fatal("Nil UCM client accepted")
	}

	if _, err := New(
		"../invalid",
		client,
		ucm.DefaultHealthPolicy(),
	); !errors.Is(err, ErrInvalidAdapterConfiguration) {
		t.Fatal("Invalid provider identity accepted")
	}

	if _, err := New(
		"ucm-lab",
		client,
		ucm.HealthPolicy{},
	); !errors.Is(err, ErrInvalidAdapterConfiguration) {
		t.Fatal("Invalid health policy accepted")
	}
}

func TestAdapterInvalidInternalConfiguration(t *testing.T) {
	if _, err := newAdapter(
		"ucm-lab",
		nil,
		ucm.DefaultHealthPolicy(),
		assessmentClock,
	); !errors.Is(err, ErrInvalidAdapterConfiguration) {
		t.Fatal("Missing inventory source accepted")
	}

	source := inventorySourceFunc(
		func(context.Context) ([]ucm.Certificate, error) {
			return nil, nil
		},
	)

	if _, err := newAdapter(
		"ucm-lab",
		source,
		ucm.DefaultHealthPolicy(),
		nil,
	); !errors.Is(err, ErrInvalidAdapterConfiguration) {
		t.Fatal("Missing evaluation clock accepted")
	}
}

func TestAdapterCapabilities(t *testing.T) {
	var calls atomic.Int32

	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				calls.Add(1)
				return nil, nil
			},
		),
	)

	var provider providers.CapabilityProvider = adapter

	expected := []providers.Capability{
		providers.CapabilityInventory,
		providers.CapabilityDERInspection,
		providers.CapabilityMetadataComparison,
		providers.CapabilityCryptographicMetadata,
		providers.CapabilityHealthAssessment,
		providers.CapabilityRevocationMetadata,
		providers.CapabilityPrivateKeyMetadata,
	}

	capabilities := provider.Capabilities()

	if len(capabilities) != len(expected) {
		t.Fatal("Unexpected capability count")
	}

	for _, capability := range expected {
		if !capabilities.Supports(capability) {
			t.Fatal("Expected capability missing")
		}
	}

	for _, capability := range []providers.Capability{
		providers.CapabilityTrustAssessment,
		providers.CapabilityEndpointInspection,
		"renew",
		"revoke",
		"issue",
		"private_key_export",
		"deploy",
	} {
		if capabilities.Supports(capability) {
			t.Fatal("Unsupported capability advertised")
		}
	}

	capabilities[0] = "renew"

	if !provider.Capabilities().Supports(
		providers.CapabilityInventory,
	) {
		t.Fatal("Capability mutation affected adapter")
	}

	if calls.Load() != 0 {
		t.Fatal("Capability discovery contacted provider")
	}
}

func TestAdapterCompleteInventory(t *testing.T) {
	first := completeFixture()
	second := metadataFixture()

	first.ID = 1
	second.ID = 2

	var clockCalls atomic.Int32

	adapter, err := newAdapter(
		"ucm-lab",
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				return []ucm.Certificate{
					first,
					second,
				}, nil
			},
		),
		ucm.DefaultHealthPolicy(),
		func() time.Time {
			clockCalls.Add(1)
			return assessmentClock()
		},
	)

	if err != nil {
		t.Fatal(err)
	}

	records, err := adapter.Inventory(
		context.Background(),
	)

	if err != nil || len(records) != 2 {
		t.Fatal("Complete inventory retrieval failed")
	}

	if clockCalls.Load() != 1 {
		t.Fatal("Inventory used multiple evaluation clocks")
	}

	for index, record := range records {
		if err := record.Validate(); err != nil {
			t.Fatal(err)
		}

		if record.Identity.ProviderID != "ucm-lab" ||
			record.Identity.RecordID != fmt.Sprint(index+1) {

			t.Fatal("Record identity changed")
		}

		if !record.Details.Health.EvaluatedAt.Equal(
			assessmentClock(),
		) {
			t.Fatal("Record assessment clock changed")
		}

		if record.Details.Trust.EndpointTrusted() {
			t.Fatal("Unverified inventory established trust")
		}
	}

	if records[0].Details.Comparison == nil ||
		records[1].Details.Comparison != nil {

		t.Fatal("Comparison availability changed")
	}
}

func TestAdapterEmptyInventory(t *testing.T) {
	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				return nil, nil
			},
		),
	)

	records, err := adapter.Inventory(
		context.Background(),
	)

	if err != nil ||
		records == nil ||
		len(records) != 0 {

		t.Fatal("Empty inventory representation incorrect")
	}

	data, err := json.Marshal(records)

	if err != nil || string(data) != "[]" {
		t.Fatal("Empty inventory JSON incorrect")
	}
}

func TestAdapterInventoryFailures(t *testing.T) {
	valid := completeFixture()

	invalid := metadataFixture()
	invalid.ID = 0

	duplicate := metadataFixture()
	duplicate.ID = valid.ID

	tests := []struct {
		name          string
		records       []ucm.Certificate
		upstreamError error
		expected      error
	}{
		{
			"upstream_failure",
			nil,
			errors.New("upstream failed"),
			ErrInventoryUnavailable,
		},
		{
			"upstream_partial_failure",
			[]ucm.Certificate{valid},
			errors.New("later page failed"),
			ErrInventoryUnavailable,
		},
		{
			"invalid_later_record",
			[]ucm.Certificate{valid, invalid},
			nil,
			ErrInvalidCertificateRecord,
		},
		{
			"duplicate_later_record",
			[]ucm.Certificate{valid, duplicate},
			nil,
			ErrDuplicateRecord,
		},
		{
			"oversized_inventory",
			make(
				[]ucm.Certificate,
				maxInventoryRecords+1,
			),
			nil,
			ErrInventoryLimit,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := newTestAdapter(
				t,
				inventorySourceFunc(
					func(context.Context) ([]ucm.Certificate, error) {
						return tc.records, tc.upstreamError
					},
				),
			)

			records, err := adapter.Inventory(
				context.Background(),
			)

			if !errors.Is(err, tc.expected) ||
				records != nil {

				t.Fatal("Failure returned partial inventory")
			}

			if len(adapter.slots) != 0 {
				t.Fatal("Failed scan leaked adapter slot")
			}
		})
	}
}

func TestAdapterInventoryErrorRedaction(t *testing.T) {
	const syntheticSecret = "SYNTHETIC-SECRET-123456" // gitleaks:allow - synthetic error-redaction test value

	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				return nil, errors.New(
					"upstream error: " + syntheticSecret,
				)
			},
		),
	)

	records, err := adapter.Inventory(
		context.Background(),
	)

	if !errors.Is(err, ErrInventoryUnavailable) ||
		records != nil {

		t.Fatal("Incorrect upstream failure handling")
	}

	if strings.Contains(
		err.Error(),
		syntheticSecret,
	) {
		t.Fatal("Upstream secret escaped adapter boundary")
	}
}

func TestAdapterCancellationBeforeRetrieval(t *testing.T) {
	var calls atomic.Int32

	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				calls.Add(1)
				return nil, nil
			},
		),
	)

	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	cancel()

	records, err := adapter.Inventory(ctx)

	if !errors.Is(err, context.Canceled) ||
		records != nil ||
		calls.Load() != 0 {

		t.Fatal("Cancelled inventory contacted provider")
	}
}

func TestAdapterCancellationDuringRetrieval(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	defer cancel()

	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				cancel()

				return []ucm.Certificate{
					completeFixture(),
				}, nil
			},
		),
	)

	records, err := adapter.Inventory(ctx)

	if !errors.Is(err, context.Canceled) ||
		records != nil {

		t.Fatal("Cancelled retrieval returned records")
	}

	if len(adapter.slots) != 0 {
		t.Fatal("Cancellation leaked adapter slot")
	}
}

func TestAdapterCancellationDuringTranslation(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)
	defer cancel()

	adapter, err := newAdapter(
		"ucm-lab",
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				return []ucm.Certificate{
					completeFixture(),
				}, nil
			},
		),
		ucm.DefaultHealthPolicy(),
		func() time.Time {
			cancel()
			return assessmentClock()
		},
	)

	if err != nil {
		t.Fatal(err)
	}

	records, err := adapter.Inventory(ctx)

	if !errors.Is(err, context.Canceled) ||
		records != nil {

		t.Fatal("Cancelled translation returned records")
	}
}

func TestAdapterQueuedCancellation(t *testing.T) {
	var calls atomic.Int32

	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				calls.Add(1)
				return nil, nil
			},
		),
	)

	// Simulate all adapter slots being occupied.
	for i := 0; i < maxConcurrentInventories; i++ {
		adapter.slots <- struct{}{}
	}

	defer func() {
		for i := 0; i < maxConcurrentInventories; i++ {
			<-adapter.slots
		}
	}()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		30*time.Millisecond,
	)
	defer cancel()

	records, err := adapter.Inventory(ctx)

	if !errors.Is(err, context.DeadlineExceeded) ||
		records != nil ||
		calls.Load() != 0 {

		t.Fatal("Queued cancellation failed")
	}
}

func TestAdapterConcurrentInventory(t *testing.T) {
	var active atomic.Int32
	var peak atomic.Int32
	var completed atomic.Int32

	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(ctx context.Context) ([]ucm.Certificate, error) {
				current := active.Add(1)
				defer active.Add(-1)

				for {
					previous := peak.Load()

					if current <= previous ||
						peak.CompareAndSwap(previous, current) {
						break
					}
				}

				timer := time.NewTimer(
					20 * time.Millisecond,
				)
				defer timer.Stop()

				select {
				case <-ctx.Done():
					return nil, ctx.Err()

				case <-timer.C:
				}

				return []ucm.Certificate{
					completeFixture(),
				}, nil
			},
		),
	)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancel()

	var workers sync.WaitGroup

	const count = 16

	for i := 0; i < count; i++ {
		workers.Add(1)

		go func() {
			defer workers.Done()

			records, err := adapter.Inventory(ctx)

			if err != nil || len(records) != 1 {
				t.Error("Concurrent inventory failed")
				return
			}

			// Each scan must own its returned metadata.
			records[0].Details.Reported.SANs.DNSNames[0] =
				"changed"

			completed.Add(1)
		}()
	}

	workers.Wait()

	if completed.Load() != count {
		t.Fatal("Not all inventory scans completed")
	}

	if peak.Load() > maxConcurrentInventories {
		t.Fatal("Concurrent inventory limit exceeded")
	}

	if active.Load() != 0 ||
		len(adapter.slots) != 0 {

		t.Fatal("Inventory concurrency resources leaked")
	}

	t.Logf(
		"Completed=%d peak_concurrent=%d",
		completed.Load(),
		peak.Load(),
	)
}

func TestAdapterZeroValue(t *testing.T) {
	var zero Adapter
	var absent *Adapter

	for _, adapter := range []*Adapter{
		&zero,
		absent,
	} {
		records, err := adapter.Inventory(
			context.Background(),
		)

		if !errors.Is(
			err,
			ErrInvalidAdapterConfiguration,
		) || records != nil {

			t.Fatal("Invalid adapter performed inventory")
		}

		if adapter.Capabilities() != nil {
			t.Fatal("Invalid adapter advertised capabilities")
		}
	}
}

func TestAdapterInvalidContextAndClock(t *testing.T) {
	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				return nil, nil
			},
		),
	)

	records, err := adapter.Inventory(nil)

	if !errors.Is(err, ErrInvalidInventoryContext) ||
		records != nil {

		t.Fatal("Invalid context accepted")
	}

	adapter.clock = func() time.Time {
		return time.Time{}
	}

	records, err = adapter.Inventory(
		context.Background(),
	)

	if !errors.Is(err, ErrInvalidAssessmentParameters) ||
		records != nil {

		t.Fatal("Invalid evaluation clock accepted")
	}
}
