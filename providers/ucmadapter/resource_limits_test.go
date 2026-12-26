package ucmadapter

import (
	"context"
	"errors"
	"strings"
	"testing"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

func TestAdapterResourceLimitsOversizedRecord(t *testing.T) {
	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				first := metadataFixture()
				second := metadataFixture()

				first.ID = 1
				second.ID = 2

				second.Subject = strings.Repeat(
					"a",
					providers.MaxCanonicalStringBytes+1,
				)

				return []ucm.Certificate{
					first,
					second,
				}, nil
			},
		),
	)

	records, err := adapter.Inventory(
		context.Background(),
	)

	if records != nil ||
		!errors.Is(
			err,
			providers.ErrCanonicalResourceLimit,
		) {

		t.Fatal("Oversized adapter record accepted")
	}

	if len(adapter.slots) != 0 {
		t.Fatal("Resource rejection leaked adapter slot")
	}
}

func TestAdapterResourceLimitsValidInventory(t *testing.T) {
	adapter := newTestAdapter(
		t,
		inventorySourceFunc(
			func(context.Context) ([]ucm.Certificate, error) {
				return []ucm.Certificate{
					completeFixture(),
				}, nil
			},
		),
	)

	records, err := adapter.Inventory(
		context.Background(),
	)

	if err != nil || len(records) != 1 {
		t.Fatal("Normal adapter inventory rejected")
	}
}
