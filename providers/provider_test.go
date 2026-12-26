package providers

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestProviderIdentity(t *testing.T) {
	tests := []struct {
		name  string
		value ProviderIdentity
		valid bool
	}{
		{
			"ucm",
			ProviderIdentity{"ucm-lab", KindUCM},
			true,
		},
		{
			"smallstep",
			ProviderIdentity{"step-ca", KindSmallstep},
			true,
		},
		{
			"endpoint_inventory",
			ProviderIdentity{"local", KindInventory},
			true,
		},
		{
			"future_provider",
			ProviderIdentity{"future-01", "future-ca"},
			true,
		},
		{
			"maximum_length",
			ProviderIdentity{
				strings.Repeat("a", 64),
				KindUCM,
			},
			true,
		},
		{
			"empty_instance",
			ProviderIdentity{"", KindUCM},
			false,
		},
		{
			"empty_kind",
			ProviderIdentity{"ucm-lab", ""},
			false,
		},
		{
			"uppercase_instance",
			ProviderIdentity{"UCM-LAB", KindUCM},
			false,
		},
		{
			"leading_separator",
			ProviderIdentity{"-ucm", KindUCM},
			false,
		},
		{
			"path",
			ProviderIdentity{"../ucm", KindUCM},
			false,
		},
		{
			"whitespace",
			ProviderIdentity{"ucm lab", KindUCM},
			false,
		},
		{
			"newline",
			ProviderIdentity{"ucm\nlab", KindUCM},
			false,
		},
		{
			"oversized",
			ProviderIdentity{
				strings.Repeat("a", 65),
				KindUCM,
			},
			false,
		},
		{
			"invalid_kind",
			ProviderIdentity{"ucm-lab", "ucm/path"},
			false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.value.Validate()

			if tc.valid {
				if err != nil {
					t.Fatal("Valid provider rejected")
				}

				return
			}

			if !errors.Is(
				err, ErrInvalidProviderIdentity,
			) {
				t.Fatal("Invalid provider accepted")
			}
		})
	}
}

func TestRecordIdentity(t *testing.T) {
	tests := []struct {
		name  string
		id    string
		valid bool
	}{
		{"numeric", "42", true},
		{"uuid", "18fd420e-958a-422e-a729", true},
		{"opaque", "CA/Certificate:42", true},
		{"unicode", "certificat-é", true},
		{"internal_space", "certificate 42", true},
		{"maximum_length", strings.Repeat("a", 256), true},
		{"empty", "", false},
		{"oversized", strings.Repeat("a", 257), false},
		{"leading_space", " 42", false},
		{"trailing_space", "42 ", false},
		{"nul", "42\x00", false},
		{"newline", "42\n43", false},
		{"carriage_return", "42\r43", false},
		{"tab", "42\t43", false},
		{"escape", "42\x1b", false},
		{"delete", "42\x7f", false},
		{"invalid_utf8", string([]byte{0xff}), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			record := RecordIdentity{
				ProviderID: "ucm-lab",
				RecordID:   tc.id,
			}

			err := record.Validate()

			if tc.valid {
				if err != nil {
					t.Fatal("Valid record identity rejected")
				}

				return
			}

			if !errors.Is(
				err, ErrInvalidRecordIdentity,
			) {
				t.Fatal("Invalid record identity accepted")
			}
		})
	}

	invalidProvider := RecordIdentity{
		ProviderID: "../invalid",
		RecordID:   "42",
	}

	if !errors.Is(
		invalidProvider.Validate(),
		ErrInvalidRecordIdentity,
	) {
		t.Fatal("Invalid provider identity accepted")
	}
}

func TestProviderRecordIdentityIsolation(t *testing.T) {
	records := map[RecordIdentity]bool{
		{
			ProviderID: "ucm-production",
			RecordID:   "42",
		}: true,
		{
			ProviderID: "ucm-development",
			RecordID:   "42",
		}: true,
		{
			ProviderID: "smallstep-internal",
			RecordID:   "42",
		}: true,
	}

	if len(records) != 3 {
		t.Fatal("Provider-owned identities collided")
	}

	for record := range records {
		if err := record.Validate(); err != nil {
			t.Fatal("Valid provider record rejected")
		}
	}
}

func TestCertificateRecordSource(t *testing.T) {
	tests := []struct {
		source RecordSource
		valid  bool
	}{
		{SourceCAInventory, true},
		{SourceTLSEndpoint, true},
		{"", false},
		{"unknown", false},
		{"renewal", false},
		{"private_key", false},
	}

	for _, tc := range tests {
		t.Run(string(tc.source), func(t *testing.T) {
			record := CertificateRecord{
				Identity: RecordIdentity{
					ProviderID: "ucm-lab",
					RecordID:   "42",
				},
				Source: tc.source,
			}

			err := record.Validate()

			if tc.valid {
				if err != nil {
					t.Fatal("Valid source rejected")
				}

				return
			}

			if !errors.Is(err, ErrInvalidRecordSource) {
				t.Fatal("Invalid source accepted")
			}
		})
	}
}

func TestCertificateRecordJSON(t *testing.T) {
	original := CertificateRecord{
		Identity: RecordIdentity{
			ProviderID: "ucm-lab",
			RecordID:   "42",
		},
		Source: SourceCAInventory,
	}

	encoded, err := json.Marshal(original)

	if err != nil {
		t.Fatal(err)
	}

	const expected = `{"identity":{"provider_id":"ucm-lab","record_id":"42"},"source":"ca_inventory"}`

	if string(encoded) != expected {
		t.Fatal("Unexpected record JSON representation")
	}

	var decoded CertificateRecord

	if err := json.Unmarshal(
		encoded, &decoded,
	); err != nil {
		t.Fatal(err)
	}

	if decoded != original {
		t.Fatal("Record identity changed during serialization")
	}
}

type testInventoryProvider struct{}

var _ InventoryProvider = testInventoryProvider{}

func (testInventoryProvider) Identity() ProviderIdentity {
	return ProviderIdentity{
		InstanceID: "test-provider",
		Kind:       KindUCM,
	}
}

func (p testInventoryProvider) Inventory(
	ctx context.Context,
) ([]CertificateRecord, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return []CertificateRecord{
		{
			Identity: RecordIdentity{
				ProviderID: p.Identity().InstanceID,
				RecordID:   "1",
			},
			Source: SourceCAInventory,
		},
	}, nil
}

func TestInventoryProviderContract(t *testing.T) {
	var provider InventoryProvider = testInventoryProvider{}

	if err := provider.Identity().Validate(); err != nil {
		t.Fatal(err)
	}

	records, err := provider.Inventory(
		context.Background(),
	)

	if err != nil || len(records) != 1 {
		t.Fatal("Inventory contract failed")
	}

	if err := records[0].Validate(); err != nil {
		t.Fatal(err)
	}

	if records[0].Identity.ProviderID !=
		provider.Identity().InstanceID {

		t.Fatal("Inventory provider identity mismatch")
	}

	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	records, err = provider.Inventory(ctx)

	if !errors.Is(err, context.Canceled) ||
		records != nil {

		t.Fatal("Cancellation contract failed")
	}
}
