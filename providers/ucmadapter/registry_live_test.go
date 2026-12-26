package ucmadapter

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

func TestLiveRegisteredUCM(t *testing.T) {
	if os.Getenv("UCM_CANONICAL_LAB_TEST") != "1" {
		t.Skip("Isolated UCM registry laboratory test disabled")
	}

	key := os.Getenv("UCM_LAB_KEY")
	certFile := os.Getenv("UCM_LAB_CERT")

	if key == "" || certFile == "" {
		t.Fatal("Missing laboratory configuration")
	}

	pem, err := os.ReadFile(certFile)

	if err != nil {
		t.Fatal("Cannot read laboratory trust certificate")
	}

	roots := x509.NewCertPool()

	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("Invalid laboratory trust certificate")
	}

	client, err := ucm.New(
		"https://localhost:8443",
		key,
		roots,
	)

	if err != nil {
		t.Fatal("Cannot initialize laboratory client")
	}

	defer client.Close()

	policy := ucm.DefaultHealthPolicy()

	primary, err := New(
		"ucm-lab",
		client,
		policy,
	)

	if err != nil {
		t.Fatal("Cannot initialize primary adapter")
	}

	secondary, err := New(
		"ucm-lab-secondary",
		client,
		policy,
	)

	if err != nil {
		t.Fatal("Cannot initialize secondary adapter")
	}

	// Freeze the assessment clock for all retrievals
	// so that complete records can be compared exactly.
	now := time.Now().UTC()

	primary.clock = func() time.Time {
		return now
	}

	secondary.clock = func() time.Time {
		return now
	}

	registry, err := providers.NewRegistry(
		secondary,
		primary,
	)

	if err != nil {
		t.Fatal("Live provider registration failed")
	}

	if registry.Len() != 2 {
		t.Fatal("Incorrect registered provider count")
	}

	descriptors := registry.List()

	if len(descriptors) != 2 ||
		descriptors[0].Identity.InstanceID != "ucm-lab" ||
		descriptors[1].Identity.InstanceID != "ucm-lab-secondary" {

		t.Fatal("Provider discovery ordering changed")
	}

	for _, descriptor := range descriptors {
		if err := descriptor.Validate(); err != nil {
			t.Fatal("Invalid registered descriptor")
		}

		if descriptor.Identity.Kind != providers.KindUCM ||
			len(descriptor.Capabilities) != 7 {

			t.Fatal("Unexpected registered capability declaration")
		}

		for _, forbidden := range []providers.Capability{
			providers.CapabilityTrustAssessment,
			providers.CapabilityEndpointInspection,
			"issue",
			"renew",
			"revoke",
			"private_key_export",
			"deploy",
		} {
			if descriptor.Capabilities.Supports(forbidden) {
				t.Fatal("Unsupported capability registered")
			}
		}
	}

	// Mutating discovery output cannot alter the registry.
	descriptors[0].Capabilities[0] = "renew"

	fresh, err := registry.Describe("ucm-lab")

	if err != nil ||
		!fresh.Capabilities.Supports(
			providers.CapabilityInventory,
		) ||
		fresh.Capabilities.Supports("renew") {

		t.Fatal("Registry descriptor ownership failed")
	}

	service, err := providers.NewInventoryService(
		registry,
	)

	if err != nil {
		t.Fatal("Cannot initialize guarded inventory service")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		90*time.Second,
	)
	defer cancel()

	t.Log("Live registry construction: PASS")

	direct, err := primary.Inventory(ctx)

	if err != nil || len(direct) != 13 {
		t.Fatal("Direct laboratory inventory failed")
	}

	registered, err := service.Inventory(
		ctx,
		"ucm-lab",
	)

	if err != nil {
		t.Fatalf("Registered inventory failed: %v", err)
	}

	if len(registered) != len(direct) {
		t.Fatal("Registered inventory count changed")
	}

	// Inventory ordering is not part of the contract.
	directByID := make(
		map[providers.RecordIdentity]providers.CertificateRecord,
		len(direct),
	)

	for _, record := range direct {
		directByID[record.Identity] = record
	}

	for _, record := range registered {
		original, exists := directByID[record.Identity]

		if !exists {
			t.Fatal("Registered inventory introduced foreign identity")
		}

		if !reflect.DeepEqual(original, record) {
			t.Fatalf(
				"Direct and registered record differ: %s",
				record.Identity.RecordID,
			)
		}

		if err := record.Validate(); err != nil {
			t.Fatal("Registered inventory contains invalid record")
		}

		delete(directByID, record.Identity)
	}

	if len(directByID) != 0 {
		t.Fatal("Registered inventory omitted direct records")
	}

	t.Logf(
		"Direct and registered inventory equivalence: %d records PASS",
		len(registered),
	)

	secondInventory, err := service.Inventory(
		ctx,
		"ucm-lab-secondary",
	)

	if err != nil {
		t.Fatalf("Secondary inventory failed: %v", err)
	}

	if len(secondInventory) != 13 {
		t.Fatal("Secondary inventory count changed")
	}

	identities := make(
		map[providers.RecordIdentity]bool,
		26,
	)

	primaryByNativeID := make(
		map[string]providers.CertificateRecord,
		13,
	)

	for _, record := range registered {
		if record.Identity.ProviderID != "ucm-lab" {
			t.Fatal("Incorrect primary provider identity")
		}

		identities[record.Identity] = true

		primaryByNativeID[record.Identity.RecordID] = record
	}

	for _, record := range secondInventory {
		if record.Identity.ProviderID != "ucm-lab-secondary" {
			t.Fatal("Incorrect secondary provider identity")
		}

		if identities[record.Identity] {
			t.Fatal("Cross-provider record identity collision")
		}

		identities[record.Identity] = true

		original, exists := primaryByNativeID[record.Identity.RecordID]

		if !exists {
			t.Fatal("Unexpected secondary native identifier")
		}

		if original.Source != record.Source ||
			!reflect.DeepEqual(original.Details, record.Details) {

			t.Fatal("Logical provider identity changed certificate evidence")
		}

		if err := record.Validate(); err != nil {
			t.Fatal("Invalid secondary record")
		}
	}

	if len(identities) != 26 {
		t.Fatal("Provider-scoped identity count incorrect")
	}

	t.Log("Independent logical providers: 2")
	t.Log("Native certificate IDs per provider: 13")
	t.Log("Unique canonical record identities: 26")
	t.Log("Cross-provider identity isolation: PASS")

	records, err := service.Inventory(
		ctx,
		"missing-provider",
	)

	if records != nil ||
		!errors.Is(err, providers.ErrProviderNotFound) {

		t.Fatal("Unknown provider dispatch failed open")
	}

	cancelled, stop := context.WithCancel(
		context.Background(),
	)
	stop()

	records, err = service.Inventory(
		cancelled,
		"ucm-lab",
	)

	if records != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Cancelled live dispatch failed open")
	}

	t.Log("Unknown provider rejection: PASS")
	t.Log("Cancelled request rejection: PASS")

	// Verify independent ownership across live scans.
	first := registered[0]

	if first.Details == nil ||
		first.Details.Reported == nil ||
		first.Details.Reported.CommonName == nil {

		t.Fatal("Missing live ownership test fixture")
	}

	originalName := *first.Details.Reported.CommonName

	matching := primaryByNativeID[first.Identity.RecordID]

	*first.Details.Reported.CommonName = "local-test-mutation"

	for _, record := range direct {
		if record.Identity == first.Identity {
			if record.Details.Reported.CommonName == nil ||
				*record.Details.Reported.CommonName != originalName {

				t.Fatal("Registered mutation affected direct inventory")
			}
		}
	}

	for _, record := range secondInventory {
		if record.Identity.RecordID == matching.Identity.RecordID {
			if record.Details.Reported.CommonName == nil ||
				*record.Details.Reported.CommonName != originalName {

				t.Fatal("Registered mutation crossed provider boundary")
			}
		}
	}

	// Restore the locally mutated record before
	// performing serialization qualification.
	*first.Details.Reported.CommonName = originalName

	t.Log("Independent live inventory ownership: PASS")

	combined := make(
		[]providers.CertificateRecord,
		0,
		26,
	)

	combined = append(combined, registered...)
	combined = append(combined, secondInventory...)

	encoded, err := json.Marshal(combined)

	if err != nil {
		t.Fatal("Combined inventory serialization failed")
	}

	var decoded []providers.CertificateRecord

	if err := json.Unmarshal(
		encoded,
		&decoded,
	); err != nil {

		t.Fatal("Combined inventory deserialization failed")
	}

	if !reflect.DeepEqual(combined, decoded) {
		t.Fatal("Combined inventory JSON changed records")
	}

	for _, record := range decoded {
		if err := record.Validate(); err != nil {
			t.Fatal("Invalid deserialized registry record")
		}

		if record.Details.Trust.EndpointTrusted() ||
			record.Details.PrivateKey.Exportable != nil ||
			record.Details.PrivateKey.Possession !=
				providers.VerificationNotEvaluated ||
			record.Details.PrivateKey.RenewalEligibility !=
				providers.VerificationNotEvaluated {

			t.Fatal("Registry promoted unauthorized assessment")
		}
	}

	t.Logf("Combined canonical JSON size: %d bytes", len(encoded))
	t.Log("Combined inventory JSON round-trip: PASS")
	t.Log("Read-only capability isolation: PASS")
	t.Log("LIVE REGISTERED UCM QUALIFICATION: PASS")
}
