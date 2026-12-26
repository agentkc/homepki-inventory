package providers

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func resourceFixture() CertificateRecord {
	record := dispatchRecord("ucm-lab", "42")

	record.Details = &CertificateDetails{
		Reported: &CertificateMetadata{
			Evidence: EvidenceProviderAPI,
			CommonName: cryptoTestPointer(
				"server.lab.example",
			),
		},
	}

	return record
}

func TestResourceLimitsValidRecord(t *testing.T) {
	record := resourceFixture()

	size, err := CanonicalRecordSize(record)

	if err != nil {
		t.Fatal(err)
	}

	encoded, err := json.Marshal(record)

	if err != nil {
		t.Fatal(err)
	}

	if size != len(encoded) {
		t.Fatal("Canonical size accounting incorrect")
	}
}

func TestResourceLimitsIndividualString(t *testing.T) {
	record := resourceFixture()

	record.Details.Reported.Subject =
		cryptoTestPointer(
			strings.Repeat("a", MaxCanonicalStringBytes),
		)

	if _, err := CanonicalRecordSize(record); err != nil {
		t.Fatal("Exact string limit rejected")
	}

	record.Details.Reported.Subject =
		cryptoTestPointer(
			strings.Repeat("a", MaxCanonicalStringBytes+1),
		)

	if _, err := CanonicalRecordSize(record); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Oversized metadata string accepted")
	}
}

func TestResourceLimitsCollection(t *testing.T) {
	record := resourceFixture()

	record.Details.Reported.SANs.DNSNames =
		make([]string, MaxCanonicalCollectionEntries)

	if _, err := CanonicalRecordSize(record); err != nil {
		t.Fatal("Exact collection limit rejected")
	}

	record.Details.Reported.SANs.DNSNames = append(
		record.Details.Reported.SANs.DNSNames,
		"overflow.lab.example",
	)

	if _, err := CanonicalRecordSize(record); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Oversized SAN collection accepted")
	}
}

func TestResourceLimitsAggregateStrings(t *testing.T) {
	record := resourceFixture()

	for i := 0; i < 9; i++ {
		record.Details.Reported.SANs.DNSNames = append(
			record.Details.Reported.SANs.DNSNames,
			strings.Repeat(
				"a",
				MaxCanonicalStringBytes,
			),
		)
	}

	if _, err := CanonicalRecordSize(record); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Aggregate metadata limit exceeded")
	}
}

func TestResourceLimitsJSONExpansion(t *testing.T) {
	record := resourceFixture()

	// JSON escaping can expand otherwise bounded
	// strings beyond the serialized record limit.
	for i := 0; i < 4; i++ {
		record.Details.Reported.SANs.URIs = append(
			record.Details.Reported.SANs.URIs,
			strings.Repeat(
				"<",
				MaxCanonicalStringBytes,
			),
		)
	}

	if _, err := CanonicalRecordSize(record); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Oversized escaped JSON accepted")
	}
}

func TestResourceLimitsInvalidUTF8(t *testing.T) {
	record := resourceFixture()

	record.Details.Reported.Subject =
		cryptoTestPointer(string([]byte{0xff}))

	if _, err := CanonicalRecordSize(record); !errors.Is(err, ErrCanonicalEncoding) {

		t.Fatal("Invalid UTF-8 silently normalized")
	}
}

func TestResourceLimitsInventoryAccounting(t *testing.T) {
	var budget InventoryBudget

	if budget.Bytes() != 2 ||
		budget.Records() != 0 {

		t.Fatal("Incorrect empty inventory budget")
	}

	records := []CertificateRecord{
		resourceFixture(),
		resourceFixture(),
		resourceFixture(),
	}

	for _, record := range records {
		if err := budget.Add(record); err != nil {
			t.Fatal(err)
		}
	}

	encoded, err := json.Marshal(records)

	if err != nil {
		t.Fatal(err)
	}

	if budget.Records() != len(records) ||
		budget.Bytes() != len(encoded) {

		t.Fatal("Inventory JSON accounting incorrect")
	}
}

func TestResourceLimitsExactInventoryBoundary(t *testing.T) {
	record := resourceFixture()

	size, err := CanonicalRecordSize(record)

	if err != nil {
		t.Fatal(err)
	}

	// Simulate a previously accounted large inventory
	// without allocating a 64 MiB test fixture.
	budget := InventoryBudget{
		records: 1,
		bytes:   MaxCanonicalInventoryBytes - size - 3,
	}

	if err := budget.Add(record); err != nil {
		t.Fatal("Exact inventory byte limit rejected")
	}

	if budget.Bytes() != MaxCanonicalInventoryBytes {
		t.Fatal("Incorrect inventory boundary accounting")
	}

	previous := budget

	if err := budget.Add(record); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Oversized inventory accepted")
	}

	if budget != previous {
		t.Fatal("Failed addition changed budget")
	}
}

func TestResourceLimitsRecordCount(t *testing.T) {
	budget := InventoryBudget{
		records: MaxInventoryRecords,
	}

	if err := budget.Add(resourceFixture()); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Inventory record count limit exceeded")
	}

	var absent *InventoryBudget

	if err := absent.Add(resourceFixture()); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Nil resource budget accepted")
	}
}

func TestResourceLimitsTraversal(t *testing.T) {
	counter := canonicalResourceCounter{}

	if err := counter.inspect(
		reflect.ValueOf("test"),
		maxCanonicalTraversalDepth+1,
	); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Traversal depth limit exceeded")
	}

	counter = canonicalResourceCounter{
		nodes: maxCanonicalTraversalNodes,
	}

	if err := counter.inspect(
		reflect.ValueOf("test"),
		0,
	); !errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Traversal node limit exceeded")
	}

	counter = canonicalResourceCounter{}

	if err := counter.inspect(
		reflect.ValueOf(map[string]string{}),
		0,
	); !errors.Is(err, ErrCanonicalEncoding) {

		t.Fatal("Unsupported model type accepted")
	}
}

func TestResourceLimitsDispatchRejection(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		valid := resourceFixture()
		invalid := resourceFixture()

		invalid.Identity.RecordID = "43"

		invalid.Details.Reported.Subject =
			cryptoTestPointer(
				strings.Repeat(
					"a",
					MaxCanonicalStringBytes+1,
				),
			)

		return []CertificateRecord{
			valid,
			invalid,
		}, nil
	}

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if records != nil ||
		!errors.Is(err, ErrCanonicalResourceLimit) {

		t.Fatal("Oversized record returned partial inventory")
	}

	if len(service.slots) != 0 ||
		len(service.providerSlots["ucm-lab"]) != 0 {

		t.Fatal("Resource rejection leaked inventory slots")
	}
}
