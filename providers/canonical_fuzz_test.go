package providers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func FuzzCanonicalRecord(f *testing.F) {
	fixtures := []CertificateRecord{
		resourceFixture(),
		dispatchRecord("ucm-lab", "42"),
	}

	complete := dispatchRecord("ucm-lab", "43")
	details := integrityFixture()
	complete.Details = &details

	fixtures = append(fixtures, complete)

	for _, fixture := range fixtures {
		encoded, err := json.Marshal(fixture)

		if err != nil {
			f.Fatal(err)
		}

		f.Add(encoded)
	}

	f.Add([]byte(`{}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"identity":null}`))
	f.Add([]byte(`{"details":{"health":{}}}`))
	f.Add([]byte(`{"details":{"validity":{}}}`))
	f.Add([]byte(`{"details":{"inspection":{}}}`))
	f.Add([]byte(`{"details":{"private_key":{}}}`))

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > MaxCanonicalRecordBytes {
			return
		}

		var record CertificateRecord

		if err := json.Unmarshal(input, &record); err != nil {
			return
		}

		if record.Validate() != nil {
			return
		}

		if record.Details != nil {
			if record.Details.ValidateAssessmentIntegrity() != nil {
				return
			}
		}

		size, err := CanonicalRecordSize(record)

		if err != nil {
			return
		}

		encoded, err := json.Marshal(record)

		if err != nil {
			t.Fatal("Validated record cannot be encoded")
		}

		if size != len(encoded) {
			t.Fatal("Canonical resource accounting differs")
		}

		var decoded CertificateRecord

		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal("Canonical record cannot be decoded")
		}

		if err := decoded.Validate(); err != nil {
			t.Fatal("Canonical round-trip invalidated record")
		}

		if decoded.Details != nil {
			if err := decoded.Details.ValidateAssessmentIntegrity(); err != nil {
				t.Fatal("Round-trip invalidated assessment integrity")
			}
		}

		reencoded, err := json.Marshal(decoded)

		if err != nil || !bytes.Equal(encoded, reencoded) {
			t.Fatal("Canonical encoding is not stable")
		}
	})
}

func FuzzCanonicalComparison(f *testing.F) {
	f.Add("common_name", uint8(0), 1, 1, 0, 0, 0, false)
	f.Add("serial_number", uint8(1), 1, 0, 1, 0, 0, false)
	f.Add("upn_sans", uint8(2), 0, 0, 0, 1, 0, false)
	f.Add("curve", uint8(3), 0, 0, 0, 0, 1, false)
	f.Add("duplicate", uint8(0), 2, 2, 0, 0, 0, true)

	f.Fuzz(func(
		t *testing.T,
		property string,
		selector uint8,
		compared int,
		matched int,
		mismatched int,
		unavailable int,
		notApplicable int,
		duplicate bool,
	) {
		if len(property) > 4096 {
			return
		}

		statuses := []ComparisonStatus{
			ComparisonMatch,
			ComparisonMismatch,
			ComparisonUnavailable,
			ComparisonNotApplicable,
			"invalid",
		}

		status := statuses[int(selector)%len(statuses)]

		comparison := MetadataComparison{
			Compared:      compared,
			Matched:       matched,
			Mismatched:    mismatched,
			Unavailable:   unavailable,
			NotApplicable: notApplicable,
			Properties: []PropertyComparison{
				{
					Property: property,
					Status:   status,
				},
			},
		}

		if duplicate {
			comparison.Properties = append(
				comparison.Properties,
				comparison.Properties[0],
			)
		}

		if err := comparison.Validate(); err != nil {
			if comparison.MatchCoverage() != nil {
				t.Fatal("Invalid comparison produced coverage")
			}

			return
		}

		if duplicate {
			t.Fatal("Duplicate comparison property accepted")
		}

		var actualMatched int
		var actualMismatched int
		var actualUnavailable int
		var actualNotApplicable int

		for _, item := range comparison.Properties {
			switch item.Status {
			case ComparisonMatch:
				actualMatched++
			case ComparisonMismatch:
				actualMismatched++
			case ComparisonUnavailable:
				actualUnavailable++
			case ComparisonNotApplicable:
				actualNotApplicable++
			default:
				t.Fatal("Unknown comparison status accepted")
			}
		}

		if comparison.Matched != actualMatched ||
			comparison.Mismatched != actualMismatched ||
			comparison.Unavailable != actualUnavailable ||
			comparison.NotApplicable != actualNotApplicable ||
			comparison.Compared != actualMatched+actualMismatched {

			t.Fatal("Incorrect comparison counters accepted")
		}

		coverage := comparison.MatchCoverage()

		applicable := actualMatched +
			actualMismatched +
			actualUnavailable

		if applicable == 0 {
			if coverage != nil {
				t.Fatal("Empty applicable comparison produced coverage")
			}
		} else {
			expected := 100 * float64(actualMatched) /
				float64(applicable)

			if coverage == nil || *coverage != expected {
				t.Fatal("Incorrect comparison coverage")
			}
		}
	})
}

func FuzzCanonicalResourceBudget(f *testing.F) {
	f.Add("example.lab", uint16(1))
	f.Add("<", uint16(1024))
	f.Add("\x00", uint16(10))
	f.Add(string([]byte{0xff}), uint16(1))
	f.Add(strings.Repeat("a", MaxCanonicalStringBytes), uint16(1))

	f.Fuzz(func(t *testing.T, value string, count uint16) {
		if len(value) > MaxCanonicalStringBytes+1 {
			return
		}

		count %= MaxCanonicalCollectionEntries + 2

		record := resourceFixture()

		record.Details.Reported.SANs.DNSNames =
			make([]string, int(count))

		for index := range record.Details.Reported.SANs.DNSNames {
			record.Details.Reported.SANs.DNSNames[index] = value
		}

		var budget InventoryBudget

		before := budget

		size, sizeErr := CanonicalRecordSize(record)
		addErr := budget.Add(record)

		if sizeErr != nil {
			if addErr == nil || budget != before {
				t.Fatal("Invalid resource accounting accepted")
			}

			return
		}

		if addErr != nil {
			t.Fatal("Valid individual record rejected by empty budget")
		}

		encoded, err := json.Marshal(
			[]CertificateRecord{record},
		)

		if err != nil {
			t.Fatal(err)
		}

		if size > MaxCanonicalRecordBytes ||
			budget.Bytes() != len(encoded) ||
			budget.Records() != 1 ||
			budget.Bytes() != size+2 {

			t.Fatal("Resource budget invariant violated")
		}

		if count > MaxCanonicalCollectionEntries {
			t.Fatal("Oversized collection accepted")
		}
	})
}

func FuzzCanonicalIdentity(f *testing.F) {
	f.Add("ucm-lab", "42", "ucm")
	f.Add("step-ca", "certificate-42", "smallstep")
	f.Add("../invalid", "42", "ucm")
	f.Add("ucm-lab", "", "ucm")
	f.Add("ucm-lab", "42\n", "ucm")
	f.Add("ucm-lab", "42", "future-provider")

	f.Fuzz(func(
		t *testing.T,
		instanceID string,
		recordID string,
		kind string,
	) {
		if len(instanceID)+len(recordID)+len(kind) > 4096 {
			return
		}

		identity := ProviderIdentity{
			InstanceID: instanceID,
			Kind:       ProviderKind(kind),
		}

		recordIdentity := RecordIdentity{
			ProviderID: instanceID,
			RecordID:   recordID,
		}

		if identity.Validate() == nil {
			if !identifierPattern.MatchString(instanceID) ||
				!identifierPattern.MatchString(kind) {

				t.Fatal("Invalid provider identity accepted")
			}
		}

		if recordIdentity.Validate() != nil {
			return
		}

		record := CertificateRecord{
			Identity: recordIdentity,
			Source:   SourceCAInventory,
		}

		if err := record.Validate(); err != nil {
			t.Fatal("Valid record identity rejected")
		}

		encoded, err := json.Marshal(record)

		if err != nil {
			t.Fatal(err)
		}

		var decoded CertificateRecord

		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}

		if decoded.Identity != recordIdentity {
			t.Fatal(fmt.Errorf("Record identity changed during encoding"))
		}
	})
}
