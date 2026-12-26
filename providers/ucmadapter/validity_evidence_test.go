package ucmadapter

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

func TestAdapterValidityEvidenceMismatch(t *testing.T) {
	certificate := derFixture()

	certificate.ValidTo = "2028-01-01T00:00:00Z"

	record, err := translateCompleteCertificate(
		testIdentity(),
		certificate,
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	details := record.Details

	if details.ReportedValidity == nil ||
		details.InspectedValidity == nil ||
		details.Validity == nil {

		t.Fatal("Source-specific validity evidence missing")
	}

	if details.ReportedValidity.Evidence !=
		providers.EvidenceProviderAPI ||
		details.InspectedValidity.Evidence !=
			providers.EvidenceCertificateDER {

		t.Fatal("Validity evidence provenance changed")
	}

	expected, err := certificate.ValidityPeriod()

	if err != nil {
		t.Fatal(err)
	}

	if !details.ReportedValidity.NotAfter.Equal(
		expected.NotAfter,
	) {
		t.Fatal("Original API interval lost")
	}

	if !details.InspectedValidity.NotAfter.Equal(
		*certificate.Inspection.NotAfter,
	) {
		t.Fatal("Inspected interval changed")
	}

	if !details.Validity.NotAfter.Equal(
		details.InspectedValidity.NotAfter,
	) {
		t.Fatal("DER validity precedence changed")
	}

	if details.Health.ValidityConsistency == nil ||
		*details.Health.ValidityConsistency !=
			providers.ComparisonMismatch {

		t.Fatal("Validity discrepancy lost")
	}

	if details.ObservedValidity != nil {
		t.Fatal("TLS validity observation fabricated")
	}
}

func TestAdapterValidityEvidenceUnavailable(t *testing.T) {
	tests := []struct {
		name      string
		modify    func(*ucm.Certificate)
		reported  bool
		inspected bool
		effective bool
	}{
		{
			"metadata_only",
			func(c *ucm.Certificate) {
				c.Inspection = nil
			},
			true, false, true,
		},
		{
			"invalid_api",
			func(c *ucm.Certificate) {
				c.ValidTo = "invalid"
			},
			false, true, true,
		},
		{
			"invalid_der",
			func(c *ucm.Certificate) {
				c.Inspection.Status = ucm.InspectionInvalid
			},
			true, false, false,
		},
		{
			"missing_der_timestamp",
			func(c *ucm.Certificate) {
				c.Inspection.NotAfter = nil
			},
			true, false, false,
		},
		{
			"invalid_der_interval",
			func(c *ucm.Certificate) {
				c.Inspection.NotAfter =
					c.Inspection.NotBefore
			},
			true, false, false,
		},
		{
			"neither_interval_available",
			func(c *ucm.Certificate) {
				c.ValidTo = "invalid"
				c.Inspection = nil
			},
			false, false, false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			certificate := derFixture()

			tc.modify(&certificate)

			record, err := translateCompleteCertificate(
				testIdentity(),
				certificate,
				assessmentClock(),
				ucm.DefaultHealthPolicy(),
			)

			if err != nil {
				t.Fatal(err)
			}

			d := record.Details

			if (d.ReportedValidity != nil) != tc.reported ||
				(d.InspectedValidity != nil) != tc.inspected ||
				(d.Validity != nil) != tc.effective {

				t.Fatal("Validity availability changed")
			}
		})
	}
}

func TestAdapterValidityEvidenceOwnership(t *testing.T) {
	certificate := derFixture()

	record, err := translateCompleteCertificate(
		testIdentity(),
		certificate,
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	d := record.Details

	before := d.Validity.NotAfter

	d.InspectedValidity.NotAfter =
		before.Add(time.Hour)

	if !d.Validity.NotAfter.Equal(before) ||
		!certificate.Inspection.NotAfter.Equal(before) {

		t.Fatal("Validity evidence aliases another interval")
	}

	if record.Validate() == nil {
		t.Fatal("Changed inspected evidence accepted")
	}
}

func TestAdapterValidityEvidenceJSON(t *testing.T) {
	record, err := translateCompleteCertificate(
		testIdentity(),
		derFixture(),
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	data, err := json.Marshal(record)

	if err != nil {
		t.Fatal(err)
	}

	var decoded providers.CertificateRecord

	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(record, decoded) {
		t.Fatal("Validity evidence changed during serialization")
	}

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}
}
