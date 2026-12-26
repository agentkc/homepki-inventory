package ucmadapter

import (
	"encoding/json"
	"reflect"
	"testing"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

func TestAdapterEvidenceIntegrityMalformedValidity(t *testing.T) {
	certificate := derFixture()

	certificate.ValidFrom = " malformed-before "
	certificate.ValidTo = "malformed-after"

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

	if d.ReportedValidityText == nil ||
		d.ReportedValidityText.NotBefore != certificate.ValidFrom ||
		d.ReportedValidityText.NotAfter != certificate.ValidTo {

		t.Fatal("Original malformed timestamps lost")
	}

	if d.ReportedValidity != nil {
		t.Fatal("Invalid API validity accepted")
	}

	if d.InspectedValidity == nil ||
		d.Validity == nil ||
		d.Validity.Evidence != providers.EvidenceCertificateDER {

		t.Fatal("Invalid API timestamps overrode DER")
	}

	if d.Health.ValidityConsistency == nil ||
		*d.Health.ValidityConsistency != providers.ComparisonMismatch {

		t.Fatal("Malformed API timestamp conflict concealed")
	}
}

func TestAdapterEvidenceIntegrityValidRawTimestamps(t *testing.T) {
	certificate := metadataFixture()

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

	if d.ReportedValidityText == nil ||
		d.ReportedValidityText.NotBefore != certificate.ValidFrom ||
		d.ReportedValidityText.NotAfter != certificate.ValidTo {

		t.Fatal("Original timestamp representation lost")
	}

	if d.ReportedValidity == nil ||
		d.Validity == nil {

		t.Fatal("Valid API interval lost")
	}
}

func TestAdapterEvidenceIntegrityRevocationTimestamp(t *testing.T) {
	certificate := metadataFixture()

	for _, raw := range []string{
		"2026-12-14T22:42:08.833153Z",
		"malformed",
		"",
	} {
		certificate.Revoked = true
		certificate.RevokedAt = pointer(raw)

		result := translateRevocation(certificate)

		if result.ReportedAtText == nil ||
			*result.ReportedAtText != raw {

			t.Fatal("Original revocation timestamp lost")
		}

		expected, err := certificate.RevocationTime()

		if err == nil {
			if result.ReportedAt == nil ||
				!result.ReportedAt.Equal(expected) {

				t.Fatal("Parsed revocation timestamp changed")
			}
		} else {
			if result.ReportedAt != nil ||
				len(result.Warnings) == 0 {

				t.Fatal("Malformed revocation timestamp concealed")
			}
		}

		*result.ReportedAtText = "changed"

		if *certificate.RevokedAt != raw {
			t.Fatal("Raw timestamp aliases provider data")
		}
	}
}

func TestAdapterEvidenceIntegrityJSON(t *testing.T) {
	certificate := derFixture()

	certificate.ValidFrom = "malformed"
	certificate.Revoked = true
	certificate.RevokedAt = pointer("invalid-revocation-time")

	record, err := translateCompleteCertificate(
		testIdentity(),
		certificate,
		assessmentClock(),
		ucm.DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	encoded, err := json.Marshal(record)

	if err != nil {
		t.Fatal(err)
	}

	var decoded providers.CertificateRecord

	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(record, decoded) {
		t.Fatal("Diagnostic evidence changed during JSON round-trip")
	}

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}

	if err := decoded.Details.ValidateAssessmentIntegrity(); err != nil {
		t.Fatal(err)
	}
}
