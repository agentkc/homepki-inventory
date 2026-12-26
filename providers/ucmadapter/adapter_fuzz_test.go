package ucmadapter

import (
	"bytes"
	"encoding/json"
	"testing"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

func FuzzAdapterCertificate(f *testing.F) {
	f.Add(
		int64(42),
		"2026-12-15T00:00:00Z",
		"2027-03-15T00:00:00Z",
		"server.lab.example",
		false,
		false,
	)

	f.Add(
		int64(42),
		"malformed",
		"",
		"server.lab.example",
		true,
		true,
	)

	f.Add(
		int64(0),
		"",
		"",
		"",
		false,
		false,
	)

	f.Fuzz(func(
		t *testing.T,
		id int64,
		before string,
		after string,
		commonName string,
		revoked bool,
		useDER bool,
	) {
		if len(before)+len(after)+len(commonName) > 65536 {
			return
		}

		certificate := metadataFixture()

		if useDER {
			certificate = derFixture()
		}

		certificate.ID = id
		certificate.ValidFrom = before
		certificate.ValidTo = after
		certificate.CommonName = commonName
		certificate.Revoked = revoked

		record, err := translateCompleteCertificate(
			testIdentity(),
			certificate,
			assessmentClock(),
			ucm.DefaultHealthPolicy(),
		)

		if err != nil {
			if record.Details != nil ||
				record.Identity.ProviderID != "" ||
				record.Identity.RecordID != "" {

				t.Fatal("Failed translation returned partial record")
			}

			return
		}

		if id <= 0 {
			t.Fatal("Invalid native certificate ID accepted")
		}

		if err := record.Validate(); err != nil {
			t.Fatal("Adapter produced invalid canonical record")
		}

		d := record.Details

		if d == nil {
			t.Fatal("Complete certificate details missing")
		}

		if err := d.ValidateAssessmentIntegrity(); err != nil {
			t.Fatal("Adapter produced contradictory assessments")
		}

		if d.ReportedValidityText == nil ||
			d.ReportedValidityText.NotBefore != before ||
			d.ReportedValidityText.NotAfter != after {

			t.Fatal("Original API validity evidence changed")
		}

		if d.Observed != nil ||
			d.ObservedValidity != nil {

			t.Fatal("CA inventory fabricated endpoint evidence")
		}

		if d.Health == nil ||
			d.PrivateKey == nil ||
			d.Trust == nil {

			t.Fatal("Complete assessments missing")
		}

		if revoked &&
			d.Health.Status != providers.HealthRevoked {

			t.Fatal("Revocation precedence lost")
		}

		if d.Trust.EndpointTrusted() ||
			d.PrivateKey.Exportable != nil ||
			d.PrivateKey.Possession != providers.VerificationNotEvaluated ||
			d.PrivateKey.RenewalEligibility != providers.VerificationNotEvaluated {

			t.Fatal("Unsupported security conclusion established")
		}

		if _, err := providers.CanonicalRecordSize(record); err != nil {
			return
		}

		encoded, err := json.Marshal(record)

		if err != nil {
			t.Fatal(err)
		}

		var decoded providers.CertificateRecord

		if err := json.Unmarshal(encoded, &decoded); err != nil {
			t.Fatal(err)
		}

		if err := decoded.Validate(); err != nil {
			t.Fatal("Canonical round-trip invalidated record")
		}

		if err := decoded.Details.ValidateAssessmentIntegrity(); err != nil {
			t.Fatal("Canonical round-trip invalidated assessments")
		}

		reencoded, err := json.Marshal(decoded)

		if err != nil || !bytes.Equal(encoded, reencoded) {
			t.Fatal("Canonical adapter encoding is not stable")
		}
	})
}

func FuzzAdapterPrivateKey(f *testing.F) {
	for _, location := range []string{
		"",
		"stored",
		"external",
		"hsm",
		"hardware_backed",
		"unknown",
		"unexpected",
		" stored ",
		"stored\n",
	} {
		for _, available := range []uint8{0, 1, 2} {
			f.Add(
				location,
				available,
				false,
				false,
			)
		}
	}

	f.Add("stored", uint8(1), true, false)
	f.Add("stored", uint8(1), false, true)

	f.Fuzz(func(
		t *testing.T,
		location string,
		availability uint8,
		archived bool,
		revoked bool,
	) {
		if len(location) > 4096 {
			return
		}

		certificate := metadataFixture()

		certificate.PrivateKeyLocation = location
		certificate.Archived = archived
		certificate.Revoked = revoked

		switch availability % 3 {
		case 0:
			certificate.HasPrivateKey = nil
		case 1:
			certificate.HasPrivateKey = pointer(true)
		case 2:
			certificate.HasPrivateKey = pointer(false)
		}

		expected := certificate.PrivateKey()

		actual, err := translatePrivateKey(certificate)

		if err != nil {
			t.Fatal("Qualified UCM key assessment rejected")
		}

		if err := actual.ValidateIntegrity(); err != nil {
			t.Fatalf(
				"Key classification incompatible with canonical model: availability=%s storage=%s status=%s consistency=%s",
				actual.Availability,
				actual.Storage,
				actual.Status,
				actual.Consistency,
			)
		}

		if string(actual.Status) != string(expected.Status) ||
			string(actual.Availability) != string(expected.Availability) ||
			string(actual.Storage) != string(expected.Storage) ||
			string(actual.Consistency) != string(expected.Consistency) ||
			actual.ProviderKeyCandidate != expected.ProviderKeyCandidate {

			t.Fatal("Qualified key classification changed")
		}

		if actual.ProviderKeyCandidate &&
			(archived ||
				revoked ||
				actual.Availability != providers.KeyAvailable ||
				actual.Storage != providers.KeyStorageStored ||
				actual.Status != providers.PrivateKeyStored) {

			t.Fatal("Invalid preliminary key candidate")
		}

		if actual.Possession != providers.VerificationNotEvaluated ||
			actual.Exportable != nil ||
			actual.RenewalEligibility != providers.VerificationNotEvaluated {

			t.Fatal("Key metadata established privileged authorization")
		}
	})
}
