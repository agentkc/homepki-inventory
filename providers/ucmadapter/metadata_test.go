package ucmadapter

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

func testIdentity() providers.ProviderIdentity {
	return providers.ProviderIdentity{
		InstanceID: "ucm-lab",
		Kind:       providers.KindUCM,
	}
}

func metadataFixture() ucm.Certificate {
	return ucm.Certificate{
		ID:    42,
		RefID: "native-reference-42",

		CommonName: "server.lab.example",
		Subject:    "CN=server.lab.example",
		Issuer:     "CN=Lab Intermediate",

		SerialNumber: "123456",

		Fingerprint: strings.Repeat("ab", 32),

		DNSNames:    []string{"server.lab.example"},
		IPAddresses: []string{},
		UPNs:        nil,

		ValidFrom: "2026-12-15T00:00:00Z",
		ValidTo:   "2027-03-15T00:00:00Z",
	}
}

func derFixture() ucm.Certificate {
	certificate := metadataFixture()

	before := time.Date(
		2026, 12, 15, 0, 0, 0, 0,
		time.UTC,
	)

	after := before.Add(90 * 24 * time.Hour)

	certificate.Inspection = &ucm.CertificateInspection{
		Status: ucm.InspectionX509Parsed,

		FingerprintVerified: true,
		X509Parsed:          true,

		Fingerprint: certificate.Fingerprint,
		DERSize:     1024,

		CommonName: certificate.CommonName,
		Subject:    certificate.Subject,
		Issuer:     certificate.Issuer,

		SerialNumber: "1E240",

		NotBefore: &before,
		NotAfter:  &after,

		DNSNames: []string{"server.lab.example"},

		UPNs: []string{"client@lab.example"},

		Warnings: []string{"Synthetic inspection warning"},
	}

	return certificate
}

func TestMetadataOnlyTranslation(t *testing.T) {
	certificate := metadataFixture()

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}

	if record.Identity.ProviderID != "ucm-lab" ||
		record.Identity.RecordID != "42" ||
		record.Source != providers.SourceCAInventory {

		t.Fatal("Incorrect canonical identity")
	}

	d := record.Details

	if d == nil ||
		d.Reported == nil ||
		d.Inspected != nil ||
		d.Observed != nil ||
		d.Inspection != nil {

		t.Fatal("Incorrect metadata-only provenance")
	}

	if d.Validity == nil ||
		d.Validity.Evidence != providers.EvidenceProviderAPI {

		t.Fatal("API validity was not preserved")
	}

	if d.Reported.SANs.UPNs != nil {
		t.Fatal("Unavailable UPN information fabricated")
	}

	if d.Reported.SANs.IPAddresses == nil ||
		len(d.Reported.SANs.IPAddresses) != 0 {

		t.Fatal("Explicit empty IP information lost")
	}
}

func TestDERMetadataTranslation(t *testing.T) {
	certificate := derFixture()

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	d := record.Details

	if d.Inspection == nil ||
		!d.Inspection.UsableDER() ||
		d.Inspected == nil ||
		d.Reported == nil {

		t.Fatal("Independent inspection evidence lost")
	}

	if d.Validity == nil ||
		d.Validity.Evidence != providers.EvidenceCertificateDER {

		t.Fatal("DER validity precedence lost")
	}

	if d.Reported.SANs.UPNs != nil ||
		len(d.Inspected.SANs.UPNs) != 1 ||
		d.Inspected.SANs.UPNs[0] != "client@lab.example" {

		t.Fatal("UPN provenance changed")
	}

	if d.Inspected.SANs.IPAddresses == nil ||
		len(d.Inspected.SANs.IPAddresses) != 0 {

		t.Fatal("Known empty DER SAN information lost")
	}

	if d.Trust != nil ||
		d.PrivateKey != nil ||
		d.Health != nil ||
		d.Comparison != nil {

		t.Fatal("Unimplemented assessments fabricated")
	}
}

func TestDERValidityPrecedence(t *testing.T) {
	certificate := derFixture()

	certificate.ValidTo = "2028-01-01T00:00:00Z"

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	if !record.Details.Validity.NotAfter.Equal(
		*certificate.Inspection.NotAfter,
	) {
		t.Fatal("API claim replaced DER validity")
	}
}

func TestInspectionStateTranslation(t *testing.T) {
	for _, status := range []ucm.InspectionStatus{
		ucm.InspectionX509Parsed,
		ucm.InspectionMetadataVerified,
		ucm.InspectionMetadataMismatch,
		ucm.InspectionAlgorithmUnsupported,
	} {
		t.Run(string(status), func(t *testing.T) {
			certificate := derFixture()
			certificate.Inspection.Status = status

			record, err := translateCertificate(
				testIdentity(),
				certificate,
			)

			if err != nil {
				t.Fatal(err)
			}

			if !record.Details.Inspection.UsableDER() ||
				record.Details.Inspected == nil {

				t.Fatal("Usable certificate information lost")
			}

			if string(record.Details.Inspection.Status) !=
				string(status) {

				t.Fatal("Inspection status changed")
			}
		})
	}
}

func TestInvalidInspectionNoFallback(t *testing.T) {
	for _, status := range []ucm.InspectionStatus{
		ucm.InspectionInvalid,
		ucm.InspectionFingerprintVerified,
	} {
		t.Run(string(status), func(t *testing.T) {
			certificate := metadataFixture()

			certificate.Inspection = &ucm.CertificateInspection{
				Status:              status,
				FingerprintVerified: status == ucm.InspectionFingerprintVerified,
			}

			record, err := translateCertificate(
				testIdentity(),
				certificate,
			)

			if err != nil {
				t.Fatal(err)
			}

			if record.Details.Inspected != nil ||
				record.Details.Validity != nil ||
				record.Details.Inspection.UsableDER() {

				t.Fatal("Failed inspection permitted fallback")
			}
		})
	}
}

func TestExplicitMetadataOnlyFallback(t *testing.T) {
	certificate := metadataFixture()

	certificate.Inspection = &ucm.CertificateInspection{
		Status: ucm.InspectionMetadataOnly,
	}

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	if record.Details.Validity == nil ||
		record.Details.Validity.Evidence != providers.EvidenceProviderAPI {

		t.Fatal("Metadata-only API fallback lost")
	}
}

func TestInvalidValidityTranslation(t *testing.T) {
	certificate := derFixture()
	certificate.Inspection.NotAfter = nil

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	if record.Details.Validity != nil {
		t.Fatal("Invalid DER interval produced fallback")
	}

	certificate = metadataFixture()
	certificate.ValidTo = "invalid"

	record, err = translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	if record.Details.Validity != nil {
		t.Fatal("Invalid API interval accepted")
	}
}

func TestFingerprintTranslation(t *testing.T) {
	canonical := strings.Repeat("ab", 32)

	values := []string{
		canonical,
		strings.ToUpper(canonical),
		strings.TrimSuffix(
			strings.Repeat("AB:", 32),
			":",
		),
	}

	for _, value := range values {
		result, err := canonicalFingerprint(value)

		if err != nil ||
			result == nil ||
			string(*result) != canonical {

			t.Fatal("Fingerprint normalization failed")
		}
	}

	result, err := canonicalFingerprint("")

	if err != nil || result != nil {
		t.Fatal("Absent fingerprint fabricated")
	}

	for _, value := range []string{
		"invalid",
		" ",
		strings.Repeat("ab", 31),
		strings.Repeat("zz", 32),
	} {
		if _, err := canonicalFingerprint(value); !errors.Is(err, ErrInvalidCertificateRecord) {

			t.Fatal("Malformed fingerprint accepted")
		}
	}
}

func TestMetadataTranslationInvalidRecords(t *testing.T) {
	tests := []struct {
		name   string
		modify func(
			*providers.ProviderIdentity,
			*ucm.Certificate,
		)
	}{
		{"zero_id", func(_ *providers.ProviderIdentity, c *ucm.Certificate) {
			c.ID = 0
		}},
		{"negative_id", func(_ *providers.ProviderIdentity, c *ucm.Certificate) {
			c.ID = -1
		}},
		{"invalid_provider", func(p *providers.ProviderIdentity, _ *ucm.Certificate) {
			p.InstanceID = "../invalid"
		}},
		{"wrong_kind", func(p *providers.ProviderIdentity, _ *ucm.Certificate) {
			p.Kind = providers.KindSmallstep
		}},
		{"fingerprint_mismatch", func(_ *providers.ProviderIdentity, c *ucm.Certificate) {
			c.Inspection.Fingerprint = strings.Repeat("cd", 32)
		}},
		{"missing_der_fingerprint", func(_ *providers.ProviderIdentity, c *ucm.Certificate) {
			c.Inspection.Fingerprint = ""
		}},
		{"missing_api_fingerprint", func(_ *providers.ProviderIdentity, c *ucm.Certificate) {
			c.Fingerprint = ""
		}},
		{"malformed_api_fingerprint", func(_ *providers.ProviderIdentity, c *ucm.Certificate) {
			c.Fingerprint = "invalid"
		}},
		{"negative_der_size", func(_ *providers.ProviderIdentity, c *ucm.Certificate) {
			c.Inspection.DERSize = -1
		}},
		{"invalid_state", func(_ *providers.ProviderIdentity, c *ucm.Certificate) {
			c.Inspection.Status = "unknown"
		}},
		{"invalid_flags", func(_ *providers.ProviderIdentity, c *ucm.Certificate) {
			c.Inspection.FingerprintVerified = false
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			identity := testIdentity()
			certificate := derFixture()

			tc.modify(&identity, &certificate)

			record, err := translateCertificate(
				identity,
				certificate,
			)

			if !errors.Is(err, ErrInvalidCertificateRecord) {
				t.Fatal("Invalid record accepted")
			}

			if record.Details != nil ||
				record.Identity.RecordID != "" {

				t.Fatal("Invalid translation returned partial data")
			}
		})
	}
}

func TestMetadataTranslationOwnership(t *testing.T) {
	certificate := derFixture()

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	record.Details.Reported.SANs.DNSNames[0] = "changed"
	record.Details.Inspected.SANs.DNSNames[0] = "changed"
	record.Details.Inspected.SANs.UPNs[0] = "changed"
	record.Details.Inspection.Warnings[0] = "changed"

	*record.Details.Reported.CommonName = "changed"
	*record.Details.Inspected.CommonName = "changed"

	if certificate.DNSNames[0] != "server.lab.example" ||
		certificate.Inspection.DNSNames[0] != "server.lab.example" ||
		certificate.Inspection.UPNs[0] != "client@lab.example" ||
		certificate.Inspection.Warnings[0] != "Synthetic inspection warning" ||
		certificate.CommonName != "server.lab.example" ||
		certificate.Inspection.CommonName != "server.lab.example" {

		t.Fatal("Canonical mutation modified upstream record")
	}
}

func TestMetadataTranslationEmptyCommonName(t *testing.T) {
	certificate := derFixture()

	certificate.CommonName = ""
	certificate.Inspection.CommonName = ""

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	if record.Details.Reported.CommonName != nil {
		t.Fatal("Unavailable API common name fabricated")
	}

	if record.Details.Inspected.CommonName == nil ||
		*record.Details.Inspected.CommonName != "" {

		t.Fatal("Known absent DER common name lost")
	}
}

func TestMetadataTranslationJSON(t *testing.T) {
	record, err := translateCertificate(
		testIdentity(),
		derFixture(),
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

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}

	if decoded.Identity != record.Identity ||
		decoded.Source != record.Source ||
		decoded.Details.Reported.SANs.UPNs != nil ||
		len(decoded.Details.Inspected.SANs.UPNs) != 1 {

		t.Fatal("Canonical JSON changed metadata provenance")
	}
}
