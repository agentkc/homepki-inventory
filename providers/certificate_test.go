package providers

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCanonicalFingerprint(t *testing.T) {
	tests := []struct {
		name  string
		value string
		valid bool
	}{
		{"valid", strings.Repeat("ab", 32), true},
		{"empty", "", false},
		{"short", strings.Repeat("ab", 31), false},
		{"long", strings.Repeat("ab", 33), false},
		{"uppercase", strings.Repeat("AB", 32), false},
		{"nonhex", strings.Repeat("zz", 32), false},
		{"whitespace", " " + strings.Repeat("a", 63), false},
		{"colon", ":" + strings.Repeat("a", 63), false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := FingerprintSHA256(tc.value).Validate()

			if tc.valid {
				if err != nil {
					t.Fatal("Valid fingerprint rejected")
				}

				return
			}

			if !errors.Is(err, ErrInvalidFingerprint) {
				t.Fatal("Invalid fingerprint accepted")
			}
		})
	}
}

func TestCanonicalEvidenceSource(t *testing.T) {
	for _, source := range []EvidenceSource{
		EvidenceUnknown,
		EvidenceProviderAPI,
		EvidenceCertificateDER,
		EvidenceTLSObservation,
	} {
		if err := source.Validate(); err != nil {
			t.Fatal("Valid evidence source rejected")
		}
	}

	for _, source := range []EvidenceSource{
		"",
		"verified",
		"trusted",
		"renewal_authorized",
		"future_unknown",
	} {
		if !errors.Is(
			source.Validate(),
			ErrInvalidProvenance,
		) {
			t.Fatal("Invalid evidence source accepted")
		}
	}
}

func TestCanonicalValidity(t *testing.T) {
	before := time.Date(
		2026, 12, 15, 0, 0, 0, 0,
		time.UTC,
	)

	after := before.Add(90 * 24 * time.Hour)

	for _, source := range []EvidenceSource{
		EvidenceProviderAPI,
		EvidenceCertificateDER,
		EvidenceTLSObservation,
	} {
		v := CertificateValidity{
			Evidence:  source,
			NotBefore: before,
			NotAfter:  after,
		}

		if err := v.Validate(); err != nil {
			t.Fatal("Valid interval rejected")
		}
	}

	tests := []struct {
		name   string
		before time.Time
		after  time.Time
	}{
		{"zero_before", time.Time{}, after},
		{"zero_after", before, time.Time{}},
		{"equal", before, before},
		{"reversed", after, before},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			v := CertificateValidity{
				Evidence:  EvidenceCertificateDER,
				NotBefore: tc.before,
				NotAfter:  tc.after,
			}

			if !errors.Is(
				v.Validate(),
				ErrInvalidValidity,
			) {
				t.Fatal("Invalid interval accepted")
			}
		})
	}

	v := CertificateValidity{
		Evidence:  EvidenceUnknown,
		NotBefore: before,
		NotAfter:  after,
	}

	if !errors.Is(
		v.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Unknown validity provenance accepted")
	}
}

func TestCanonicalMetadataProvenance(t *testing.T) {
	api := &CertificateMetadata{
		Evidence: EvidenceProviderAPI,
	}

	der := &CertificateMetadata{
		Evidence: EvidenceCertificateDER,
	}

	tls := &CertificateMetadata{
		Evidence: EvidenceTLSObservation,
	}

	tests := []struct {
		name    string
		details CertificateDetails
		valid   bool
	}{
		{
			"empty",
			CertificateDetails{},
			true,
		},
		{
			"reported",
			CertificateDetails{Reported: api},
			true,
		},
		{
			"inspected",
			CertificateDetails{Inspected: der},
			true,
		},
		{
			"observed",
			CertificateDetails{Observed: tls},
			true,
		},
		{
			"separate_claim_and_der",
			CertificateDetails{
				Reported:  api,
				Inspected: der,
			},
			true,
		},
		{
			"claim_promoted_to_der",
			CertificateDetails{Inspected: api},
			false,
		},
		{
			"claim_promoted_to_tls",
			CertificateDetails{Observed: api},
			false,
		},
		{
			"der_mislabeled_as_claim",
			CertificateDetails{Reported: der},
			false,
		},
		{
			"tls_mislabeled_as_der",
			CertificateDetails{Inspected: tls},
			false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.details.Validate()

			if tc.valid {
				if err != nil {
					t.Fatal("Valid metadata rejected")
				}

				return
			}

			if !errors.Is(
				err, ErrInvalidProvenance,
			) {
				t.Fatal("Incorrect provenance accepted")
			}
		})
	}
}

func TestCanonicalValidityProvenance(t *testing.T) {
	before := time.Date(
		2026, 12, 15, 0, 0, 0, 0,
		time.UTC,
	)

	after := before.Add(90 * 24 * time.Hour)

	for _, source := range []EvidenceSource{
		EvidenceProviderAPI,
		EvidenceCertificateDER,
		EvidenceTLSObservation,
	} {
		t.Run(string(source), func(t *testing.T) {
			details := CertificateDetails{
				Validity: &CertificateValidity{
					Evidence:  source,
					NotBefore: before,
					NotAfter:  after,
				},
			}

			if !errors.Is(
				details.Validate(),
				ErrInvalidProvenance,
			) {
				t.Fatal("Validity accepted without supporting metadata")
			}

			metadata := &CertificateMetadata{
				Evidence: source,
			}

			switch source {
			case EvidenceProviderAPI:
				details.Reported = metadata
			case EvidenceCertificateDER:
				details.Inspected = metadata
			case EvidenceTLSObservation:
				details.Observed = metadata
			}

			if err := details.Validate(); err != nil {
				t.Fatal("Supported validity rejected")
			}
		})
	}
}

func TestCanonicalSANPresence(t *testing.T) {
	original := SubjectAlternativeNames{
		DNSNames:    nil,
		IPAddresses: []string{},
		EmailAddresses: []string{
			"client@lab.example",
		},
	}

	encoded, err := json.Marshal(original)

	if err != nil {
		t.Fatal(err)
	}

	var result SubjectAlternativeNames

	if err := json.Unmarshal(
		encoded, &result,
	); err != nil {
		t.Fatal(err)
	}

	if result.DNSNames != nil {
		t.Fatal("Unavailable DNS information changed")
	}

	if result.IPAddresses == nil ||
		len(result.IPAddresses) != 0 {

		t.Fatal("Explicit empty IP information changed")
	}

	if len(result.EmailAddresses) != 1 ||
		result.EmailAddresses[0] != "client@lab.example" {

		t.Fatal("Email information changed")
	}
}

func TestCanonicalCommonNamePresence(t *testing.T) {
	empty := ""

	original := CertificateMetadata{
		Evidence:   EvidenceCertificateDER,
		CommonName: &empty,
	}

	encoded, err := json.Marshal(original)

	if err != nil {
		t.Fatal(err)
	}

	var result CertificateMetadata

	if err := json.Unmarshal(
		encoded, &result,
	); err != nil {
		t.Fatal(err)
	}

	if result.CommonName == nil ||
		*result.CommonName != "" {

		t.Fatal("Absent common name was lost")
	}

	if result.Subject != nil {
		t.Fatal("Unavailable subject was fabricated")
	}
}

func TestCanonicalRecordSourceIsolation(t *testing.T) {
	identity := RecordIdentity{
		ProviderID: "lab",
		RecordID:   "42",
	}

	reported := &CertificateMetadata{
		Evidence: EvidenceProviderAPI,
	}

	observed := &CertificateMetadata{
		Evidence: EvidenceTLSObservation,
	}

	tests := []struct {
		name    string
		source  RecordSource
		details CertificateDetails
		valid   bool
	}{
		{
			"ca_inventory",
			SourceCAInventory,
			CertificateDetails{
				Reported: reported,
			},
			true,
		},
		{
			"endpoint",
			SourceTLSEndpoint,
			CertificateDetails{
				Observed: observed,
			},
			true,
		},
		{
			"ca_fabricated_observation",
			SourceCAInventory,
			CertificateDetails{
				Observed: observed,
			},
			false,
		},
		{
			"endpoint_fabricated_ca_claim",
			SourceTLSEndpoint,
			CertificateDetails{
				Reported: reported,
			},
			false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			record := CertificateRecord{
				Identity: identity,
				Source:   tc.source,
				Details:  &tc.details,
			}

			err := record.Validate()

			if tc.valid {
				if err != nil {
					t.Fatal("Valid record rejected")
				}

				return
			}

			if !errors.Is(
				err, ErrInvalidProvenance,
			) {
				t.Fatal("Cross-source metadata accepted")
			}
		})
	}
}
