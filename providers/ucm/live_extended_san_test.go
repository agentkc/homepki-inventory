package ucm

import (
	"slices"
	"testing"
	"time"
)

func verifyExtendedSANFixtures(
	t *testing.T,
	fixtures map[string]Certificate,
) {
	t.Helper()

	reference := time.Date(
		2026, 12, 15, 11, 0, 0, 0, time.UTC,
	)

	for name, row := range fixtures {
		t.Run(name, func(t *testing.T) {
			actual := row.Inspection

			if actual == nil ||
				!actual.FingerprintVerified ||
				!actual.X509Parsed ||
				!actual.NativeKeySupported ||
				!actual.AlgorithmIdentified {

				t.Fatal("Incomplete certificate inspection")
			}

			if actual.IsCA ||
				!actual.BasicConstraintsValid {

				t.Fatal("Incorrect certificate constraints")
			}

			if actual.PublicKeyAlgorithm != "RSA" ||
				actual.PublicKeyBits == nil ||
				*actual.PublicKeyBits != 2048 {

				t.Fatal("Incorrect public key parameters")
			}

			if actual.CommonName != name {
				t.Fatal("DER common name mismatch")
			}

			if !slices.Equal(
				actual.DNSNames,
				[]string{name},
			) {
				t.Fatal("DER DNS SAN mismatch")
			}

			if !slices.Equal(
				row.DNSNames,
				[]string{name},
			) {
				t.Fatal("API DNS SAN mismatch")
			}

			health, err := row.HealthAt(
				reference,
				DefaultHealthPolicy(),
			)

			if err != nil {
				t.Fatal(err)
			}

			if health.Status != HealthValid ||
				health.ValiditySource != ValiditySourceDER ||
				health.ValidityConsistency != ComparisonMatch ||
				health.TrustVerified {

				t.Fatal("Incorrect DER health assessment")
			}

			key := row.PrivateKey()

			if key.Status != PrivateKeyInconsistent ||
				key.Availability != KeyUnavailable ||
				key.ProviderKeyCandidate ||
				key.PossessionVerified ||
				key.Exportable != nil {

				t.Fatal("Incorrect external CSR key assessment")
			}

			if row.MetadataComparison == nil {
				t.Fatal("Missing metadata comparison")
			}

			comparison := row.MetadataComparison

			statuses := make(map[string]ComparisonStatus)

			for _, property := range comparison.Properties {
				statuses[property.Property] = property.Status
			}

			required := []string{
				"common_name",
				"serial_number",
				"not_before",
				"not_after",
				"dns_sans",
				"public_key_algorithm",
				"public_key_bits",
				"signature_algorithm",
				"subject_dn",
				"issuer_dn",
			}

			for _, property := range required {
				if statuses[property] != ComparisonMatch {
					t.Errorf(
						"%s=%s expected match",
						property, statuses[property],
					)
				}
			}

			if statuses["curve"] != ComparisonNotApplicable {
				t.Error("RSA curve applicability mismatch")
			}

			switch name {

			case "uri.lab.example":
				expected := []string{
					"https://uri.lab.example/service",
					"spiffe://lab.example/workload/uri-fixture",
				}

				if !slices.Equal(
					actual.URIs, expected,
				) {
					t.Fatal("DER URI SAN mismatch")
				}

				if !slices.Equal(
					row.URIs, expected,
				) {
					t.Fatal("API URI SAN mismatch")
				}

				if statuses["uri_sans"] != ComparisonMatch {
					t.Fatal("URI comparison mismatch")
				}

				if row.CertificateType != "server_cert" ||
					!slices.Equal(
						actual.ExtendedKeyUsage,
						[]string{"server_auth"},
					) {

					t.Fatalf(
						"Incorrect server certificate EKU: %v",
						actual.ExtendedKeyUsage,
					)
				}

				t.Log("HTTPS URI: API and DER verified")
				t.Log("SPIFFE URI: API and DER verified")

			case "upn.lab.example":
				expected := []string{
					"upn-fixture@lab.example",
				}

				if !slices.Equal(
					actual.UPNs, expected,
				) {
					t.Fatal("DER UPN SAN mismatch")
				}

				if row.UPNs != nil {
					t.Fatal("UCM UPN reporting behavior changed")
				}

				if statuses["upn_sans"] !=
					ComparisonUnavailable {

					t.Fatal("Missing API UPN incorrectly classified")
				}

				if !slices.Equal(
					actual.EmailAddresses,
					expected,
				) || !slices.Equal(
					row.EmailAddresses,
					expected,
				) {

					t.Fatal("Email SAN mismatch")
				}

				if statuses["email_sans"] != ComparisonMatch {
					t.Fatal("Email comparison mismatch")
				}

				if row.CertificateType != "client_cert" ||
					!slices.Equal(
						actual.ExtendedKeyUsage,
						[]string{"client_auth"},
					) {

					t.Fatalf(
						"Incorrect client certificate EKU: %v",
						actual.ExtendedKeyUsage,
					)
				}

				t.Log("Microsoft UPN: DER verified")
				t.Log("UCM LIMITATION: san_upn is null")
				t.Log("UPN comparison correctly unavailable")

			default:
				t.Fatal("Unexpected extended fixture")
			}

			if comparison.Mismatched != 0 {
				t.Fatal("Unexpected metadata discrepancy")
			}

			if comparison.Compared !=
				comparison.Matched+comparison.Mismatched {

				t.Fatal("Incorrect comparison accounting")
			}

			if len(comparison.Properties) !=
				comparison.Compared+
					comparison.Unavailable+
					comparison.NotApplicable {

				t.Fatal("Incorrect property accounting")
			}

			if t.Failed() {
				t.FailNow()
			}

			t.Logf(
				"ID=%d Matched=%d Mismatched=%d Unavailable=%d NotApplicable=%d",
				row.ID,
				comparison.Matched,
				comparison.Mismatched,
				comparison.Unavailable,
				comparison.NotApplicable,
			)

			t.Log("EXTENDED SAN FIXTURE: PASS")
		})
	}
}
