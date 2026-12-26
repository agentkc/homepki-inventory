package ucm

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"strings"
	"testing"
)

func FuzzDecodeSAN(f *testing.F) {
	seeds := []string{
		"",
		"null",
		"[]",
		`["example.test"]`,
		`"[\"example.test\"]"`,
		`[null]`,
		`[123]`,
		`["\u0000"]`,
		`["\r\n"]`,
		`{"unexpected":true}`,
		`"invalid"`,
	}

	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 65536 {
			return
		}

		names, err := decodeSAN(json.RawMessage(input))

		if err != nil {
			if names != nil {
				t.Fatal("Partial SAN result returned")
			}
			return
		}

		for _, name := range names {
			if strings.TrimSpace(name) == "" ||
				strings.ContainsAny(name, "\x00\r\n") {

				t.Fatal("Invalid SAN accepted")
			}
		}
	})
}

func FuzzDecodeIPSAN(f *testing.F) {
	for _, seed := range []string{
		"null",
		"[]",
		`["192.0.2.10"]`,
		`["2001:db8::10"]`,
		`["fe80::1%eth0"]`,
		`["999.1.1.1"]`,
		`["::ffff:192.0.2.10"]`,
		`["192.0.2.10/24"]`,
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 65536 {
			return
		}

		names, err := decodeIPSAN(
			json.RawMessage(input),
		)

		if err != nil {
			if names != nil {
				t.Fatal("Partial IP SAN result")
			}
			return
		}

		for _, name := range names {
			ip, err := netip.ParseAddr(name)

			if err != nil || ip.Zone() != "" {
				t.Fatal("Invalid IP SAN accepted")
			}
		}
	})
}

func FuzzCertificatePEM(f *testing.F) {
	f.Add("")
	f.Add("invalid certificate")

	f.Add(string(pem.EncodeToMemory(
		&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: []byte{0x30, 0x00},
		},
	)))

	f.Add(string(pem.EncodeToMemory(
		&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: []byte{1, 2, 3},
		},
	)))

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > maxCertificatePEMSize+1024 {
			return
		}

		der, err := decodeCertificatePEM(input)

		if err != nil {
			if der != nil {
				t.Fatal("Partial DER returned")
			}
			return
		}

		if len(der) == 0 {
			t.Fatal("Empty certificate accepted")
		}

		digest := sha256.Sum256(der)

		actual, err := verifyCertificateFingerprint(
			der,
			hex.EncodeToString(digest[:]),
		)

		if err != nil ||
			actual != hex.EncodeToString(digest[:]) {

			t.Fatal("Fingerprint consistency failed")
		}
	})
}

func FuzzCertificateDER(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x82, 0xff, 0xff})
	f.Add([]byte{0xff, 0xff, 0xff})

	f.Fuzz(func(t *testing.T, der []byte) {
		if len(der) > 65536 {
			return
		}

		certificate := pem.EncodeToMemory(
			&pem.Block{
				Type:  "CERTIFICATE",
				Bytes: der,
			},
		)

		digest := sha256.Sum256(der)

		result, err := InspectCertificate(
			string(certificate),
			hex.EncodeToString(digest[:]),
		)

		if err != nil {
			if result.Status != InspectionInvalid {
				t.Fatal("Inspection error without invalid status")
			}
			return
		}

		if !result.X509Parsed ||
			!result.FingerprintVerified {

			t.Fatal("Incomplete successful inspection")
		}
	})
}

func FuzzUPNSAN(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{0x30, 0x02, 0xa0, 0x00})
	f.Add([]byte{0x30, 0x03, 0x82, 0x01, 0x61})

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 65536 {
			return
		}

		names, err := decodeUPNSAN(input)

		if err != nil {
			if names != nil {
				t.Fatal("Partial UPN result")
			}
			return
		}

		for _, name := range names {
			if strings.TrimSpace(name) == "" ||
				strings.ContainsAny(name, "\x00\r\n") {

				t.Fatal("Invalid UPN accepted")
			}
		}
	})
}

func FuzzDistinguishedName(f *testing.F) {
	f.Add("CN=example.test,O=Lab,C=CA")
	f.Add("CN=example.test,CN=duplicate.test")
	f.Add("CN=example.test+OU=Lab")
	f.Add("CN=example.test\x00")
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 32768 {
			return
		}

		attributes := parseSimpleDN(input)

		if attributes == nil {
			return
		}

		if len(attributes) == 0 ||
			len(attributes) > 6 {

			t.Fatal("Invalid DN attribute count")
		}

		for _, value := range attributes {
			if !supportedDNValue(value) {
				t.Fatal("Invalid DN attribute accepted")
			}
		}

		if compareDNAttributes(
			input, attributes,
		) != ComparisonMatch {

			t.Fatal("DN comparison inconsistency")
		}
	})
}

func FuzzDERDistinguishedName(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte{
		0x30, 0x0c,
		0x31, 0x0a,
		0x30, 0x08,
		0x06, 0x03, 0x55, 0x04, 0x03,
		0x0c, 0x01, 0x61,
	})

	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 32768 {
			return
		}

		attributes := extractSimpleDN(input)

		if attributes == nil {
			return
		}

		if len(attributes) == 0 ||
			len(attributes) > 6 {

			t.Fatal("Invalid DER attribute count")
		}

		for _, value := range attributes {
			if !supportedDNValue(value) {
				t.Fatal("Invalid DER attribute accepted")
			}
		}
	})
}

func FuzzTimestamp(f *testing.F) {
	for _, seed := range []string{
		"",
		"2026-12-15T11:00:00Z",
		"2026-12-15T11:00:00.123456Z",
		"2026-12-15T06:00:00-05:00",
		"0001-01-01T00:00:00Z",
		"9999-12-31T23:59:59Z",
		"invalid",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 4096 {
			return
		}

		value, err := ParseTimestamp(input)

		if err != nil {
			return
		}

		if value.IsZero() {
			t.Fatal("Zero timestamp accepted")
		}

		_, offset := value.Zone()

		if offset != 0 {
			t.Fatal("Timestamp not normalized to UTC")
		}
	})
}
