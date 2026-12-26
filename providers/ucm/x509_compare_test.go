package ucm

import (
	"testing"
	"time"
)

func TestCompareSerial(t *testing.T) {
	cases := []struct {
		name string
		api  string
		der  string
		want ComparisonStatus
	}{
		{"decimal-to-hex", "43981", "ABCD", ComparisonMatch},
		{"der-lowercase", "43981", "abcd", ComparisonMatch},
		{"decimal-leading-zero", "00043981", "ABCD", ComparisonMatch},
		{"der-leading-zero", "43981", "000ABCD", ComparisonMatch},
		{"der-colon-separated", "43981", "AB:CD", ComparisonMatch},
		{"der-hex-prefix", "43981", "0xABCD", ComparisonMatch},
		{"different", "43982", "ABCD", ComparisonMismatch},
		{"invalid", "INVALID", "ABCD", ComparisonMismatch},
		{"negative", "-43981", "ABCD", ComparisonMismatch},
		{"zero", "0", "ABCD", ComparisonMismatch},
		{"missing", "", "ABCD", ComparisonUnavailable},
		{"ambiguous-digits-match", "10", "A", ComparisonMatch},
		{"ambiguous-digits-mismatch", "10", "10", ComparisonMismatch},
		{"unexpected-api-hex", "ABCD", "ABCD", ComparisonMismatch},
		{"unexpected-api-hex-prefix", "0xABCD", "ABCD", ComparisonMismatch},
		{"invalid-der", "43981", "INVALID", ComparisonMismatch},
		{
			"live-wildcard-serial",
			"329670752189531654876934966640973817684091217367",
			"39BEF2A313484A8ECDB0E8597C55282F800025D7",
			ComparisonMatch,
		},
		{
			"live-pqc-serial",
			"614867963738045104312148957091796385801782809690",
			"6BB3A210B06E9DAAC907EE47DA352A606419D45A",
			ComparisonMatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := compareSerial(tc.api, tc.der)

			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestCompareCertificateTimestamp(t *testing.T) {
	actual := time.Date(
		2027, 3, 14, 22, 38, 44, 0, time.UTC,
	)

	cases := []struct {
		name string
		api  string
		want ComparisonStatus
	}{
		{
			"exact",
			"2027-03-14T22:38:44Z",
			ComparisonMatch,
		},
		{
			"fractional",
			"2027-03-14T22:38:44.804167Z",
			ComparisonMatch,
		},
		{
			"maximum-fractional",
			"2027-03-14T22:38:44.999999999Z",
			ComparisonMatch,
		},
		{
			"timezone-offset",
			"2027-03-14T18:38:44-04:00",
			ComparisonMatch,
		},
		{
			"next-second",
			"2027-03-14T22:38:45Z",
			ComparisonMismatch,
		},
		{
			"previous-second",
			"2027-03-14T22:38:43.999999999Z",
			ComparisonMismatch,
		},
		{
			"malformed",
			"invalid",
			ComparisonMismatch,
		},
		{
			"missing",
			"",
			ComparisonUnavailable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := compareTimestamp(tc.api, &actual)

			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestCompareCertificateSANs(t *testing.T) {
	cases := []struct {
		name      string
		api       []string
		der       []string
		normalize func(string) string
		want      ComparisonStatus
	}{
		{
			"reordered",
			[]string{"a.example", "b.example"},
			[]string{"b.example", "a.example"},
			identitySAN,
			ComparisonMatch,
		},
		{
			"missing-value",
			[]string{"a.example"},
			[]string{"a.example", "b.example"},
			identitySAN,
			ComparisonMismatch,
		},
		{
			"extra-value",
			[]string{"a.example", "b.example"},
			[]string{"a.example"},
			identitySAN,
			ComparisonMismatch,
		},
		{
			"duplicate-value",
			[]string{"a.example", "a.example"},
			[]string{"a.example"},
			identitySAN,
			ComparisonMismatch,
		},
		{
			"ipv6-canonical",
			[]string{"2001:0db8:0:0:0:0:0:10"},
			[]string{"2001:db8::10"},
			canonicalIPSAN,
			ComparisonMatch,
		},
		{
			"ipv4-mapped",
			[]string{"::ffff:192.0.2.10"},
			[]string{"192.0.2.10"},
			canonicalIPSAN,
			ComparisonMatch,
		},
		{
			"explicitly-empty",
			[]string{},
			nil,
			identitySAN,
			ComparisonMatch,
		},
		{
			"missing-api-field",
			nil,
			[]string{"a.example"},
			identitySAN,
			ComparisonUnavailable,
		},
		{
			"empty-but-der-populated",
			[]string{},
			[]string{"a.example"},
			identitySAN,
			ComparisonMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := compareSANLists(
				tc.api, tc.der, tc.normalize,
			)

			if got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}

func TestMetadataComparisonSummary(t *testing.T) {
	var result MetadataComparison

	result.add("one", ComparisonMatch)
	result.add("two", ComparisonMatch)
	result.add("three", ComparisonMismatch)
	result.add("four", ComparisonUnavailable)

	if result.Compared != 3 ||
		result.Matched != 2 ||
		result.Mismatched != 1 ||
		result.Unavailable != 1 ||
		len(result.Properties) != 4 {

		t.Fatal("Incorrect comparison summary")
	}
}

func TestUnverifiedInspectionComparison(t *testing.T) {
	result := CompareCertificateMetadata(
		Certificate{},
		CertificateInspection{},
	)

	if result.Compared != 0 ||
		result.Matched != 0 ||
		result.Unavailable != 1 {

		t.Fatal("Unverified certificate was compared")
	}
}
