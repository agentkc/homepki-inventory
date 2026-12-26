package ucm

import (
	"strings"
	"testing"
)

func TestComparisonSecurityCommonName(t *testing.T) {
	tests := []struct {
		name     string
		upstream string
		actual   string
		expected ComparisonStatus
	}{
		{
			"exact_match",
			"server.lab.example",
			"server.lab.example",
			ComparisonMatch,
		},
		{
			"different_name",
			"server01.lab.example",
			"server02.lab.example",
			ComparisonMismatch,
		},
		{
			"upstream_missing",
			"",
			"server.lab.example",
			ComparisonUnavailable,
		},
		{
			"der_missing",
			"server.lab.example",
			"",
			ComparisonMismatch,
		},
		{
			"both_missing",
			"",
			"",
			ComparisonUnavailable,
		},
		{
			"upstream_whitespace",
			" ",
			"",
			ComparisonMismatch,
		},
		{
			"case_difference",
			"SERVER.lab.example",
			"server.lab.example",
			ComparisonMismatch,
		},
		{
			"unicode_exact",
			"Montréal",
			"Montréal",
			ComparisonMatch,
		},
		{
			"unicode_different",
			"Montreal",
			"Montréal",
			ComparisonMismatch,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := compareCommonName(
				tc.upstream, tc.actual,
			)

			if got != tc.expected {
				t.Fatalf(
					"got %s, expected %s",
					got, tc.expected,
				)
			}

			// Verify that the public comparison path
			// actually uses the hardened implementation.

			result := CompareCertificateMetadata(
				Certificate{
					CommonName: tc.upstream,
				},
				CertificateInspection{
					Status:              InspectionX509Parsed,
					FingerprintVerified: true,
					X509Parsed:          true,
					CommonName:          tc.actual,
				},
			)

			found := false

			for _, property := range result.Properties {
				if property.Property != "common_name" {
					continue
				}

				found = true

				if property.Status != tc.expected {
					t.Fatal(
						"Incorrect integrated CN comparison",
					)
				}
			}

			if !found {
				t.Fatal("Common-name comparison missing")
			}
		})
	}
}

func TestComparisonSecuritySerialBoundary(t *testing.T) {
	oversized := strings.Repeat(
		" ", maxSerialInputBytes+1,
	)

	boundary := strings.Repeat(
		" ", maxSerialInputBytes,
	)

	tests := []struct {
		name     string
		upstream string
		actual   string
		expected ComparisonStatus
	}{
		{
			"oversized_api_whitespace",
			oversized,
			"A",
			ComparisonMismatch,
		},
		{
			"oversized_der_whitespace",
			"10",
			oversized,
			ComparisonMismatch,
		},
		{
			"oversized_api_missing_der",
			oversized,
			"",
			ComparisonMismatch,
		},
		{
			"oversized_der_missing_api",
			"",
			oversized,
			ComparisonMismatch,
		},
		{
			"both_oversized",
			oversized,
			oversized,
			ComparisonMismatch,
		},
		{
			"bounded_api_whitespace",
			boundary,
			"A",
			ComparisonUnavailable,
		},
		{
			"bounded_der_whitespace",
			"10",
			boundary,
			ComparisonUnavailable,
		},
		{
			"ordinary_missing",
			"",
			"A",
			ComparisonUnavailable,
		},
		{
			"ordinary_match",
			"10",
			"A",
			ComparisonMatch,
		},
		{
			"ordinary_mismatch",
			"11",
			"A",
			ComparisonMismatch,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := compareSerial(
				tc.upstream, tc.actual,
			)

			if got != tc.expected {
				t.Fatalf(
					"got %s, expected %s",
					got, tc.expected,
				)
			}
		})
	}
}
