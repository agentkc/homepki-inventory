package ucm

import (
	"math/big"
	"strings"
	"testing"
)

func TestSerialSecurityInputLimits(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		decimal  bool
		accepted bool
	}{
		{"normal_decimal", "12345", true, true},
		{"normal_hex", "3039", false, true},
		{"hex_prefix", "0x3039", false, true},
		{"hex_colons", "30:39", false, true},
		{"decimal_zero", "0", true, false},
		{"hex_zero", "00", false, false},
		{"decimal_negative", "-1", true, false},
		{"hex_negative", "-1", false, false},
		{"invalid_decimal", "123X", true, false},
		{"invalid_hex", "XYZ", false, false},
		{
			"oversized_decimal",
			strings.Repeat("9", maxSerialInputBytes+1),
			true,
			false,
		},
		{
			"oversized_hex",
			strings.Repeat("F", maxSerialInputBytes+1),
			false,
			false,
		},
		{
			"oversized_whitespace",
			strings.Repeat(" ", maxSerialInputBytes) + "1",
			true,
			false,
		},
		{
			"oversized_leading_zeros",
			strings.Repeat("0", maxSerialInputBytes) + "1",
			false,
			false,
		},
		{
			"exact_input_boundary",
			strings.Repeat("0", maxSerialInputBytes-1) + "1",
			true,
			true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var result string
			var ok bool

			if tc.decimal {
				result, ok = normalizeUCMSerial(tc.input)
			} else {
				result, ok = normalizeSerial(tc.input)
			}

			if ok != tc.accepted {
				t.Fatalf(
					"accepted=%t expected=%t",
					ok, tc.accepted,
				)
			}

			if !ok && result != "" {
				t.Fatal("Rejected serial returned a value")
			}
		})
	}
}

func TestSerialSecurityIntegerBoundary(t *testing.T) {
	boundary := new(big.Int).Lsh(
		big.NewInt(1), maxSerialBits,
	)

	maximum := new(big.Int).Sub(
		new(big.Int).Set(boundary),
		big.NewInt(1),
	)

	tests := []struct {
		name     string
		value    *big.Int
		accepted bool
	}{
		{"maximum_supported", maximum, true},
		{"one_bit_too_large", boundary, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			decimal := tc.value.Text(10)
			hexadecimal := tc.value.Text(16)

			left, leftOK := normalizeUCMSerial(decimal)
			right, rightOK := normalizeSerial(hexadecimal)

			if leftOK != tc.accepted ||
				rightOK != tc.accepted {

				t.Fatal("Integer size boundary violated")
			}

			if tc.accepted && left != right {
				t.Fatal("Serial representations disagree")
			}
		})
	}
}

func TestSerialSecurityComparison(t *testing.T) {
	oversized := strings.Repeat(
		"9", maxSerialInputBytes+1,
	)

	if compareSerial(
		oversized, "3039",
	) != ComparisonMismatch {
		t.Fatal("Oversized serial was not classified as mismatch")
	}

	if compareSerial(
		"12345", "3039",
	) != ComparisonMatch {
		t.Fatal("Normal serial comparison failed")
	}

	if compareSerial(
		"", "3039",
	) != ComparisonUnavailable {
		t.Fatal("Missing serial provenance lost")
	}
}
