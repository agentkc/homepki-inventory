package ucm

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestJSONUnicodeIntegrity(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		accepted bool
	}{
		{"ascii", `"example.test"`, true},
		{"unicode", `"Montréal"`, true},
		{"bmp_escape", `"\u00e9"`, true},
		{"valid_pair", `"\ud83d\ude00"`, true},
		{"uppercase_pair", `"\uD83D\uDE00"`, true},
		{"minimum_pair", `"\ud800\udc00"`, true},
		{"maximum_pair", `"\udbff\udfff"`, true},
		{"replacement_character", `"\ufffd"`, true},
		{"escaped_backslash", `"\\ud800"`, true},
		{"escaped_quote", `"a\"b"`, true},
		{"high_alone", `"\ud800"`, false},
		{"low_alone", `"\udc00"`, false},
		{"high_then_ascii", `"\ud800a"`, false},
		{"high_then_bmp", `"\ud800\u0041"`, false},
		{"high_then_high", `"\ud800\ud800"`, false},
		{"low_then_high", `"\udc00\ud800"`, false},
		{"truncated_escape", `"\u123"`, false},
		{"invalid_hex", `"\u12xz"`, false},
		{"invalid_utf8", "\"\xff\"", false},
		{
			"invalid_object_key",
			`{"\ud800":true}`,
			false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateInventoryJSON(
				context.Background(),
				[]byte(tc.input),
			)

			if (err == nil) != tc.accepted {
				t.Fatal("Incorrect Unicode classification")
			}

			if err != nil &&
				!errors.Is(err, ErrInvalidInventoryJSON) {

				t.Fatal("Unexpected validation error")
			}
		})
	}
}

func TestJSONUnicodeSANIntegrity(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		accepted bool
		expected string
	}{
		{
			"native_valid_pair",
			`["example-\ud83d\ude00"]`,
			true,
			"example-😀",
		},
		{
			"encoded_valid_pair",
			`"[\"example-\\ud83d\\ude00\"]"`,
			true,
			"example-😀",
		},
		{
			"native_high_surrogate",
			`["\ud800"]`,
			false,
			"",
		},
		{
			"native_low_surrogate",
			`["\udc00"]`,
			false,
			"",
		},
		{
			"encoded_high_surrogate",
			`"[\"\\ud800\"]"`,
			false,
			"",
		},
		{
			"encoded_low_surrogate",
			`"[\"\\udc00\"]"`,
			false,
			"",
		},
		{
			"encoded_mismatched_pair",
			`"[\"\\ud800\\u0041\"]"`,
			false,
			"",
		},
		{
			"native_invalid_utf8",
			"[\"\xff\"]",
			false,
			"",
		},
		{
			"literal_backslash",
			`["\\ud800"]`,
			true,
			`\ud800`,
		},
		{
			"genuine_replacement_character",
			`["\ufffd"]`,
			true,
			"\ufffd",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			names, err := decodeSAN(
				json.RawMessage(tc.input),
			)

			if tc.accepted {
				if err != nil ||
					len(names) != 1 ||
					names[0] != tc.expected {

					t.Fatal("Valid Unicode SAN changed or rejected")
				}

				return
			}

			if names != nil ||
				!errors.Is(err, ErrInvalidSAN) {

				t.Fatal("Malformed Unicode SAN accepted")
			}
		})
	}
}

func FuzzJSONUnicodeIntegrity(f *testing.F) {
	for _, seed := range []string{
		"",
		"null",
		`"example.test"`,
		`"\ud800"`,
		`"\udc00"`,
		`"\ud83d\ude00"`,
		`"\\ud800"`,
		`{"id":1,"ID":2}`,
		"{\"name\":\"\xff\"}",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, input string) {
		if len(input) > 65536 {
			return
		}

		err := validateInventoryJSON(
			context.Background(),
			[]byte(input),
		)

		if err == nil &&
			!json.Valid([]byte(input)) {

			t.Fatal("Invalid JSON accepted")
		}

		if err != nil &&
			!errors.Is(err, ErrInvalidInventoryJSON) {

			t.Fatal("Unexpected parser error")
		}
	})
}
