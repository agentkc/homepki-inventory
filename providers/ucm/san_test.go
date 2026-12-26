package ucm

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestDecodeSAN(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		want    []string
		invalid bool
	}{
		{
			"native-array",
			`["example.invalid"]`,
			[]string{"example.invalid"},
			false,
		},
		{
			"encoded-array",
			`"[\"example.invalid\"]"`,
			[]string{"example.invalid"},
			false,
		},
		{
			"wildcard",
			`["*.lab.example"]`,
			[]string{"*.lab.example"},
			false,
		},
		{
			"multiple",
			`["one.example","two.example"]`,
			[]string{"one.example", "two.example"},
			false,
		},
		{
			"email",
			`["client01@lab.example"]`,
			[]string{"client01@lab.example"},
			false,
		},
		{
			"uri",
			`["spiffe://lab.example/server01"]`,
			[]string{"spiffe://lab.example/server01"},
			false,
		},
		{
			"upn",
			`["client01@lab.example"]`,
			[]string{"client01@lab.example"},
			false,
		},
		{"missing", "", nil, false},
		{"null", `null`, nil, false},
		{"encoded-null", `"null"`, nil, false},
		{"empty-string", `""`, nil, false},
		{"empty-array", `[]`, []string{}, false},
		{"encoded-empty", `"[]"`, []string{}, false},
		{"object", `{}`, nil, true},
		{"number", `123`, nil, true},
		{"invalid-array", `["example.invalid"`, nil, true},
		{"invalid-element", `[123]`, nil, true},
		{"null-element", `[null]`, nil, true},
		{"empty-element", `[""]`, nil, true},
		{"newline", `["bad\nname"]`, nil, true},
		{"null-byte", `["bad\u0000name"]`, nil, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeSAN(json.RawMessage(tc.input))

			if tc.invalid {
				if !errors.Is(err, ErrInvalidSAN) {
					t.Fatalf("expected invalid SAN error, got %v", err)
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDecodeIPSAN(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		invalid bool
	}{
		{
			"ipv4",
			`["192.0.2.10"]`,
			false,
		},
		{
			"ipv6",
			`["2001:db8::10"]`,
			false,
		},
		{
			"mixed",
			`["192.0.2.10","2001:db8::10"]`,
			false,
		},
		{
			"encoded",
			`"[\"192.0.2.10\",\"2001:db8::10\"]"`,
			false,
		},
		{"null", `null`, false},
		{"empty", `[]`, false},
		{"invalid-ipv4", `["999.0.0.1"]`, true},
		{"invalid-ipv6", `["2001:::10"]`, true},
		{"hostname", `["example.invalid"]`, true},
		{"cidr", `["192.0.2.0/24"]`, true},
		{"zone", `["fe80::1%eth0"]`, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeIPSAN(json.RawMessage(tc.input))

			if tc.invalid {
				if !errors.Is(err, ErrInvalidSAN) {
					t.Fatalf("expected invalid IP error, got %v", err)
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
