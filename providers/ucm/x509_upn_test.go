package ucm

import (
	"encoding/asn1"
	"errors"
	"reflect"
	"testing"
)

func marshalUPNTest(
	t *testing.T,
	value any,
) []byte {
	t.Helper()

	encoded, err := asn1.Marshal(value)

	if err != nil {
		t.Fatal(err)
	}

	return encoded
}

func makeTestOtherName(
	t *testing.T,
	oid asn1.ObjectIdentifier,
	encodedValue []byte,
) []byte {
	t.Helper()

	encodedOID := marshalUPNTest(t, oid)

	wrapper := marshalUPNTest(
		t,
		asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      encodedValue,
		},
	)

	return marshalUPNTest(
		t,
		asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      append(encodedOID, wrapper...),
		},
	)
}

func makeTestSANSequence(
	t *testing.T,
	entries ...[]byte,
) []byte {
	t.Helper()

	var content []byte

	for _, entry := range entries {
		content = append(content, entry...)
	}

	return marshalUPNTest(
		t,
		asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSequence,
			IsCompound: true,
			Bytes:      content,
		},
	)
}

func makeTestUPNValue(
	t *testing.T,
	value string,
) []byte {
	t.Helper()

	return marshalUPNTest(
		t,
		asn1.RawValue{
			Class: asn1.ClassUniversal,
			Tag:   asn1.TagUTF8String,
			Bytes: []byte(value),
		},
	)
}

func TestUPNSANExtraction(t *testing.T) {
	principal := "client01@lab.example"

	upn := makeTestOtherName(
		t,
		oidMicrosoftUPN,
		makeTestUPNValue(t, principal),
	)

	second := makeTestOtherName(
		t,
		oidMicrosoftUPN,
		makeTestUPNValue(
			t, "client02@lab.example",
		),
	)

	unrelated := makeTestOtherName(
		t,
		asn1.ObjectIdentifier{1, 2, 3, 4},
		makeTestUPNValue(t, "unrelated"),
	)

	dns := marshalUPNTest(
		t,
		asn1.RawValue{
			Class: asn1.ClassContextSpecific,
			Tag:   2,
			Bytes: []byte("server.lab.example"),
		},
	)

	cases := []struct {
		name string
		data []byte
		want []string
	}{
		{
			"single-upn",
			makeTestSANSequence(t, upn),
			[]string{principal},
		},
		{
			"multiple-upns",
			makeTestSANSequence(t, upn, second),
			[]string{
				principal,
				"client02@lab.example",
			},
		},
		{
			"mixed-san-types",
			makeTestSANSequence(
				t, dns, unrelated, upn,
			),
			[]string{principal},
		},
		{
			"unrelated-othername",
			makeTestSANSequence(t, unrelated),
			nil,
		},
		{
			"dns-only",
			makeTestSANSequence(t, dns),
			nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeUPNSAN(tc.data)

			if err != nil {
				t.Fatal(err)
			}

			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestInvalidUPNSANEncoding(t *testing.T) {
	invalidValues := []struct {
		name  string
		value []byte
	}{
		{
			"empty",
			makeTestUPNValue(t, ""),
		},
		{
			"null-byte",
			makeTestUPNValue(t, "bad\x00principal"),
		},
		{
			"newline",
			makeTestUPNValue(t, "bad\nprincipal"),
		},
		{
			"invalid-utf8",
			makeTestUPNValue(t, string([]byte{0xff})),
		},
		{
			"wrong-asn1-type",
			marshalUPNTest(t, 123),
		},
	}

	for _, tc := range invalidValues {
		t.Run(tc.name, func(t *testing.T) {
			entry := makeTestOtherName(
				t, oidMicrosoftUPN, tc.value,
			)

			data := makeTestSANSequence(t, entry)

			result, err := decodeUPNSAN(data)

			if !errors.Is(err, ErrInvalidUPNEncoding) ||
				result != nil {
				t.Fatal("Invalid UPN encoding accepted")
			}
		})
	}

	t.Run("empty-sequence", func(t *testing.T) {
		result, err := decodeUPNSAN(
			makeTestSANSequence(t),
		)

		if result != nil ||
			!errors.Is(err, ErrInvalidUPNEncoding) {

			t.Fatal("Empty GeneralNames sequence accepted")
		}
	})

	t.Run("truncated-sequence", func(t *testing.T) {
		_, err := decodeUPNSAN(
			[]byte{0x30, 0x05, 0xa0},
		)

		if !errors.Is(err, ErrInvalidUPNEncoding) {
			t.Fatal("Truncated SAN accepted")
		}
	})

	t.Run("trailing-data", func(t *testing.T) {
		dns := marshalUPNTest(
			t,
			asn1.RawValue{
				Class: asn1.ClassContextSpecific,
				Tag:   2,
				Bytes: []byte("server.lab.example"),
			},
		)

		valid := makeTestSANSequence(t, dns)

		if _, err := decodeUPNSAN(valid); err != nil {
			t.Fatal("Valid SAN fixture rejected")
		}

		data := append(
			valid,
			0x00,
		)

		_, err := decodeUPNSAN(data)

		if !errors.Is(err, ErrInvalidUPNEncoding) {
			t.Fatal("Trailing SAN data accepted")
		}
	})
}
