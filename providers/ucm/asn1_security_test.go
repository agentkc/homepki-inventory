package ucm

import (
	"encoding/asn1"
	"errors"
	"testing"
)

func makeSecurityTLV(tag byte, value []byte) []byte {
	if len(value) >= 128 {
		panic("Test fixture exceeds short-form length")
	}

	result := []byte{
		tag,
		byte(len(value)),
	}

	return append(result, value...)
}

func makeSecurityOtherName(
	t *testing.T,
	oid asn1.ObjectIdentifier,
	value []byte,
) []byte {
	t.Helper()

	encodedOID, err := asn1.Marshal(oid)

	if err != nil {
		t.Fatal("Fixture OID encoding failed")
	}

	wrapper := makeSecurityTLV(0xa0, value)

	entry := makeSecurityTLV(
		0xa0,
		append(encodedOID, wrapper...),
	)

	return makeSecurityTLV(0x30, entry)
}

func TestASN1SecurityOtherName(t *testing.T) {
	unrelatedOID := asn1.ObjectIdentifier{
		1, 2, 3, 4, 5,
	}

	tests := []struct {
		name     string
		value    []byte
		accepted bool
	}{
		{
			"valid_utf8",
			[]byte{0x0c, 0x01, 0x61},
			true,
		},
		{
			"valid_integer",
			[]byte{0x02, 0x01, 0x01},
			true,
		},
		{
			"valid_null",
			[]byte{0x05, 0x00},
			true,
		},
		{
			"valid_sequence",
			[]byte{0x30, 0x00},
			true,
		},
		{
			"empty_wrapper",
			nil,
			false,
		},
		{
			"truncated_value",
			[]byte{0x0c, 0x03, 0x61},
			false,
		},
		{
			"multiple_values",
			[]byte{0x05, 0x00, 0x05, 0x00},
			false,
		},
		{
			"trailing_garbage",
			[]byte{0x05, 0x00, 0xff},
			false,
		},
		{
			"end_of_contents",
			[]byte{0x00, 0x00},
			false,
		},
		{
			"indefinite_length",
			[]byte{0x30, 0x80, 0x00, 0x00},
			false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			input := makeSecurityOtherName(
				t,
				unrelatedOID,
				tc.value,
			)

			names, err := decodeUPNSAN(input)

			if tc.accepted {
				if err != nil || len(names) != 0 {
					t.Fatal("Valid unrelated otherName rejected")
				}

				return
			}

			if names != nil ||
				!errors.Is(err, ErrInvalidUPNEncoding) {

				t.Fatal("Malformed otherName accepted")
			}
		})
	}
}

func TestASN1SecurityGeneralNames(t *testing.T) {
	tests := []struct {
		name     string
		input    []byte
		accepted bool
	}{
		{
			"valid_dns",
			[]byte{0x30, 0x03, 0x82, 0x01, 0x61},
			true,
		},
		{
			"empty_sequence",
			[]byte{0x30, 0x00},
			false,
		},
		{
			"invalid_tag",
			[]byte{0x30, 0x03, 0x89, 0x01, 0x61},
			false,
		},
		{
			"constructed_dns",
			[]byte{0x30, 0x03, 0xa2, 0x01, 0x61},
			false,
		},
		{
			"primitive_directory_name",
			[]byte{0x30, 0x02, 0x84, 0x00},
			false,
		},
		{
			"universal_class",
			[]byte{0x30, 0x03, 0x02, 0x01, 0x01},
			false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			names, err := decodeUPNSAN(tc.input)

			if (err == nil) != tc.accepted {
				t.Fatal("Incorrect GeneralNames classification")
			}

			if err != nil && names != nil {
				t.Fatal("Partial result returned")
			}
		})
	}
}
