package ucm

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"
)

func TestUnsupportedPublicKeyAlgorithms(t *testing.T) {
	cases := []struct {
		name string
		oid  asn1.ObjectIdentifier
		size int
	}{
		{
			"ML-DSA-44",
			asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17},
			1312,
		},
		{
			"ML-DSA-65",
			asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18},
			1952,
		},
		{
			"ML-DSA-87",
			asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19},
			2592,
		},
		{
			"Ed448",
			asn1.ObjectIdentifier{1, 3, 101, 113},
			57,
		},
		{
			"X25519",
			asn1.ObjectIdentifier{1, 3, 101, 110},
			32,
		},
		{
			"X448",
			asn1.ObjectIdentifier{1, 3, 101, 111},
			56,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spki := certificateSPKI{
				Algorithm: pkix.AlgorithmIdentifier{
					Algorithm: tc.oid,
				},
				PublicKey: asn1.BitString{
					Bytes:     make([]byte, tc.size),
					BitLength: tc.size * 8,
				},
			}

			var result CertificateInspection

			err := inspectUnsupportedPublicKey(
				spki, &result,
			)

			if err != nil {
				t.Fatal(err)
			}

			if result.PublicKeyAlgorithm != tc.name ||
				!result.AlgorithmIdentified ||
				result.NativeKeySupported ||
				result.Status != InspectionAlgorithmUnsupported {

				t.Fatal("Incorrect algorithm identification")
			}

			if result.PublicKeyBits != nil {
				t.Fatal("Encoded length misrepresented as key size")
			}
		})
	}
}

func TestInvalidUnsupportedPublicKeyEncoding(t *testing.T) {
	cases := []struct {
		name       string
		size       int
		bits       int
		parameters asn1.RawValue
	}{
		{
			name: "short-key",
			size: 1951,
			bits: 1951 * 8,
		},
		{
			name: "long-key",
			size: 1953,
			bits: 1953 * 8,
		},
		{
			name: "empty-key",
			size: 0,
			bits: 0,
		},
		{
			name: "non-byte-aligned-key",
			size: 1952,
			bits: 1952*8 - 1,
		},
		{
			name: "inconsistent-byte-count",
			size: 1951,
			bits: 1952 * 8,
		},
		{
			name: "prohibited-null-parameters",
			size: 1952,
			bits: 1952 * 8,
			parameters: asn1.RawValue{
				FullBytes: []byte{0x05, 0x00},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spki := certificateSPKI{
				Algorithm: pkix.AlgorithmIdentifier{
					Algorithm: asn1.ObjectIdentifier{
						2, 16, 840, 1, 101, 3, 4, 3, 18,
					},
					Parameters: tc.parameters,
				},
				PublicKey: asn1.BitString{
					Bytes:     make([]byte, tc.size),
					BitLength: tc.bits,
				},
			}

			var result CertificateInspection

			err := inspectUnsupportedPublicKey(
				spki, &result,
			)

			if !errors.Is(err, ErrInvalidPublicKeyEncoding) {
				t.Fatal("Invalid public key encoding accepted")
			}

			if result.Status != InspectionInvalid {
				t.Fatal("Invalid inspection status")
			}

			if result.NativeKeySupported {
				t.Fatal("Invalid public key marked as supported")
			}
		})
	}
}

func TestUnknownPublicKeyOID(t *testing.T) {
	spki := certificateSPKI{
		Algorithm: pkix.AlgorithmIdentifier{
			Algorithm: asn1.ObjectIdentifier{
				1, 3, 6, 1, 4, 1, 99999, 1,
			},
		},
		PublicKey: asn1.BitString{
			Bytes:     []byte{1, 2, 3, 4},
			BitLength: 32,
		},
	}

	var result CertificateInspection

	err := inspectUnsupportedPublicKey(
		spki, &result,
	)

	if err != nil {
		t.Fatal(err)
	}

	if result.AlgorithmIdentified ||
		result.NativeKeySupported ||
		result.PublicKeyAlgorithm != "Unknown" ||
		result.Status != InspectionAlgorithmUnsupported {

		t.Fatal("Unknown public key incorrectly classified")
	}

	if len(result.Warnings) == 0 {
		t.Fatal("Missing unsupported algorithm warning")
	}
}
