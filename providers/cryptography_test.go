package providers

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func cryptoTestPointer[T any](value T) *T {
	return &value
}

func TestCanonicalCryptographicFamilies(t *testing.T) {
	for _, family := range []AlgorithmFamily{
		AlgorithmRSA,
		AlgorithmECDSA,
		AlgorithmEdDSA,
		AlgorithmMLDSA,
		AlgorithmSLHDSA,
		AlgorithmMLKEM,
		AlgorithmXDH,
		AlgorithmHybrid,
		AlgorithmUnknown,
	} {
		if err := family.Validate(); err != nil {
			t.Fatal("Supported family rejected")
		}
	}

	for _, family := range []AlgorithmFamily{
		"",
		"rsa",
		"unsupported",
		"RSA\n",
	} {
		if !errors.Is(
			family.Validate(),
			ErrInvalidCryptography,
		) {
			t.Fatal("Invalid family accepted")
		}
	}
}

func TestCanonicalCryptographicAlgorithms(t *testing.T) {
	tests := []struct {
		name     string
		metadata CryptographicMetadata
	}{
		{
			"rsa",
			CryptographicMetadata{
				Family:        AlgorithmRSA,
				Algorithm:     cryptoTestPointer("RSA"),
				PublicKeyBits: cryptoTestPointer(2048),
				PostQuantum:   cryptoTestPointer(false),
			},
		},
		{
			"ecdsa",
			CryptographicMetadata{
				Family:        AlgorithmECDSA,
				Algorithm:     cryptoTestPointer("ECDSA"),
				PublicKeyBits: cryptoTestPointer(256),
				Curve:         cryptoTestPointer("P-256"),
			},
		},
		{
			"ed25519",
			CryptographicMetadata{
				Family:       AlgorithmEdDSA,
				Algorithm:    cryptoTestPointer("Ed25519"),
				PublicKeyOID: cryptoTestPointer("1.3.101.112"),
			},
		},
		{
			"mldsa65",
			CryptographicMetadata{
				Family:              AlgorithmMLDSA,
				Algorithm:           cryptoTestPointer("ML-DSA-65"),
				EncodedKeyBits:      cryptoTestPointer(1952 * 8),
				PostQuantum:         cryptoTestPointer(true),
				SecurityCategory:    cryptoTestPointer(3),
				AlgorithmIdentified: cryptoTestPointer(true),
				NativeKeySupported:  cryptoTestPointer(false),
			},
		},
		{
			"hybrid",
			CryptographicMetadata{
				Family:     AlgorithmHybrid,
				Algorithm:  cryptoTestPointer("Hybrid"),
				HybridRole: cryptoTestPointer("composite"),
			},
		},
		{
			"unknown_oid",
			CryptographicMetadata{
				Family:              AlgorithmUnknown,
				PublicKeyOID:        cryptoTestPointer("1.2.3.4.5"),
				AlgorithmIdentified: cryptoTestPointer(false),
				NativeKeySupported:  cryptoTestPointer(false),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.metadata.Validate(); err != nil {
				t.Fatal("Valid cryptographic metadata rejected")
			}
		})
	}
}

func TestCanonicalCryptographicInvalidMetadata(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*CryptographicMetadata)
	}{
		{
			"zero_key_bits",
			func(m *CryptographicMetadata) {
				m.PublicKeyBits = cryptoTestPointer(0)
			},
		},
		{
			"negative_key_bits",
			func(m *CryptographicMetadata) {
				m.PublicKeyBits = cryptoTestPointer(-1)
			},
		},
		{
			"zero_encoded_bits",
			func(m *CryptographicMetadata) {
				m.EncodedKeyBits = cryptoTestPointer(0)
			},
		},
		{
			"negative_encoded_bits",
			func(m *CryptographicMetadata) {
				m.EncodedKeyBits = cryptoTestPointer(-1)
			},
		},
		{
			"invalid_category_zero",
			func(m *CryptographicMetadata) {
				m.SecurityCategory = cryptoTestPointer(0)
			},
		},
		{
			"invalid_category_six",
			func(m *CryptographicMetadata) {
				m.SecurityCategory = cryptoTestPointer(6)
			},
		},
		{
			"empty_algorithm",
			func(m *CryptographicMetadata) {
				m.Algorithm = cryptoTestPointer("")
			},
		},
		{
			"oversized_algorithm",
			func(m *CryptographicMetadata) {
				m.Algorithm = cryptoTestPointer(
					strings.Repeat("a", 257),
				)
			},
		},
		{
			"control_character",
			func(m *CryptographicMetadata) {
				m.Curve = cryptoTestPointer("P-256\n")
			},
		},
		{
			"embedded_nul",
			func(m *CryptographicMetadata) {
				m.Algorithm = cryptoTestPointer("RSA\x00")
			},
		},
		{
			"invalid_utf8",
			func(m *CryptographicMetadata) {
				m.Algorithm = cryptoTestPointer(
					string([]byte{0xff}),
				)
			},
		},
		{
			"unidentified_native_algorithm",
			func(m *CryptographicMetadata) {
				m.NativeKeySupported = cryptoTestPointer(true)
				m.AlgorithmIdentified = cryptoTestPointer(false)
			},
		},
		{
			"native_without_identification",
			func(m *CryptographicMetadata) {
				m.NativeKeySupported = cryptoTestPointer(true)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			metadata := CryptographicMetadata{
				Family: AlgorithmRSA,
			}

			tc.modify(&metadata)

			if !errors.Is(
				metadata.Validate(),
				ErrInvalidCryptography,
			) {
				t.Fatal("Invalid cryptographic metadata accepted")
			}
		})
	}
}

func TestCanonicalCryptographicOID(t *testing.T) {
	for _, value := range []string{
		"1.2.840.113549.1.1.1",
		"1.3.101.112",
		"2.16.840.1.101.3.4.3.18",
		"0.39",
		"1.39",
		"2.999.0",
	} {
		if !validPublicKeyOID(&value) {
			t.Fatal("Valid OID rejected")
		}
	}

	for _, value := range []string{
		"",
		"1",
		"3.1.2",
		"1.40.2",
		"0.40",
		"1.02.3",
		"1..2",
		".1.2",
		"1.2.",
		"1.-2.3",
		"1.a.3",
		"1.2\n",
	} {
		if validPublicKeyOID(&value) {
			t.Fatal("Invalid OID accepted")
		}
	}
}

func TestCanonicalCryptographicProvenance(t *testing.T) {
	crypto := &CryptographicMetadata{
		Family:              AlgorithmRSA,
		Algorithm:           cryptoTestPointer("RSA"),
		AlgorithmIdentified: cryptoTestPointer(true),
		NativeKeySupported:  cryptoTestPointer(true),
	}

	for _, source := range []EvidenceSource{
		EvidenceCertificateDER,
		EvidenceTLSObservation,
	} {
		metadata := CertificateMetadata{
			Evidence:     source,
			Cryptography: crypto,
		}

		if err := metadata.Validate(); err != nil {
			t.Fatal("Valid local evidence rejected")
		}
	}

	reported := CertificateMetadata{
		Evidence:     EvidenceProviderAPI,
		Cryptography: crypto,
	}

	if !errors.Is(
		reported.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Upstream claim promoted to local support")
	}

	reported.Cryptography = &CryptographicMetadata{
		Family:        AlgorithmRSA,
		Algorithm:     cryptoTestPointer("RSA"),
		PublicKeyBits: cryptoTestPointer(2048),
	}

	if err := reported.Validate(); err != nil {
		t.Fatal("Ordinary reported metadata rejected")
	}
}

func TestCanonicalCryptographicJSON(t *testing.T) {
	original := CryptographicMetadata{
		Family:              AlgorithmMLDSA,
		Algorithm:           cryptoTestPointer("ML-DSA-65"),
		EncodedKeyBits:      cryptoTestPointer(15616),
		PostQuantum:         cryptoTestPointer(true),
		SecurityCategory:    cryptoTestPointer(3),
		AlgorithmIdentified: cryptoTestPointer(true),
		NativeKeySupported:  cryptoTestPointer(false),
	}

	data, err := json.Marshal(original)

	if err != nil {
		t.Fatal(err)
	}

	var decoded CryptographicMetadata

	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}

	if decoded.PublicKeyBits != nil {
		t.Fatal("Unknown key size fabricated")
	}

	if decoded.EncodedKeyBits == nil ||
		*decoded.EncodedKeyBits != 15616 {

		t.Fatal("Encoded key length changed")
	}

	if decoded.NativeKeySupported == nil ||
		*decoded.NativeKeySupported {

		t.Fatal("Explicit unsupported status lost")
	}

	if decoded.PostQuantum == nil ||
		!*decoded.PostQuantum {

		t.Fatal("Post-quantum classification lost")
	}

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalCryptographicFingerprintDoesNotBypassValidation(t *testing.T) {
	fingerprint := FingerprintSHA256(
		strings.Repeat("ab", 32),
	)

	metadata := CertificateMetadata{
		Evidence:    EvidenceCertificateDER,
		Fingerprint: &fingerprint,
		Cryptography: &CryptographicMetadata{
			Family:        AlgorithmRSA,
			PublicKeyBits: cryptoTestPointer(-1),
		},
	}

	if !errors.Is(
		metadata.Validate(),
		ErrInvalidCryptography,
	) {
		t.Fatal("Fingerprint bypassed cryptographic validation")
	}
}
