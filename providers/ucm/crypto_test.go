package ucm

import "testing"

func TestCryptoNormalization(t *testing.T) {
	cases := []struct {
		name      string
		cert      Certificate
		family    AlgorithmFamily
		algorithm string
		curve     string
		bits      int
		category  int
	}{
		{
			"rsa-2048",
			Certificate{
				KeyAlgorithm: "RSA",
				KeyType:      "RSA 2048",
				KeySize:      intPointer(2048),
			},
			AlgorithmRSA, "RSA", "", 2048, 0,
		},
		{
			"rsa-3072",
			Certificate{
				KeyType: "RSA 3072",
			},
			AlgorithmRSA, "RSA", "", 3072, 0,
		},
		{
			"rsa-4096",
			Certificate{
				KeyAlgorithm: "RSA",
				KeySize:      intPointer(4096),
			},
			AlgorithmRSA, "RSA", "", 4096, 0,
		},
		{
			"ecdsa-p256",
			Certificate{
				KeyAlgorithm: "EC",
				KeyType:      "EC secp256r1",
				KeySize:      intPointer(0),
			},
			AlgorithmECDSA, "ECDSA", "P-256", 256, 0,
		},
		{
			"ecdsa-alias",
			Certificate{
				KeyType: "ECDSA prime256v1",
			},
			AlgorithmECDSA, "ECDSA", "P-256", 256, 0,
		},
		{
			"ecdsa-p384",
			Certificate{
				KeyType: "EC secp384r1",
			},
			AlgorithmECDSA, "ECDSA", "P-384", 384, 0,
		},
		{
			"ecdsa-p521",
			Certificate{
				KeyType: "EC secp521r1",
			},
			AlgorithmECDSA, "ECDSA", "P-521", 521, 0,
		},
		{
			"secp256k1",
			Certificate{
				KeyType: "EC secp256k1",
			},
			AlgorithmECDSA, "ECDSA", "secp256k1", 256, 0,
		},
		{
			"brainpool",
			Certificate{
				KeyType: "EC brainpoolP384r1",
			},
			AlgorithmECDSA, "ECDSA", "brainpoolP384r1", 384, 0,
		},
		{
			"ed25519",
			Certificate{
				KeyAlgorithm: "Ed25519",
			},
			AlgorithmEdDSA, "Ed25519", "Ed25519", 0, 0,
		},
		{
			"ed448",
			Certificate{
				KeyAlgorithm: "Ed448",
			},
			AlgorithmEdDSA, "Ed448", "Ed448", 0, 0,
		},
		{
			"ml-dsa-44",
			Certificate{
				KeyAlgorithm: "ML-DSA-44",
			},
			AlgorithmMLDSA, "ML-DSA-44", "", 0, 2,
		},
		{
			"ml-dsa-65",
			Certificate{
				KeyAlgorithm:       "ML-DSA-65",
				KeySize:            nil,
				PostQuantum:        boolPointer(true),
				SecurityLevel:      intPointer(3),
				SignatureAlgorithm: "SHA256-RSA",
			},
			AlgorithmMLDSA, "ML-DSA-65", "", 0, 3,
		},
		{
			"ml-dsa-87",
			Certificate{
				KeyAlgorithm: "ML-DSA-87",
			},
			AlgorithmMLDSA, "ML-DSA-87", "", 0, 5,
		},
		{
			"unknown",
			Certificate{
				KeyAlgorithm: "FUTURE-ALGORITHM",
				KeyType:      "Future Key",
			},
			AlgorithmUnknown, "Unknown", "", 0, 0,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.cert.Cryptography()

			if got.Family != tc.family ||
				got.Algorithm != tc.algorithm ||
				got.Curve != tc.curve {

				t.Fatalf("Unexpected normalization: %+v", got)
			}

			if tc.bits == 0 {
				if got.KeyBits != nil {
					t.Fatal("Unexpected key size")
				}
			} else if got.KeyBits == nil ||
				*got.KeyBits != tc.bits {

				t.Fatal("Incorrect normalized key size")
			}

			if tc.category == 0 {
				if got.SecurityCategory != nil {
					t.Fatal("Unexpected security category")
				}
			} else if got.SecurityCategory == nil ||
				*got.SecurityCategory != tc.category {

				t.Fatal("Incorrect security category")
			}

			if got.OriginalKeyAlgorithm != tc.cert.KeyAlgorithm ||
				got.OriginalKeyType != tc.cert.KeyType {

				t.Fatal("Original metadata was not preserved")
			}

			if got.SignatureAlgorithm !=
				tc.cert.SignatureAlgorithm {

				t.Fatal("Issuer signature algorithm changed")
			}

			if got.Recognized !=
				(tc.family != AlgorithmUnknown) {

				t.Fatal("Incorrect recognition status")
			}

			if tc.family == AlgorithmMLDSA {
				if got.PostQuantum == nil ||
					!*got.PostQuantum {

					t.Fatal("PQC algorithm not recognized")
				}
			}
		})
	}
}

func TestCryptoMetadataWarnings(t *testing.T) {
	cases := []struct {
		name string
		cert Certificate
	}{
		{
			"conflicting-families",
			Certificate{
				KeyAlgorithm: "RSA",
				KeyType:      "EC secp256r1",
			},
		},
		{
			"conflicting-rsa-sizes",
			Certificate{
				KeyType: "RSA 2048",
				KeySize: intPointer(4096),
			},
		},
		{
			"conflicting-ec-size",
			Certificate{
				KeyType: "EC secp256r1",
				KeySize: intPointer(384),
			},
		},
		{
			"invalid-key-size",
			Certificate{
				KeyAlgorithm: "RSA",
				KeySize:      intPointer(-1),
			},
		},
		{
			"conflicting-pqc-category",
			Certificate{
				KeyAlgorithm:  "ML-DSA-65",
				SecurityLevel: intPointer(5),
			},
		},
		{
			"conflicting-pqc-flag",
			Certificate{
				KeyAlgorithm: "RSA",
				PostQuantum:  boolPointer(true),
			},
		},
		{
			"unknown-curve",
			Certificate{
				KeyType: "EC futureCurve",
			},
		},
		{
			"unknown-algorithm",
			Certificate{
				KeyAlgorithm: "FUTURE-ALGORITHM",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.cert.Cryptography()

			if len(got.Warnings) == 0 {
				t.Fatal("Expected metadata warning")
			}
		})
	}
}
