package ucm

import "testing"

func TestCryptoParameterConflicts(t *testing.T) {
	cases := []struct {
		name string
		cert Certificate
	}{
		{
			"conflicting-curves",
			Certificate{
				KeyAlgorithm: "EC secp256r1",
				KeyType:      "EC secp384r1",
			},
		},
		{
			"same-size-different-curves",
			Certificate{
				KeyAlgorithm: "EC secp256r1",
				KeyType:      "EC secp256k1",
			},
		},
		{
			"conflicting-edwards-curves",
			Certificate{
				KeyAlgorithm: "Ed25519",
				KeyType:      "Ed448",
			},
		},
		{
			"conflicting-mldsa-parameters",
			Certificate{
				KeyAlgorithm: "ML-DSA-65",
				KeyType:      "ML-DSA-87",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.cert.Cryptography()

			if len(got.Warnings) == 0 {
				t.Fatal("Parameter conflict not detected")
			}

			if got.Recognized {
				t.Fatal("Ambiguous metadata marked as recognized")
			}

			if got.Curve != "" ||
				got.KeyBits != nil ||
				got.SecurityCategory != nil {
				t.Fatal("Ambiguous parameters were propagated")
			}
		})
	}
}

func TestEquivalentCurveAliases(t *testing.T) {
	cert := Certificate{
		KeyAlgorithm: "ECDSA prime256v1",
		KeyType:      "EC secp256r1",
		KeySize:      intPointer(256),
	}

	got := cert.Cryptography()

	if len(got.Warnings) != 0 {
		t.Fatal("Equivalent curve aliases reported as conflicting")
	}

	if !got.Recognized ||
		got.Curve != "P-256" ||
		got.KeyBits == nil ||
		*got.KeyBits != 256 {
		t.Fatal("Equivalent curve normalization failed")
	}
}
