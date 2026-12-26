package ucm

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestCryptoTypedConflictProduction(t *testing.T) {
	tests := []struct {
		name     string
		cert     Certificate
		expected CryptoConflict
	}{
		{
			"algorithm_family",
			Certificate{
				KeyAlgorithm: "RSA",
				KeyType:      "ECDSA",
			},
			CryptoConflictAlgorithmFamily,
		},
		{
			"parameter_set",
			Certificate{
				KeyAlgorithm: "ML-DSA-65",
				KeyType:      "ML-DSA-87",
			},
			CryptoConflictParameterSet,
		},
		{
			"edwards_parameter_set",
			Certificate{
				KeyAlgorithm: "Ed25519",
				KeyType:      "Ed448",
			},
			CryptoConflictParameterSet,
		},
		{
			"rsa_size",
			Certificate{
				KeyType: "RSA 2048",
				KeySize: intPointer(4096),
			},
			CryptoConflictKeySize,
		},
		{
			"ecdsa_size",
			Certificate{
				KeyType: "EC P-256",
				KeySize: intPointer(384),
			},
			CryptoConflictKeySize,
		},
		{
			"invalid_key_size",
			Certificate{
				KeyAlgorithm: "RSA",
				KeySize:      intPointer(-1),
			},
			CryptoConflictInvalidKeySize,
		},
		{
			"curve",
			Certificate{
				KeyAlgorithm: "EC P-256",
				KeyType:      "EC P-384",
			},
			CryptoConflictCurve,
		},
		{
			"post_quantum",
			Certificate{
				KeyAlgorithm: "RSA",
				PostQuantum:  boolPointer(true),
			},
			CryptoConflictPostQuantum,
		},
		{
			"security_category",
			Certificate{
				KeyAlgorithm:  "ML-DSA-65",
				SecurityLevel: intPointer(5),
			},
			CryptoConflictSecurityCategory,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			crypto := tc.cert.Cryptography()

			if !slices.Contains(
				crypto.Conflicts, tc.expected,
			) {
				t.Fatal("Expected conflict code missing")
			}

			if len(crypto.Conflicts) != 1 {
				t.Fatal("Unexpected conflict count")
			}

			if len(crypto.Warnings) == 0 {
				t.Fatal("Human-readable warning lost")
			}
		})
	}
}

func TestCryptoTypedConflictWarningIndependence(t *testing.T) {
	tests := []struct {
		name       string
		code       CryptoConflict
		algorithm  ComparisonStatus
		keySize    ComparisonStatus
		curve      ComparisonStatus
		additional bool
	}{
		{
			"algorithm_family",
			CryptoConflictAlgorithmFamily,
			ComparisonMismatch,
			ComparisonMatch,
			ComparisonMatch,
			false,
		},
		{
			"parameter_set",
			CryptoConflictParameterSet,
			ComparisonMismatch,
			ComparisonMatch,
			ComparisonMatch,
			false,
		},
		{
			"key_size",
			CryptoConflictKeySize,
			ComparisonMatch,
			ComparisonMismatch,
			ComparisonMatch,
			false,
		},
		{
			"invalid_key_size",
			CryptoConflictInvalidKeySize,
			ComparisonMatch,
			ComparisonMismatch,
			ComparisonMatch,
			false,
		},
		{
			"curve",
			CryptoConflictCurve,
			ComparisonMatch,
			ComparisonMatch,
			ComparisonMismatch,
			false,
		},
		{
			"post_quantum",
			CryptoConflictPostQuantum,
			ComparisonMatch,
			ComparisonMatch,
			ComparisonMatch,
			true,
		},
		{
			"security_category",
			CryptoConflictSecurityCategory,
			ComparisonMatch,
			ComparisonMatch,
			ComparisonMatch,
			true,
		},
		{
			"future_unknown_conflict",
			CryptoConflict("future_conflict"),
			ComparisonMatch,
			ComparisonMatch,
			ComparisonMatch,
			true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			warningVariants := [][]string{
				nil,
				{"Completely rewritten warning"},
				{"Conflicting unrelated information"},
			}

			for _, warnings := range warningVariants {
				crypto := CryptoMetadata{
					Conflicts: []CryptoConflict{tc.code},
					Warnings:  warnings,
				}

				algorithm := ComparisonMatch
				keySize := ComparisonMatch
				curve := ComparisonMatch

				additional := applyCryptoConflicts(
					crypto,
					&algorithm,
					&keySize,
					&curve,
				)

				if algorithm != tc.algorithm ||
					keySize != tc.keySize ||
					curve != tc.curve ||
					additional != tc.additional {

					t.Fatal("Classification depends on warning text")
				}
			}
		})
	}

	t.Log("All classifications independent of warning wording")
}

func TestCryptoTypedConflictInformationalWarnings(t *testing.T) {
	for _, cert := range []Certificate{
		{KeyAlgorithm: "FUTURE-ALGORITHM"},
		{KeyType: "EC unknownCurve"},
		{KeyAlgorithm: "ML-DSA"},
	} {
		crypto := cert.Cryptography()

		if len(crypto.Warnings) == 0 {
			t.Fatal("Expected informational warning")
		}

		if len(crypto.Conflicts) != 0 {
			t.Fatal("Informational warning became a conflict")
		}
	}

	algorithm := ComparisonMatch
	keySize := ComparisonMatch
	curve := ComparisonMatch

	additional := applyCryptoConflicts(
		CryptoMetadata{
			Warnings: []string{
				"Conflicting upstream algorithm families",
				"Conflicting RSA key sizes",
			},
		},
		&algorithm,
		&keySize,
		&curve,
	)

	if additional ||
		algorithm != ComparisonMatch ||
		keySize != ComparisonMatch ||
		curve != ComparisonMatch {

		t.Fatal("Warning text still controls classification")
	}
}

func TestCryptoTypedConflictMultipleAndDuplicate(t *testing.T) {
	cert := Certificate{
		KeyAlgorithm: "RSA 3072",
		KeyType:      "RSA 2048",
		KeySize:      intPointer(4096),
		PostQuantum:  boolPointer(true),
	}

	crypto := cert.Cryptography()

	if len(crypto.Conflicts) != 2 {
		t.Fatal("Unexpected number of conflict identifiers")
	}

	if !slices.Contains(
		crypto.Conflicts,
		CryptoConflictKeySize,
	) || !slices.Contains(
		crypto.Conflicts,
		CryptoConflictPostQuantum,
	) {
		t.Fatal("Multiple conflicts not preserved")
	}

	if len(crypto.Warnings) != 3 {
		t.Fatal("Existing warning behavior changed")
	}

	algorithm := ComparisonMatch
	keySize := ComparisonMatch
	curve := ComparisonMatch

	additional := applyCryptoConflicts(
		crypto,
		&algorithm,
		&keySize,
		&curve,
	)

	if !additional ||
		algorithm != ComparisonMatch ||
		keySize != ComparisonMismatch ||
		curve != ComparisonMatch {

		t.Fatal("Multiple conflict classifications lost")
	}
}

func TestCryptoTypedConflictJSON(t *testing.T) {
	crypto := Certificate{
		KeyAlgorithm: "RSA",
		PostQuantum:  boolPointer(true),
	}.Cryptography()

	encoded, err := json.Marshal(crypto)

	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(
		string(encoded),
		`"conflicts":["post_quantum_conflict"]`,
	) {
		t.Fatal("Machine-readable conflict missing from JSON")
	}

	if !strings.Contains(
		string(encoded),
		`"warnings":`,
	) {
		t.Fatal("Existing warning field missing")
	}

	clean := Certificate{
		KeyAlgorithm: "RSA",
		KeySize:      intPointer(2048),
	}.Cryptography()

	encoded, err = json.Marshal(clean)

	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(
		string(encoded),
		`"conflicts":`,
	) {
		t.Fatal("Empty conflict field was not omitted")
	}
}
