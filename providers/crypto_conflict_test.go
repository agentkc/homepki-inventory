package providers

import (
	"errors"
	"testing"
)

func TestCanonicalCryptoConflictIdentifiers(t *testing.T) {
	conflicts := []CryptoConflict{
		CryptoConflictAlgorithmFamily,
		CryptoConflictParameterSet,
		CryptoConflictKeySize,
		CryptoConflictInvalidKeySize,
		CryptoConflictCurve,
		CryptoConflictPostQuantum,
		CryptoConflictSecurityCategory,
	}

	for _, conflict := range conflicts {
		if err := conflict.Validate(); err != nil {
			t.Fatal("Known conflict rejected")
		}
	}

	if err := validateCryptoConflicts(conflicts); err != nil {
		t.Fatal("Valid conflict collection rejected")
	}

	for _, conflict := range []CryptoConflict{
		"",
		"unknown",
		"trusted",
		"renewal_authorized",
	} {
		if !errors.Is(
			conflict.Validate(),
			ErrInvalidCryptography,
		) {
			t.Fatal("Invalid conflict accepted")
		}
	}
}

func TestCanonicalCryptoConflictCollections(t *testing.T) {
	tests := [][]CryptoConflict{
		{
			CryptoConflictKeySize,
			CryptoConflictKeySize,
		},
		{
			"unknown",
		},
		make([]CryptoConflict, 8),
	}

	for _, conflicts := range tests {
		if !errors.Is(
			validateCryptoConflicts(conflicts),
			ErrInvalidCryptography,
		) {
			t.Fatal("Invalid conflict collection accepted")
		}
	}
}

func TestCanonicalCryptoConflictProvenance(t *testing.T) {
	metadata := CertificateMetadata{
		Evidence: EvidenceProviderAPI,

		Cryptography: &CryptographicMetadata{
			Family: AlgorithmRSA,

			OriginalKeyType:      cryptoTestPointer("RSA"),
			OriginalKeyAlgorithm: cryptoTestPointer("RSA"),

			ReportedNormalizationRecognized: cryptoTestPointer(true),

			Conflicts: []CryptoConflict{
				CryptoConflictAlgorithmFamily,
			},
		},
	}

	if err := metadata.Validate(); err != nil {
		t.Fatal(err)
	}

	for _, source := range []EvidenceSource{
		EvidenceCertificateDER,
		EvidenceTLSObservation,
	} {
		metadata.Evidence = source

		if !errors.Is(
			metadata.Validate(),
			ErrInvalidProvenance,
		) {
			t.Fatal("Provider normalization promoted to local evidence")
		}
	}
}
