package ucmadapter

import (
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

// copyOptional returns independently owned optional data.
func copyOptional[T any](value *T) *T {
	if value == nil {
		return nil
	}

	return pointer(*value)
}

// safeCryptoText admits bounded canonical display text.
// Malformed optional upstream values remain unavailable.
func safeCryptoText(value string) *string {
	if value == "" ||
		len(value) > 256 ||
		!utf8.ValidString(value) ||
		strings.TrimSpace(value) != value {

		return nil
	}

	for _, character := range value {
		if unicode.IsControl(character) {
			return nil
		}
	}

	return pointer(value)
}

func positiveBits(value *int) *int {
	if value == nil || *value <= 0 {
		return nil
	}

	return pointer(*value)
}

func securityCategory(value *int) *int {
	if value == nil || *value < 1 || *value > 5 {
		return nil
	}

	return pointer(*value)
}

func translateAlgorithmFamily(
	family ucm.AlgorithmFamily,
) providers.AlgorithmFamily {
	switch family {
	case ucm.AlgorithmRSA:
		return providers.AlgorithmRSA

	case ucm.AlgorithmECDSA:
		return providers.AlgorithmECDSA

	case ucm.AlgorithmEdDSA:
		return providers.AlgorithmEdDSA

	case ucm.AlgorithmMLDSA:
		return providers.AlgorithmMLDSA

	default:
		return providers.AlgorithmUnknown
	}
}

// inspectedAlgorithmFamily classifies the algorithm
// identifier already extracted by the qualified parser.
//
// This does not independently validate the key.
func inspectedAlgorithmFamily(
	algorithm string,
) providers.AlgorithmFamily {
	switch algorithm {
	case "RSA":
		return providers.AlgorithmRSA

	case "ECDSA":
		return providers.AlgorithmECDSA

	case "Ed25519", "Ed448":
		return providers.AlgorithmEdDSA

	case "X25519", "X448":
		return providers.AlgorithmXDH

	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return providers.AlgorithmMLDSA

	default:
		return providers.AlgorithmUnknown
	}
}

func reportedCryptography(
	certificate ucm.Certificate,
) (*providers.CryptographicMetadata, error) {
	// Reuse the qualified normalization engine.
	normalized := certificate.Cryptography()

	result := &providers.CryptographicMetadata{
		Family: translateAlgorithmFamily(
			normalized.Family,
		),

		Algorithm: safeCryptoText(
			normalized.Algorithm,
		),

		PublicKeyBits: positiveBits(
			normalized.KeyBits,
		),

		Curve: safeCryptoText(
			normalized.Curve,
		),

		SignatureAlgorithm: safeCryptoText(
			normalized.SignatureAlgorithm,
		),

		PostQuantum: copyOptional(
			normalized.PostQuantum,
		),

		SecurityCategory: securityCategory(
			normalized.SecurityCategory,
		),

		OriginalKeyType: safeCryptoText(
			normalized.OriginalKeyType,
		),

		OriginalKeyAlgorithm: safeCryptoText(
			normalized.OriginalKeyAlgorithm,
		),

		ReportedNormalizationRecognized: pointer(
			normalized.Recognized,
		),

		Warnings: slices.Clone(
			normalized.Warnings,
		),
	}

	if normalized.HybridRole != nil {
		result.HybridRole = safeCryptoText(
			*normalized.HybridRole,
		)
	}

	if normalized.Conflicts != nil {
		result.Conflicts = make(
			[]providers.CryptoConflict,
			0,
			len(normalized.Conflicts),
		)
	}

	for _, conflict := range normalized.Conflicts {
		translated := providers.CryptoConflict(conflict)

		if err := translated.Validate(); err != nil {
			return nil, ErrInvalidCertificateRecord
		}

		result.Conflicts = append(
			result.Conflicts,
			translated,
		)
	}

	if err := result.Validate(); err != nil {
		return nil, ErrInvalidCertificateRecord
	}

	return result, nil
}

// inspectedCryptography translates independently
// extracted certificate properties.
//
// Provider-reported PQ classification and security
// category are never copied into DER evidence.
func inspectedCryptography(
	actual *ucm.CertificateInspection,
) (*providers.CryptographicMetadata, error) {
	result := &providers.CryptographicMetadata{
		Family: inspectedAlgorithmFamily(
			actual.PublicKeyAlgorithm,
		),

		Algorithm: safeCryptoText(
			actual.PublicKeyAlgorithm,
		),

		PublicKeyBits: positiveBits(
			actual.PublicKeyBits,
		),

		EncodedKeyBits: positiveBits(
			actual.EncodedKeyBits,
		),

		Curve: safeCryptoText(
			actual.Curve,
		),

		PublicKeyOID: optionalText(
			actual.PublicKeyOID,
		),

		SignatureAlgorithm: safeCryptoText(
			actual.SignatureAlgorithm,
		),

		AlgorithmIdentified: pointer(
			actual.AlgorithmIdentified,
		),

		NativeKeySupported: pointer(
			actual.NativeKeySupported,
		),
	}

	if err := result.Validate(); err != nil {
		return nil, ErrInvalidCertificateRecord
	}

	return result, nil
}

func attachCryptography(
	details *providers.CertificateDetails,
	certificate ucm.Certificate,
) error {
	reported, err := reportedCryptography(
		certificate,
	)

	if err != nil {
		return err
	}

	details.Reported.Cryptography = reported

	if details.Inspected != nil {
		actual, err := inspectedCryptography(
			certificate.Inspection,
		)

		if err != nil {
			return err
		}

		details.Inspected.Cryptography = actual
	}

	return nil
}
