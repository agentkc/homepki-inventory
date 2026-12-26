package ucm

import "errors"

var ErrInvalidPublicKeyEncoding = errors.New(
	"invalid certificate public key encoding",
)

type publicKeyDefinition struct {
	Name         string
	EncodedBytes int
}

// unsupportedPublicKeyDefinition identifies standardized
// public key encodings without implementing their
// cryptographic operations.
func unsupportedPublicKeyDefinition(
	oid string,
) (publicKeyDefinition, bool) {

	switch oid {
	case "2.16.840.1.101.3.4.3.17":
		return publicKeyDefinition{"ML-DSA-44", 1312}, true

	case "2.16.840.1.101.3.4.3.18":
		return publicKeyDefinition{"ML-DSA-65", 1952}, true

	case "2.16.840.1.101.3.4.3.19":
		return publicKeyDefinition{"ML-DSA-87", 2592}, true

	case "1.3.101.113":
		return publicKeyDefinition{"Ed448", 57}, true

	case "1.3.101.110":
		return publicKeyDefinition{"X25519", 32}, true

	case "1.3.101.111":
		return publicKeyDefinition{"X448", 56}, true

	default:
		return publicKeyDefinition{}, false
	}
}

// inspectUnsupportedPublicKey checks the recognized
// algorithm's required encoding structure.
//
// Successful structural inspection does not establish
// mathematical public key validity or signature support.
func inspectUnsupportedPublicKey(
	spki certificateSPKI,
	result *CertificateInspection,
) error {

	result.Status = InspectionAlgorithmUnsupported
	result.PublicKeyAlgorithm = "Unknown"
	result.NativeKeySupported = false

	definition, recognized :=
		unsupportedPublicKeyDefinition(
			spki.Algorithm.Algorithm.String(),
		)

	if !recognized {
		result.Warnings = append(
			result.Warnings,
			"Unrecognized public key object identifier",
		)

		return nil
	}

	result.PublicKeyAlgorithm = definition.Name
	result.AlgorithmIdentified = true

	if len(spki.Algorithm.Parameters.FullBytes) != 0 ||
		spki.PublicKey.BitLength != definition.EncodedBytes*8 ||
		len(spki.PublicKey.Bytes) != definition.EncodedBytes {

		result.Status = InspectionInvalid

		result.Warnings = append(
			result.Warnings,
			"Public key encoding does not match algorithm requirements",
		)

		return ErrInvalidPublicKeyEncoding
	}

	result.Warnings = append(
		result.Warnings,
		"Native public key interpretation is unsupported",
	)

	return nil
}
