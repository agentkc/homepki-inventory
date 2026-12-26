package ucm

import (
	"strconv"
	"strings"
)

type AlgorithmFamily string

const (
	AlgorithmRSA     AlgorithmFamily = "RSA"
	AlgorithmECDSA   AlgorithmFamily = "ECDSA"
	AlgorithmEdDSA   AlgorithmFamily = "EdDSA"
	AlgorithmMLDSA   AlgorithmFamily = "ML-DSA"
	AlgorithmUnknown AlgorithmFamily = "Unknown"
)

// CryptoConflict identifies contradictory upstream
// cryptographic metadata independently of warning text.
type CryptoConflict string

const (
	CryptoConflictAlgorithmFamily  CryptoConflict = "algorithm_family_conflict"
	CryptoConflictParameterSet     CryptoConflict = "parameter_set_conflict"
	CryptoConflictKeySize          CryptoConflict = "key_size_conflict"
	CryptoConflictInvalidKeySize   CryptoConflict = "invalid_key_size"
	CryptoConflictCurve            CryptoConflict = "curve_conflict"
	CryptoConflictPostQuantum      CryptoConflict = "post_quantum_conflict"
	CryptoConflictSecurityCategory CryptoConflict = "security_category_conflict"
)

// CryptoMetadata describes normalized upstream metadata.
// It does not establish cryptographic validity or trust.
type CryptoMetadata struct {
	Family             AlgorithmFamily `json:"family"`
	Algorithm          string          `json:"algorithm"`
	KeyBits            *int            `json:"key_bits,omitempty"`
	Curve              string          `json:"curve,omitempty"`
	SecurityCategory   *int            `json:"security_category,omitempty"`
	PostQuantum        *bool           `json:"post_quantum,omitempty"`
	SignatureAlgorithm string          `json:"signature_algorithm,omitempty"`
	HybridRole         *string         `json:"hybrid_role,omitempty"`

	OriginalKeyType      string `json:"original_key_type"`
	OriginalKeyAlgorithm string `json:"original_key_algorithm"`

	Recognized bool             `json:"recognized"`
	Warnings   []string         `json:"warnings,omitempty"`
	Conflicts  []CryptoConflict `json:"conflicts,omitempty"`
}

func intPointer(value int) *int {
	return &value
}

func boolPointer(value bool) *bool {
	return &value
}

func algorithmToken(value string) string {
	return strings.ToUpper(
		strings.Join(strings.Fields(value), " "),
	)
}

func identifyFamily(value string) AlgorithmFamily {
	value = algorithmToken(value)

	switch {
	case value == "RSA" || strings.HasPrefix(value, "RSA "):
		return AlgorithmRSA

	case value == "EC" ||
		value == "ECDSA" ||
		strings.HasPrefix(value, "EC ") ||
		strings.HasPrefix(value, "ECDSA "):
		return AlgorithmECDSA

	case value == "ED25519" ||
		value == "ED448" ||
		value == "EDDSA":
		return AlgorithmEdDSA

	case value == "ML-DSA" ||
		value == "ML-DSA-44" ||
		value == "ML-DSA-65" ||
		value == "ML-DSA-87":
		return AlgorithmMLDSA

	default:
		return AlgorithmUnknown
	}
}

func normalizeCurve(value string) (string, int) {
	switch algorithmToken(value) {
	case "P-256", "SECP256R1", "PRIME256V1":
		return "P-256", 256

	case "P-384", "SECP384R1":
		return "P-384", 384

	case "P-521", "SECP521R1":
		return "P-521", 521

	case "SECP256K1":
		return "secp256k1", 256

	case "BRAINPOOLP256R1":
		return "brainpoolP256r1", 256

	case "BRAINPOOLP384R1":
		return "brainpoolP384r1", 384

	case "BRAINPOOLP512R1":
		return "brainpoolP512r1", 512

	default:
		return "", 0
	}
}

func rsaBits(value string) int {
	fields := strings.Fields(algorithmToken(value))

	if len(fields) != 2 || fields[0] != "RSA" {
		return 0
	}

	bits, err := strconv.Atoi(fields[1])

	if err != nil || bits <= 0 {
		return 0
	}

	return bits
}

// explicitCurve extracts a recognized named curve from metadata.
func explicitCurve(value string) string {
	for _, field := range strings.Fields(value) {
		curve, _ := normalizeCurve(field)
		if curve != "" {
			return curve
		}
	}
	return ""
}

// explicitParameterSet identifies concrete algorithm parameters.
func explicitParameterSet(value string) string {
	switch algorithmToken(value) {
	case "ED25519", "ED448",
		"ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		return algorithmToken(value)
	default:
		return ""
	}
}

func (c Certificate) Cryptography() CryptoMetadata {
	result := CryptoMetadata{
		Family:               AlgorithmUnknown,
		Algorithm:            "Unknown",
		OriginalKeyType:      c.KeyType,
		OriginalKeyAlgorithm: c.KeyAlgorithm,
		SignatureAlgorithm:   c.SignatureAlgorithm,
		HybridRole:           c.HybridRole,
		PostQuantum:          c.PostQuantum,
		SecurityCategory:     c.SecurityLevel,
	}

	warn := func(message string) {
		result.Warnings = append(result.Warnings, message)
	}

	conflict := func(code CryptoConflict, message string) {
		warn(message)

		// Preserve existing warnings while avoiding
		// duplicate machine-readable classifications.
		for _, existing := range result.Conflicts {
			if existing == code {
				return
			}
		}

		result.Conflicts = append(result.Conflicts, code)
	}

	fromAlgorithm := identifyFamily(c.KeyAlgorithm)
	fromType := identifyFamily(c.KeyType)

	result.Family = fromAlgorithm

	if result.Family == AlgorithmUnknown {
		result.Family = fromType
	}

	if fromAlgorithm != AlgorithmUnknown &&
		fromType != AlgorithmUnknown &&
		fromAlgorithm != fromType {

		conflict(CryptoConflictAlgorithmFamily, "Conflicting upstream algorithm families")
		result.Family = AlgorithmUnknown
		return result
	}

	// Conflicting parameters must not be silently resolved
	// by selecting whichever upstream field was processed last.
	switch result.Family {
	case AlgorithmECDSA:
		a := explicitCurve(c.KeyAlgorithm)
		b := explicitCurve(c.KeyType)

		if a != "" && b != "" && a != b {
			conflict(CryptoConflictCurve, "Conflicting elliptic curve names")
			result.Algorithm = "ECDSA"
			return result
		}

	case AlgorithmEdDSA, AlgorithmMLDSA:
		a := explicitParameterSet(c.KeyAlgorithm)
		b := explicitParameterSet(c.KeyType)

		if a != "" && b != "" && a != b {
			conflict(CryptoConflictParameterSet, "Conflicting algorithm parameter sets")
			result.Algorithm = string(result.Family)
			result.SecurityCategory = nil
			return result
		}
	}

	result.Recognized = result.Family != AlgorithmUnknown

	if c.KeySize != nil && *c.KeySize < 0 {
		conflict(CryptoConflictInvalidKeySize, "Invalid upstream key size")
	}

	switch result.Family {
	case AlgorithmRSA:
		result.Algorithm = "RSA"
		result.PostQuantum = boolPointer(false)

		bits := rsaBits(c.KeyType)
		algorithmBits := rsaBits(c.KeyAlgorithm)

		if bits == 0 {
			bits = algorithmBits
		} else if algorithmBits > 0 && algorithmBits != bits {
			conflict(CryptoConflictKeySize, "Conflicting RSA key sizes")
		}

		if c.KeySize != nil && *c.KeySize > 0 {
			if bits > 0 && bits != *c.KeySize {
				conflict(CryptoConflictKeySize, "Conflicting RSA key sizes")
			}

			bits = *c.KeySize
		}

		if bits > 0 {
			result.KeyBits = intPointer(bits)
		}

	case AlgorithmECDSA:
		result.Algorithm = "ECDSA"
		result.PostQuantum = boolPointer(false)

		for _, field := range strings.Fields(c.KeyType) {
			curve, bits := normalizeCurve(field)

			if curve != "" {
				result.Curve = curve
				result.KeyBits = intPointer(bits)
				break
			}
		}

		if result.Curve == "" {
			for _, field := range strings.Fields(c.KeyAlgorithm) {
				curve, bits := normalizeCurve(field)

				if curve != "" {
					result.Curve = curve
					result.KeyBits = intPointer(bits)
					break
				}
			}
		}

		if c.KeySize != nil && *c.KeySize > 0 {
			if result.KeyBits == nil {
				result.KeyBits = intPointer(*c.KeySize)
			} else if *result.KeyBits != *c.KeySize {
				conflict(CryptoConflictKeySize, "Conflicting elliptic curve key sizes")
			}
		}

		if result.Curve == "" {
			warn("Elliptic curve could not be identified")
		}

	case AlgorithmEdDSA:
		result.Algorithm = "EdDSA"
		result.PostQuantum = boolPointer(false)

		for _, value := range []string{
			c.KeyAlgorithm, c.KeyType,
		} {
			switch algorithmToken(value) {
			case "ED25519":
				result.Algorithm = "Ed25519"
				result.Curve = "Ed25519"

			case "ED448":
				result.Algorithm = "Ed448"
				result.Curve = "Ed448"
			}
		}

	case AlgorithmMLDSA:
		result.Algorithm = "ML-DSA"
		result.PostQuantum = boolPointer(true)

		for _, value := range []string{
			c.KeyAlgorithm, c.KeyType,
		} {
			switch algorithmToken(value) {
			case "ML-DSA-44":
				result.Algorithm = "ML-DSA-44"
				result.SecurityCategory = intPointer(2)

			case "ML-DSA-65":
				result.Algorithm = "ML-DSA-65"
				result.SecurityCategory = intPointer(3)

			case "ML-DSA-87":
				result.Algorithm = "ML-DSA-87"
				result.SecurityCategory = intPointer(5)
			}
		}

		if result.Algorithm == "ML-DSA" {
			warn("ML-DSA parameter set could not be identified")
		}

		if c.SecurityLevel != nil &&
			result.SecurityCategory != nil &&
			*c.SecurityLevel != *result.SecurityCategory {

			conflict(CryptoConflictSecurityCategory, "Conflicting post-quantum security category")
		}

	default:
		warn("Unrecognized subject public key algorithm")
	}

	if c.PostQuantum != nil &&
		result.PostQuantum != nil &&
		*c.PostQuantum != *result.PostQuantum {

		conflict(CryptoConflictPostQuantum, "Conflicting upstream post-quantum classification")
	}

	return result
}
