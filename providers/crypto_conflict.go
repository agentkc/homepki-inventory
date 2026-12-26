package providers

// CryptoConflict identifies contradictory cryptographic
// metadata independently of human-readable warnings.
type CryptoConflict string

const (
	CryptoConflictAlgorithmFamily CryptoConflict = "algorithm_family_conflict"

	CryptoConflictParameterSet CryptoConflict = "parameter_set_conflict"

	CryptoConflictKeySize CryptoConflict = "key_size_conflict"

	CryptoConflictInvalidKeySize CryptoConflict = "invalid_key_size"

	CryptoConflictCurve CryptoConflict = "curve_conflict"

	CryptoConflictPostQuantum CryptoConflict = "post_quantum_conflict"

	CryptoConflictSecurityCategory CryptoConflict = "security_category_conflict"
)

func (c CryptoConflict) Validate() error {
	switch c {
	case CryptoConflictAlgorithmFamily,
		CryptoConflictParameterSet,
		CryptoConflictKeySize,
		CryptoConflictInvalidKeySize,
		CryptoConflictCurve,
		CryptoConflictPostQuantum,
		CryptoConflictSecurityCategory:

		return nil

	default:
		return ErrInvalidCryptography
	}
}

func validateCryptoConflicts(values []CryptoConflict) error {
	if len(values) > 7 {
		return ErrInvalidCryptography
	}

	seen := make(map[CryptoConflict]bool, len(values))

	for _, value := range values {
		if value.Validate() != nil || seen[value] {
			return ErrInvalidCryptography
		}

		seen[value] = true
	}

	return nil
}
