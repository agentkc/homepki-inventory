package ucm

// compareKeyApplicability distinguishes missing metadata
// from properties that do not apply to the identified
// public key algorithm.
func compareKeyApplicability(
	upstream Certificate,
	actual CertificateInspection,
	crypto CryptoMetadata,
	algorithmStatus ComparisonStatus,
) (ComparisonStatus, ComparisonStatus) {

	keySizeStatus := ComparisonUnavailable

	if crypto.KeyBits != nil &&
		actual.PublicKeyBits != nil {

		keySizeStatus = comparisonResult(
			*crypto.KeyBits == *actual.PublicKeyBits,
		)
	}

	curveStatus := compareText(
		crypto.Curve,
		actual.Curve,
	)

	reportedCurve := crypto.Curve != "" ||
		explicitCurve(upstream.KeyType) != "" ||
		explicitCurve(upstream.KeyAlgorithm) != ""

	switch actual.PublicKeyAlgorithm {
	case "RSA", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		if actual.AlgorithmIdentified {
			if reportedCurve || actual.Curve != "" {
				curveStatus = ComparisonMismatch
			} else if algorithmStatus == ComparisonMatch {
				curveStatus = ComparisonNotApplicable
			}
		}
	}

	switch actual.PublicKeyAlgorithm {
	case "ML-DSA-44", "ML-DSA-65", "ML-DSA-87":
		if actual.AlgorithmIdentified {
			if crypto.KeyBits != nil ||
				actual.PublicKeyBits != nil ||
				(upstream.KeySize != nil &&
					*upstream.KeySize != 0) {

				keySizeStatus = ComparisonMismatch

			} else if algorithmStatus == ComparisonMatch {
				keySizeStatus = ComparisonNotApplicable
			}
		}
	}

	if upstream.KeySize != nil &&
		*upstream.KeySize < 0 {

		keySizeStatus = ComparisonMismatch
	}

	return keySizeStatus, curveStatus
}

// applyCryptoConflicts prevents a selected normalized value
// from concealing contradictory upstream claims.
func applyCryptoConflicts(
	crypto CryptoMetadata,
	algorithm, keySize, curve *ComparisonStatus,
) bool {
	additionalConflict := false

	for _, conflict := range crypto.Conflicts {
		switch conflict {
		case CryptoConflictAlgorithmFamily,
			CryptoConflictParameterSet:

			*algorithm = ComparisonMismatch

		case CryptoConflictKeySize,
			CryptoConflictInvalidKeySize:

			*keySize = ComparisonMismatch

		case CryptoConflictCurve:
			*curve = ComparisonMismatch

		case CryptoConflictPostQuantum,
			CryptoConflictSecurityCategory:

			additionalConflict = true

		default:
			// Unknown future conflict codes must not
			// silently suppress a contradiction.
			additionalConflict = true
		}
	}

	return additionalConflict
}
