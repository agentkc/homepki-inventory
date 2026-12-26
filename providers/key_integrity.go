package providers

// ValidateIntegrity checks the relationship between
// private key availability, storage and classification.
//
// This remains a metadata consistency assessment.
// It establishes neither possession nor authorization.
func (a PrivateKeyAssessment) ValidateIntegrity() error {
	if err := a.Validate(); err != nil {
		return err
	}

	if !validCryptographicText(a.ReportedSource) {
		return ErrInvalidPrivateKeyAssessment
	}

	switch a.Availability {
	case KeyUnknown:
		if a.Status != PrivateKeyUnknown ||
			a.Consistency != KeyMetadataIndeterminate ||
			a.ProviderKeyCandidate {

			return ErrInvalidPrivateKeyAssessment
		}

	case KeyAvailable:
		switch a.Storage {
		case KeyStorageStored:
			if a.Status != PrivateKeyStored ||
				a.Consistency != KeyMetadataConsistent {

				return ErrInvalidPrivateKeyAssessment
			}

		case KeyStorageExternal:
			if a.Status != PrivateKeyExternal ||
				a.Consistency == KeyMetadataInconsistent {

				return ErrInvalidPrivateKeyAssessment
			}

		case KeyStorageHardware:
			if a.Status != PrivateKeyHardware ||
				a.Consistency == KeyMetadataInconsistent {

				return ErrInvalidPrivateKeyAssessment
			}

		case KeyStorageUnknown, KeyStorageUnrecognized:
			if a.Status != PrivateKeyAvailable ||
				a.Consistency != KeyMetadataIndeterminate {

				return ErrInvalidPrivateKeyAssessment
			}
		}

	case KeyUnavailable:
		switch a.Storage {
		case KeyStorageStored:
			if a.Status != PrivateKeyInconsistent ||
				a.Consistency != KeyMetadataInconsistent {

				return ErrInvalidPrivateKeyAssessment
			}

		case KeyStorageExternal:
			if a.Status != PrivateKeyExternal ||
				a.Consistency == KeyMetadataInconsistent {

				return ErrInvalidPrivateKeyAssessment
			}

		default:
			if a.Status != PrivateKeyUnavailable ||
				a.Consistency != KeyMetadataIndeterminate {

				return ErrInvalidPrivateKeyAssessment
			}
		}
	}

	return nil
}

func (d CertificateDetails) validateKeyIntegrity() error {
	if d.PrivateKey == nil {
		return nil
	}

	return d.PrivateKey.ValidateIntegrity()
}

// validateComparisonIntegrity prevents comparison
// summaries from contradicting inspection conclusions.
func (d CertificateDetails) validateComparisonIntegrity() error {
	if d.Comparison != nil &&
		d.Comparison.Mismatched > 0 {

		if d.Inspection == nil ||
			d.Inspection.Status != InspectionMetadataMismatch {

			return ErrInvalidAssessmentIntegrity
		}
	}

	if d.Inspection == nil {
		return nil
	}

	switch d.Inspection.Status {
	case InspectionMetadataVerified:
		if d.Comparison == nil ||
			d.Comparison.Compared == 0 ||
			d.Comparison.Mismatched != 0 ||
			d.Comparison.Unavailable != 0 {

			return ErrInvalidAssessmentIntegrity
		}

		if d.Inspected == nil ||
			d.Inspected.Cryptography == nil ||
			d.Inspected.Cryptography.NativeKeySupported == nil ||
			!*d.Inspected.Cryptography.NativeKeySupported ||
			len(d.Inspection.Warnings) != 0 {

			return ErrInvalidAssessmentIntegrity
		}

	case InspectionMetadataMismatch:
		if d.Comparison == nil ||
			d.Comparison.Mismatched == 0 {

			return ErrInvalidAssessmentIntegrity
		}
	}

	return nil
}
