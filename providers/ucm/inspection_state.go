package ucm

// hasUsableDER identifies inspection states that may
// provide independently parsed certificate metadata.
//
// It does not establish signature validity, trust,
// private key possession or renewal authorization.
func (i CertificateInspection) hasUsableDER() bool {
	if !i.FingerprintVerified || !i.X509Parsed {
		return false
	}

	switch i.Status {
	case InspectionX509Parsed,
		InspectionMetadataVerified,
		InspectionMetadataMismatch,
		InspectionAlgorithmUnsupported:

		return true

	default:
		return false
	}
}
