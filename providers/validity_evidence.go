package providers

// equalValidity compares intervals without depending
// on their original timezone representation.
func equalValidity(
	first, second *CertificateValidity,
) bool {
	if first == nil || second == nil {
		return first == nil && second == nil
	}

	return first.Evidence == second.Evidence &&
		first.NotBefore.Equal(second.NotBefore) &&
		first.NotAfter.Equal(second.NotAfter)
}

// validateValidityEvidence checks independently
// retained validity intervals and their provenance.
//
// Retaining provider-reported validity does not
// authorize its use as an effective fallback.
func (d CertificateDetails) validateValidityEvidence() error {
	if d.ReportedValidityText != nil &&
		d.Reported == nil {

		return ErrInvalidProvenance
	}

	evidence := []struct {
		validity *CertificateValidity
		metadata *CertificateMetadata
		source   EvidenceSource
	}{
		{
			d.ReportedValidity,
			d.Reported,
			EvidenceProviderAPI,
		},
		{
			d.InspectedValidity,
			d.Inspected,
			EvidenceCertificateDER,
		},
		{
			d.ObservedValidity,
			d.Observed,
			EvidenceTLSObservation,
		},
	}

	for _, item := range evidence {
		if item.validity == nil {
			continue
		}

		if item.metadata == nil ||
			item.metadata.Evidence != item.source ||
			item.validity.Evidence != item.source {

			return ErrInvalidProvenance
		}

		if err := item.validity.Validate(); err != nil {
			return err
		}
	}

	if d.InspectedValidity != nil &&
		d.Inspection != nil &&
		!d.Inspection.UsableDER() {

		return ErrInvalidProvenance
	}

	// A successfully established DER interval must
	// not be replaced by an API interval.
	if d.InspectedValidity != nil {
		if !equalValidity(
			d.Validity,
			d.InspectedValidity,
		) {
			return ErrInvalidProvenance
		}
	}

	// When source-specific evidence is retained,
	// the effective interval must agree with it.
	if d.Validity != nil {
		for _, item := range evidence {
			if item.validity == nil ||
				item.source != d.Validity.Evidence {

				continue
			}

			if !equalValidity(
				d.Validity,
				item.validity,
			) {
				return ErrInvalidValidity
			}
		}
	}

	return nil
}
