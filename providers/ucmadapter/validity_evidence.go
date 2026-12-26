package ucmadapter

import (
	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

// attachValidityEvidence preserves independently
// available source-specific intervals.
//
// The qualified UCM evaluator remains responsible
// for selecting effective validity.
func attachValidityEvidence(
	details *providers.CertificateDetails,
	certificate ucm.Certificate,
) error {
	details.ReportedValidityText =
		&providers.ReportedValidityText{
			NotBefore: certificate.ValidFrom,
			NotAfter:  certificate.ValidTo,
		}

	reported, err := certificate.ValidityPeriod()

	if err == nil {
		details.ReportedValidity =
			&providers.CertificateValidity{
				Evidence:  providers.EvidenceProviderAPI,
				NotBefore: reported.NotBefore.UTC(),
				NotAfter:  reported.NotAfter.UTC(),
			}

		if err := details.ReportedValidity.Validate(); err != nil {
			return ErrInvalidCertificateRecord
		}
	}

	// Never promote unusable inspection timestamps
	// into independently established validity evidence.
	if details.Inspection == nil ||
		!details.Inspection.UsableDER() {

		return nil
	}

	actual := certificate.Inspection

	if actual == nil ||
		actual.NotBefore == nil ||
		actual.NotAfter == nil {

		return nil
	}

	inspected := &providers.CertificateValidity{
		Evidence:  providers.EvidenceCertificateDER,
		NotBefore: actual.NotBefore.UTC(),
		NotAfter:  actual.NotAfter.UTC(),
	}

	if err := inspected.Validate(); err != nil {
		return nil
	}

	details.InspectedValidity = inspected

	return nil
}
