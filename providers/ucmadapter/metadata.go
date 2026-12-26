// Package ucmadapter translates qualified UCM inventory
// records into the HomePKI provider-neutral model.
package ucmadapter

import (
	"errors"
	"slices"
	"strconv"
	"strings"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

var ErrInvalidCertificateRecord = errors.New(
	"invalid UCM certificate record",
)

func pointer[T any](value T) *T {
	return &value
}

func optionalText(value string) *string {
	if value == "" {
		return nil
	}

	return pointer(value)
}

func canonicalFingerprint(
	value string,
) (*providers.FingerprintSHA256, error) {
	if value == "" {
		return nil, nil
	}

	normalized := strings.ToLower(
		strings.ReplaceAll(
			strings.TrimSpace(value),
			":",
			"",
		),
	)

	fingerprint := providers.FingerprintSHA256(
		normalized,
	)

	if err := fingerprint.Validate(); err != nil {
		return nil, ErrInvalidCertificateRecord
	}

	return &fingerprint, nil
}

// reportedMetadata preserves the provider's claims.
//
// Missing SAN information remains nil. Explicit empty
// SAN collections remain non-nil empty collections.
func reportedMetadata(
	certificate ucm.Certificate,
) (*providers.CertificateMetadata, error) {
	fingerprint, err := canonicalFingerprint(
		certificate.Fingerprint,
	)

	if err != nil {
		return nil, err
	}

	result := &providers.CertificateMetadata{
		Evidence: providers.EvidenceProviderAPI,

		CommonName:   optionalText(certificate.CommonName),
		Subject:      optionalText(certificate.Subject),
		Issuer:       optionalText(certificate.Issuer),
		SerialNumber: optionalText(certificate.SerialNumber),

		Fingerprint: fingerprint,

		SANs: providers.SubjectAlternativeNames{
			DNSNames: slices.Clone(
				certificate.DNSNames,
			),
			IPAddresses: slices.Clone(
				certificate.IPAddresses,
			),
			EmailAddresses: slices.Clone(
				certificate.EmailAddresses,
			),
			URIs: slices.Clone(
				certificate.URIs,
			),
			UPNs: slices.Clone(
				certificate.UPNs,
			),
		},
	}

	return result, nil
}

// inspectedSANs distinguishes a successfully inspected
// empty SAN collection from unavailable provider claims.
func inspectedSANs(values []string) []string {
	if values == nil {
		return []string{}
	}

	return slices.Clone(values)
}

func inspectionMetadata(
	actual *ucm.CertificateInspection,
) (
	*providers.InspectionAssessment,
	*providers.CertificateMetadata,
	error,
) {
	if actual == nil {
		return nil, nil, nil
	}

	assessment := &providers.InspectionAssessment{
		Status: providers.InspectionStatus(
			actual.Status,
		),

		FingerprintVerified: actual.FingerprintVerified,
		X509Parsed:          actual.X509Parsed,

		Warnings: slices.Clone(actual.Warnings),
	}

	if actual.DERSize < 0 {
		return nil, nil, ErrInvalidCertificateRecord
	}

	if actual.DERSize > 0 {
		assessment.DERSize = pointer(actual.DERSize)
	}

	if err := assessment.Validate(); err != nil {
		return nil, nil, ErrInvalidCertificateRecord
	}

	// Failed or incomplete inspection must not
	// populate independently extracted metadata.
	if !assessment.UsableDER() {
		return assessment, nil, nil
	}

	fingerprint, err := canonicalFingerprint(
		actual.Fingerprint,
	)

	if err != nil || fingerprint == nil {
		return nil, nil, ErrInvalidCertificateRecord
	}

	metadata := &providers.CertificateMetadata{
		Evidence: providers.EvidenceCertificateDER,

		// An inspected empty common name is known
		// to be absent, rather than unavailable.
		CommonName: pointer(actual.CommonName),

		Subject:      pointer(actual.Subject),
		Issuer:       pointer(actual.Issuer),
		SerialNumber: optionalText(actual.SerialNumber),

		Fingerprint: fingerprint,

		SANs: providers.SubjectAlternativeNames{
			DNSNames:       inspectedSANs(actual.DNSNames),
			IPAddresses:    inspectedSANs(actual.IPAddresses),
			EmailAddresses: inspectedSANs(actual.EmailAddresses),
			URIs:           inspectedSANs(actual.URIs),
			UPNs:           inspectedSANs(actual.UPNs),
		},
	}

	return assessment, metadata, nil
}

// translateValidity reuses the qualified UCM validity
// evaluator rather than implementing another parser.
//
// Invalid or unavailable validity is represented as nil.
// The adapter never manufactures an interval.
func translateValidity(
	certificate ucm.Certificate,
) (*providers.CertificateValidity, error) {
	assessment, err := certificate.EffectiveValidity()

	if err != nil || assessment.Period == nil {
		return nil, nil
	}

	var source providers.EvidenceSource

	switch assessment.Source {
	case ucm.ValiditySourceAPI:
		source = providers.EvidenceProviderAPI

	case ucm.ValiditySourceDER:
		source = providers.EvidenceCertificateDER

	default:
		return nil, ErrInvalidCertificateRecord
	}

	result := &providers.CertificateValidity{
		Evidence:  source,
		NotBefore: assessment.Period.NotBefore.UTC(),
		NotAfter:  assessment.Period.NotAfter.UTC(),
	}

	if err := result.Validate(); err != nil {
		return nil, ErrInvalidCertificateRecord
	}

	return result, nil
}

// translateCertificate creates an independently owned
// canonical record from a qualified UCM inventory record.
//
// Further assessments are attached in subsequent phases.
func translateCertificate(
	identity providers.ProviderIdentity,
	certificate ucm.Certificate,
) (providers.CertificateRecord, error) {
	var zero providers.CertificateRecord

	if identity.Validate() != nil ||
		identity.Kind != providers.KindUCM ||
		certificate.ID <= 0 {

		return zero, ErrInvalidCertificateRecord
	}

	reported, err := reportedMetadata(certificate)

	if err != nil {
		return zero, err
	}

	inspection, inspected, err := inspectionMetadata(
		certificate.Inspection,
	)

	if err != nil {
		return zero, err
	}

	// A usable UCM inspection must remain consistent
	// with the independently verified fingerprint.
	if inspected != nil {
		if reported.Fingerprint == nil ||
			inspected.Fingerprint == nil ||
			*reported.Fingerprint != *inspected.Fingerprint {

			return zero, ErrInvalidCertificateRecord
		}
	}

	validity, err := translateValidity(certificate)

	if err != nil {
		return zero, err
	}

	record := providers.CertificateRecord{
		Identity: providers.RecordIdentity{
			ProviderID: identity.InstanceID,
			RecordID: strconv.FormatInt(
				certificate.ID,
				10,
			),
		},

		Source: providers.SourceCAInventory,

		Details: &providers.CertificateDetails{
			Reported:   reported,
			Inspected:  inspected,
			Inspection: inspection,
			Validity:   validity,
		},
	}

	if err := attachCryptography(
		record.Details, certificate,
	); err != nil {
		return zero, err
	}

	if err := record.Validate(); err != nil {
		return zero, ErrInvalidCertificateRecord
	}

	return record, nil
}
