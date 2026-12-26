package ucmadapter

import (
	"errors"
	"slices"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

var ErrInvalidAssessmentParameters = errors.New(
	"invalid certificate assessment parameters",
)

func translateEvidence(
	source ucm.ValiditySource,
) (providers.EvidenceSource, error) {
	switch source {
	case ucm.ValiditySourceAPI:
		return providers.EvidenceProviderAPI, nil

	case ucm.ValiditySourceDER:
		return providers.EvidenceCertificateDER, nil

	case ucm.ValiditySourceUnknown:
		return providers.EvidenceUnknown, nil

	default:
		return providers.EvidenceUnknown,
			ErrInvalidCertificateRecord
	}
}

// translateRevocation preserves provider-reported evidence.
// It never performs or implies an independent OCSP/CRL check.
func translateRevocation(
	certificate ucm.Certificate,
) *providers.RevocationAssessment {
	result := &providers.RevocationAssessment{
		Evidence: providers.EvidenceProviderAPI,

		Revoked: pointer(certificate.Revoked),

		ReportedReason: copyOptional(
			certificate.RevokeReason,
		),
	}

	result.ReportedAtText = copyOptional(
		certificate.RevokedAt,
	)

	if certificate.RevokedAt != nil {
		timestamp, err := certificate.RevocationTime()

		if err == nil {
			result.ReportedAt = pointer(timestamp.UTC())
		} else {
			result.Warnings = append(
				result.Warnings,
				"Reported revocation timestamp is invalid",
			)
		}
	}

	// Preserve contradictory provider metadata
	// without promoting it to verified revocation.
	if !certificate.Revoked &&
		(certificate.RevokedAt != nil ||
			certificate.RevokeReason != nil) {

		result.Warnings = append(
			result.Warnings,
			"Revocation details reported for a certificate not marked revoked",
		)
	}

	return result
}

// translateHealth reuses the qualified UCM evaluator.
// No expiration or lifecycle calculations are duplicated.
func translateHealth(
	certificate ucm.Certificate,
	now time.Time,
	policy ucm.HealthPolicy,
) (*providers.HealthAssessment, error) {
	assessment, err := certificate.HealthAt(
		now, policy,
	)

	if err != nil {
		return nil, ErrInvalidAssessmentParameters
	}

	// This adapter must not imply independent trust.
	if assessment.TrustVerified ||
		assessment.RevocationSource != "ucm_api" {

		return nil, ErrInvalidCertificateRecord
	}

	source, err := translateEvidence(
		assessment.ValiditySource,
	)

	if err != nil {
		return nil, err
	}

	result := &providers.HealthAssessment{
		Thresholds: &providers.HealthThresholds{
			Warning:  policy.WarningThreshold,
			Critical: policy.CriticalThreshold,
		},

		Status: providers.HealthStatus(
			assessment.Status,
		),

		Severity: providers.HealthSeverity(
			assessment.Severity,
		),

		EvaluatedAt: assessment.EvaluatedAt.UTC(),

		ValiditySource: source,

		ValidityConsistency: pointer(
			providers.ComparisonStatus(
				assessment.ValidityConsistency,
			),
		),

		DaysRemaining: copyOptional(
			assessment.DaysRemaining,
		),

		UpstreamStatus: optionalText(
			assessment.UpstreamStatus,
		),

		Archived: pointer(
			assessment.Archived,
		),

		Revocation: translateRevocation(
			certificate,
		),

		Reason: optionalText(
			assessment.Reason,
		),

		Warnings: slices.Clone(
			assessment.Warnings,
		),
	}

	if err := result.Validate(); err != nil {
		return nil, ErrInvalidCertificateRecord
	}

	return result, nil
}

// translatePrivateKey preserves availability metadata,
// not private key material or operational authorization.
func translatePrivateKey(
	certificate ucm.Certificate,
) (*providers.PrivateKeyAssessment, error) {
	assessment := certificate.PrivateKey()

	if assessment.PossessionVerified ||
		assessment.Exportable != nil ||
		assessment.RenewalEligibility != "not_evaluated" {

		return nil, ErrInvalidCertificateRecord
	}

	result := &providers.PrivateKeyAssessment{
		Evidence: providers.EvidenceProviderAPI,

		Status: providers.PrivateKeyStatus(
			assessment.Status,
		),

		Availability: providers.KeyAvailability(
			assessment.Availability,
		),

		Storage: providers.KeyStorage(
			assessment.Storage,
		),

		Consistency: providers.KeyMetadataConsistency(
			assessment.Consistency,
		),

		ReportedHasPrivateKey: copyOptional(
			assessment.ReportedHasPrivateKey,
		),

		ReportedLocation: safeCryptoText(
			assessment.ReportedLocation,
		),

		ReportedSource: safeCryptoText(
			assessment.Source,
		),

		Archived: pointer(
			assessment.Archived,
		),

		Revoked: pointer(
			assessment.Revoked,
		),

		ProviderKeyCandidate: assessment.ProviderKeyCandidate,

		Possession: providers.VerificationNotEvaluated,

		RenewalEligibility: providers.VerificationNotEvaluated,

		Warnings: slices.Clone(
			assessment.Warnings,
		),
	}

	if assessment.ReportedLocation != "" &&
		result.ReportedLocation == nil {

		result.Warnings = append(
			result.Warnings,
			"Malformed private key location omitted",
		)
	}

	if assessment.Source != "" &&
		result.ReportedSource == nil {

		result.Warnings = append(
			result.Warnings,
			"Malformed private key source omitted",
		)
	}

	if err := result.Validate(); err != nil {
		return nil, ErrInvalidCertificateRecord
	}

	return result, nil
}

// translateComparison preserves exact comparison
// results and independently owned property collections.
func translateComparison(
	assessment *ucm.MetadataComparison,
) (*providers.MetadataComparison, error) {
	if assessment == nil {
		return nil, nil
	}

	result := &providers.MetadataComparison{
		Compared:      assessment.Compared,
		Matched:       assessment.Matched,
		Mismatched:    assessment.Mismatched,
		Unavailable:   assessment.Unavailable,
		NotApplicable: assessment.NotApplicable,
	}

	if assessment.Properties != nil {
		result.Properties = make(
			[]providers.PropertyComparison,
			0,
			len(assessment.Properties),
		)
	}

	for _, property := range assessment.Properties {
		result.Properties = append(
			result.Properties,
			providers.PropertyComparison{
				Property: property.Property,

				Status: providers.ComparisonStatus(
					property.Status,
				),
			},
		)
	}

	if err := result.Validate(); err != nil {
		return nil, ErrInvalidCertificateRecord
	}

	return result, nil
}

// translateCompleteCertificate attaches the qualified
// assessments to the existing metadata translation.
//
// No partial record is returned when translation fails.
func translateCompleteCertificate(
	identity providers.ProviderIdentity,
	certificate ucm.Certificate,
	now time.Time,
	policy ucm.HealthPolicy,
) (providers.CertificateRecord, error) {
	var zero providers.CertificateRecord

	if now.IsZero() || policy.Validate() != nil {
		return zero, ErrInvalidAssessmentParameters
	}

	record, err := translateCertificate(
		identity,
		certificate,
	)

	if err != nil {
		return zero, err
	}

	details := record.Details

	if err := attachValidityEvidence(
		details,
		certificate,
	); err != nil {
		return zero, err
	}

	details.Health, err = translateHealth(
		certificate,
		now,
		policy,
	)

	if err != nil {
		return zero, err
	}

	details.PrivateKey, err = translatePrivateKey(
		certificate,
	)

	if err != nil {
		return zero, err
	}

	details.Comparison, err = translateComparison(
		certificate.MetadataComparison,
	)

	if err != nil {
		return zero, err
	}

	details.Trust = &providers.TrustAssessment{
		Evidence: providers.EvidenceUnknown,
		Chain:    providers.VerificationNotEvaluated,
		Hostname: providers.VerificationNotEvaluated,
	}

	if err := record.Validate(); err != nil {
		return zero, ErrInvalidCertificateRecord
	}

	if err := record.Details.ValidateAssessmentIntegrity(); err != nil {
		return zero, ErrInvalidCertificateRecord
	}

	return record, nil
}
