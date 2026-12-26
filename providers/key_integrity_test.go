package providers

import (
	"testing"
)

func keyIntegrityFixture(
	availability KeyAvailability,
	storage KeyStorage,
	status PrivateKeyStatus,
	consistency KeyMetadataConsistency,
) PrivateKeyAssessment {
	result := PrivateKeyAssessment{
		Evidence: EvidenceProviderAPI,

		Availability: availability,
		Storage:      storage,
		Status:       status,
		Consistency:  consistency,

		Possession:         VerificationNotEvaluated,
		RenewalEligibility: VerificationNotEvaluated,
	}

	switch availability {
	case KeyAvailable:
		result.ReportedHasPrivateKey =
			cryptoTestPointer(true)

	case KeyUnavailable:
		result.ReportedHasPrivateKey =
			cryptoTestPointer(false)
	}

	return result
}

func TestKeyIntegrityValidMatrix(t *testing.T) {
	cases := []struct {
		availability KeyAvailability
		storage      KeyStorage
		status       PrivateKeyStatus
		consistency  KeyMetadataConsistency
	}{
		{
			KeyAvailable,
			KeyStorageStored,
			PrivateKeyStored,
			KeyMetadataConsistent,
		},
		{
			KeyAvailable,
			KeyStorageExternal,
			PrivateKeyExternal,
			KeyMetadataIndeterminate,
		},
		{
			KeyAvailable,
			KeyStorageHardware,
			PrivateKeyHardware,
			KeyMetadataIndeterminate,
		},
		{
			KeyAvailable,
			KeyStorageUnknown,
			PrivateKeyAvailable,
			KeyMetadataIndeterminate,
		},
		{
			KeyAvailable,
			KeyStorageUnrecognized,
			PrivateKeyAvailable,
			KeyMetadataIndeterminate,
		},
		{
			KeyUnavailable,
			KeyStorageStored,
			PrivateKeyInconsistent,
			KeyMetadataInconsistent,
		},
		{
			KeyUnavailable,
			KeyStorageExternal,
			PrivateKeyExternal,
			KeyMetadataConsistent,
		},
		{
			KeyUnavailable,
			KeyStorageHardware,
			PrivateKeyUnavailable,
			KeyMetadataIndeterminate,
		},
		{
			KeyUnavailable,
			KeyStorageUnknown,
			PrivateKeyUnavailable,
			KeyMetadataIndeterminate,
		},
		{
			KeyUnavailable,
			KeyStorageUnrecognized,
			PrivateKeyUnavailable,
			KeyMetadataIndeterminate,
		},
	}

	for _, storage := range []KeyStorage{
		KeyStorageStored,
		KeyStorageExternal,
		KeyStorageHardware,
		KeyStorageUnknown,
		KeyStorageUnrecognized,
	} {
		cases = append(cases, struct {
			availability KeyAvailability
			storage      KeyStorage
			status       PrivateKeyStatus
			consistency  KeyMetadataConsistency
		}{
			KeyUnknown,
			storage,
			PrivateKeyUnknown,
			KeyMetadataIndeterminate,
		})
	}

	for _, tc := range cases {
		assessment := keyIntegrityFixture(
			tc.availability,
			tc.storage,
			tc.status,
			tc.consistency,
		)

		if err := assessment.ValidateIntegrity(); err != nil {
			t.Fatalf(
				"Valid key combination rejected: %s/%s/%s",
				tc.availability,
				tc.storage,
				tc.status,
			)
		}
	}

	t.Logf(
		"Valid private key combinations: %d",
		len(cases),
	)
}

func TestKeyIntegrityInvalidStates(t *testing.T) {
	cases := []struct {
		name         string
		availability KeyAvailability
		storage      KeyStorage
		status       PrivateKeyStatus
		consistency  KeyMetadataConsistency
	}{
		{
			"stored_but_unavailable",
			KeyUnavailable,
			KeyStorageStored,
			PrivateKeyStored,
			KeyMetadataConsistent,
		},
		{
			"stored_but_unknown",
			KeyUnknown,
			KeyStorageStored,
			PrivateKeyStored,
			KeyMetadataConsistent,
		},
		{
			"available_but_unavailable_status",
			KeyAvailable,
			KeyStorageStored,
			PrivateKeyUnavailable,
			KeyMetadataConsistent,
		},
		{
			"external_claims_stored",
			KeyAvailable,
			KeyStorageExternal,
			PrivateKeyStored,
			KeyMetadataConsistent,
		},
		{
			"hardware_claims_stored",
			KeyAvailable,
			KeyStorageHardware,
			PrivateKeyStored,
			KeyMetadataConsistent,
		},
		{
			"unknown_storage_claims_stored",
			KeyAvailable,
			KeyStorageUnknown,
			PrivateKeyStored,
			KeyMetadataConsistent,
		},
		{
			"unknown_availability_claims_external",
			KeyUnknown,
			KeyStorageExternal,
			PrivateKeyExternal,
			KeyMetadataConsistent,
		},
		{
			"concealed_storage_conflict",
			KeyUnavailable,
			KeyStorageStored,
			PrivateKeyUnavailable,
			KeyMetadataIndeterminate,
		},
		{
			"external_claims_hardware",
			KeyAvailable,
			KeyStorageExternal,
			PrivateKeyHardware,
			KeyMetadataConsistent,
		},
		{
			"hardware_claims_available_when_unavailable",
			KeyUnavailable,
			KeyStorageHardware,
			PrivateKeyHardware,
			KeyMetadataIndeterminate,
		},
		{
			"unknown_storage_claims_consistent",
			KeyAvailable,
			KeyStorageUnknown,
			PrivateKeyAvailable,
			KeyMetadataConsistent,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assessment := keyIntegrityFixture(
				tc.availability,
				tc.storage,
				tc.status,
				tc.consistency,
			)

			if assessment.ValidateIntegrity() == nil {
				t.Fatal("Contradictory key assessment accepted")
			}
		})
	}
}

func TestKeyIntegrityCandidateAuthorization(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*PrivateKeyAssessment)
	}{
		{
			"archived",
			func(a *PrivateKeyAssessment) {
				a.Archived = cryptoTestPointer(true)
			},
		},
		{
			"revoked",
			func(a *PrivateKeyAssessment) {
				a.Revoked = cryptoTestPointer(true)
			},
		},
		{
			"verified_possession",
			func(a *PrivateKeyAssessment) {
				a.Possession = VerificationPassed
			},
		},
		{
			"exportable",
			func(a *PrivateKeyAssessment) {
				a.Exportable = cryptoTestPointer(true)
			},
		},
		{
			"renewal_authorized",
			func(a *PrivateKeyAssessment) {
				a.RenewalEligibility = VerificationPassed
			},
		},
		{
			"missing_archive_status",
			func(a *PrivateKeyAssessment) {
				a.Archived = nil
			},
		},
		{
			"missing_revocation_status",
			func(a *PrivateKeyAssessment) {
				a.Revoked = nil
			},
		},
		{
			"malformed_source",
			func(a *PrivateKeyAssessment) {
				a.ReportedSource =
					cryptoTestPointer("issued\ninvalid")
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assessment := canonicalKeyFixture()

			tc.modify(&assessment)

			if assessment.ValidateIntegrity() == nil {
				t.Fatal("Unauthorized key assessment accepted")
			}
		})
	}
}

func TestKeyIntegrityConservativeCandidate(t *testing.T) {
	assessment := canonicalKeyFixture()

	assessment.ProviderKeyCandidate = false

	if err := assessment.ValidateIntegrity(); err != nil {
		t.Fatal("Conservative key candidacy rejected")
	}
}
