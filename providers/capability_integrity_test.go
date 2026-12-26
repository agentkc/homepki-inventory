package providers

import (
	"context"
	"errors"
	"testing"
)

func TestCapabilityIntegrityPrivateKeyRevocation(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	provider.capabilities = CapabilitySet{
		CapabilityInventory,
		CapabilityPrivateKeyMetadata,
	}

	assessment := canonicalKeyFixture()

	record := dispatchRecord("ucm-lab", "42")

	record.Details = &CertificateDetails{
		Reported: &CertificateMetadata{
			Evidence: EvidenceProviderAPI,
		},
		PrivateKey: &assessment,
	}

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		return []CertificateRecord{record}, nil
	}

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if records != nil ||
		!errors.Is(err, ErrInventoryCapabilityViolation) {

		t.Fatal("Undeclared revocation metadata accepted")
	}

	provider.capabilities = append(
		provider.capabilities,
		CapabilityRevocationMetadata,
	)

	// Construct a new registry because registered
	// capability snapshots must remain immutable.
	service = dispatchService(t, provider)

	records, err = service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if err != nil || len(records) != 1 {
		t.Fatal("Declared revocation metadata rejected")
	}
}

func comparisonIntegrityFixture() CertificateDetails {
	details := integrityFixture()

	details.Inspected.Cryptography =
		&CryptographicMetadata{
			Family:              AlgorithmRSA,
			AlgorithmIdentified: cryptoTestPointer(true),
			NativeKeySupported:  cryptoTestPointer(true),
		}

	details.Comparison = &MetadataComparison{
		Compared: 1,
		Matched:  1,

		Properties: []PropertyComparison{
			{
				Property: "common_name",
				Status:   ComparisonMatch,
			},
		},
	}

	details.Inspection.Status =
		InspectionMetadataVerified

	return details
}

func TestCapabilityIntegrityVerifiedComparison(t *testing.T) {
	details := comparisonIntegrityFixture()

	if err := details.ValidateAssessmentIntegrity(); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		modify func(*CertificateDetails)
	}{
		{
			"missing_comparison",
			func(d *CertificateDetails) {
				d.Comparison = nil
			},
		},
		{
			"empty_comparison",
			func(d *CertificateDetails) {
				d.Comparison = &MetadataComparison{}
			},
		},
		{
			"comparison_mismatch",
			func(d *CertificateDetails) {
				d.Comparison.Matched = 0
				d.Comparison.Mismatched = 1

				d.Comparison.Properties[0].Status =
					ComparisonMismatch
			},
		},
		{
			"comparison_unavailable",
			func(d *CertificateDetails) {
				d.Comparison.Properties = append(
					d.Comparison.Properties,
					PropertyComparison{
						Property: "upn_sans",
						Status:   ComparisonUnavailable,
					},
				)

				d.Comparison.Unavailable = 1
			},
		},
		{
			"unsupported_native_algorithm",
			func(d *CertificateDetails) {
				d.Inspected.Cryptography.NativeKeySupported =
					cryptoTestPointer(false)
			},
		},
		{
			"missing_crypto_evidence",
			func(d *CertificateDetails) {
				d.Inspected.Cryptography = nil
			},
		},
		{
			"inspection_warnings",
			func(d *CertificateDetails) {
				d.Inspection.Warnings = []string{
					"Inspection incomplete",
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			details := comparisonIntegrityFixture()

			tc.modify(&details)

			if details.ValidateAssessmentIntegrity() == nil {
				t.Fatal("Contradictory verified status accepted")
			}
		})
	}
}

func TestCapabilityIntegrityMismatchComparison(t *testing.T) {
	details := comparisonIntegrityFixture()

	details.Inspection.Status =
		InspectionMetadataMismatch

	if details.ValidateAssessmentIntegrity() == nil {
		t.Fatal("Mismatch status without mismatch accepted")
	}

	details.Comparison.Matched = 0
	details.Comparison.Mismatched = 1

	details.Comparison.Properties[0].Status =
		ComparisonMismatch

	if err := details.ValidateAssessmentIntegrity(); err != nil {
		t.Fatal("Valid mismatch assessment rejected")
	}
}

func TestCapabilityIntegrityInvalidLaterKeyRecord(t *testing.T) {
	provider := dispatchFixture("ucm-lab")

	provider.capabilities = CapabilitySet{
		CapabilityInventory,
		CapabilityPrivateKeyMetadata,
		CapabilityRevocationMetadata,
	}

	valid := canonicalKeyFixture()

	invalid := keyIntegrityFixture(
		KeyAvailable,
		KeyStorageExternal,
		PrivateKeyStored,
		KeyMetadataConsistent,
	)

	provider.retrieve = func(context.Context) (
		[]CertificateRecord, error,
	) {
		first := dispatchRecord("ucm-lab", "1")
		second := dispatchRecord("ucm-lab", "2")

		first.Details = &CertificateDetails{
			Reported: &CertificateMetadata{
				Evidence: EvidenceProviderAPI,
			},
			PrivateKey: &valid,
		}

		second.Details = &CertificateDetails{
			Reported: &CertificateMetadata{
				Evidence: EvidenceProviderAPI,
			},
			PrivateKey: &invalid,
		}

		return []CertificateRecord{
			first, second,
		}, nil
	}

	service := dispatchService(t, provider)

	records, err := service.Inventory(
		context.Background(),
		"ucm-lab",
	)

	if records != nil ||
		!errors.Is(err, ErrInvalidInventoryRecord) {

		t.Fatal("Invalid key returned partial inventory")
	}

	if len(service.slots) != 0 ||
		len(service.providerSlots["ucm-lab"]) != 0 {

		t.Fatal("Key integrity rejection leaked slots")
	}
}
