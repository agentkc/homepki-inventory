package ucm

import "testing"

func TestPrivateKeyClassification(t *testing.T) {
	cases := []struct {
		name         string
		cert         Certificate
		status       PrivateKeyStatus
		availability KeyAvailability
		storage      KeyStorage
		consistency  KeyMetadataConsistency
		candidate    bool
	}{
		{
			"stored-available",
			Certificate{
				HasPrivateKey:      boolPointer(true),
				PrivateKeyLocation: "stored",
			},
			PrivateKeyStored,
			KeyAvailable,
			KeyStorageStored,
			KeyMetadataConsistent,
			true,
		},
		{
			"external-csr-conflict",
			Certificate{
				HasPrivateKey:      boolPointer(false),
				PrivateKeyLocation: "stored",
				Source:             "upload",
			},
			PrivateKeyInconsistent,
			KeyUnavailable,
			KeyStorageStored,
			KeyMetadataInconsistent,
			false,
		},
		{
			"stored-availability-unknown",
			Certificate{
				PrivateKeyLocation: "stored",
			},
			PrivateKeyUnknown,
			KeyUnknown,
			KeyStorageStored,
			KeyMetadataIndeterminate,
			false,
		},
		{
			"metadata-missing",
			Certificate{},
			PrivateKeyUnknown,
			KeyUnknown,
			KeyStorageUnknown,
			KeyMetadataIndeterminate,
			false,
		},
		{
			"available-location-unknown",
			Certificate{
				HasPrivateKey: boolPointer(true),
			},
			PrivateKeyAvailable,
			KeyAvailable,
			KeyStorageUnknown,
			KeyMetadataIndeterminate,
			false,
		},
		{
			"explicitly-unavailable",
			Certificate{
				HasPrivateKey: boolPointer(false),
			},
			PrivateKeyUnavailable,
			KeyUnavailable,
			KeyStorageUnknown,
			KeyMetadataIndeterminate,
			false,
		},
		{
			"external-unavailable",
			Certificate{
				HasPrivateKey:      boolPointer(false),
				PrivateKeyLocation: "external",
			},
			PrivateKeyExternal,
			KeyUnavailable,
			KeyStorageExternal,
			KeyMetadataConsistent,
			false,
		},
		{
			"external-reported-available",
			Certificate{
				HasPrivateKey:      boolPointer(true),
				PrivateKeyLocation: "external",
			},
			PrivateKeyExternal,
			KeyAvailable,
			KeyStorageExternal,
			KeyMetadataIndeterminate,
			false,
		},
		{
			"hardware-reported-available",
			Certificate{
				HasPrivateKey:      boolPointer(true),
				PrivateKeyLocation: "hsm",
			},
			PrivateKeyHardware,
			KeyAvailable,
			KeyStorageHardware,
			KeyMetadataIndeterminate,
			false,
		},
		{
			"hardware-unavailable",
			Certificate{
				HasPrivateKey:      boolPointer(false),
				PrivateKeyLocation: "hardware-backed",
			},
			PrivateKeyUnavailable,
			KeyUnavailable,
			KeyStorageHardware,
			KeyMetadataIndeterminate,
			false,
		},
		{
			"unknown-storage-token",
			Certificate{
				HasPrivateKey:      boolPointer(true),
				PrivateKeyLocation: "future-storage",
			},
			PrivateKeyAvailable,
			KeyAvailable,
			KeyStorageUnrecognized,
			KeyMetadataIndeterminate,
			false,
		},
		{
			"normalized-storage",
			Certificate{
				HasPrivateKey:      boolPointer(true),
				PrivateKeyLocation: " STORED ",
			},
			PrivateKeyStored,
			KeyAvailable,
			KeyStorageStored,
			KeyMetadataConsistent,
			true,
		},
		{
			"revoked-stored-key",
			Certificate{
				HasPrivateKey:      boolPointer(true),
				PrivateKeyLocation: "stored",
				Revoked:            true,
			},
			PrivateKeyStored,
			KeyAvailable,
			KeyStorageStored,
			KeyMetadataConsistent,
			false,
		},
		{
			"archived-stored-key",
			Certificate{
				HasPrivateKey:      boolPointer(true),
				PrivateKeyLocation: "stored",
				Archived:           true,
			},
			PrivateKeyStored,
			KeyAvailable,
			KeyStorageStored,
			KeyMetadataConsistent,
			false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.cert.PrivateKey()

			if got.Status != tc.status {
				t.Errorf("status=%s want=%s",
					got.Status, tc.status)
			}

			if got.Availability != tc.availability {
				t.Errorf("availability=%s want=%s",
					got.Availability, tc.availability)
			}

			if got.Storage != tc.storage {
				t.Errorf("storage=%s want=%s",
					got.Storage, tc.storage)
			}

			if got.Consistency != tc.consistency {
				t.Errorf("consistency=%s want=%s",
					got.Consistency, tc.consistency)
			}

			if got.ProviderKeyCandidate != tc.candidate {
				t.Error("Incorrect provider key candidate classification")
			}

			if got.PossessionVerified ||
				got.Exportable != nil ||
				got.RenewalEligibility != "not_evaluated" {

				t.Error("Unverified private key capabilities asserted")
			}

			if got.ReportedLocation != tc.cert.PrivateKeyLocation ||
				got.Source != tc.cert.Source {

				t.Error("Original metadata was not preserved")
			}

			if got.Archived != tc.cert.Archived ||
				got.Revoked != tc.cert.Revoked {

				t.Error("Lifecycle metadata was not preserved")
			}
		})
	}
}

func TestPrivateKeyMetadataIsolation(t *testing.T) {
	cert := Certificate{
		HasPrivateKey:      boolPointer(true),
		PrivateKeyLocation: "stored",
	}

	result := cert.PrivateKey()

	if result.ReportedHasPrivateKey == nil {
		t.Fatal("Original availability missing")
	}

	*result.ReportedHasPrivateKey = false

	if cert.HasPrivateKey == nil || !*cert.HasPrivateKey {
		t.Fatal("Assessment mutated original certificate")
	}
}

func TestPrivateKeyConflictWarning(t *testing.T) {
	cert := Certificate{
		HasPrivateKey:      boolPointer(false),
		PrivateKeyLocation: "stored",
	}

	result := cert.PrivateKey()

	if result.Consistency != KeyMetadataInconsistent ||
		len(result.Warnings) == 0 ||
		result.ProviderKeyCandidate {

		t.Fatal("Private key metadata conflict not safely handled")
	}
}
