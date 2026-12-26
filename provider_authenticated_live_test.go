package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
	"homepki.invalid/manager/providers/ucmadapter"
)

func authenticatedInventoryFixtureConfig(
	directory string,
) (providerConfig, infrastructureConfig) {
	infrastructure := emptyInfrastructureConfig()

	infrastructure.TrustProfiles =
		map[string]infrastructureTrustProfile{
			"transport-private": {
				Mode: infrastructureTrustPrivate,
				CABundleFile: filepath.Join(
					directory,
					"transport-root.pem",
				),
			},
		}

	configuration := emptyProviderConfig()

	configuration.Providers = []providerEnrollment{
		{
			ID:            "ucm-lab",
			Kind:          providers.KindUCM,
			Enabled:       true,
			Origin:        "https://localhost:8443",
			CredentialRef: "ucm-readonly",
			TrustProfile:  "transport-private",
			HealthPolicy: providerHealthPolicy{
				WarningHours:  720,
				CriticalHours: 168,
			},
		},
	}

	return configuration, infrastructure
}

// Validate the enrollment fixture without network
// access or genuine credentials.
func TestAuthenticatedInventoryFixtureContract(
	t *testing.T,
) {
	configuration, infrastructure :=
		authenticatedInventoryFixtureConfig(
			"/var/lib/homepki-auth-fixture",
		)

	encoded, err := json.Marshal(configuration)

	if err != nil {
		t.Fatal("Provider configuration encoding failed")
	}

	decoded, err := decodeProviderConfig(
		encoded,
		infrastructure,
	)

	if err != nil {
		t.Fatal("Authenticated enrollment fixture rejected")
	}

	if len(decoded.Providers) != 1 {
		t.Fatal("Unexpected provider enrollment count")
	}

	enrollment := decoded.Providers[0]

	if !enrollment.Enabled ||
		enrollment.ID != "ucm-lab" ||
		enrollment.Kind != providers.KindUCM ||
		enrollment.Origin != "https://localhost:8443" ||
		enrollment.CredentialRef != "ucm-readonly" ||
		enrollment.TrustProfile != "transport-private" {

		t.Fatal("Provider enrollment identity changed")
	}

	_, err = enrollment.HealthPolicy.policy()

	if err != nil {
		t.Fatal("Fixture health policy rejected")
	}

	t.Log("Authenticated enrollment fixture: PASS")
}

func TestLiveProtectedAuthenticatedInventory(
	t *testing.T,
) {
	if os.Getenv(
		"HOMEPKI_PROVIDER_AUTH_LAB_TEST",
	) != "1" {
		t.Skip("Protected authenticated laboratory test disabled")
	}

	if os.Geteuid() != 0 {
		t.Fatal("Protected laboratory execution requires root")
	}

	directory := os.Getenv(
		"HOMEPKI_PROVIDER_AUTH_LAB_DIR",
	)

	if directory == "" ||
		!filepath.IsAbs(directory) ||
		filepath.Clean(directory) != directory {

		t.Fatal("Invalid protected fixture directory")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		120*time.Second,
	)

	defer cancel()

	// The real credential may only be used with the
	// fixed loopback laboratory HTTPS origin.
	addresses, err := net.DefaultResolver.LookupIPAddr(
		ctx,
		"localhost",
	)

	if err != nil || len(addresses) == 0 {
		t.Fatal("Laboratory hostname resolution unavailable")
	}

	for _, address := range addresses {
		if !address.IP.IsLoopback() {
			t.Fatal("Laboratory hostname resolved outside loopback")
		}
	}

	configuration, infrastructure :=
		authenticatedInventoryFixtureConfig(directory)

	encoded, err := json.Marshal(configuration)

	if err != nil {
		t.Fatal("Provider configuration encoding failed")
	}

	configPath := filepath.Join(
		directory,
		"provider-config.json",
	)

	if err := os.WriteFile(
		configPath,
		encoded,
		0600,
	); err != nil {
		t.Fatal("Provider configuration fixture creation failed")
	}

	defer os.Remove(configPath)

	loaded, err := loadProviderConfig(
		ctx,
		configPath,
		false,
		infrastructure,
	)

	if err != nil || len(loaded.Providers) != 1 {
		t.Fatal("Provider configuration loading failed")
	}

	enrollment := loaded.Providers[0]

	if !enrollment.Enabled ||
		enrollment.ID != "ucm-lab" ||
		enrollment.Kind != providers.KindUCM ||
		enrollment.Origin != "https://localhost:8443" ||
		enrollment.CredentialRef != "ucm-readonly" ||
		enrollment.TrustProfile != "transport-private" {

		t.Fatal("Unexpected configured laboratory enrollment")
	}

	t.Log("Provider configuration loading: PASS")

	roots, err := loadProviderTrust(
		ctx,
		infrastructure,
		enrollment.TrustProfile,
	)

	if err != nil || roots == nil {
		t.Fatal("Protected provider trust loading failed")
	}

	// Reuse the previously qualified live fingerprint
	// assertion before consuming the real credential.
	assertLiveProviderTLSIdentity(t, roots)

	t.Log("Protected CA trust and live identity: PASS")

	policy, err := enrollment.HealthPolicy.policy()

	if err != nil {
		t.Fatal("Configured health policy rejected")
	}

	var client *ucm.Client

	err = loadProviderCredential(
		ctx,
		directory,
		enrollment.CredentialRef,
		func(credential []byte) error {
			created, err := ucm.New(
				enrollment.Origin,
				string(credential),
				roots,
			)

			if err != nil {
				return err
			}

			client = created

			return nil
		},
	)

	if client != nil {
		defer client.Close()
	}

	if err != nil || client == nil {
		t.Fatal("Protected credential consumption failed")
	}

	t.Log("Protected credential consumption: PASS")

	adapter, err := ucmadapter.New(
		enrollment.ID,
		client,
		policy,
	)

	if err != nil {
		t.Fatal("Canonical adapter construction failed")
	}

	registry, err := providers.NewRegistry(adapter)

	if err != nil || registry.Len() != 1 {
		t.Fatal("Provider registration failed")
	}

	descriptor, err := registry.Describe(enrollment.ID)

	if err != nil ||
		descriptor.Validate() != nil ||
		descriptor.Identity.InstanceID != enrollment.ID ||
		descriptor.Identity.Kind != providers.KindUCM ||
		len(descriptor.Capabilities) != 7 {

		t.Fatal("Registered provider descriptor invalid")
	}

	if !descriptor.Capabilities.Supports(
		providers.CapabilityInventory,
	) {
		t.Fatal("Inventory capability missing")
	}

	for _, forbidden := range []providers.Capability{
		providers.CapabilityTrustAssessment,
		providers.CapabilityEndpointInspection,
		"issue",
		"renew",
		"revoke",
		"private_key_export",
		"deploy",
	} {
		if descriptor.Capabilities.Supports(forbidden) {
			t.Fatal("Unsupported capability registered")
		}
	}

	t.Log("Read-only provider capability isolation: PASS")

	service, err := providers.NewInventoryService(registry)

	if err != nil {
		t.Fatal("Guarded inventory service construction failed")
	}

	records, err := service.Inventory(
		ctx,
		enrollment.ID,
	)

	if err != nil {
		t.Fatal("Authenticated laboratory inventory failed")
	}

	if len(records) != 13 {
		t.Fatalf(
			"Expected 13 laboratory records; received %d",
			len(records),
		)
	}

	t.Logf(
		"Authenticated canonical inventory: %d records",
		len(records),
	)

	seen := make(map[providers.RecordIdentity]bool)

	var (
		properties       int
		matched          int
		mismatched       int
		unavailable      int
		notApplicable    int
		derValidity      int
		storedKeys       int
		inconsistentKeys int
		revoked          int
		evaluatedAt      time.Time
	)

	for _, record := range records {
		if err := record.Validate(); err != nil {
			t.Fatal("Invalid canonical certificate record")
		}

		if record.Identity.ProviderID != enrollment.ID ||
			record.Source != providers.SourceCAInventory {

			t.Fatal("Unexpected record provenance")
		}

		if seen[record.Identity] {
			t.Fatal("Duplicate canonical certificate identity")
		}

		seen[record.Identity] = true

		d := record.Details

		if d == nil ||
			d.Reported == nil ||
			d.Inspected == nil ||
			d.Inspection == nil ||
			d.Validity == nil ||
			d.Health == nil ||
			d.PrivateKey == nil ||
			d.Comparison == nil ||
			d.Trust == nil {

			t.Fatal("Required canonical evidence missing")
		}

		if d.Observed != nil ||
			!d.Inspection.UsableDER() {

			t.Fatal("Incorrect certificate observation evidence")
		}

		if d.Reported.Fingerprint == nil ||
			d.Inspected.Fingerprint == nil ||
			*d.Reported.Fingerprint != *d.Inspected.Fingerprint {

			t.Fatal("Certificate fingerprint evidence mismatch")
		}

		if d.Validity.Evidence ==
			providers.EvidenceCertificateDER &&
			d.Health.ValiditySource ==
				providers.EvidenceCertificateDER {

			derValidity++
		}

		if evaluatedAt.IsZero() {
			evaluatedAt = d.Health.EvaluatedAt
		}

		if !d.Health.EvaluatedAt.Equal(evaluatedAt) {
			t.Fatal("Inconsistent inventory evaluation clock")
		}

		if d.Trust.EndpointTrusted() ||
			d.Trust.Evidence != providers.EvidenceUnknown ||
			d.Trust.Chain != providers.VerificationNotEvaluated ||
			d.Trust.Hostname != providers.VerificationNotEvaluated {

			t.Fatal("Transport trust promoted to certificate trust")
		}

		if d.PrivateKey.Possession !=
			providers.VerificationNotEvaluated ||
			d.PrivateKey.Exportable != nil ||
			d.PrivateKey.RenewalEligibility !=
				providers.VerificationNotEvaluated {

			t.Fatal("Unsupported private key authorization")
		}

		switch d.PrivateKey.Status {
		case providers.PrivateKeyStored:
			storedKeys++
		case providers.PrivateKeyInconsistent:
			inconsistentKeys++
		}

		if d.Health.Status == providers.HealthRevoked {
			revoked++

			if d.PrivateKey.ProviderKeyCandidate {
				t.Fatal("Revoked certificate became key candidate")
			}
		}

		properties += len(d.Comparison.Properties)
		matched += d.Comparison.Matched
		mismatched += d.Comparison.Mismatched
		unavailable += d.Comparison.Unavailable
		notApplicable += d.Comparison.NotApplicable
	}

	t.Logf("Unique certificate identities: %d", len(seen))
	t.Logf("DER validity records: %d", derValidity)
	t.Logf("Comparison properties: %d", properties)
	t.Logf("Matched properties: %d", matched)
	t.Logf("Mismatched properties: %d", mismatched)
	t.Logf("Unavailable properties: %d", unavailable)
	t.Logf("Not-applicable properties: %d", notApplicable)
	t.Logf("Stored key metadata: %d", storedKeys)
	t.Logf("Inconsistent key metadata: %d", inconsistentKeys)
	t.Logf("Revoked certificates: %d", revoked)

	if len(seen) != 13 ||
		derValidity != 13 ||
		properties != 195 ||
		matched != 162 ||
		mismatched != 0 ||
		unavailable != 20 ||
		notApplicable != 13 ||
		storedKeys != 10 ||
		inconsistentKeys != 3 ||
		revoked != 1 {

		t.Fatal("Qualified laboratory inventory baseline changed")
	}

	t.Log("Qualified laboratory inventory baseline: PASS")
	t.Log("Certificate provenance isolation: PASS")
	t.Log("Transport and inventory trust separation: PASS")
	t.Log("Private key authorization isolation: PASS")

	missing, err := service.Inventory(
		ctx,
		"missing-provider",
	)

	if missing != nil ||
		!errors.Is(err, providers.ErrProviderNotFound) {

		t.Fatal("Unknown provider dispatch failed open")
	}

	cancelled, stop := context.WithCancel(
		context.Background(),
	)

	stop()

	cancelledRecords, err := service.Inventory(
		cancelled,
		enrollment.ID,
	)

	if cancelledRecords != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Cancelled inventory dispatch failed open")
	}

	t.Log("Unknown provider and cancellation isolation: PASS")

	serialized, err := json.Marshal(records)

	if err != nil {
		t.Fatal("Canonical inventory serialization failed")
	}

	var decoded []providers.CertificateRecord

	if err := json.Unmarshal(
		serialized,
		&decoded,
	); err != nil {
		t.Fatal("Canonical inventory deserialization failed")
	}

	if !reflect.DeepEqual(records, decoded) {
		t.Fatal("Canonical JSON round-trip changed records")
	}

	for _, record := range decoded {
		if err := record.Validate(); err != nil {
			t.Fatal("Deserialized canonical record invalid")
		}
	}

	t.Logf(
		"Canonical inventory JSON size: %d bytes",
		len(serialized),
	)

	t.Log("Canonical JSON round-trip: PASS")
	t.Log("PROTECTED AUTHENTICATED INVENTORY: PASS")
}
