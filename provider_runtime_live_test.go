package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
)

func providerRuntimeLiveDirectory(
	t *testing.T,
) string {
	t.Helper()

	if os.Getenv(
		"HOMEPKI_PROVIDER_RUNTIME_LAB_TEST",
	) != "1" {
		t.Skip("Protected runtime laboratory test disabled")
	}

	if os.Geteuid() != 0 {
		t.Fatal("Protected runtime qualification requires root")
	}

	directory := os.Getenv(
		"HOMEPKI_PROVIDER_RUNTIME_LAB_DIR",
	)

	if directory == "" ||
		!filepath.IsAbs(directory) ||
		filepath.Clean(directory) != directory {

		t.Fatal("Invalid protected runtime fixture directory")
	}

	return directory
}

func writeProviderRuntimeLiveConfig(
	t *testing.T,
	directory string,
	name string,
	config providerConfig,
) string {
	t.Helper()

	data, err := json.Marshal(config)

	if err != nil {
		t.Fatal("Runtime fixture serialization failed")
	}

	path := filepath.Join(directory, name)

	if err := os.WriteFile(
		path,
		data,
		0600,
	); err != nil {
		t.Fatal("Runtime fixture creation failed")
	}

	t.Cleanup(func() {
		_ = os.Remove(path)
	})

	return path
}

func assertProviderRuntimeEmptyLive(
	t *testing.T,
	runtime *providerRuntime,
	err error,
) {
	t.Helper()

	if runtime != nil {
		defer runtime.Close()
	}

	if err != nil || runtime == nil {
		t.Fatal("Expected empty provider runtime")
	}

	descriptors, err := runtime.List()

	if err != nil ||
		len(descriptors) != 0 ||
		len(runtime.clients) != 0 {

		t.Fatal("Empty runtime contained configured providers")
	}
}

func assertProviderRuntimeRejectedLive(
	t *testing.T,
	runtime *providerRuntime,
	err error,
) {
	t.Helper()

	if runtime != nil {
		runtime.Close()
		t.Fatal("Rejected configuration returned a runtime")
	}

	if !errors.Is(err, errProviderRuntime) {
		t.Fatal("Runtime initialization did not fail closed")
	}
}

func TestLiveProviderRuntimeConfiguration(t *testing.T) {
	directory := providerRuntimeLiveDirectory(t)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		60*time.Second,
	)

	defer cancel()

	config, infrastructure :=
		authenticatedInventoryFixtureConfig(directory)

	t.Run("missing_optional_configuration", func(t *testing.T) {
		missing := filepath.Join(
			directory,
			"missing-provider-config.json",
		)

		if _, err := os.Stat(missing); !os.IsNotExist(err) {
			t.Fatal("Missing configuration fixture exists")
		}

		runtime, err := loadProviderRuntime(
			ctx,
			missing,
			directory,
			infrastructure,
		)

		assertProviderRuntimeEmptyLive(t, runtime, err)

		t.Log("Optional configuration absence: PASS")
	})

	t.Run("malformed_configuration", func(t *testing.T) {
		path := filepath.Join(
			directory,
			"malformed-provider.json",
		)

		if err := os.WriteFile(
			path,
			[]byte("{invalid"),
			0600,
		); err != nil {
			t.Fatal("Malformed configuration fixture creation failed")
		}

		defer os.Remove(path)

		runtime, err := loadProviderRuntime(
			ctx,
			path,
			directory,
			infrastructure,
		)

		assertProviderRuntimeRejectedLive(
			t,
			runtime,
			err,
		)
	})

	t.Run("disabled_provider", func(t *testing.T) {
		disabled, missingTrust :=
			authenticatedInventoryFixtureConfig(
				filepath.Join(
					directory,
					"missing-trust-directory",
				),
			)

		disabled.Providers[0].Enabled = false

		disabled.Providers[0].CredentialRef =
			"missing-disabled-key"

		path := writeProviderRuntimeLiveConfig(
			t,
			directory,
			"disabled-provider.json",
			disabled,
		)

		runtime, err := loadProviderRuntime(
			ctx,
			path,
			directory,
			missingTrust,
		)

		assertProviderRuntimeEmptyLive(t, runtime, err)

		t.Log("Disabled provider ignores unavailable resources: PASS")
	})

	t.Run("missing_trust_bundle", func(t *testing.T) {
		invalid, missingTrust :=
			authenticatedInventoryFixtureConfig(
				filepath.Join(
					directory,
					"missing-trust-directory",
				),
			)

		path := writeProviderRuntimeLiveConfig(
			t,
			directory,
			"missing-trust-provider.json",
			invalid,
		)

		runtime, err := loadProviderRuntime(
			ctx,
			path,
			directory,
			missingTrust,
		)

		assertProviderRuntimeRejectedLive(
			t,
			runtime,
			err,
		)
	})

	t.Run("missing_credential", func(t *testing.T) {
		missingCredential := config

		missingCredential.Providers =
			append(
				[]providerEnrollment(nil),
				config.Providers...,
			)

		missingCredential.Providers[0].CredentialRef =
			"missing-runtime-key"

		path := writeProviderRuntimeLiveConfig(
			t,
			directory,
			"missing-credential-provider.json",
			missingCredential,
		)

		runtime, err := loadProviderRuntime(
			ctx,
			path,
			directory,
			infrastructure,
		)

		assertProviderRuntimeRejectedLive(
			t,
			runtime,
			err,
		)
	})

	t.Run("cancelled_initialization", func(t *testing.T) {
		cancelled, stop := context.WithCancel(
			context.Background(),
		)

		stop()

		runtime, err := loadProviderRuntime(
			cancelled,
			filepath.Join(
				directory,
				"unused-provider.json",
			),
			directory,
			infrastructure,
		)

		if runtime != nil ||
			!errors.Is(err, context.Canceled) {

			t.Fatal("Cancelled runtime initialization accepted")
		}
	})

	t.Log("PROTECTED RUNTIME CONFIGURATION QUALIFICATION: PASS")
}

func TestLiveProviderRuntimeAuthenticated(t *testing.T) {
	directory := providerRuntimeLiveDirectory(t)

	ctx, cancel := context.WithTimeout(
		context.Background(),
		120*time.Second,
	)

	defer cancel()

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

	config, infrastructure :=
		authenticatedInventoryFixtureConfig(directory)

	// Verify the known laboratory identity before
	// constructing a client containing a real credential.
	roots, err := loadProviderTrust(
		ctx,
		infrastructure,
		"transport-private",
	)

	if err != nil || roots == nil {
		t.Fatal("Laboratory trust initialization failed")
	}

	assertLiveProviderTLSIdentity(t, roots)

	path := writeProviderRuntimeLiveConfig(
		t,
		directory,
		"authenticated-runtime.json",
		config,
	)

	runtime, err := loadProviderRuntime(
		ctx,
		path,
		directory,
		infrastructure,
	)

	if err != nil || runtime == nil {
		t.Fatal("Authenticated runtime initialization failed")
	}

	defer runtime.Close()

	descriptors, err := runtime.List()

	if err != nil || len(descriptors) != 1 {
		t.Fatal("Runtime provider discovery failed")
	}

	descriptor := descriptors[0]

	if descriptor.Validate() != nil ||
		descriptor.Identity.InstanceID != "ucm-lab" ||
		descriptor.Identity.Kind != providers.KindUCM ||
		len(descriptor.Capabilities) != 7 ||
		!descriptor.Capabilities.Supports(
			providers.CapabilityInventory,
		) {

		t.Fatal("Unexpected registered provider descriptor")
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
			t.Fatal("Unsupported runtime capability")
		}
	}

	t.Log("Production runtime loader: PASS")
	t.Log("Runtime provider discovery: PASS")

	records, err := runtime.Inventory(
		ctx,
		"ucm-lab",
	)

	if err != nil || len(records) != 13 {
		t.Fatal("Authenticated runtime inventory baseline unavailable")
	}

	seen := make(map[providers.RecordIdentity]bool)

	var (
		properties    int
		matched       int
		mismatched    int
		unavailable   int
		notApplicable int
	)

	for _, record := range records {
		if record.Validate() != nil ||
			record.Identity.ProviderID != "ucm-lab" ||
			record.Source != providers.SourceCAInventory ||
			seen[record.Identity] {

			t.Fatal("Invalid runtime record identity or provenance")
		}

		seen[record.Identity] = true

		d := record.Details

		if d == nil ||
			d.Inspection == nil ||
			!d.Inspection.UsableDER() ||
			d.Reported == nil ||
			d.Inspected == nil ||
			d.Trust == nil ||
			d.PrivateKey == nil ||
			d.Comparison == nil ||
			d.Observed != nil {

			t.Fatal("Runtime certificate evidence incomplete")
		}

		if d.Reported.Fingerprint == nil ||
			d.Inspected.Fingerprint == nil ||
			*d.Reported.Fingerprint != *d.Inspected.Fingerprint {

			t.Fatal("Runtime certificate fingerprint mismatch")
		}

		if d.Trust.EndpointTrusted() ||
			d.Trust.Evidence != providers.EvidenceUnknown ||
			d.Trust.Chain != providers.VerificationNotEvaluated ||
			d.Trust.Hostname != providers.VerificationNotEvaluated {

			t.Fatal("Transport trust promoted to managed certificate trust")
		}

		if d.PrivateKey.Exportable != nil ||
			d.PrivateKey.Possession != providers.VerificationNotEvaluated ||
			d.PrivateKey.RenewalEligibility != providers.VerificationNotEvaluated {

			t.Fatal("Runtime exposed unsupported key authorization")
		}

		properties += len(d.Comparison.Properties)
		matched += d.Comparison.Matched
		mismatched += d.Comparison.Mismatched
		unavailable += d.Comparison.Unavailable
		notApplicable += d.Comparison.NotApplicable
	}

	t.Logf("Runtime inventory records: %d", len(records))
	t.Logf("Comparison properties: %d", properties)
	t.Logf("Matched properties: %d", matched)
	t.Logf("Mismatched properties: %d", mismatched)
	t.Logf("Unavailable properties: %d", unavailable)
	t.Logf("Not-applicable properties: %d", notApplicable)

	if len(seen) != 13 ||
		properties != 195 ||
		matched != 162 ||
		mismatched != 0 ||
		unavailable != 20 ||
		notApplicable != 13 {

		t.Fatal("Authenticated runtime comparison baseline changed")
	}

	t.Log("Authenticated runtime inventory baseline: PASS")

	runtime.Close()
	runtime.Close()

	records, err = runtime.Inventory(
		ctx,
		"ucm-lab",
	)

	if records != nil ||
		!errors.Is(err, errProviderRuntimeClosed) {

		t.Fatal("Closed runtime permitted inventory")
	}

	if _, err := runtime.List(); !errors.Is(
		err,
		errProviderRuntimeClosed,
	) {
		t.Fatal("Closed runtime permitted discovery")
	}

	t.Log("Runtime shutdown isolation: PASS")
	t.Log("LIVE AUTHENTICATED PROVIDER RUNTIME: PASS")
}
