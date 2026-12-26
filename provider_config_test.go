package main

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
)

const providerConfigFixture = `{
    "schema_version": 1,
    "providers": [
        {
            "id": "ucm-lab",
            "kind": "ucm",
            "enabled": true,
            "origin": "https://localhost:8443",
            "credential_ref": "ucm-lab-readonly",
            "trust_profile": "system",
            "health_policy": {
                "warning_hours": 720,
                "critical_hours": 168
            }
        }
    ]
}`

func TestProviderConfigValid(t *testing.T) {
	config, err := decodeProviderConfig(
		[]byte(providerConfigFixture),
		emptyInfrastructureConfig(),
	)

	if err != nil {
		t.Fatal(err)
	}

	if config.SchemaVersion != 1 ||
		len(config.Providers) != 1 {

		t.Fatal("Invalid decoded configuration")
	}

	p := config.Providers[0]

	if p.ID != "ucm-lab" ||
		p.Kind != providers.KindUCM ||
		!p.Enabled ||
		p.Origin != "https://localhost:8443" ||
		p.CredentialRef != "ucm-lab-readonly" ||
		p.TrustProfile != "system" {

		t.Fatal("Provider configuration changed")
	}

	policy, err := p.HealthPolicy.policy()

	if err != nil ||
		policy.WarningThreshold != 30*24*time.Hour ||
		policy.CriticalThreshold != 7*24*time.Hour {

		t.Fatal("Incorrect health policy")
	}
}

func TestProviderConfigEmpty(t *testing.T) {
	config, err := decodeProviderConfig(
		[]byte(`{"schema_version":1,"providers":[]}`),
		emptyInfrastructureConfig(),
	)

	if err != nil ||
		!reflect.DeepEqual(config, emptyProviderConfig()) {

		t.Fatal("Empty provider configuration rejected")
	}
}

func TestProviderConfigStrictJSON(t *testing.T) {
	cases := []struct {
		name        string
		old         string
		replacement string
	}{
		{"version", `"schema_version": 1`, `"schema_version": 2`},

		{"duplicate_root", `"schema_version": 1`,
			`"schema_version": 1, "schema_version": 1`},

		{"case_variant", `"schema_version"`, `"Schema_Version"`},

		{"unknown_root", `"schema_version": 1`,
			`"schema_version": 1, "unexpected": true`},

		{"duplicate_id", `"id": "ucm-lab"`,
			`"id": "ucm-lab", "id": "another"`},

		{"missing_enabled", `"enabled": true,`, ``},

		{"null_enabled", `"enabled": true`, `"enabled": null`},

		{"wrong_enabled_type", `"enabled": true`, `"enabled": "true"`},

		{"plaintext_key", `"enabled": true`,
			`"enabled": true, "api_key": "synthetic-test-secret"`},

		{"credential_file", `"credential_ref": "ucm-lab-readonly"`,
			`"credential_file": "/tmp/credential"`},

		{"insecure_tls", `"enabled": true`,
			`"enabled": true, "insecure_skip_verify": true`},

		{"unknown_kind", `"kind": "ucm"`, `"kind": "future"`},

		{"unsupported_smallstep", `"kind": "ucm"`, `"kind": "smallstep"`},

		{"unsupported_inventory", `"kind": "ucm"`, `"kind": "inventory"`},

		{"bad_id", `"id": "ucm-lab"`, `"id": "../ucm"`},

		{"bad_credential", `"ucm-lab-readonly"`, `"../../secret"`},

		{"missing_trust", `"trust_profile": "system",`, ``},

		{"unknown_trust", `"trust_profile": "system"`,
			`"trust_profile": "unknown-ca"`},

		{"null_health", `"health_policy": {`,
			`"health_policy": null, "unused": {`},

		{"duplicate_warning", `"warning_hours": 720`,
			`"warning_hours": 720, "warning_hours": 100`},

		{"unknown_health_field", `"critical_hours": 168`,
			`"critical_hours": 168, "unknown": true`},

		{"zero_warning", `"warning_hours": 720`, `"warning_hours": 0`},

		{"zero_critical", `"critical_hours": 168`, `"critical_hours": 0`},

		{"reversed_thresholds", `"critical_hours": 168`,
			`"critical_hours": 721`},

		{"excessive_threshold", `"warning_hours": 720`,
			`"warning_hours": 8761`},

		{"fractional_threshold", `"warning_hours": 720`,
			`"warning_hours": 720.5`},

		{"credential_case_variant", `"credential_ref"`, `"Credential_Ref"`},

		{"invalid_unicode_identifier", `"id": "ucm-lab"`,
			`"id": "ucm-\ud800"`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Replace(
				providerConfigFixture,
				tc.old,
				tc.replacement,
				1,
			)

			if input == providerConfigFixture {
				t.Fatal("Fixture substitution failed")
			}

			result, err := decodeProviderConfig(
				[]byte(input),
				emptyInfrastructureConfig(),
			)

			if !errors.Is(err, errProviderConfig) ||
				result.SchemaVersion != 0 ||
				result.Providers != nil {

				t.Fatal("Invalid configuration accepted or partially returned")
			}

			if strings.Contains(
				err.Error(),
				"synthetic-test-secret",
			) {
				t.Fatal("Configuration error exposed secret")
			}
		})
	}
}

func TestProviderConfigOrigins(t *testing.T) {
	valid := []string{
		"https://localhost:8443",
		"https://ucm.example.internal",
		"https://ucm.example.internal/",
		"https://192.0.2.10:443",
		"https://[2001:db8::10]:8443",
		"https://[::1]",
	}

	invalid := []string{
		"",
		"http://localhost",
		"HTTPS://localhost",
		"https://",
		"https://user:password@localhost",
		"https://localhost/api",
		"https://localhost?secret=test",
		"https://localhost?",
		"https://localhost#",
		"https://localhost#fragment",
		"https://localhost/%2e",
		"https://localhost:",
		"https://localhost:0",
		"https://localhost:65536",
		"https://localhost:0443",
		"https://localhost:abc",
		"https://localhost:443:443",
		"https://localhost\\path",
		"https://localhost\n",
		" https://localhost",
		"https://localhost ",
		"https://-invalid.example",
		"https://example..internal",
		"https://[fe80::1%25eth0]",
		"https://[invalid]",
		"https://[127.0.0.1]",
		"https://2001:db8::1",
	}

	for _, origin := range valid {
		if !validProviderOrigin(origin) {
			t.Errorf("Valid origin rejected: %q", origin)
		}
	}

	for _, origin := range invalid {
		if validProviderOrigin(origin) {
			t.Errorf("Invalid origin accepted: %q", origin)
		}
	}

	t.Logf(
		"Qualified origins: %d valid, %d rejected",
		len(valid),
		len(invalid),
	)
}

func TestProviderConfigTrustReference(t *testing.T) {
	infrastructure := emptyInfrastructureConfig()

	infrastructure.TrustProfiles =
		map[string]infrastructureTrustProfile{
			"lab-ca": {
				Mode: infrastructureTrustPrivate,

				CABundleFile: "/etc/homepki-inventory/lab-ca.pem",
			},
		}

	input := strings.Replace(
		providerConfigFixture,
		`"trust_profile": "system"`,
		`"trust_profile": "lab-ca"`,
		1,
	)

	config, err := decodeProviderConfig(
		[]byte(input),
		infrastructure,
	)

	if err != nil ||
		config.Providers[0].TrustProfile != "lab-ca" {

		t.Fatal("Explicit private trust reference rejected")
	}

	// Schema validation must not attempt to open the
	// referenced CA file or establish a network connection.
}

func TestProviderConfigDuplicateReferences(t *testing.T) {
	config, err := decodeProviderConfig(
		[]byte(providerConfigFixture),
		emptyInfrastructureConfig(),
	)

	if err != nil {
		t.Fatal(err)
	}

	first := config.Providers[0]

	second := first

	second.CredentialRef = "other-credential"

	config.Providers = append(
		config.Providers,
		second,
	)

	if config.validate(emptyInfrastructureConfig()) == nil {
		t.Fatal("Duplicate provider ID accepted")
	}

	config.Providers[1].ID = "ucm-secondary"

	config.Providers[1].CredentialRef =
		first.CredentialRef

	if config.validate(emptyInfrastructureConfig()) == nil {
		t.Fatal("Shared credential reference accepted")
	}

	config.Providers[1].CredentialRef =
		"ucm-secondary-readonly"

	if err := config.validate(
		emptyInfrastructureConfig(),
	); err != nil {
		t.Fatal("Independent enrollment rejected")
	}
}

func TestProviderConfigDisabledValidation(t *testing.T) {
	config, err := decodeProviderConfig(
		[]byte(providerConfigFixture),
		emptyInfrastructureConfig(),
	)

	if err != nil {
		t.Fatal(err)
	}

	config.Providers[0].Enabled = false

	if err := config.validate(
		emptyInfrastructureConfig(),
	); err != nil {
		t.Fatal("Valid disabled provider rejected")
	}

	config.Providers[0].Origin = "http://localhost"

	if config.validate(emptyInfrastructureConfig()) == nil {
		t.Fatal("Disabled provider bypassed validation")
	}
}

func TestProviderConfigResourceLimits(t *testing.T) {
	cases := [][]byte{
		nil,
		[]byte("null"),
		[]byte(`{}`),
		[]byte(`{"schema_version":1,"providers":null}`),
		[]byte(providerConfigFixture + `{}`),
		[]byte(strings.Repeat(" ", providerConfigMaxBytes+1)),
		[]byte{0xff},
	}

	for _, input := range cases {
		result, err := decodeProviderConfig(
			input,
			emptyInfrastructureConfig(),
		)

		if err == nil ||
			result.Providers != nil {

			t.Fatal("Invalid input accepted")
		}
	}

	config := emptyProviderConfig()

	config.Providers = make(
		[]providerEnrollment,
		providers.MaxRegisteredProviders+1,
	)

	if config.validate(emptyInfrastructureConfig()) == nil {
		t.Fatal("Excessive provider count accepted")
	}
}

func TestProviderConfigJSONRoundTrip(t *testing.T) {
	config, err := decodeProviderConfig(
		[]byte(providerConfigFixture),
		emptyInfrastructureConfig(),
	)

	if err != nil {
		t.Fatal(err)
	}

	encoded, err := json.Marshal(config)

	if err != nil {
		t.Fatal(err)
	}

	decoded, err := decodeProviderConfig(
		encoded,
		emptyInfrastructureConfig(),
	)

	if err != nil ||
		!reflect.DeepEqual(config, decoded) {

		t.Fatal("Provider configuration changed during serialization")
	}
}
