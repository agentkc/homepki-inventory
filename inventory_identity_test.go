package main

import "testing"

func TestInventorySideBySideIdentity(t *testing.T) {
	if pluginID != "org.homepki.inventory" {
		t.Fatal("unexpected inventory plugin identity")
	}

	checks := []struct {
		name string
		got  string
		want string
	}{
		{
			"infrastructure configuration",
			defaultInfrastructureConfigPath,
			"/etc/homepki-inventory/config.json",
		},
		{
			"provider configuration",
			defaultProviderConfigPath,
			"/etc/homepki-inventory/providers.json",
		},
		{
			"provider credentials",
			defaultProviderCredentialDirectory,
			"/etc/homepki-inventory/credentials",
		},
		{
			"operator authorization",
			defaultProviderAPIAuthorizationPath,
			"/etc/homepki-inventory/provider-access/operator.sha256",
		},
	}

	for _, check := range checks {
		if check.got != check.want {
			t.Errorf(
				"%s: unexpected default path %q",
				check.name,
				check.got,
			)
		}
	}
}
