package main

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
)

func providerRuntimeTestConfig() providerConfig {
	configuration := emptyProviderConfig()

	configuration.Providers = []providerEnrollment{
		{
			ID:            "ucm-primary",
			Kind:          providers.KindUCM,
			Enabled:       true,
			Origin:        "https://localhost:8443",
			CredentialRef: "primary-key",
			TrustProfile:  "system",
			HealthPolicy: providerHealthPolicy{
				WarningHours:  720,
				CriticalHours: 168,
			},
		},
		{
			ID:            "ucm-secondary",
			Kind:          providers.KindUCM,
			Enabled:       true,
			Origin:        "https://localhost:8443",
			CredentialRef: "secondary-key",
			TrustProfile:  "system",
			HealthPolicy: providerHealthPolicy{
				WarningHours:  720,
				CriticalHours: 168,
			},
		},
	}

	return configuration
}

func TestProviderRuntimeEmpty(t *testing.T) {
	runtime, err := newProviderRuntime(
		context.Background(),
		emptyProviderConfig(),
		emptyInfrastructureConfig(),
		"",
	)

	if err != nil || runtime == nil {
		t.Fatal("Empty provider runtime rejected")
	}

	defer runtime.Close()

	descriptors, err := runtime.List()

	if err != nil || len(descriptors) != 0 {
		t.Fatal("Unexpected empty provider inventory")
	}

	records, err := runtime.Inventory(
		context.Background(),
		"missing-provider",
	)

	if records != nil ||
		!errors.Is(err, providers.ErrProviderNotFound) {

		t.Fatal("Empty runtime dispatch failed open")
	}

	runtime.Close()
	runtime.Close()

	if _, err := runtime.List(); !errors.Is(
		err,
		errProviderRuntimeClosed,
	) {
		t.Fatal("Closed runtime discovery accepted")
	}

	t.Log("Empty runtime and repeated shutdown: PASS")
}

func TestProviderRuntimeDisabled(t *testing.T) {
	configuration := providerRuntimeTestConfig()

	for index := range configuration.Providers {
		configuration.Providers[index].Enabled = false
	}

	runtime, err := resolveProviderRuntime(
		context.Background(),
		configuration,
		emptyInfrastructureConfig(),
		"",
		func(
			context.Context,
			infrastructureConfig,
			string,
		) (*x509.CertPool, error) {
			t.Fatal("Disabled provider loaded trust")
			return nil, nil
		},
		func(
			context.Context,
			string,
			string,
			providerCredentialConsumer,
		) error {
			t.Fatal("Disabled provider loaded credential")
			return nil
		},
	)

	if err != nil || runtime == nil {
		t.Fatal("Disabled provider runtime rejected")
	}

	defer runtime.Close()

	descriptors, err := runtime.List()

	if err != nil ||
		len(descriptors) != 0 ||
		len(runtime.clients) != 0 {

		t.Fatal("Disabled provider constructed a client")
	}

	t.Log("Disabled provider isolation: PASS")
}

func TestProviderRuntimeValidation(t *testing.T) {
	cases := []struct {
		name      string
		change    func(*providerConfig)
		directory string
	}{
		{
			name: "duplicate_identity",
			change: func(c *providerConfig) {
				c.Providers[1].ID = c.Providers[0].ID
			},
			directory: "/etc/homepki-inventory/credentials",
		},
		{
			name: "duplicate_credential",
			change: func(c *providerConfig) {
				c.Providers[1].CredentialRef =
					c.Providers[0].CredentialRef
			},
			directory: "/etc/homepki-inventory/credentials",
		},
		{
			name: "invalid_origin",
			change: func(c *providerConfig) {
				c.Providers[0].Origin =
					"http://localhost:8443"
			},
			directory: "/etc/homepki-inventory/credentials",
		},
		{
			name: "unknown_trust_profile",
			change: func(c *providerConfig) {
				c.Providers[0].TrustProfile = "unknown"
			},
			directory: "/etc/homepki-inventory/credentials",
		},
		{
			name:      "relative_credential_directory",
			change:    func(*providerConfig) {},
			directory: "./credentials",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			configuration := providerRuntimeTestConfig()

			tc.change(&configuration)

			runtime, err := resolveProviderRuntime(
				context.Background(),
				configuration,
				emptyInfrastructureConfig(),
				tc.directory,
				func(
					context.Context,
					infrastructureConfig,
					string,
				) (*x509.CertPool, error) {
					t.Fatal("Invalid runtime loaded trust")
					return nil, nil
				},
				func(
					context.Context,
					string,
					string,
					providerCredentialConsumer,
				) error {
					t.Fatal("Invalid runtime loaded a credential")
					return nil
				},
			)

			if runtime != nil ||
				!errors.Is(err, errProviderRuntime) {

				t.Fatal("Invalid runtime accepted")
			}
		})
	}
}

func TestProviderRuntimeTrustPreflight(t *testing.T) {
	calls := 0

	runtime, err := resolveProviderRuntime(
		context.Background(),
		providerRuntimeTestConfig(),
		emptyInfrastructureConfig(),
		"/etc/homepki-inventory/credentials",
		func(
			context.Context,
			infrastructureConfig,
			string,
		) (*x509.CertPool, error) {
			calls++

			if calls == 2 {
				return nil, errors.New(
					"synthetic internal trust error",
				)
			}

			return x509.NewCertPool(), nil
		},
		func(
			context.Context,
			string,
			string,
			providerCredentialConsumer,
		) error {
			t.Fatal("Credential consumed before trust preflight")
			return nil
		},
	)

	if runtime != nil ||
		!errors.Is(err, errProviderRuntime) ||
		calls != 2 {

		t.Fatal("Trust preflight failed open")
	}

	t.Log("All trust preflight before credential loading: PASS")
}

func TestProviderRuntimeTransactionalFailure(t *testing.T) {
	calls := 0

	runtime, err := resolveProviderRuntime(
		context.Background(),
		providerRuntimeTestConfig(),
		emptyInfrastructureConfig(),
		"/etc/homepki-inventory/credentials",
		func(
			context.Context,
			infrastructureConfig,
			string,
		) (*x509.CertPool, error) {
			return x509.NewCertPool(), nil
		},
		func(
			ctx context.Context,
			directory string,
			reference string,
			consumer providerCredentialConsumer,
		) error {
			calls++

			if calls == 2 {
				return errors.New(
					"synthetic sensitive credential failure",
				)
			}

			credential := []byte(
				syntheticProviderCredential,
			)

			defer clear(credential)

			return consumer(credential)
		},
	)

	if runtime != nil ||
		err != errProviderRuntime ||
		calls != 2 {

		t.Fatal("Partial provider runtime escaped")
	}

	t.Log("Transactional failure and error sanitization: PASS")
}

func TestProviderRuntimeCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	runtime, err := resolveProviderRuntime(
		ctx,
		providerRuntimeTestConfig(),
		emptyInfrastructureConfig(),
		"/etc/homepki-inventory/credentials",
		func(
			context.Context,
			infrastructureConfig,
			string,
		) (*x509.CertPool, error) {
			t.Fatal("Cancelled runtime loaded trust")
			return nil, nil
		},
		func(
			context.Context,
			string,
			string,
			providerCredentialConsumer,
		) error {
			t.Fatal("Cancelled runtime loaded credentials")
			return nil
		},
	)

	if runtime != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Cancelled runtime initialized")
	}
}

func TestProviderRuntimeCloseCancelsInventory(t *testing.T) {
	requests := make(chan struct{}, 1)

	server := httptest.NewTLSServer(
		http.HandlerFunc(func(
			w http.ResponseWriter,
			r *http.Request,
		) {
			if r.Method != http.MethodGet ||
				r.URL.Path != "/api/v2/certificates" {

				t.Error("Unexpected runtime HTTP request")
				w.WriteHeader(http.StatusBadRequest)
				return
			}

			if r.Header.Get("X-API-Key") !=
				syntheticProviderCredential {

				t.Error("Unexpected synthetic credential")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}

			select {
			case requests <- struct{}{}:
			default:
			}

			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}),
	)

	defer server.Close()

	configuration := providerRuntimeTestConfig()

	configuration.Providers =
		configuration.Providers[:1]

	configuration.Providers[0].Origin = server.URL

	roots := x509.NewCertPool()

	roots.AddCert(server.Certificate())

	startupCtx, cancelStartup := context.WithCancel(
		context.Background(),
	)

	runtime, err := resolveProviderRuntime(
		startupCtx,
		configuration,
		emptyInfrastructureConfig(),
		"/etc/homepki-inventory/credentials",
		func(
			context.Context,
			infrastructureConfig,
			string,
		) (*x509.CertPool, error) {
			return roots, nil
		},
		func(
			ctx context.Context,
			directory string,
			reference string,
			consumer providerCredentialConsumer,
		) error {
			credential := []byte(
				syntheticProviderCredential,
			)

			defer clear(credential)

			return consumer(credential)
		},
	)

	cancelStartup()

	if err != nil || runtime == nil {
		t.Fatal("Runtime construction failed")
	}

	defer runtime.Close()

	select {
	case <-requests:
		t.Fatal("Runtime construction performed network access")
	default:
	}

	descriptors, err := runtime.List()

	if err != nil ||
		len(descriptors) != 1 ||
		!descriptors[0].Capabilities.Supports(
			providers.CapabilityInventory,
		) {

		t.Fatal("Runtime provider discovery failed")
	}

	descriptors[0].Capabilities[0] = "renew"

	fresh, err := runtime.List()

	if err != nil ||
		fresh[0].Capabilities.Supports("renew") {

		t.Fatal("Descriptor mutation affected runtime")
	}

	inventoryDone := make(chan error, 1)

	go func() {
		records, err := runtime.Inventory(
			context.Background(),
			"ucm-primary",
		)

		if records != nil {
			inventoryDone <- errors.New(
				"Unexpected partial inventory",
			)
			return
		}

		inventoryDone <- err
	}()

	select {
	case <-requests:
	case <-time.After(5 * time.Second):
		t.Fatal("Runtime inventory did not reach loopback server")
	}

	closed := make(chan struct{})

	go func() {
		runtime.Close()
		close(closed)
	}()

	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Runtime shutdown did not cancel inventory promptly")
	}

	select {
	case err := <-inventoryDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf(
				"Unexpected shutdown inventory error: %v",
				err,
			)
		}

	case <-time.After(5 * time.Second):
		t.Fatal("Cancelled inventory did not return")
	}

	records, err := runtime.Inventory(
		context.Background(),
		"ucm-primary",
	)

	if records != nil ||
		!errors.Is(err, errProviderRuntimeClosed) {

		t.Fatal("Closed runtime accepted inventory")
	}

	var calls sync.WaitGroup

	for index := 0; index < 8; index++ {
		calls.Add(1)

		go func() {
			defer calls.Done()
			runtime.Close()
		}()
	}

	calls.Wait()

	t.Log("Construction network isolation: PASS")
	t.Log("Independent runtime lifetime: PASS")
	t.Log("Descriptor ownership: PASS")
	t.Log("Active inventory cancellation: PASS")
	t.Log("Concurrent repeated shutdown: PASS")
}
