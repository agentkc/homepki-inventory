package main

import (
	"context"
	"errors"
	"testing"
)

func newEmptyApplicationTestRuntime(
	t *testing.T,
) *providerRuntime {
	t.Helper()

	runtime, err := newProviderRuntime(
		context.Background(),
		emptyProviderConfig(),
		emptyInfrastructureConfig(),
		"",
	)

	if err != nil || runtime == nil {
		t.Fatal("Empty test runtime creation failed")
	}

	t.Cleanup(runtime.Close)

	return runtime
}

func TestProviderApplicationStartup(t *testing.T) {
	runtime := newEmptyApplicationTestRuntime(t)

	infrastructure := emptyInfrastructureConfig()

	calls := 0

	application, err := initializeProviderApplication(
		context.Background(),
		"synthetic-session-token",
		infrastructure,
		func(
			ctx context.Context,
			configPath string,
			credentialDirectory string,
			supplied infrastructureConfig,
		) (*providerRuntime, error) {
			calls++

			if ctx == nil ||
				configPath != defaultProviderConfigPath ||
				credentialDirectory !=
					defaultProviderCredentialDirectory ||
				supplied.SchemaVersion !=
					infrastructure.SchemaVersion {

				t.Fatal("Incorrect provider loader arguments")
			}

			return runtime, nil
		},
	)

	if err != nil ||
		application == nil ||
		calls != 1 {

		t.Fatal("Application initialization failed")
	}

	defer application.closeProviderRuntime()

	if application.token != "synthetic-session-token" ||
		application.scan == nil ||
		cap(application.scan) != 1 ||
		application.providerRuntime != runtime {

		t.Fatal("Existing application state not preserved")
	}

	descriptors, err := application.providerRuntime.List()

	if err != nil || len(descriptors) != 0 {
		t.Fatal("Unexpected optional provider inventory")
	}

	t.Log("Application startup and empty provider runtime: PASS")
}

func TestProviderApplicationFailure(t *testing.T) {
	runtime := newEmptyApplicationTestRuntime(t)

	application, err := initializeProviderApplication(
		context.Background(),
		"synthetic-session-token",
		emptyInfrastructureConfig(),
		func(
			context.Context,
			string,
			string,
			infrastructureConfig,
		) (*providerRuntime, error) {
			return runtime, errors.New(
				"synthetic sensitive initialization failure",
			)
		},
	)

	if application != nil ||
		err != errProviderRuntime {

		t.Fatal("Failed application initialization escaped")
	}

	if _, err := runtime.List(); !errors.Is(
		err,
		errProviderRuntimeClosed,
	) {
		t.Fatal("Failed initialization did not close runtime")
	}

	t.Log("Application startup failure cleanup: PASS")
}

func TestProviderApplicationCancelledBeforeLoad(
	t *testing.T,
) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	application, err := initializeProviderApplication(
		ctx,
		"synthetic-session-token",
		emptyInfrastructureConfig(),
		func(
			context.Context,
			string,
			string,
			infrastructureConfig,
		) (*providerRuntime, error) {
			t.Fatal("Cancelled startup invoked runtime loader")
			return nil, nil
		},
	)

	if application != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Cancelled application startup accepted")
	}
}

func TestProviderApplicationCancelledAfterLoad(
	t *testing.T,
) {
	runtime := newEmptyApplicationTestRuntime(t)

	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	defer cancel()

	application, err := initializeProviderApplication(
		ctx,
		"synthetic-session-token",
		emptyInfrastructureConfig(),
		func(
			context.Context,
			string,
			string,
			infrastructureConfig,
		) (*providerRuntime, error) {
			cancel()
			return runtime, nil
		},
	)

	if application != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Cancelled initialization returned an application")
	}

	if _, err := runtime.List(); !errors.Is(
		err,
		errProviderRuntimeClosed,
	) {
		t.Fatal("Cancelled initialization leaked a runtime")
	}
}

func TestProviderApplicationInvalidDependencies(
	t *testing.T,
) {
	loader := func(
		context.Context,
		string,
		string,
		infrastructureConfig,
	) (*providerRuntime, error) {
		t.Fatal("Invalid application invoked runtime loader")
		return nil, nil
	}

	cases := []struct {
		name   string
		ctx    context.Context
		token  string
		loader applicationProviderRuntimeLoader
	}{
		{
			name:   "nil_context",
			ctx:    nil,
			token:  "synthetic-token",
			loader: loader,
		},
		{
			name:   "empty_session",
			ctx:    context.Background(),
			token:  "",
			loader: loader,
		},
		{
			name:   "nil_loader",
			ctx:    context.Background(),
			token:  "synthetic-token",
			loader: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			application, err := initializeProviderApplication(
				tc.ctx,
				tc.token,
				emptyInfrastructureConfig(),
				tc.loader,
			)

			if application != nil ||
				!errors.Is(err, errProviderRuntime) {

				t.Fatal("Invalid application dependencies accepted")
			}
		})
	}
}

func TestProviderApplicationTermination(t *testing.T) {
	runtime := newEmptyApplicationTestRuntime(t)

	application := &app{
		providerRuntime: runtime,
	}

	stopped := false

	application.terminateWithProviders(func() {
		// Runtime shutdown must precede the callback
		// handed to the plugin termination sequence.
		if _, err := runtime.List(); !errors.Is(
			err,
			errProviderRuntimeClosed,
		) {
			t.Fatal("Termination callback preceded runtime cleanup")
		}

		stopped = true
	})

	if !stopped {
		t.Fatal("Application termination callback not invoked")
	}

	application.closeProviderRuntime()
	application.closeProviderRuntime()
	application.terminateWithProviders(nil)

	t.Log("Runtime cleanup before SDK termination callback: PASS")
	t.Log("Repeated application cleanup: PASS")
}

func TestProviderApplicationLegacyCleanup(t *testing.T) {
	legacy := &app{}

	legacy.closeProviderRuntime()

	var unavailable *app

	unavailable.closeProviderRuntime()

	stopped := false

	legacy.terminateWithProviders(func() {
		stopped = true
	})

	if !stopped {
		t.Fatal("Legacy application termination changed")
	}

	t.Log("Legacy application cleanup compatibility: PASS")
}
