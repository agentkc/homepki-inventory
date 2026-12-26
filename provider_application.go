package main

import "context"

// applicationProviderRuntimeLoader isolates the
// application initialization boundary for testing.
type applicationProviderRuntimeLoader func(
	context.Context,
	string,
	string,
	infrastructureConfig,
) (*providerRuntime, error)

// initializeProviderApplication constructs an
// application with a qualified provider runtime.
//
// No HTTP routes or network inventory requests are
// initiated here. The supplied runtime loader owns
// provider configuration validation and construction.
func initializeProviderApplication(
	ctx context.Context,
	token string,
	infrastructure infrastructureConfig,
	loader applicationProviderRuntimeLoader,
) (*app, error) {
	if ctx == nil || loader == nil || token == "" {
		return nil, errProviderRuntime
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	runtime, err := loader(
		ctx,
		defaultProviderConfigPath,
		defaultProviderCredentialDirectory,
		infrastructure,
	)

	if cancelled := ctx.Err(); cancelled != nil {
		if runtime != nil {
			runtime.Close()
		}

		return nil, cancelled
	}

	if err != nil || runtime == nil {
		if runtime != nil {
			runtime.Close()
		}

		return nil, errProviderRuntime
	}

	return &app{
		token:           token,
		scan:            make(chan struct{}, 1),
		providerRuntime: runtime,
	}, nil
}

// closeProviderRuntime is safe for legacy application
// instances constructed without provider enrollment.
func (a *app) closeProviderRuntime() {
	if a == nil || a.providerRuntime == nil {
		return
	}

	a.providerRuntime.Close()
}

// terminateWithProviders completes runtime cleanup
// before returning to the plugin SDK, whose existing
// termination handler may call os.Exit directly.
func (a *app) terminateWithProviders(
	stop func(),
) {
	a.closeProviderRuntime()

	if stop != nil {
		stop()
	}
}
