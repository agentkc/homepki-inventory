package main

import (
	"context"
	"errors"
	"net/http"
)

var errProviderAPIActivation = errors.New(
	"provider API activation rejected",
)

type providerAPIAuthorizationLoader func(
	context.Context,
	string,
) (providerAPIAuthorizer, error)

// initializeProviderAPI activates provider HTTP access
// only when the runtime contains enabled providers and
// an independent operator authorization configuration
// has been successfully loaded.
//
// Empty provider runtimes preserve legacy application
// compatibility and require no operator digest file.
//
// An enabled provider runtime with missing or unsafe
// authorization must fail closed.
func (a *app) initializeProviderAPI(
	ctx context.Context,
	loader providerAPIAuthorizationLoader,
) (handler *providerAPI, err error) {
	if ctx == nil ||
		a == nil ||
		loader == nil {

		return nil, errProviderAPIActivation
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	defer func() {
		if cancelled := ctx.Err(); cancelled != nil {
			handler = nil
			err = cancelled
		}
	}()

	descriptors, err := a.providerRuntime.List()

	if err != nil {
		return nil, errProviderAPIActivation
	}

	if len(descriptors) == 0 {
		// No providers means no provider API routes.
		// Do not read an authorization file unnecessarily.
		return nil, nil
	}

	authorize, err := loader(
		ctx,
		defaultProviderAPIAuthorizationPath,
	)

	if err != nil || authorize == nil {
		return nil, errProviderAPIActivation
	}

	return newProviderAPI(
		a.providerRuntime,
		authorize,
	), nil
}

// registerProviderAPIRoutes attaches only the two
// approved read-only endpoints.
//
// A disabled API remains subject to the existing
// unavailable API endpoint handler.
//
// Legacy infrastructure routes are not modified.
func registerProviderAPIRoutes(
	mux *http.ServeMux,
	handler *providerAPI,
) {
	if handler == nil {
		return
	}

	mux.Handle(
		providerAPIListPath,
		handler,
	)

	mux.Handle(
		providerAPIInventoryPath,
		handler,
	)
}
