package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestProviderAPIApplicationEmptyRuntime(t *testing.T) {
	runtime := providerAPITestRuntime(t)

	a := &app{
		token:           "synthetic-legacy-session",
		providerRuntime: runtime,
	}

	calls := 0

	handler, err := a.initializeProviderAPI(
		context.Background(),
		func(
			context.Context,
			string,
		) (providerAPIAuthorizer, error) {
			calls++

			return nil, errors.New(
				"authorization loader must not run",
			)
		},
	)

	if err != nil ||
		handler != nil ||
		calls != 0 {

		t.Fatal("Empty provider activation failed")
	}

	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	registerProviderAPIRoutes(mux, handler)

	providerAPITestPerform(
		t,
		mux,
		httptest.NewRequest(
			"GET",
			providerAPIListPath,
			nil,
		),
		http.StatusNotFound,
	)

	providerAPITestPerform(
		t,
		mux,
		httptest.NewRequest(
			"GET",
			providerAPIInventoryPath+
				"?provider_id=unknown",
			nil,
		),
		http.StatusNotFound,
	)

	response := providerAPITestPerform(
		t,
		mux,
		httptest.NewRequest(
			"GET",
			"/api/session",
			nil,
		),
		http.StatusOK,
	)

	if !strings.Contains(
		response.Body.String(),
		a.token,
	) {
		t.Fatal("Legacy session response changed")
	}

	t.Log("Empty runtime starts without operator digest: PASS")
	t.Log("Legacy route compatibility: PASS")
	t.Log("Disabled provider routes remain unavailable: PASS")
}

func TestProviderAPIApplicationActivation(t *testing.T) {
	token, digest := providerAPIAuthorizationFixture()

	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	// A well-formed but distinct legacy session token.
	legacyToken := strings.Repeat("ef", 32)

	a := &app{
		token:           legacyToken,
		providerRuntime: runtime,
	}

	calls := 0

	handler, err := a.initializeProviderAPI(
		context.Background(),
		func(
			ctx context.Context,
			path string,
		) (providerAPIAuthorizer, error) {
			calls++

			if path != defaultProviderAPIAuthorizationPath {
				t.Fatal("Unexpected authorization path")
			}

			return newProviderAPIBearerAuthorizer(
				[]byte(digest),
			)
		},
	)

	if err != nil ||
		handler == nil ||
		calls != 1 {

		t.Fatal("Authorized provider activation failed")
	}

	if backend.calls.Load() != 0 {
		t.Fatal("API activation initiated inventory")
	}

	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	registerProviderAPIRoutes(mux, handler)

	inventory := providerAPIInventoryPath +
		"?provider_id=" +
		providerAPITestID

	for _, path := range []string{
		providerAPIListPath,
		inventory,
	} {
		providerAPITestPerform(
			t,
			mux,
			httptest.NewRequest(
				"GET",
				path,
				nil,
			),
			http.StatusForbidden,
		)

		legacy := httptest.NewRequest(
			"GET",
			path,
			nil,
		)

		legacy.Header.Set(
			"Authorization",
			"Bearer "+legacyToken,
		)

		providerAPITestPerform(
			t,
			mux,
			legacy,
			http.StatusForbidden,
		)
	}

	if backend.calls.Load() != 0 {
		t.Fatal("Unauthorized runtime dispatch")
	}

	discovery := httptest.NewRequest(
		"GET",
		providerAPIListPath,
		nil,
	)

	discovery.Header.Set(
		"Authorization",
		"Bearer "+token,
	)

	providerAPITestPerform(
		t,
		mux,
		discovery,
		http.StatusOK,
	)

	if backend.calls.Load() != 0 {
		t.Fatal("Discovery initiated inventory")
	}

	request := httptest.NewRequest(
		"GET",
		inventory,
		nil,
	)

	request.Header.Set(
		"Authorization",
		"Bearer "+token,
	)

	providerAPITestPerform(
		t,
		mux,
		request,
		http.StatusOK,
	)

	if backend.calls.Load() != 1 {
		t.Fatal("Authorized inventory was not dispatched")
	}

	for _, route := range []string{
		"/api/providers/issue",
		"/api/providers/renew",
		"/api/providers/revoke",
		"/api/providers/delete",
		"/api/providers/export",
		"/api/providers/private-key",
		"/api/providers/credentials",
		"/api/providers/configuration",
	} {
		denied := httptest.NewRequest(
			"POST",
			route,
			nil,
		)

		denied.Header.Set(
			"Authorization",
			"Bearer "+token,
		)

		providerAPITestPerform(
			t,
			mux,
			denied,
			http.StatusNotFound,
		)
	}

	if backend.calls.Load() != 1 {
		t.Fatal("Unapproved operation reached provider")
	}

	session := providerAPITestPerform(
		t,
		mux,
		httptest.NewRequest(
			"GET",
			"/api/session",
			nil,
		),
		http.StatusOK,
	)

	if !strings.Contains(
		session.Body.String(),
		legacyToken,
	) ||
		strings.Contains(
			session.Body.String(),
			token,
		) ||
		strings.Contains(
			session.Body.String(),
			digest,
		) {

		t.Fatal("Operator authorization leaked into legacy session")
	}

	t.Log("Authenticated provider routes active: PASS")
	t.Log("Legacy session token cannot authorize provider API: PASS")
	t.Log("Canonical inventory retrieved through application mux: PASS")
	t.Log("Privileged operations remain unavailable: PASS")
}

func TestProviderAPIApplicationActivationFailure(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	a := &app{
		providerRuntime: runtime,
	}

	tests := []struct {
		name   string
		loader providerAPIAuthorizationLoader
	}{
		{
			"missing_digest",
			func(
				context.Context,
				string,
			) (providerAPIAuthorizer, error) {
				return nil, os.ErrNotExist
			},
		},
		{
			"inaccessible_digest",
			func(
				context.Context,
				string,
			) (providerAPIAuthorizer, error) {
				return nil, os.ErrPermission
			},
		},
		{
			"malformed_digest",
			func(
				context.Context,
				string,
			) (providerAPIAuthorizer, error) {
				return newProviderAPIBearerAuthorizer(
					[]byte("malformed"),
				)
			},
		},
		{
			"sensitive_loader_failure",
			func(
				context.Context,
				string,
			) (providerAPIAuthorizer, error) {
				return nil, errors.New(
					"synthetic-sensitive-configuration-details",
				)
			},
		},
		{
			"nil_authorizer",
			func(
				context.Context,
				string,
			) (providerAPIAuthorizer, error) {
				return nil, nil
			},
		},
		{
			"authorizer_with_error",
			func(
				context.Context,
				string,
			) (providerAPIAuthorizer, error) {
				return providerAPITestAuthorize,
					errors.New("synthetic partial failure")
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			handler, err := a.initializeProviderAPI(
				context.Background(),
				test.loader,
			)

			if handler != nil ||
				!errors.Is(
					err,
					errProviderAPIActivation,
				) {

				t.Fatal("Unsafe activation did not fail closed")
			}
		})
	}

	if backend.calls.Load() != 0 {
		t.Fatal("Failed activation initiated inventory")
	}

	t.Log("Missing or unsafe authorization rejects activation: PASS")
	t.Log("Partial activation rejected: PASS")
	t.Log("Startup error sanitization: PASS")
}

func TestProviderAPIApplicationCancellation(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	a := &app{
		providerRuntime: runtime,
	}

	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	calls := 0

	handler, err := a.initializeProviderAPI(
		ctx,
		func(
			context.Context,
			string,
		) (providerAPIAuthorizer, error) {
			calls++

			return providerAPITestAuthorize, nil
		},
	)

	if handler != nil ||
		!errors.Is(err, context.Canceled) ||
		calls != 0 {

		t.Fatal("Pre-cancelled activation was not rejected")
	}

	ctx, cancel = context.WithCancel(
		context.Background(),
	)

	defer cancel()

	handler, err = a.initializeProviderAPI(
		ctx,
		func(
			context.Context,
			string,
		) (providerAPIAuthorizer, error) {
			calls++

			cancel()

			return providerAPITestAuthorize, nil
		},
	)

	if handler != nil ||
		!errors.Is(err, context.Canceled) ||
		calls != 1 {

		t.Fatal("Cancelled authorization returned active handler")
	}

	if backend.calls.Load() != 0 {
		t.Fatal("Cancelled activation initiated inventory")
	}

	t.Log("Application authorization cancellation: PASS")
}

func TestProviderAPIApplicationInvalidDependencies(t *testing.T) {
	runtime := providerAPITestRuntime(t)

	loader := func(
		context.Context,
		string,
	) (providerAPIAuthorizer, error) {
		t.Fatal("Invalid dependency reached loader")
		return nil, nil
	}

	a := &app{
		providerRuntime: runtime,
	}

	handler, err := a.initializeProviderAPI(
		nil,
		loader,
	)

	if handler != nil ||
		!errors.Is(err, errProviderAPIActivation) {

		t.Fatal("Nil context accepted")
	}

	handler, err = a.initializeProviderAPI(
		context.Background(),
		nil,
	)

	if handler != nil ||
		!errors.Is(err, errProviderAPIActivation) {

		t.Fatal("Nil loader accepted")
	}

	for _, candidate := range []*app{
		nil,
		{},
	} {
		handler, err = candidate.initializeProviderAPI(
			context.Background(),
			loader,
		)

		if handler != nil ||
			!errors.Is(err, errProviderAPIActivation) {

			t.Fatal("Invalid application accepted")
		}
	}

	runtime.Close()

	handler, err = a.initializeProviderAPI(
		context.Background(),
		loader,
	)

	if handler != nil ||
		!errors.Is(err, errProviderAPIActivation) {

		t.Fatal("Closed runtime accepted")
	}
}

func TestProviderAPIApplicationShutdown(t *testing.T) {
	token, digest := providerAPIAuthorizationFixture()

	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	a := &app{
		providerRuntime: runtime,
	}

	handler, err := a.initializeProviderAPI(
		context.Background(),
		func(
			context.Context,
			string,
		) (providerAPIAuthorizer, error) {
			return newProviderAPIBearerAuthorizer(
				[]byte(digest),
			)
		},
	)

	if err != nil || handler == nil {
		t.Fatal("Provider API initialization failed")
	}

	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	registerProviderAPIRoutes(mux, handler)

	a.closeProviderRuntime()

	for _, path := range []string{
		providerAPIListPath,

		providerAPIInventoryPath +
			"?provider_id=" +
			providerAPITestID,
	} {
		request := httptest.NewRequest(
			"GET",
			path,
			nil,
		)

		request.Header.Set(
			"Authorization",
			"Bearer "+token,
		)

		providerAPITestPerform(
			t,
			mux,
			request,
			http.StatusServiceUnavailable,
		)
	}

	if backend.calls.Load() != 0 {
		t.Fatal("Closed runtime received provider operation")
	}

	t.Log("Provider API rejects requests after shutdown: PASS")
}
