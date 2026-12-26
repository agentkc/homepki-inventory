package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
)

const providerAPITestID = "ucm-laboratory"

const providerAPITestAuthorization = "synthetic-test-authorization"

type providerAPITestBackend struct {
	calls atomic.Int32

	retrieve func(
		context.Context,
	) ([]providers.CertificateRecord, error)
}

func (p *providerAPITestBackend) Identity() providers.ProviderIdentity {
	return providers.ProviderIdentity{
		InstanceID: providerAPITestID,
		Kind:       providers.KindUCM,
	}
}

func (p *providerAPITestBackend) Capabilities() providers.CapabilitySet {
	return providers.CapabilitySet{
		providers.CapabilityInventory,
	}
}

func (p *providerAPITestBackend) Inventory(
	ctx context.Context,
) ([]providers.CertificateRecord, error) {
	p.calls.Add(1)

	if p.retrieve != nil {
		return p.retrieve(ctx)
	}

	return providerAPITestRecords(), nil
}

func providerAPITestRecords() []providers.CertificateRecord {
	return []providers.CertificateRecord{
		{
			Identity: providers.RecordIdentity{
				ProviderID: providerAPITestID,
				RecordID:   "42",
			},

			Source: providers.SourceCAInventory,
		},
	}
}

func providerAPITestRuntime(
	t *testing.T,
	implementations ...providers.CapabilityProvider,
) *providerRuntime {
	t.Helper()

	registry, err := providers.NewRegistry(
		implementations...,
	)

	if err != nil {
		t.Fatal(err)
	}

	service, err := providers.NewInventoryService(
		registry,
	)

	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	runtime := &providerRuntime{
		registry: registry,
		service:  service,
		lifetime: ctx,
		cancel:   cancel,
	}

	t.Cleanup(runtime.Close)

	return runtime
}

// Synthetic authorization used only by the test harness.
// This is not the production authorization mechanism.
func providerAPITestAuthorize(
	r *http.Request,
) bool {
	return r.Header.Get("X-Test-Authorization") ==
		providerAPITestAuthorization
}

func providerAPITestRequest(
	method string,
	path string,
	authorized bool,
	body string,
) *http.Request {
	r := httptest.NewRequest(
		method,
		path,
		strings.NewReader(body),
	)

	if authorized {
		r.Header.Set(
			"X-Test-Authorization",
			providerAPITestAuthorization,
		)
	}

	return r
}

func providerAPITestPerform(
	t *testing.T,
	handler http.Handler,
	request *http.Request,
	expected int,
) *httptest.ResponseRecorder {
	t.Helper()

	response := httptest.NewRecorder()

	handler.ServeHTTP(response, request)

	if response.Code != expected {
		t.Fatalf(
			"Expected HTTP %d, received %d: %s",
			expected,
			response.Code,
			response.Body.String(),
		)
	}

	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("Missing no-store response policy")
	}

	if response.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("Missing nosniff response policy")
	}

	if response.Header().Get("Content-Type") != "application/json" {
		t.Fatal("Unexpected response content type")
	}

	if !json.Valid(response.Body.Bytes()) {
		t.Fatal("Invalid JSON response")
	}

	return response
}

func TestProviderAPIEmptyRegistry(t *testing.T) {
	runtime := providerAPITestRuntime(t)

	api := newProviderAPI(
		runtime,
		providerAPITestAuthorize,
	)

	response := providerAPITestPerform(
		t,
		api,
		providerAPITestRequest(
			"GET",
			providerAPIListPath,
			true,
			"",
		),
		http.StatusOK,
	)

	var decoded providerAPIListResponse

	if err := json.Unmarshal(
		response.Body.Bytes(),
		&decoded,
	); err != nil {
		t.Fatal(err)
	}

	if !decoded.OK ||
		decoded.Total != 0 ||
		decoded.Providers == nil ||
		len(decoded.Providers) != 0 {

		t.Fatal("Incorrect empty provider response")
	}
}

func TestProviderAPIAuthorization(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	for _, authorize := range []providerAPIAuthorizer{
		nil,
		providerAPITestAuthorize,
	} {
		api := newProviderAPI(
			runtime,
			authorize,
		)

		for _, path := range []string{
			providerAPIListPath,

			providerAPIInventoryPath +
				"?provider_id=" +
				providerAPITestID,
		} {
			providerAPITestPerform(
				t,
				api,
				providerAPITestRequest(
					"GET",
					path,
					false,
					"",
				),
				http.StatusForbidden,
			)
		}
	}

	// Even an apparent test credential must not bypass
	// a missing application authorizer.
	providerAPITestPerform(
		t,
		newProviderAPI(runtime, nil),
		providerAPITestRequest(
			"GET",
			providerAPIInventoryPath+
				"?provider_id="+
				providerAPITestID,
			true,
			"",
		),
		http.StatusForbidden,
	)

	if backend.calls.Load() != 0 {
		t.Fatal("Unauthorized provider dispatch")
	}

	t.Log("Unauthorized provider access rejected: PASS")
}

func TestProviderAPIDiscovery(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	api := newProviderAPI(
		runtime,
		providerAPITestAuthorize,
	)

	response := providerAPITestPerform(
		t,
		api,
		providerAPITestRequest(
			"GET",
			providerAPIListPath,
			true,
			"",
		),
		http.StatusOK,
	)

	var decoded providerAPIListResponse

	if err := json.Unmarshal(
		response.Body.Bytes(),
		&decoded,
	); err != nil {
		t.Fatal(err)
	}

	if !decoded.OK ||
		decoded.Total != 1 ||
		len(decoded.Providers) != 1 {

		t.Fatal("Incorrect discovery response")
	}

	descriptor := decoded.Providers[0]

	if descriptor.Identity != backend.Identity() ||
		!descriptor.Capabilities.Supports(
			providers.CapabilityInventory,
		) {

		t.Fatal("Incorrect public descriptor")
	}

	for _, forbidden := range []string{
		`"origin"`,
		`"credential_ref"`,
		`"trust_profile"`,
		`"private_key"`,
		providerAPITestAuthorization,
	} {
		if strings.Contains(
			response.Body.String(),
			forbidden,
		) {
			t.Fatal("Unexpected discovery field")
		}
	}

	if backend.calls.Load() != 0 {
		t.Fatal("Discovery initiated an inventory request")
	}

	t.Log("Credential-free provider discovery: PASS")
}

func TestProviderAPIInventory(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	api := newProviderAPI(
		runtime,
		providerAPITestAuthorize,
	)

	response := providerAPITestPerform(
		t,
		api,
		providerAPITestRequest(
			"GET",
			providerAPIInventoryPath+
				"?provider_id="+
				providerAPITestID,
			true,
			"",
		),
		http.StatusOK,
	)

	var decoded providerAPIInventoryResponse

	if err := json.Unmarshal(
		response.Body.Bytes(),
		&decoded,
	); err != nil {
		t.Fatal(err)
	}

	if !decoded.OK ||
		!decoded.Complete ||
		decoded.ProviderID != providerAPITestID ||
		decoded.Total != 1 ||
		len(decoded.Certificates) != 1 {

		t.Fatal("Incorrect inventory response")
	}

	certificate := decoded.Certificates[0]

	if certificate.Identity.ProviderID != providerAPITestID ||
		certificate.Identity.RecordID != "42" ||
		certificate.Source != providers.SourceCAInventory {

		t.Fatal("Canonical record not preserved")
	}

	if backend.calls.Load() != 1 {
		t.Fatal("Unexpected dispatch count")
	}

	t.Log("Canonical inventory dispatch: PASS")
}

func TestProviderAPIRequestBoundaries(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	api := newProviderAPI(
		runtime,
		providerAPITestAuthorize,
	)

	inventory := providerAPIInventoryPath

	valid := inventory +
		"?provider_id=" +
		providerAPITestID

	tests := []struct {
		name   string
		method string
		path   string
		body   string
		status int
	}{
		{
			"post",
			"POST", valid, "", 405,
		},
		{
			"put",
			"PUT", valid, "", 405,
		},
		{
			"patch",
			"PATCH", valid, "", 405,
		},
		{
			"delete",
			"DELETE", valid, "", 405,
		},
		{
			"head",
			"HEAD", valid, "", 405,
		},
		{
			"options",
			"OPTIONS", valid, "", 405,
		},
		{
			"missing_identity",
			"GET", inventory, "", 400,
		},
		{
			"empty_identity",
			"GET", inventory + "?provider_id=", "", 400,
		},
		{
			"duplicate_identity",
			"GET", valid + "&provider_id=other", "", 400,
		},
		{
			"extra_parameter",
			"GET", valid + "&origin=example.invalid", "", 400,
		},
		{
			"credential_parameter",
			"GET", valid + "&credential=synthetic", "", 400,
		},
		{
			"path_identity",
			"GET", inventory + "?provider_id=../other", "", 400,
		},
		{
			"url_identity",
			"GET", inventory + "?provider_id=https://example.invalid", "", 400,
		},
		{
			"uppercase_identity",
			"GET", inventory + "?provider_id=UCM", "", 400,
		},
		{
			"control_identity",
			"GET", inventory + "?provider_id=ucm%00", "", 400,
		},
		{
			"oversized_identity",
			"GET", inventory + "?provider_id=" + strings.Repeat("a", 65), "", 400,
		},
		{
			"oversized_query",
			"GET", inventory + "?provider_id=" + strings.Repeat("a", 300), "", 400,
		},
		{
			"unknown_identity",
			"GET", inventory + "?provider_id=unknown", "", 404,
		},
		{
			"get_body",
			"GET", valid, "synthetic body", 400,
		},
		{
			"list_parameters",
			"GET", providerAPIListPath + "?origin=example.invalid", "", 400,
		},
		{
			"encoded_path",
			"GET", "/api/%70roviders", "", 404,
		},
		{
			"issuance",
			"GET", "/api/providers/issue", "", 404,
		},
		{
			"renewal",
			"GET", "/api/providers/renew", "", 404,
		},
		{
			"revocation",
			"GET", "/api/providers/revoke", "", 404,
		},
		{
			"private_key_export",
			"GET", "/api/providers/private-key", "", 404,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := providerAPITestPerform(
				t,
				api,
				providerAPITestRequest(
					test.method,
					test.path,
					true,
					test.body,
				),
				test.status,
			)

			if test.status == 405 &&
				response.Header().Get("Allow") != "GET" {

				t.Fatal("Incorrect allowed method policy")
			}
		})
	}

	chunked := providerAPITestRequest(
		"GET",
		valid,
		true,
		"",
	)

	chunked.TransferEncoding = []string{"chunked"}

	chunked.ContentLength = -1

	providerAPITestPerform(
		t,
		api,
		chunked,
		http.StatusBadRequest,
	)

	if backend.calls.Load() != 0 {
		t.Fatal("Rejected request reached provider")
	}

	t.Log("Rejected requests never dispatched: PASS")
}

func TestProviderAPIInventoryFailure(t *testing.T) {
	backend := &providerAPITestBackend{
		retrieve: func(
			context.Context,
		) ([]providers.CertificateRecord, error) {
			return providerAPITestRecords(),
				errors.New("synthetic-sensitive-error")
		},
	}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	api := newProviderAPI(
		runtime,
		providerAPITestAuthorize,
	)

	response := providerAPITestPerform(
		t,
		api,
		providerAPITestRequest(
			"GET",
			providerAPIInventoryPath+
				"?provider_id="+
				providerAPITestID,
			true,
			"",
		),
		http.StatusBadGateway,
	)

	if strings.Contains(
		response.Body.String(),
		"synthetic-sensitive-error",
	) ||
		strings.Contains(
			response.Body.String(),
			`"certificates"`,
		) {

		t.Fatal("Provider failure leaked details or partial results")
	}

	t.Log("Provider error sanitization: PASS")
	t.Log("Partial inventory rejection: PASS")
}

func TestProviderAPIInvalidCanonicalInventory(t *testing.T) {
	backend := &providerAPITestBackend{
		retrieve: func(
			context.Context,
		) ([]providers.CertificateRecord, error) {
			records := providerAPITestRecords()

			// Duplicate records must be rejected by
			// the shared canonical inventory service.
			return append(records, records[0]), nil
		},
	}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	api := newProviderAPI(
		runtime,
		providerAPITestAuthorize,
	)

	providerAPITestPerform(
		t,
		api,
		providerAPITestRequest(
			"GET",
			providerAPIInventoryPath+
				"?provider_id="+
				providerAPITestID,
			true,
			"",
		),
		http.StatusBadGateway,
	)

	t.Log("Canonical inventory validation preserved: PASS")
}

func TestProviderAPIUnavailableRuntime(t *testing.T) {
	runtime := providerAPITestRuntime(t)

	runtime.Close()

	for _, candidate := range []*providerRuntime{
		nil,
		runtime,
	} {
		api := newProviderAPI(
			candidate,
			providerAPITestAuthorize,
		)

		providerAPITestPerform(
			t,
			api,
			providerAPITestRequest(
				"GET",
				providerAPIListPath,
				true,
				"",
			),
			http.StatusServiceUnavailable,
		)

		providerAPITestPerform(
			t,
			api,
			providerAPITestRequest(
				"GET",
				providerAPIInventoryPath+
					"?provider_id="+
					providerAPITestID,
				true,
				"",
			),
			http.StatusServiceUnavailable,
		)
	}
}

func TestProviderAPIAdmissionLimit(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	api := newProviderAPI(
		runtime,
		providerAPITestAuthorize,
	)

	for index := 0; index < cap(api.inventorySlots); index++ {
		api.inventorySlots <- struct{}{}
	}

	path := providerAPIInventoryPath +
		"?provider_id=" +
		providerAPITestID

	providerAPITestPerform(
		t,
		api,
		providerAPITestRequest(
			"GET",
			path,
			true,
			"",
		),
		http.StatusTooManyRequests,
	)

	if backend.calls.Load() != 0 {
		t.Fatal("Admission rejection reached provider")
	}

	<-api.inventorySlots

	providerAPITestPerform(
		t,
		api,
		providerAPITestRequest(
			"GET",
			path,
			true,
			"",
		),
		http.StatusOK,
	)

	if backend.calls.Load() != 1 {
		t.Fatal("Admission recovery failed")
	}

	t.Log("Bounded HTTP inventory admission: PASS")
}

func TestProviderAPIContextBoundaries(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	api := newProviderAPI(
		runtime,
		providerAPITestAuthorize,
	)

	path := providerAPIInventoryPath +
		"?provider_id=" +
		providerAPITestID

	cancelled, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	providerAPITestPerform(
		t,
		api,
		providerAPITestRequest(
			"GET",
			path,
			true,
			"",
		).WithContext(cancelled),
		http.StatusRequestTimeout,
	)

	expired, cancelDeadline := context.WithDeadline(
		context.Background(),
		time.Now().Add(-time.Second),
	)

	defer cancelDeadline()

	providerAPITestPerform(
		t,
		api,
		providerAPITestRequest(
			"GET",
			path,
			true,
			"",
		).WithContext(expired),
		http.StatusGatewayTimeout,
	)

	if backend.calls.Load() != 0 {
		t.Fatal("Cancelled request reached provider")
	}
}

func TestProviderAPIRemainsDetached(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	a := &app{
		providerRuntime: runtime,
		token:           "synthetic-session-token",
	}

	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	for _, path := range []string{
		providerAPIListPath,

		providerAPIInventoryPath +
			"?provider_id=" +
			providerAPITestID,
	} {
		providerAPITestPerform(
			t,
			mux,
			providerAPITestRequest(
				"GET",
				path,
				true,
				"",
			),
			http.StatusNotFound,
		)
	}

	if backend.calls.Load() != 0 {
		t.Fatal("Detached API reached provider")
	}

	t.Log("Existing application route isolation: PASS")
}
