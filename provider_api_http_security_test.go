package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
)

// Synthetic provider implementation supporting
// controlled concurrent operations and cancellation.
type providerAPIWireBackend struct {
	id string

	calls atomic.Int32

	started chan<- string

	cancelled chan<- string

	release <-chan struct{}
}

func (b *providerAPIWireBackend) Identity() providers.ProviderIdentity {
	return providers.ProviderIdentity{
		InstanceID: b.id,
		Kind:       providers.KindUCM,
	}
}

func (b *providerAPIWireBackend) Capabilities() providers.CapabilitySet {
	return providers.CapabilitySet{
		providers.CapabilityInventory,
	}
}

func (b *providerAPIWireBackend) Inventory(
	ctx context.Context,
) ([]providers.CertificateRecord, error) {
	b.calls.Add(1)

	if b.started != nil {
		select {
		case b.started <- b.id:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	if b.release != nil {
		select {
		case <-b.release:

		case <-ctx.Done():
			if b.cancelled != nil {
				select {
				case b.cancelled <- b.id:
				default:
				}
			}

			return nil, ctx.Err()
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return []providers.CertificateRecord{
		{
			Identity: providers.RecordIdentity{
				ProviderID: b.id,
				RecordID:   "synthetic-record",
			},

			Source: providers.SourceCAInventory,
		},
	}, nil
}

type providerAPIWireResult struct {
	status int

	headers http.Header

	body string

	err error
}

// providerAPIWireServer exercises the integrated
// application router over a real loopback TCP listener.
//
// No production configuration or genuine credentials
// are used by this test harness.
func providerAPIWireServer(
	t *testing.T,
	runtime *providerRuntime,
) (*httptest.Server, *http.Client, string) {
	t.Helper()

	token, digest := providerAPIAuthorizationFixture()

	a := &app{
		token:           strings.Repeat("ef", 32),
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
		t.Fatal("Synthetic API activation failed")
	}

	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	registerProviderAPIRoutes(mux, handler)

	server := httptest.NewUnstartedServer(mux)

	server.Config.ReadHeaderTimeout = 10 * time.Second
	server.Config.WriteTimeout = 30 * time.Second
	server.Config.IdleTimeout = 60 * time.Second
	server.Config.MaxHeaderBytes = 16384

	server.Start()

	client := &http.Client{
		Timeout: 10 * time.Second,

		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
		},

		CheckRedirect: func(
			*http.Request,
			[]*http.Request,
		) error {
			return http.ErrUseLastResponse
		},
	}

	t.Cleanup(func() {
		client.CloseIdleConnections()
		server.Close()
	})

	return server, client, token
}

func providerAPIWireRequest(
	ctx context.Context,
	client *http.Client,
	address string,
	method string,
	path string,
	authorization []string,
	body string,
) providerAPIWireResult {
	request, err := http.NewRequestWithContext(
		ctx,
		method,
		address+path,
		strings.NewReader(body),
	)

	if err != nil {
		return providerAPIWireResult{err: err}
	}

	for _, value := range authorization {
		request.Header.Add("Authorization", value)
	}

	request.Header.Set(
		"Origin",
		"https://synthetic.example.invalid",
	)

	response, err := client.Do(request)

	if err != nil {
		return providerAPIWireResult{err: err}
	}

	defer response.Body.Close()

	data, err := io.ReadAll(
		io.LimitReader(
			response.Body,
			(1<<20)+1,
		),
	)

	if err != nil {
		return providerAPIWireResult{err: err}
	}

	if len(data) > 1<<20 {
		return providerAPIWireResult{
			err: errors.New(
				"Synthetic response exceeds test limit",
			),
		}
	}

	return providerAPIWireResult{
		status:  response.StatusCode,
		headers: response.Header.Clone(),
		body:    string(data),
	}
}

func providerAPIWireAssert(
	t *testing.T,
	result providerAPIWireResult,
	status int,
) {
	t.Helper()

	if result.err != nil {
		t.Fatal(result.err)
	}

	if result.status != status {
		t.Fatalf(
			"Expected HTTP %d, received %d: %s",
			status,
			result.status,
			result.body,
		)
	}

	if result.headers.Get("Cache-Control") != "no-store" {
		t.Fatal("Missing no-store response header")
	}

	if result.headers.Get("Content-Type") != "application/json" {
		t.Fatal("Unexpected wire response content type")
	}

	if result.headers.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("Missing nosniff response header")
	}

	if result.headers.Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("Unexpected cross-origin access permission")
	}

	if !json.Valid([]byte(result.body)) {
		t.Fatal("Invalid JSON received over HTTP")
	}
}

func providerAPIWireInventoryPath(id string) string {
	return providerAPIInventoryPath +
		"?provider_id=" + id
}

func TestProviderAPIWireConcurrentAdmission(t *testing.T) {
	const simultaneous = providers.MaxConcurrentProviderScans

	started := make(
		chan string,
		simultaneous+1,
	)

	release := make(chan struct{})

	var once sync.Once

	unblock := func() {
		once.Do(func() {
			close(release)
		})
	}

	defer unblock()

	backends := make(
		[]*providerAPIWireBackend,
		0,
		simultaneous+1,
	)

	implementations := make(
		[]providers.CapabilityProvider,
		0,
		simultaneous+1,
	)

	for index := 0; index < simultaneous+1; index++ {
		backend := &providerAPIWireBackend{
			id:      fmt.Sprintf("wire-provider-%d", index),
			started: started,
			release: release,
		}

		backends = append(backends, backend)

		implementations = append(
			implementations,
			backend,
		)
	}

	runtime := providerAPITestRuntime(
		t,
		implementations...,
	)

	server, client, token := providerAPIWireServer(
		t,
		runtime,
	)

	authorization := []string{"Bearer " + token}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)

	defer cancel()

	results := make(
		chan providerAPIWireResult,
		simultaneous,
	)

	for index := 0; index < simultaneous; index++ {
		id := backends[index].id

		go func(id string) {
			results <- providerAPIWireRequest(
				ctx,
				client,
				server.URL,
				"GET",
				providerAPIWireInventoryPath(id),
				authorization,
				"",
			)
		}(id)
	}

	seen := make(map[string]bool)

	for index := 0; index < simultaneous; index++ {
		select {
		case id := <-started:
			if seen[id] {
				t.Fatal("Unexpected duplicate dispatch")
			}

			seen[id] = true

		case <-time.After(4 * time.Second):
			t.Fatal("Concurrent inventory did not start")
		}
	}

	if len(seen) != simultaneous {
		t.Fatal("Concurrent inventory count incorrect")
	}

	fifth := backends[simultaneous]

	rejected := providerAPIWireRequest(
		ctx,
		client,
		server.URL,
		"GET",
		providerAPIWireInventoryPath(fifth.id),
		authorization,
		"",
	)

	providerAPIWireAssert(
		t,
		rejected,
		http.StatusTooManyRequests,
	)

	if fifth.calls.Load() != 0 {
		t.Fatal("Rejected HTTP request reached provider")
	}

	t.Logf(
		"%d simultaneous provider inventories: PASS",
		simultaneous,
	)

	t.Log("Excess inventory rejected with HTTP 429: PASS")

	unblock()

	for index := 0; index < simultaneous; index++ {
		select {
		case result := <-results:
			providerAPIWireAssert(
				t,
				result,
				http.StatusOK,
			)

			var inventory providerAPIInventoryResponse

			if err := json.Unmarshal(
				[]byte(result.body),
				&inventory,
			); err != nil {
				t.Fatal(err)
			}

			if inventory.Total != 1 ||
				!inventory.Complete ||
				len(inventory.Certificates) != 1 ||
				inventory.Certificates[0].Identity.ProviderID !=
					inventory.ProviderID {

				t.Fatal("Concurrent inventory identity corrupted")
			}

		case <-time.After(5 * time.Second):
			t.Fatal("Concurrent inventory did not finish")
		}
	}

	accepted := providerAPIWireRequest(
		ctx,
		client,
		server.URL,
		"GET",
		providerAPIWireInventoryPath(fifth.id),
		authorization,
		"",
	)

	providerAPIWireAssert(
		t,
		accepted,
		http.StatusOK,
	)

	if fifth.calls.Load() != 1 {
		t.Fatal("Inventory admission failed to recover")
	}

	for _, backend := range backends {
		if backend.calls.Load() != 1 {
			t.Fatal("Unexpected provider dispatch count")
		}
	}

	t.Log("Concurrent provider identity isolation: PASS")
	t.Log("Inventory admission recovery: PASS")
}

func TestProviderAPIWireClientCancellation(t *testing.T) {
	started := make(chan string, 4)

	cancelled := make(chan string, 4)

	release := make(chan struct{})

	var once sync.Once

	unblock := func() {
		once.Do(func() {
			close(release)
		})
	}

	defer unblock()

	backend := &providerAPIWireBackend{
		id:        "wire-cancellation",
		started:   started,
		cancelled: cancelled,
		release:   release,
	}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	server, client, token := providerAPIWireServer(
		t,
		runtime,
	)

	authorization := []string{"Bearer " + token}

	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	defer cancel()

	result := make(chan providerAPIWireResult, 1)

	go func() {
		result <- providerAPIWireRequest(
			ctx,
			client,
			server.URL,
			"GET",
			providerAPIWireInventoryPath(backend.id),
			authorization,
			"",
		)
	}()

	select {
	case <-started:
	case <-time.After(4 * time.Second):
		t.Fatal("HTTP inventory did not start")
	}

	cancel()

	select {
	case id := <-cancelled:
		if id != backend.id {
			t.Fatal("Incorrect cancelled provider identity")
		}

	case <-time.After(4 * time.Second):
		t.Fatal("Client cancellation did not reach provider")
	}

	select {
	case response := <-result:
		if !errors.Is(
			response.err,
			context.Canceled,
		) {
			t.Fatal("HTTP client did not report cancellation")
		}

	case <-time.After(4 * time.Second):
		t.Fatal("Cancelled HTTP client did not return")
	}

	unblock()

	response := providerAPIWireRequest(
		context.Background(),
		client,
		server.URL,
		"GET",
		providerAPIWireInventoryPath(backend.id),
		authorization,
		"",
	)

	providerAPIWireAssert(
		t,
		response,
		http.StatusOK,
	)

	if backend.calls.Load() != 2 {
		t.Fatal("Provider slot did not recover after cancellation")
	}

	t.Log("HTTP client cancellation reached provider: PASS")
	t.Log("Cancelled inventory slot recovered: PASS")
}

func TestProviderAPIWireRuntimeShutdown(t *testing.T) {
	started := make(chan string, 2)

	cancelled := make(chan string, 2)

	release := make(chan struct{})

	defer close(release)

	backend := &providerAPIWireBackend{
		id:        "wire-shutdown",
		started:   started,
		cancelled: cancelled,
		release:   release,
	}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	server, client, token := providerAPIWireServer(
		t,
		runtime,
	)

	authorization := []string{"Bearer " + token}

	result := make(chan providerAPIWireResult, 1)

	go func() {
		result <- providerAPIWireRequest(
			context.Background(),
			client,
			server.URL,
			"GET",
			providerAPIWireInventoryPath(backend.id),
			authorization,
			"",
		)
	}()

	select {
	case <-started:
	case <-time.After(4 * time.Second):
		t.Fatal("HTTP operation did not start")
	}

	closed := make(chan struct{})

	go func() {
		runtime.Close()

		close(closed)
	}()

	select {
	case <-cancelled:
	case <-time.After(4 * time.Second):
		t.Fatal("Runtime shutdown did not cancel provider")
	}

	select {
	case <-closed:
	case <-time.After(4 * time.Second):
		t.Fatal("Runtime did not finish shutdown")
	}

	select {
	case response := <-result:
		providerAPIWireAssert(
			t,
			response,
			http.StatusRequestTimeout,
		)

		if strings.Contains(
			response.body,
			`"certificates"`,
		) {
			t.Fatal("Cancelled inventory returned partial records")
		}

	case <-time.After(4 * time.Second):
		t.Fatal("Cancelled HTTP response did not finish")
	}

	for _, path := range []string{
		providerAPIListPath,

		providerAPIWireInventoryPath(backend.id),
	} {
		response := providerAPIWireRequest(
			context.Background(),
			client,
			server.URL,
			"GET",
			path,
			authorization,
			"",
		)

		providerAPIWireAssert(
			t,
			response,
			http.StatusServiceUnavailable,
		)
	}

	if backend.calls.Load() != 1 {
		t.Fatal("Closed runtime accepted another inventory")
	}

	t.Log("Runtime shutdown cancelled active HTTP inventory: PASS")
	t.Log("Shutdown prevented further provider dispatch: PASS")
}

func TestProviderAPIWireRequestBoundaries(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	server, client, token := providerAPIWireServer(
		t,
		runtime,
	)

	authorization := []string{"Bearer " + token}

	valid := providerAPIWireInventoryPath(
		providerAPITestID,
	)

	tests := []struct {
		name string

		method string

		path string

		authorization []string

		body string

		expected int
	}{
		{
			"missing_authorization",
			"GET", valid, nil, "", 403,
		},
		{
			"incorrect_authorization",
			"GET", valid,
			[]string{"Bearer " + strings.Repeat("0", 64)},
			"", 403,
		},
		{
			"duplicate_authorization",
			"GET", valid,
			[]string{
				"Bearer " + token,
				"Bearer " + token,
			},
			"", 403,
		},
		{
			"legacy_session_token",
			"GET", valid,
			[]string{"Bearer " + strings.Repeat("ef", 32)},
			"", 403,
		},
		{
			"query_authorization",
			"GET", valid + "&token=" + token,
			nil, "", 403,
		},
		{
			"post",
			"POST", valid, authorization, "", 405,
		},
		{
			"options",
			"OPTIONS", valid, authorization, "", 405,
		},
		{
			"delete",
			"DELETE", valid, authorization, "", 405,
		},
		{
			"get_body",
			"GET", valid, authorization,
			"synthetic-body", 400,
		},
		{
			"upstream_url_parameter",
			"GET", valid + "&origin=https://example.invalid",
			authorization, "", 400,
		},
		{
			"duplicate_provider_id",
			"GET", valid + "&provider_id=other",
			authorization, "", 400,
		},
		{
			"invalid_query_escape",
			"GET", providerAPIInventoryPath + "?provider_id=%zz",
			authorization, "", 400,
		},
		{
			"oversized_query",
			"GET", providerAPIInventoryPath +
				"?provider_id=" + strings.Repeat("a", 300),
			authorization, "", 400,
		},
		{
			"unknown_provider",
			"GET", providerAPIWireInventoryPath("unknown"),
			authorization, "", 404,
		},
		{
			"private_key_export",
			"GET", "/api/providers/private-key",
			authorization, "", 404,
		},
		{
			"renewal",
			"POST", "/api/providers/renew",
			authorization, "", 404,
		},
		{
			"revocation",
			"POST", "/api/providers/revoke",
			authorization, "", 404,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result := providerAPIWireRequest(
				context.Background(),
				client,
				server.URL,
				test.method,
				test.path,
				test.authorization,
				test.body,
			)

			providerAPIWireAssert(
				t,
				result,
				test.expected,
			)

			if strings.Contains(result.body, token) {
				t.Fatal("Authorization token disclosed")
			}

			if test.expected != http.StatusOK &&
				strings.Contains(
					result.body,
					`"certificates"`,
				) {

				t.Fatal("Rejected request returned inventory")
			}
		})
	}

	if backend.calls.Load() != 0 {
		t.Fatal("Rejected wire request reached provider")
	}

	t.Log("Unauthorized and malformed HTTP requests rejected: PASS")
	t.Log("No permissive cross-origin response headers: PASS")
	t.Log("Rejected HTTP requests never dispatched: PASS")
}

func TestProviderAPIWireResourceRejection(t *testing.T) {
	tests := []struct {
		name string

		retrieve func(
			context.Context,
		) ([]providers.CertificateRecord, error)
	}{
		{
			name: "excessive_record_count",

			retrieve: func(
				context.Context,
			) ([]providers.CertificateRecord, error) {
				records := make(
					[]providers.CertificateRecord,
					providers.MaxInventoryRecords+1,
				)

				for index := range records {
					records[index] = providers.CertificateRecord{
						Identity: providers.RecordIdentity{
							ProviderID: providerAPITestID,
							RecordID:   strconv.Itoa(index),
						},

						Source: providers.SourceCAInventory,
					}
				}

				return records, nil
			},
		},
		{
			name: "oversized_record_identity",

			retrieve: func(
				context.Context,
			) ([]providers.CertificateRecord, error) {
				records := providerAPITestRecords()

				records[0].Identity.RecordID =
					strings.Repeat("a", 257)

				return records, nil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			backend := &providerAPITestBackend{
				retrieve: test.retrieve,
			}

			runtime := providerAPITestRuntime(
				t,
				backend,
			)

			server, client, token := providerAPIWireServer(
				t,
				runtime,
			)

			result := providerAPIWireRequest(
				context.Background(),
				client,
				server.URL,
				"GET",
				providerAPIWireInventoryPath(providerAPITestID),
				[]string{"Bearer " + token},
				"",
			)

			providerAPIWireAssert(
				t,
				result,
				http.StatusBadGateway,
			)

			if strings.Contains(
				result.body,
				`"certificates"`,
			) {
				t.Fatal("Rejected inventory returned records")
			}

			if len(result.body) > 256 {
				t.Fatal("Oversized upstream error response")
			}

			if backend.calls.Load() != 1 {
				t.Fatal("Unexpected resource test dispatch count")
			}
		})
	}

	t.Log("Canonical resource limits preserved over HTTP: PASS")
	t.Log("Oversized inventory rejected without partial output: PASS")
}
