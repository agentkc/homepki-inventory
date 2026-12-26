package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// This explicitly enabled test waits for the actual
// configured HTTP inventory deadline.
//
// Ordinary regression runs skip the deliberate delay.
func TestProviderAPIWireConfiguredDeadline(t *testing.T) {
	if os.Getenv(
		"HOMEPKI_PROVIDER_API_DEADLINE_TEST",
	) != "1" {

		t.Skip("Full-duration inventory deadline test disabled")
	}

	if providerAPIInventoryTimeout != 20*time.Second {
		t.Fatal("Unexpected configured inventory deadline")
	}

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
		id:        "wire-deadline",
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

	// The client must wait longer than the server's
	// inventory timeout, but less than its write limit.
	client.Timeout = 28 * time.Second

	authorization := []string{"Bearer " + token}

	path := providerAPIWireInventoryPath(backend.id)

	result := make(chan providerAPIWireResult, 1)

	began := time.Now()

	go func() {
		result <- providerAPIWireRequest(
			context.Background(),
			client,
			server.URL,
			"GET",
			path,
			authorization,
			"",
		)
	}()

	select {
	case <-started:

	case <-time.After(4 * time.Second):
		t.Fatal("Deadline test inventory did not start")
	}

	select {
	case response := <-result:
		elapsed := time.Since(began)

		providerAPIWireAssert(
			t,
			response,
			http.StatusGatewayTimeout,
		)

		if elapsed < providerAPIInventoryTimeout-500*time.Millisecond ||
			elapsed >= 28*time.Second {

			t.Fatalf(
				"Unexpected inventory deadline duration: %v",
				elapsed,
			)
		}

		if strings.Contains(
			response.body,
			`"certificates"`,
		) {
			t.Fatal("Timed-out request returned partial inventory")
		}

		t.Logf(
			"Actual inventory deadline: %v",
			elapsed,
		)

	case <-time.After(28 * time.Second):
		t.Fatal("Inventory deadline did not complete")
	}

	select {
	case id := <-cancelled:
		if id != backend.id {
			t.Fatal("Incorrect deadline cancellation identity")
		}

	case <-time.After(2 * time.Second):
		t.Fatal("HTTP deadline did not cancel provider")
	}

	unblock()

	recovered := providerAPIWireRequest(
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
		recovered,
		http.StatusOK,
	)

	if backend.calls.Load() != 2 {
		t.Fatal("Inventory admission did not recover")
	}

	t.Log("Actual 20-second HTTP inventory deadline: PASS")
	t.Log("Deadline propagated to provider: PASS")
	t.Log("HTTP 504 without partial inventory: PASS")
	t.Log("Recovery after inventory deadline: PASS")
}

// providerAPIRawHTTP sends bounded, synthetic HTTP
// requests only to the test server's loopback listener.
func providerAPIRawHTTP(
	t *testing.T,
	server *httptest.Server,
	request string,
) int {
	t.Helper()

	address := strings.TrimPrefix(
		server.URL,
		"http://",
	)

	host, _, err := net.SplitHostPort(address)

	if err != nil ||
		net.ParseIP(host) == nil ||
		!net.ParseIP(host).IsLoopback() {

		t.Fatal("Raw HTTP test requires loopback")
	}

	connection, err := net.DialTimeout(
		"tcp",
		address,
		3*time.Second,
	)

	if err != nil {
		t.Fatal(err)
	}

	defer connection.Close()

	if err := connection.SetDeadline(
		time.Now().Add(5 * time.Second),
	); err != nil {
		t.Fatal(err)
	}

	if _, err := io.WriteString(
		connection,
		request,
	); err != nil {
		t.Fatal(err)
	}

	response, err := http.ReadResponse(
		bufio.NewReader(connection),
		nil,
	)

	if err != nil {
		t.Fatal(err)
	}

	defer response.Body.Close()

	// Consume only a small bounded error response.
	_, _ = io.Copy(
		io.Discard,
		io.LimitReader(response.Body, 4096),
	)

	return response.StatusCode
}

func TestProviderAPIWireHeaderLimits(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	server, _, token := providerAPIWireServer(
		t,
		runtime,
	)

	if server.Config.MaxHeaderBytes != 16384 {
		t.Fatal("Unexpected HTTP header configuration")
	}

	path := providerAPIWireInventoryPath(
		providerAPITestID,
	)

	request := fmt.Sprintf(
		"GET %s HTTP/1.1\r\n"+
			"Host: localhost\r\n"+
			"Authorization: Bearer %s\r\n"+
			"X-Synthetic-Oversized-Header: %s\r\n"+
			"Connection: close\r\n\r\n",
		path,
		token,
		strings.Repeat("a", 32<<10),
	)

	status := providerAPIRawHTTP(
		t,
		server,
		request,
	)

	if status != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf(
			"Expected HTTP 431, received %d",
			status,
		)
	}

	if backend.calls.Load() != 0 {
		t.Fatal("Oversized request reached provider")
	}

	t.Log("Oversized HTTP headers rejected with HTTP 431: PASS")
	t.Log("Header rejection prevented provider dispatch: PASS")
}

func TestProviderAPIWireRequestFraming(t *testing.T) {
	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	server, _, token := providerAPIWireServer(
		t,
		runtime,
	)

	path := providerAPIWireInventoryPath(
		providerAPITestID,
	)

	prefix := fmt.Sprintf(
		"GET %s HTTP/1.1\r\n"+
			"Host: localhost\r\n"+
			"Authorization: Bearer %s\r\n"+
			"Connection: close\r\n",
		path,
		token,
	)

	tests := []struct {
		name    string
		framing string
	}{
		{
			name: "conflicting_content_length",

			framing: "Content-Length: 1\r\n" +
				"Content-Length: 2\r\n" +
				"\r\nxx",
		},
		{
			name: "chunked_request_body",

			framing: "Transfer-Encoding: chunked\r\n" +
				"\r\n1\r\nx\r\n0\r\n\r\n",
		},
		{
			name: "fixed_request_body",

			framing: "Content-Length: 1\r\n" +
				"\r\nx",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status := providerAPIRawHTTP(
				t,
				server,
				prefix+test.framing,
			)

			if status != http.StatusBadRequest {
				t.Fatalf(
					"Expected HTTP 400, received %d",
					status,
				)
			}
		})
	}

	if backend.calls.Load() != 0 {
		t.Fatal("Invalid HTTP framing reached provider")
	}

	t.Log("Conflicting content lengths rejected: PASS")
	t.Log("Transfer-encoded request bodies rejected: PASS")
	t.Log("Fixed request bodies rejected: PASS")
	t.Log("Invalid request framing prevented dispatch: PASS")
}

// FuzzProviderAPIRequestBoundary exercises authorization
// and provider query processing without network access.
//
// Only the exact synthetic bearer credential and a
// single valid registered provider identity may cause
// provider inventory dispatch.
func FuzzProviderAPIRequestBoundary(f *testing.F) {
	token, digest := providerAPIAuthorizationFixture()

	valid := "provider_id=" + providerAPITestID

	authorization := "Bearer " + token

	f.Add([]byte(valid), []byte(authorization))

	f.Add([]byte(valid), []byte(""))

	f.Add([]byte(valid), []byte("Bearer invalid"))

	f.Add([]byte(""), []byte(authorization))

	f.Add(
		[]byte(valid+"&provider_id=other"),
		[]byte(authorization),
	)

	f.Add(
		[]byte(valid+"&credential=synthetic"),
		[]byte(authorization),
	)

	f.Add(
		[]byte("provider_id=../other"),
		[]byte(authorization),
	)

	f.Add(
		[]byte("provider_id=%zz"),
		[]byte(authorization),
	)

	f.Add(
		[]byte("provider_id="+strings.Repeat("a", 300)),
		[]byte(authorization),
	)

	f.Add(
		[]byte(valid),
		[]byte(authorization+", "+authorization),
	)

	f.Add(
		[]byte(valid),
		[]byte("Bearer "+digest),
	)

	f.Fuzz(func(
		t *testing.T,
		query []byte,
		credential []byte,
	) {
		// Avoid unnecessarily large fuzz harness
		// allocations while retaining ample coverage
		// above the application's actual request limits.
		if len(query) > 8192 ||
			len(credential) > 8192 {

			t.Skip()
		}

		backend := &providerAPITestBackend{}

		runtime := providerAPITestRuntime(
			t,
			backend,
		)

		authorize, err := newProviderAPIBearerAuthorizer(
			[]byte(digest),
		)

		if err != nil {
			t.Fatal(err)
		}

		api := newProviderAPI(
			runtime,
			authorize,
		)

		request := httptest.NewRequest(
			"GET",
			providerAPIInventoryPath,
			nil,
		)

		// Populate URL data independently of the
		// HTTP request parser to exercise malformed
		// query representations directly.
		request.URL.RawQuery = string(query)

		if len(credential) != 0 {
			request.Header.Set(
				"Authorization",
				string(credential),
			)
		}

		recorder := httptest.NewRecorder()

		api.ServeHTTP(recorder, request)

		parsed, parseErr := url.ParseQuery(
			string(query),
		)

		ids := parsed["provider_id"]

		validAuthorization :=
			string(credential) == authorization

		validRequest :=
			validAuthorization &&
				len(query) <= providerAPIMaxQueryBytes &&
				parseErr == nil &&
				len(parsed) == 1 &&
				len(ids) == 1 &&
				ids[0] == providerAPITestID

		if validRequest {
			if recorder.Code != http.StatusOK ||
				backend.calls.Load() != 1 {

				t.Fatal("Valid registered inventory request failed")
			}
		} else {
			if backend.calls.Load() != 0 ||
				recorder.Code == http.StatusOK {

				t.Fatal("Invalid request reached provider inventory")
			}
		}

		if !validAuthorization &&
			recorder.Code != http.StatusForbidden {

			t.Fatal("Invalid authorization did not fail closed")
		}

		if !json.Valid(recorder.Body.Bytes()) {
			t.Fatal("Invalid JSON response")
		}

		if recorder.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("Missing no-store response policy")
		}

		body := recorder.Body.String()

		if strings.Contains(body, token) ||
			strings.Contains(body, digest) {

			t.Fatal("Authorization material disclosed")
		}

		if !validRequest &&
			strings.Contains(body, `"certificates"`) {

			t.Fatal("Rejected request disclosed inventory")
		}
	})
}
