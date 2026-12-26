package ucm

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTransportSecurityConfiguration(t *testing.T) {
	client, err := New(
		"https://localhost",
		"test-key",
		nil,
	)

	if err != nil {
		t.Fatal(err)
	}

	defer client.Close()

	transport, ok := client.http.Transport.(*http.Transport)

	if !ok {
		t.Fatal("Unexpected transport implementation")
	}

	if transport.MaxConnsPerHost != maxConnectionsPerHost ||
		transport.MaxIdleConns != maxConnectionsPerHost ||
		transport.MaxIdleConnsPerHost != 2 ||
		transport.MaxResponseHeaderBytes != maxResponseHeaderBytes {

		t.Fatal("Incorrect transport resource limits")
	}

	if transport.TLSClientConfig.MinVersion != tls.VersionTLS12 ||
		transport.TLSClientConfig.InsecureSkipVerify {

		t.Fatal("TLS security configuration weakened")
	}

	if transport.Proxy != nil {
		t.Fatal("Unexpected proxy configuration")
	}

	if transport.DialContext == nil {
		t.Fatal("Missing explicit connection dialer")
	}

	if cap(client.scanSlots) != maxConcurrentScans {
		t.Fatal("Incorrect concurrent scan limit")
	}

	t.Log("Transport security configuration: PASS")
}

func TestTransportOversizedHeaders(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(
					"X-Large-Header",
					strings.Repeat(
						"x",
						maxResponseHeaderBytes+1024,
					),
				)

				writeConcurrentFixture(w, 1, 1)
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)
	defer client.Close()

	rows, err := client.Certificates(
		context.Background(),
	)

	if err == nil || rows != nil {
		t.Fatal("Oversized response headers accepted")
	}

	t.Log("Oversized response headers rejected")
}

func TestTransportScanAdmission(t *testing.T) {
	var requests atomic.Int64

	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				writeConcurrentFixture(w, 1, 1)
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)
	defer client.Close()

	// Occupy every admission slot without issuing
	// actual network requests.

	for i := 0; i < maxConcurrentScans; i++ {
		client.scanSlots <- struct{}{}
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		100*time.Millisecond,
	)

	defer cancel()

	rows, err := client.Certificates(ctx)

	if err == nil || rows != nil {
		t.Fatal("Scan admitted despite exhausted capacity")
	}

	if requests.Load() != 0 {
		t.Fatal("Queued scan issued network requests")
	}

	if len(client.scanSlots) != maxConcurrentScans {
		t.Fatal("Cancelled scan modified admission capacity")
	}

	// Release one slot and verify client recovery.

	<-client.scanSlots

	rows, err = client.Certificates(
		context.Background(),
	)

	if err != nil || len(rows) != 1 {
		t.Fatal("Scan failed after capacity became available")
	}

	if requests.Load() != 1 {
		t.Fatal("Unexpected request count")
	}

	if len(client.scanSlots) != maxConcurrentScans-1 {
		t.Fatal("Completed scan leaked admission slot")
	}

	for len(client.scanSlots) != 0 {
		<-client.scanSlots
	}

	t.Log("Admission cancellation: PASS")
	t.Log("Capacity recovery: PASS")
	t.Log("Admission slot cleanup: PASS")
}

func TestTransportScanFailureReleasesSlot(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)
	defer client.Close()

	for i := 0; i < maxConcurrentScans+2; i++ {
		ctx, cancel := context.WithTimeout(
			context.Background(),
			2*time.Second,
		)

		rows, err := client.Certificates(ctx)

		cancel()

		if err == nil || rows != nil {
			t.Fatal("Failed scan returned inventory")
		}

		if err.Error() != "UCM HTTP status 503" {
			t.Fatal("Unexpected scan failure")
		}

		if len(client.scanSlots) != 0 {
			t.Fatal("Failed scan leaked admission slot")
		}
	}

	t.Log("Failed scans release admission slots: PASS")
}
