package ucm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResourceOversizedResponse(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(
					"Content-Type",
					"application/json",
				)

				chunk := strings.Repeat("x", 65536)

				for remaining := maxBody + 1; remaining > 0; {

					size := len(chunk)

					if size > remaining {
						size = remaining
					}

					if _, err := io.WriteString(
						w, chunk[:size],
					); err != nil {
						return
					}

					remaining -= size
				}
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)
	defer client.Close()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	defer cancel()

	rows, err := client.Certificates(ctx)

	if err == nil || rows != nil {
		t.Fatal("Oversized response accepted")
	}

	if !strings.Contains(err.Error(), "too large") {
		t.Fatalf("Unexpected error: %v", err)
	}

	t.Log("Oversized HTTP response rejected")
}

func TestResourceInventoryCount(t *testing.T) {
	var requests atomic.Int64

	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)

				_ = json.NewEncoder(w).Encode(
					map[string]any{
						"data": []any{},
						"meta": map[string]int{
							"total":    maxRecords + 1,
							"page":     1,
							"per_page": pageSize,
						},
					},
				)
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
		t.Fatal("Excessive inventory count accepted")
	}

	if requests.Load() != 1 {
		t.Fatal("Unexpected additional page requests")
	}

	t.Log("Excessive inventory count rejected")
}

func TestResourceOversizedCertificate(t *testing.T) {
	input := strings.Repeat(
		"x",
		maxCertificatePEMSize+1,
	)

	result, err := InspectCertificate(input, "")

	if err != ErrInvalidCertificatePEM ||
		result.Status != InspectionInvalid {

		t.Fatal("Oversized certificate accepted")
	}

	t.Log("Oversized certificate PEM rejected")
}

func TestResourceCancellationDuringBody(t *testing.T) {
	entered := make(chan struct{})

	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(
					"Content-Type",
					"application/json",
				)

				_, _ = io.WriteString(w, `{"data":[`)

				w.(http.Flusher).Flush()

				close(entered)

				<-r.Context().Done()
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)
	defer client.Close()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)

	defer cancel()

	type result struct {
		rows []Certificate
		err  error
	}

	completed := make(chan result, 1)

	go func() {
		rows, err := client.Certificates(ctx)

		completed <- result{
			rows: rows,
			err:  err,
		}
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Response did not begin")
	}

	cancel()

	select {
	case got := <-completed:
		if got.err == nil || got.rows != nil {
			t.Fatal("Cancelled response returned inventory")
		}

	case <-time.After(5 * time.Second):
		t.Fatal("Cancelled response did not terminate")
	}

	t.Log("Cancellation during body retrieval: PASS")
}

func TestResourceNoPartialInventory(t *testing.T) {
	var requests atomic.Int64

	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)

				if r.URL.Query().Get("page") == "1" {
					writeConcurrentFixture(w, 1, 101)
					return
				}

				w.WriteHeader(
					http.StatusServiceUnavailable,
				)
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
		t.Fatal("Partial inventory escaped failed scan")
	}

	if requests.Load() != 2 {
		t.Fatal("Second page was not exercised")
	}

	t.Log("Failed second page returned no partial inventory")
}
