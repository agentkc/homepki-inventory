package ucm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writeConcurrentFixture(
	w http.ResponseWriter,
	page int,
	total int,
) {
	rows := make([]map[string]any, 0)

	for id := (page-1)*100 + 1; id <= total && id <= page*100; id++ {

		rows = append(rows, map[string]any{
			"id":                   id,
			"common_name":          "concurrent.lab.example",
			"thumbprint_sha256":    strings.Repeat("ab", 32),
			"san_dns":              []string{"concurrent.lab.example"},
			"has_private_key":      true,
			"private_key_location": "stored",
		})
	}

	w.Header().Set("Content-Type", "application/json")

	_ = json.NewEncoder(w).Encode(map[string]any{
		"data": rows,
		"meta": map[string]int{
			"total":    total,
			"page":     page,
			"per_page": 100,
		},
	})
}

func TestConcurrentInventory(t *testing.T) {
	const workers = 12
	const total = 101

	var requests atomic.Int64

	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)

				if r.Method != http.MethodGet ||
					r.Header.Get("X-API-Key") != "test-key" ||
					r.URL.Path != "/api/v2/certificates" {

					w.WriteHeader(http.StatusBadRequest)
					return
				}

				page, err := strconv.Atoi(
					r.URL.Query().Get("page"),
				)

				if err != nil || page < 1 || page > 2 {
					w.WriteHeader(http.StatusBadRequest)
					return
				}

				writeConcurrentFixture(w, page, total)
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)

	start := make(chan struct{})
	results := make(chan []Certificate, workers)
	failures := make(chan error, workers)

	var wg sync.WaitGroup

	for worker := 0; worker < workers; worker++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			<-start

			ctx, cancel := context.WithTimeout(
				context.Background(),
				10*time.Second,
			)

			defer cancel()

			rows, err := client.Certificates(ctx)

			if err != nil {
				failures <- err
				return
			}

			if len(rows) != total {
				failures <- fmt.Errorf(
					"incomplete inventory: %d",
					len(rows),
				)
				return
			}

			for index, row := range rows {
				if row.ID != int64(index+1) {
					failures <- fmt.Errorf(
						"unexpected inventory ID",
					)
					return
				}
			}

			results <- rows
		}()
	}

	close(start)

	wg.Wait()

	close(results)
	close(failures)

	for err := range failures {
		t.Error(err)
	}

	if t.Failed() {
		t.FailNow()
	}

	inventories := make([][]Certificate, 0, workers)

	for rows := range results {
		inventories = append(inventories, rows)
	}

	if len(inventories) != workers {
		t.Fatal("Incomplete concurrent results")
	}

	if requests.Load() != workers*2 {
		t.Fatalf(
			"Requests=%d expected=%d",
			requests.Load(),
			workers*2,
		)
	}

	// Mutating one returned inventory must not modify
	// the results returned to any other caller.

	first := inventories[0]

	first[0].CommonName = "modified"
	first[0].DNSNames[0] = "modified.invalid"
	*first[0].HasPrivateKey = false
	first[0].Inspection.Status = InspectionInvalid

	for _, rows := range inventories[1:] {
		if rows[0].CommonName != "concurrent.lab.example" ||
			rows[0].DNSNames[0] != "concurrent.lab.example" ||
			!*rows[0].HasPrivateKey ||
			rows[0].Inspection.Status != InspectionMetadataOnly {

			t.Fatal("Inventory results share mutable state")
		}
	}

	t.Logf(
		"Concurrent scans=%d certificates_per_scan=%d requests=%d",
		workers, total, requests.Load(),
	)

	t.Log("Independent inventory ownership: PASS")
}

func TestConcurrentCancellationIsolation(t *testing.T) {
	entered := make(chan struct{})
	cancelled := make(chan struct{})

	var requests atomic.Int64

	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if requests.Add(1) == 1 {
					close(entered)

					<-r.Context().Done()

					close(cancelled)
					return
				}

				writeConcurrentFixture(w, 1, 1)
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)

	ctx, cancel := context.WithCancel(
		context.Background(),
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
		t.Fatal("Initial request did not reach server")
	}

	// A second scan must succeed independently while
	// the first scan remains blocked.

	otherCtx, otherCancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)

	defer otherCancel()

	rows, err := client.Certificates(otherCtx)

	if err != nil || len(rows) != 1 {
		t.Fatal("Concurrent healthy scan failed")
	}

	cancel()

	select {
	case got := <-completed:
		if got.err == nil || got.rows != nil {
			t.Fatal("Cancelled scan returned inventory")
		}

	case <-time.After(5 * time.Second):
		t.Fatal("Cancelled scan did not terminate")
	}

	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("Server did not observe cancellation")
	}

	// Cancelling one scan must not poison the shared client.

	finalCtx, finalCancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)

	defer finalCancel()

	rows, err = client.Certificates(finalCtx)

	if err != nil || len(rows) != 1 {
		t.Fatal("Client unusable after cancellation")
	}

	t.Log("Concurrent cancellation isolation: PASS")
	t.Log("Client reuse after cancellation: PASS")
}

func TestConcurrentClientClose(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				writeConcurrentFixture(w, 1, 1)
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)

	var wg sync.WaitGroup

	for worker := 0; worker < 8; worker++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for attempt := 0; attempt < 5; attempt++ {
				ctx, cancel := context.WithTimeout(
					context.Background(),
					5*time.Second,
				)

				rows, err := client.Certificates(ctx)

				cancel()

				if err != nil || len(rows) != 1 {
					t.Error("Concurrent inventory failed")
					return
				}

				client.Close()
			}
		}()
	}

	wg.Wait()

	if !t.Failed() {
		t.Log("Concurrent idle connection closure: PASS")
	}
}
