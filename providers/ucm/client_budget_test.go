package ucm

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// writeBudgetPage produces a valid inventory page padded
// with JSON whitespace to an exact response byte count.
func writeBudgetPage(
	w io.Writer,
	page int,
	total int,
	size int,
) error {
	rows := make([]map[string]any, 0)

	for id := (page-1)*pageSize + 1; id <= total && id <= page*pageSize; id++ {

		rows = append(rows, map[string]any{
			"id":                id,
			"common_name":       "budget.lab.example",
			"thumbprint_sha256": strings.Repeat("ab", 32),
		})
	}

	body, err := json.Marshal(map[string]any{
		"data": rows,
		"meta": map[string]int{
			"total":    total,
			"page":     page,
			"per_page": pageSize,
		},
	})

	if err != nil {
		return err
	}

	if len(body) > size {
		return io.ErrShortBuffer
	}

	if _, err := w.Write(body); err != nil {
		return err
	}

	padding := bytes.Repeat([]byte(" "), 65536)

	remaining := size - len(body)

	for remaining > 0 {
		n := len(padding)

		if n > remaining {
			n = remaining
		}

		written, err := w.Write(padding[:n])

		if err != nil {
			return err
		}

		if written != n {
			return io.ErrShortWrite
		}

		remaining -= written
	}

	return nil
}

func TestResourceAggregateBudget(t *testing.T) {
	tests := []struct {
		name       string
		finalSize  int
		total      int
		compressed bool
		wantError  bool
	}{
		{
			name:      "below_budget",
			finalSize: maxBody - 1,
			total:     800,
		},
		{
			name:      "exact_budget",
			finalSize: maxBody,
			total:     800,
		},
		{
			name:      "budget_exhausted_before_completion",
			finalSize: maxBody,
			total:     801,
			wantError: true,
		},
		{
			name:       "compressed_exact_budget",
			finalSize:  maxBody,
			total:      800,
			compressed: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int64

			server := httptest.NewTLSServer(
				http.HandlerFunc(
					func(w http.ResponseWriter, r *http.Request) {
						requests.Add(1)

						page, err := strconv.Atoi(
							r.URL.Query().Get("page"),
						)

						if err != nil ||
							page < 1 || page > 8 {

							w.WriteHeader(http.StatusBadRequest)
							return
						}

						size := maxBody

						if page == 8 {
							size = tc.finalSize
						}

						w.Header().Set(
							"Content-Type",
							"application/json",
						)

						var output io.Writer = w

						if tc.compressed {
							w.Header().Set(
								"Content-Encoding",
								"gzip",
							)

							gz := gzip.NewWriter(w)
							defer gz.Close()

							output = gz
						}

						_ = writeBudgetPage(
							output,
							page,
							tc.total,
							size,
						)
					},
				),
			)

			defer server.Close()

			client := trusted(t, server)
			defer client.Close()

			ctx, cancel := context.WithTimeout(
				context.Background(),
				45*time.Second,
			)

			defer cancel()

			rows, err := client.Certificates(ctx)

			if tc.wantError {
				if err == nil || rows != nil {
					t.Fatal("Exhausted budget accepted")
				}

				if !strings.Contains(
					err.Error(),
					"byte budget exceeded",
				) {
					t.Fatalf("Unexpected error: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}

				if len(rows) != tc.total {
					t.Fatal("Incomplete inventory")
				}
			}

			if requests.Load() != 8 {
				t.Fatalf(
					"Unexpected request count: %d",
					requests.Load(),
				)
			}

			t.Logf(
				"Response bytes=%d requests=%d rejected=%t compressed=%t",
				7*maxBody+tc.finalSize,
				requests.Load(),
				tc.wantError,
				tc.compressed,
			)
		})
	}
}

func TestResourceAggregateBudgetOverflow(t *testing.T) {
	for _, compressed := range []bool{false, true} {
		name := "uncompressed"

		if compressed {
			name = "compressed"
		}

		t.Run(name, func(t *testing.T) {
			var requests atomic.Int64

			server := httptest.NewTLSServer(
				http.HandlerFunc(
					func(w http.ResponseWriter, r *http.Request) {
						requests.Add(1)

						page, err := strconv.Atoi(
							r.URL.Query().Get("page"),
						)

						if err != nil ||
							page < 1 || page > 9 {

							w.WriteHeader(http.StatusBadRequest)
							return
						}

						size := maxBody

						// After page eight, exactly 1 MiB
						// remains in the aggregate budget.
						if page == 8 {
							size = maxBody - (1 << 20)
						}

						// Page nine exceeds the remaining
						// budget by exactly one byte.
						if page == 9 {
							size = (1 << 20) + 1
						}

						var output io.Writer = w

						if compressed {
							w.Header().Set(
								"Content-Encoding",
								"gzip",
							)

							gz := gzip.NewWriter(w)
							defer gz.Close()

							output = gz
						}

						_ = writeBudgetPage(
							output,
							page,
							801,
							size,
						)
					},
				),
			)

			defer server.Close()

			client := trusted(t, server)
			defer client.Close()

			ctx, cancel := context.WithTimeout(
				context.Background(),
				45*time.Second,
			)

			defer cancel()

			rows, err := client.Certificates(ctx)

			if err == nil || rows != nil {
				t.Fatal("Aggregate overflow accepted")
			}

			if !strings.Contains(
				err.Error(),
				"byte budget exceeded",
			) {
				t.Fatalf("Unexpected error: %v", err)
			}

			if requests.Load() != 9 {
				t.Fatalf(
					"Unexpected request count: %d",
					requests.Load(),
				)
			}

			t.Log(
				"Aggregate overflow by one byte rejected",
			)

			t.Log("No partial inventory returned")
		})
	}
}

func TestResourceHTTPErrorBodyNotConsumed(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusServiceUnavailable)
				w.(http.Flusher).Flush()

				// Keep the response body open until the
				// client closes it or cancels the request.
				<-r.Context().Done()
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)
	defer client.Close()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)

	defer cancel()

	rows, err := client.Certificates(ctx)

	if err == nil || rows != nil {
		t.Fatal("HTTP error accepted")
	}

	if err.Error() != "UCM HTTP status 503" {
		t.Fatalf("Unexpected error: %v", err)
	}

	if ctx.Err() != nil {
		t.Fatal("Client waited for error response body")
	}

	t.Log("HTTP error rejected without consuming body")
}
