package ucm

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type loadTrackedConn struct {
	net.Conn
	once   sync.Once
	active *atomic.Int64
}

func (c *loadTrackedConn) Close() error {
	err := c.Conn.Close()

	c.once.Do(func() {
		c.active.Add(-1)
	})

	return err
}

func recordLoadPeak(
	peak *atomic.Int64,
	current int64,
) {
	for {
		previous := peak.Load()

		if current <= previous {
			return
		}

		if peak.CompareAndSwap(previous, current) {
			return
		}
	}
}

func TestTransportPeakConcurrency(t *testing.T) {
	for _, direct := range []bool{false, true} {
		name := "inventory_admission"

		if direct {
			name = "transport_only"
		}

		t.Run(name, func(t *testing.T) {
			const workers = 16

			var activeRequests atomic.Int64
			var peakRequests atomic.Int64
			var totalRequests atomic.Int64

			var activeConnections atomic.Int64
			var peakConnections atomic.Int64

			entered := make(chan struct{}, workers)
			release := make(chan struct{})

			var releaseOnce sync.Once

			releaseAll := func() {
				releaseOnce.Do(func() {
					close(release)
				})
			}

			server := httptest.NewTLSServer(
				http.HandlerFunc(
					func(w http.ResponseWriter, r *http.Request) {
						totalRequests.Add(1)

						current := activeRequests.Add(1)

						recordLoadPeak(
							&peakRequests,
							current,
						)

						entered <- struct{}{}

						select {
						case <-release:
						case <-r.Context().Done():
							activeRequests.Add(-1)
							return
						}

						activeRequests.Add(-1)

						writeConcurrentFixture(w, 1, 1)
					},
				),
			)

			defer server.Close()
			defer releaseAll()

			client := trusted(t, server)
			defer client.Close()

			transport := client.http.Transport.(*http.Transport)

			originalDial := transport.DialContext

			transport.DialContext = func(
				ctx context.Context,
				network string,
				address string,
			) (net.Conn, error) {
				conn, err := originalDial(
					ctx, network, address,
				)

				if err != nil {
					return nil, err
				}

				current := activeConnections.Add(1)

				recordLoadPeak(
					&peakConnections,
					current,
				)

				return &loadTrackedConn{
					Conn:   conn,
					active: &activeConnections,
				}, nil
			}

			ctx, cancel := context.WithTimeout(
				context.Background(),
				10*time.Second,
			)

			defer cancel()

			start := make(chan struct{})
			results := make(chan error, workers)

			for i := 0; i < workers; i++ {
				go func() {
					<-start

					if direct {
						req, err := http.NewRequestWithContext(
							ctx,
							http.MethodGet,
							server.URL+"/api/v2/certificates",
							nil,
						)

						if err != nil {
							results <- err
							return
						}

						res, err := client.http.Do(req)

						if err != nil {
							results <- err
							return
						}

						_, err = io.Copy(
							io.Discard, res.Body,
						)

						res.Body.Close()

						if err == nil &&
							res.StatusCode != http.StatusOK {

							err = fmt.Errorf(
								"unexpected HTTP status",
							)
						}

						results <- err
						return
					}

					rows, err := client.Certificates(ctx)

					if err == nil && len(rows) != 1 {
						err = fmt.Errorf(
							"incomplete inventory",
						)
					}

					results <- err
				}()
			}

			close(start)

			// Hold the initial requests open until the
			// configured capacity is fully occupied.

			for i := 0; i < maxConnectionsPerHost; i++ {
				select {
				case <-entered:
				case <-ctx.Done():
					t.Fatal("Configured capacity not reached")
				}
			}

			// Additional callers must remain queued.
			select {
			case <-entered:
				t.Fatal("Concurrency limit exceeded")

			case <-time.After(100 * time.Millisecond):
			}

			if !direct &&
				len(client.scanSlots) != maxConcurrentScans {

				t.Fatal("Unexpected scan admission usage")
			}

			if direct && len(client.scanSlots) != 0 {
				t.Fatal("Transport-only test used scan limiter")
			}

			releaseAll()

			for i := 0; i < workers; i++ {
				select {
				case err := <-results:
					if err != nil {
						t.Error(err)
					}

				case <-ctx.Done():
					t.Fatal("Concurrent requests did not complete")
				}
			}

			if totalRequests.Load() != workers {
				t.Fatal("Not all callers reached the server")
			}

			if peakRequests.Load() != int64(maxConnectionsPerHost) {
				t.Fatalf(
					"Unexpected peak requests: %d",
					peakRequests.Load(),
				)
			}

			if peakConnections.Load() >
				int64(maxConnectionsPerHost) {

				t.Fatalf(
					"Connection limit exceeded: %d",
					peakConnections.Load(),
				)
			}

			if len(client.scanSlots) != 0 {
				t.Fatal("Admission slots leaked")
			}

			client.Close()

			t.Logf(
				"Callers=%d completed=%d peak_requests=%d peak_connections=%d",
				workers,
				totalRequests.Load(),
				peakRequests.Load(),
				peakConnections.Load(),
			)

			t.Log("Concurrency boundary: PASS")
			t.Log("Admission cleanup: PASS")
		})
	}
}
