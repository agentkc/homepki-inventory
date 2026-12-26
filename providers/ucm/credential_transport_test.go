package ucm

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func credentialTransportClient(
	t *testing.T,
	origin string,
	roots *x509.CertPool,
) *Client {
	t.Helper()

	client, err := New(
		origin,
		syntheticCredential,
		roots,
	)

	if err != nil {
		t.Fatal("Client construction failed")
	}

	t.Cleanup(client.Close)

	return client
}

func TestCredentialTransportUntrustedTLS(t *testing.T) {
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

	client := credentialTransportClient(
		t,
		server.URL,
		x509.NewCertPool(),
	)

	rows, err := client.Certificates(
		context.Background(),
	)

	if err == nil || rows != nil {
		t.Fatal("Untrusted TLS certificate accepted")
	}

	assertCredentialProtected(t, err.Error())

	if requests.Load() != 0 {
		t.Fatal("HTTP request reached untrusted endpoint")
	}

	t.Log("Untrusted TLS endpoint rejected before HTTP")
}

func TestCredentialTransportHostnameMismatch(t *testing.T) {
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

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	origin, err := url.Parse(server.URL)

	if err != nil {
		t.Fatal("Invalid fixture URL")
	}

	wrongHost := "wrong-hostname.invalid"

	if server.Certificate().VerifyHostname(wrongHost) == nil {
		t.Fatal("Hostname fixture unexpectedly valid")
	}

	origin.Host = net.JoinHostPort(
		wrongHost,
		origin.Port(),
	)

	client := credentialTransportClient(
		t, origin.String(), roots,
	)

	transport := client.http.Transport.(*http.Transport)

	dial := transport.DialContext

	transport.DialContext = func(
		ctx context.Context,
		network string,
		address string,
	) (net.Conn, error) {
		return dial(
			ctx,
			network,
			server.Listener.Addr().String(),
		)
	}

	rows, err := client.Certificates(
		context.Background(),
	)

	if err == nil || rows != nil {
		t.Fatal("Incorrect TLS hostname accepted")
	}

	assertCredentialProtected(t, err.Error())

	if requests.Load() != 0 {
		t.Fatal("HTTP request reached hostname mismatch endpoint")
	}

	t.Log("Incorrect TLS hostname rejected before HTTP")
}

func TestCredentialTransportLegacyTLS(t *testing.T) {
	var requests atomic.Int64

	server := httptest.NewUnstartedServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				writeConcurrentFixture(w, 1, 1)
			},
		),
	)

	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS11,
		MaxVersion: tls.VersionTLS11,
	}

	server.StartTLS()

	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	client := credentialTransportClient(
		t, server.URL, roots,
	)

	rows, err := client.Certificates(
		context.Background(),
	)

	if err == nil || rows != nil {
		t.Fatal("Legacy TLS endpoint accepted")
	}

	assertCredentialProtected(t, err.Error())

	if requests.Load() != 0 {
		t.Fatal("HTTP request reached legacy TLS endpoint")
	}

	t.Log("TLS 1.1 rejected before HTTP")
}

func TestCredentialTransportRedirectIsolation(t *testing.T) {
	for _, status := range []int{
		301, 302, 303, 307, 308,
	} {
		for _, sameOrigin := range []bool{false, true} {
			name := strconv.Itoa(status)

			if sameOrigin {
				name += "/same_origin"
			} else {
				name += "/cross_origin"
			}

			t.Run(name, func(t *testing.T) {
				var sourceRequests atomic.Int64
				var destinationRequests atomic.Int64
				var authenticated atomic.Bool

				destination := httptest.NewTLSServer(
					http.HandlerFunc(
						func(w http.ResponseWriter, r *http.Request) {
							destinationRequests.Add(1)
							w.WriteHeader(http.StatusOK)
						},
					),
				)

				defer destination.Close()

				source := httptest.NewTLSServer(
					http.HandlerFunc(
						func(w http.ResponseWriter, r *http.Request) {
							if r.URL.Path == "/redirect-target" {
								destinationRequests.Add(1)
								w.WriteHeader(http.StatusOK)
								return
							}

							sourceRequests.Add(1)

							if r.Header.Get("X-API-Key") ==
								syntheticCredential {

								authenticated.Store(true)
							}

							target := destination.URL +
								"/redirect-target"

							if sameOrigin {
								target = "/redirect-target"
							}

							w.Header().Set("Location", target)
							w.WriteHeader(status)
						},
					),
				)

				defer source.Close()

				roots := x509.NewCertPool()

				roots.AddCert(source.Certificate())
				roots.AddCert(destination.Certificate())

				client := credentialTransportClient(
					t, source.URL, roots,
				)

				ctx, cancel := context.WithTimeout(
					context.Background(),
					5*time.Second,
				)

				defer cancel()

				rows, err := client.Certificates(ctx)

				if err == nil || rows != nil {
					t.Fatal("Redirect response accepted")
				}

				assertCredentialProtected(t, err.Error())

				expected := fmt.Sprintf(
					"UCM HTTP status %d", status,
				)

				if err.Error() != expected {
					t.Fatal("Unexpected redirect handling")
				}

				if sourceRequests.Load() != 1 {
					t.Fatal("Unexpected source request count")
				}

				if !authenticated.Load() {
					t.Fatal("Source authentication failed")
				}

				if destinationRequests.Load() != 0 {
					t.Fatal("Redirect destination contacted")
				}

				t.Log("Redirect rejected without forwarding credentials")
			})
		}
	}
}

func TestCredentialTransportUpstreamError(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set(
					"X-Synthetic-Error",
					syntheticCredential,
				)

				w.WriteHeader(http.StatusUnauthorized)

				_, _ = io.WriteString(
					w,
					syntheticCredential,
				)
			},
		),
	)

	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	client := credentialTransportClient(
		t, server.URL, roots,
	)

	rows, err := client.Certificates(
		context.Background(),
	)

	if err == nil || rows != nil {
		t.Fatal("Unauthorized response accepted")
	}

	assertCredentialProtected(t, err.Error())

	if err.Error() != "UCM HTTP status 401" {
		t.Fatal("Upstream error was not sanitized")
	}

	t.Log("Upstream error body and headers not disclosed")
}

func TestCredentialTransportAuthenticatedRequest(t *testing.T) {
	var requests atomic.Int64
	var authenticated atomic.Bool

	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)

				values := r.Header.Values("X-API-Key")

				if len(values) != 1 ||
					values[0] != syntheticCredential {

					w.WriteHeader(http.StatusUnauthorized)
					return
				}

				authenticated.Store(true)

				writeConcurrentFixture(w, 1, 1)
			},
		),
	)

	defer server.Close()

	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())

	client := credentialTransportClient(
		t, server.URL, roots,
	)

	rows, err := client.Certificates(
		context.Background(),
	)

	if err != nil || len(rows) != 1 {
		t.Fatal("Authenticated inventory request failed")
	}

	if requests.Load() != 1 ||
		!authenticated.Load() {

		t.Fatal("Credential transmission was incorrect")
	}

	t.Log("Authenticated TLS request: PASS")
	t.Log("Original credential preserved: PASS")
}
