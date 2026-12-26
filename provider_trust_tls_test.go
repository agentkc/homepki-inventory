package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"homepki.invalid/manager/providers/ucm"
)

type providerTLSAuthority struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	pem         []byte
}

func newProviderTLSAuthority(
	t *testing.T,
	name string,
) providerTLSAuthority {
	t.Helper()

	key, err := ecdsa.GenerateKey(
		elliptic.P256(),
		rand.Reader,
	)

	if err != nil {
		t.Fatal(err)
	}

	now := time.Now()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),

		Subject: pkix.Name{
			CommonName: name,
		},

		NotBefore: now.Add(-48 * time.Hour),
		NotAfter:  now.Add(48 * time.Hour),

		BasicConstraintsValid: true,
		IsCA:                  true,

		KeyUsage: x509.KeyUsageCertSign |
			x509.KeyUsageCRLSign,
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		template,
		&key.PublicKey,
		key,
	)

	if err != nil {
		t.Fatal(err)
	}

	certificate, err := x509.ParseCertificate(der)

	if err != nil {
		t.Fatal(err)
	}

	return providerTLSAuthority{
		certificate: certificate,
		key:         key,

		pem: pem.EncodeToMemory(&pem.Block{
			Type:  "CERTIFICATE",
			Bytes: der,
		}),
	}
}

func newProviderTLSServerCertificate(
	t *testing.T,
	authority providerTLSAuthority,
	hostnameValid bool,
	notBefore time.Time,
	notAfter time.Time,
	usage x509.ExtKeyUsage,
) tls.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(
		elliptic.P256(),
		rand.Reader,
	)

	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(2),

		Subject: pkix.Name{
			CommonName: "Synthetic TLS server",
		},

		NotBefore: notBefore,
		NotAfter:  notAfter,

		BasicConstraintsValid: true,
		IsCA:                  false,

		KeyUsage: x509.KeyUsageDigitalSignature,

		ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}

	if hostnameValid {
		template.IPAddresses = []net.IP{
			net.ParseIP("127.0.0.1"),
		}
	} else {
		template.DNSNames = []string{
			"incorrect.example.invalid",
		}
	}

	der, err := x509.CreateCertificate(
		rand.Reader,
		template,
		authority.certificate,
		&key.PublicKey,
		authority.key,
	)

	if err != nil {
		t.Fatal(err)
	}

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

type providerTLSObservation struct {
	requests          atomic.Int64
	credentials       atomic.Int64
	unexpectedMethods atomic.Int64
	tlsVersion        atomic.Uint32
}

func newProviderTLSTestServer(
	t *testing.T,
	certificate tls.Certificate,
	version uint16,
) (*httptest.Server, *providerTLSObservation) {
	t.Helper()

	observation := &providerTLSObservation{}

	server := httptest.NewUnstartedServer(
		http.HandlerFunc(func(
			w http.ResponseWriter,
			r *http.Request,
		) {
			observation.requests.Add(1)

			if r.Method != http.MethodGet {
				observation.unexpectedMethods.Add(1)
			}

			if r.TLS != nil {
				observation.tlsVersion.Store(
					uint32(r.TLS.Version),
				)
			}

			// Observe the synthetic credential without
			// recording its value in any test output.
			for _, values := range r.Header {
				for _, value := range values {
					if value == syntheticProviderCredential ||
						value == "Bearer "+syntheticProviderCredential {

						observation.credentials.Add(1)
					}
				}
			}

			// Deliberately reject at the HTTP layer.
			// Successful TLS is measured independently
			// of UCM response-format compatibility.
			w.WriteHeader(http.StatusUnauthorized)
		}),
	)

	server.Config.ErrorLog = log.New(
		io.Discard,
		"",
		0,
	)

	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			certificate,
		},

		MinVersion: version,
		MaxVersion: version,
	}

	server.StartTLS()

	t.Cleanup(server.Close)

	return server, observation
}

func providerTLSResolvedRoots(
	t *testing.T,
	profile string,
	systemAuthority providerTLSAuthority,
	privateAuthority providerTLSAuthority,
) *x509.CertPool {
	t.Helper()

	system := x509.NewCertPool()

	system.AddCert(
		systemAuthority.certificate,
	)

	roots, err := resolveProviderTrust(
		context.Background(),
		providerTrustTestConfig(),
		profile,

		func() (*x509.CertPool, error) {
			return system, nil
		},

		func(context.Context, string, int64) ([]byte, error) {
			return append(
				[]byte(nil),
				privateAuthority.pem...,
			), nil
		},
	)

	if err != nil || roots == nil {
		t.Fatal("Unable to prepare TLS trust pool")
	}

	return roots
}

func TestProviderTrustTLSBoundary(t *testing.T) {
	systemCA := newProviderTLSAuthority(
		t,
		"Synthetic system CA",
	)

	privateCA := newProviderTLSAuthority(
		t,
		"Synthetic private CA",
	)

	unrelatedCA := newProviderTLSAuthority(
		t,
		"Unrelated CA",
	)

	now := time.Now()

	validStart := now.Add(-time.Hour)
	validEnd := now.Add(time.Hour)

	cases := []struct {
		name          string
		authority     providerTLSAuthority
		profile       string
		hostnameValid bool
		notBefore     time.Time
		notAfter      time.Time
		usage         x509.ExtKeyUsage
		version       uint16
		allowed       bool
	}{
		{
			"private_ca_valid",
			privateCA, "private-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, true,
		},
		{
			"private_ca_tls13",
			privateCA, "private-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS13, true,
		},
		{
			"unrelated_ca",
			unrelatedCA, "private-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, false,
		},
		{
			"incorrect_hostname",
			privateCA, "private-ca", false,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, false,
		},
		{
			"expired_certificate",
			privateCA, "private-ca", true,
			now.Add(-2 * time.Hour),
			now.Add(-time.Hour),
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, false,
		},
		{
			"future_certificate",
			privateCA, "private-ca", true,
			now.Add(time.Hour),
			now.Add(2 * time.Hour),
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, false,
		},
		{
			"incorrect_extended_key_usage",
			privateCA, "private-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageClientAuth,
			tls.VersionTLS12, false,
		},
		{
			"private_excludes_system",
			systemCA, "private-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, false,
		},
		{
			"system_accepts_system",
			systemCA, "system", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, true,
		},
		{
			"system_excludes_private",
			privateCA, "system", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, false,
		},
		{
			"combined_accepts_system",
			systemCA, "combined-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, true,
		},
		{
			"combined_accepts_private",
			privateCA, "combined-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, true,
		},
		{
			"combined_rejects_unrelated",
			unrelatedCA, "combined-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS12, false,
		},
		{
			"obsolete_tls10",
			privateCA, "private-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS10, false,
		},
		{
			"obsolete_tls11",
			privateCA, "private-ca", true,
			validStart, validEnd,
			x509.ExtKeyUsageServerAuth,
			tls.VersionTLS11, false,
		},
	}

	allowed := 0
	denied := 0

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			roots := providerTLSResolvedRoots(
				t,
				tc.profile,
				systemCA,
				privateCA,
			)

			certificate :=
				newProviderTLSServerCertificate(
					t,
					tc.authority,
					tc.hostnameValid,
					tc.notBefore,
					tc.notAfter,
					tc.usage,
				)

			server, observation :=
				newProviderTLSTestServer(
					t,
					certificate,
					tc.version,
				)

			client, err := ucm.New(
				server.URL,
				syntheticProviderCredential,
				roots,
			)

			if err != nil {
				t.Fatal("UCM client construction failed")
			}

			defer client.Close()

			ctx, cancel := context.WithTimeout(
				context.Background(),
				5*time.Second,
			)

			defer cancel()

			records, err := client.Certificates(ctx)

			// The synthetic HTTP handler deliberately
			// returns 401, so no certificate inventory
			// should be returned in any scenario.
			if err == nil || len(records) != 0 {
				t.Fatal("Unauthorized inventory accepted")
			}

			if observation.unexpectedMethods.Load() != 0 {
				t.Fatal("Non-read-only request observed")
			}

			if tc.allowed {
				if observation.requests.Load() != 1 {
					t.Fatal("Approved TLS connection did not reach HTTP")
				}

				if observation.credentials.Load() != 1 {
					t.Fatal("Approved connection lacked expected credential")
				}

				if observation.tlsVersion.Load() !=
					uint32(tc.version) {

					t.Fatal("Unexpected negotiated TLS version")
				}

				allowed++

			} else {
				if observation.requests.Load() != 0 ||
					observation.credentials.Load() != 0 {

					t.Fatal("Untrusted TLS endpoint received HTTP traffic")
				}

				denied++
			}
		})
	}

	if allowed != 5 || denied != 10 {
		t.Fatal("TLS qualification counts incorrect")
	}

	t.Logf("Approved TLS scenarios: %d", allowed)
	t.Logf("Rejected TLS scenarios: %d", denied)
	t.Log("Credentials transmitted to rejected TLS endpoints: 0")
	t.Log("TLS TRUST BOUNDARY QUALIFICATION: PASS")
}
