package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func providerTrustTestCertificate(
	t *testing.T,
	name string,
	isCA bool,
) (*x509.Certificate, []byte) {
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
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}

	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	} else {
		template.DNSNames = []string{"localhost"}
		template.ExtKeyUsage = []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		}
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

	cert, err := x509.ParseCertificate(der)

	if err != nil {
		t.Fatal(err)
	}

	encoded := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: der,
	})

	return cert, encoded
}

func providerTrustTestConfig() infrastructureConfig {
	config := emptyInfrastructureConfig()

	config.TrustProfiles =
		map[string]infrastructureTrustProfile{
			"private-ca": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: "/etc/homepki-inventory/trust/private.pem",
			},
			"combined-ca": {
				Mode:         infrastructureTrustCombined,
				CABundleFile: "/etc/homepki-inventory/trust/private.pem",
			},
		}

	return config
}

func TestProviderTrustSystem(t *testing.T) {
	cert, _ := providerTrustTestCertificate(
		t, "System test CA", true,
	)

	supplied := x509.NewCertPool()
	supplied.AddCert(cert)

	roots, err := resolveProviderTrust(
		context.Background(),
		providerTrustTestConfig(),
		"system",
		func() (*x509.CertPool, error) {
			return supplied, nil
		},
		func(context.Context, string, int64) ([]byte, error) {
			t.Fatal("System trust accessed private bundle")
			return nil, nil
		},
	)

	if err != nil ||
		roots == nil ||
		roots == supplied ||
		!roots.Equal(supplied) {

		t.Fatal("System trust snapshot invalid")
	}

	extra, _ := providerTrustTestCertificate(
		t, "Independent CA", true,
	)

	roots.AddCert(extra)

	if roots.Equal(supplied) {
		t.Fatal("Trust pool mutation affected original pool")
	}
}

func TestProviderTrustPrivate(t *testing.T) {
	cert, encoded := providerTrustTestCertificate(
		t, "Private test CA", true,
	)

	data := append([]byte(nil), encoded...)

	expected := x509.NewCertPool()
	expected.AddCert(cert)

	roots, err := resolveProviderTrust(
		context.Background(),
		providerTrustTestConfig(),
		"private-ca",
		func() (*x509.CertPool, error) {
			t.Fatal("Private trust loaded system roots")
			return nil, nil
		},
		func(
			ctx context.Context,
			path string,
			limit int64,
		) ([]byte, error) {
			if ctx == nil ||
				path != "/etc/homepki-inventory/trust/private.pem" ||
				limit != infrastructureTrustMaxBytes {

				t.Fatal("Incorrect protected trust reader parameters")
			}

			return data, nil
		},
	)

	if err != nil ||
		roots == nil ||
		!roots.Equal(expected) {

		t.Fatal("Private trust resolution failed")
	}

	assertProviderCredentialCleared(t, data)
}

func TestProviderTrustCombined(t *testing.T) {
	system, _ := providerTrustTestCertificate(
		t, "System CA", true,
	)

	private, encoded := providerTrustTestCertificate(
		t, "Private CA", true,
	)

	supplied := x509.NewCertPool()
	supplied.AddCert(system)

	expected := supplied.Clone()
	expected.AddCert(private)

	roots, err := resolveProviderTrust(
		context.Background(),
		providerTrustTestConfig(),
		"combined-ca",
		func() (*x509.CertPool, error) {
			return supplied, nil
		},
		func(context.Context, string, int64) ([]byte, error) {
			return append([]byte(nil), encoded...), nil
		},
	)

	if err != nil ||
		roots == nil ||
		!roots.Equal(expected) {

		t.Fatal("Combined trust resolution failed")
	}

	if supplied.Equal(expected) {
		t.Fatal("Combined trust mutated system roots")
	}
}

func TestProviderTrustInvalidReferences(t *testing.T) {
	for _, id := range []string{
		"",
		"unknown",
		"../private-ca",
		"SYSTEM",
		"private-ca\n",
	} {
		roots, err := resolveProviderTrust(
			context.Background(),
			providerTrustTestConfig(),
			id,
			func() (*x509.CertPool, error) {
				t.Fatal("Invalid profile fell back to system trust")
				return nil, nil
			},
			func(context.Context, string, int64) ([]byte, error) {
				t.Fatal("Invalid profile reached file reader")
				return nil, nil
			},
		)

		if roots != nil || err != errProviderTrust {
			t.Fatal("Invalid trust profile accepted")
		}
	}
}

func TestProviderTrustInvalidBundles(t *testing.T) {
	_, leaf := providerTrustTestCertificate(
		t, "Self-signed server leaf", false,
	)

	_, ca := providerTrustTestCertificate(
		t, "Valid test CA", true,
	)

	privateKey := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: []byte("synthetic-invalid-private-key"),
	})

	mixed := append([]byte(nil), ca...)
	mixed = append(mixed, leaf...)

	cases := []struct {
		name    string
		content []byte
		readErr error
	}{
		{"empty", nil, nil},
		{"malformed", []byte("invalid PEM"), nil},
		{"server_leaf", leaf, nil},
		{"private_key", privateKey, nil},
		{"mixed_ca_and_leaf", mixed, nil},
		{"missing", nil, os.ErrNotExist},
		{"permission_denied", nil, os.ErrPermission},
		{"sensitive_error", nil, errors.New("synthetic-secret")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := append([]byte(nil), tc.content...)

			roots, err := resolveProviderTrust(
				context.Background(),
				providerTrustTestConfig(),
				"private-ca",
				func() (*x509.CertPool, error) {
					t.Fatal("Private trust failure triggered fallback")
					return nil, nil
				},
				func(context.Context, string, int64) ([]byte, error) {
					return data, tc.readErr
				},
			)

			if roots != nil || err != errProviderTrust {
				t.Fatal("Unsafe trust bundle accepted")
			}

			assertProviderCredentialCleared(t, data)
		})
	}
}

func TestProviderTrustSystemFailure(t *testing.T) {
	for _, upstream := range []error{
		nil,
		errors.New("synthetic-sensitive-error"),
	} {
		roots, err := resolveProviderTrust(
			context.Background(),
			providerTrustTestConfig(),
			"system",
			func() (*x509.CertPool, error) {
				return nil, upstream
			},
			nil,
		)

		if roots != nil || err != errProviderTrust {
			t.Fatal("Unavailable system trust accepted")
		}
	}
}

func TestProviderTrustInvalidDependencies(t *testing.T) {
	roots, err := resolveProviderTrust(
		nil,
		providerTrustTestConfig(),
		"system",
		nil,
		nil,
	)

	if roots != nil || err != errProviderTrust {
		t.Fatal("Nil context accepted")
	}

	for _, id := range []string{
		"system",
		"private-ca",
		"combined-ca",
	} {
		roots, err := resolveProviderTrust(
			context.Background(),
			providerTrustTestConfig(),
			id,
			nil,
			nil,
		)

		if roots != nil || err != errProviderTrust {
			t.Fatal("Missing trust dependency accepted")
		}
	}
}

func TestProviderTrustCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	roots, err := resolveProviderTrust(
		ctx,
		providerTrustTestConfig(),
		"system",
		func() (*x509.CertPool, error) {
			t.Fatal("Canceled request reached system trust")
			return nil, nil
		},
		nil,
	)

	if roots != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Trust cancellation lost")
	}

	ctx, cancel = context.WithCancel(
		context.Background(),
	)

	defer cancel()

	_, data := providerTrustTestCertificate(
		t, "Cancellation CA", true,
	)

	roots, err = resolveProviderTrust(
		ctx,
		providerTrustTestConfig(),
		"private-ca",
		nil,
		func(context.Context, string, int64) ([]byte, error) {
			cancel()
			return data, nil
		},
	)

	if roots != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Canceled trust read returned roots")
	}

	assertProviderCredentialCleared(t, data)
}

func TestProviderTrustUnsafeFilesystem(t *testing.T) {
	_, data := providerTrustTestCertificate(
		t, "Filesystem test CA", true,
	)

	dir := t.TempDir()
	path := filepath.Join(dir, "trust.pem")

	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}

	config := emptyInfrastructureConfig()

	config.TrustProfiles =
		map[string]infrastructureTrustProfile{
			"unsafe-ca": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: path,
			},
		}

	roots, err := loadProviderTrust(
		context.Background(),
		config,
		"unsafe-ca",
	)

	if roots != nil || err != errProviderTrust {
		t.Fatal("Unprotected trust hierarchy accepted")
	}
}
