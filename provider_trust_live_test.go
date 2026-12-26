package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"homepki.invalid/manager/providers/ucm"
)

const liveProviderTrustOrigin = "https://localhost:8443"

const liveProviderTrustAddress = "127.0.0.1:8443"

const liveProviderTrustFingerprint = "1794937645f2cce9190d31bf8b4db61e968b2943a43c7bfe480937f10afb04d1"

// liveProviderTLSProbe independently observes the native Go
// certificate verification result. It sends no HTTP request
// and transmits no API credential.
func liveProviderTLSProbe(
	roots *x509.CertPool,
	hostname string,
) (tls.ConnectionState, error) {
	ctx, cancel := context.WithTimeout(
		context.Background(),
		10*time.Second,
	)
	defer cancel()

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{
			Timeout: 5 * time.Second,
		},
		Config: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
			ServerName: hostname,
		},
	}

	conn, err := dialer.DialContext(
		ctx,
		"tcp",
		liveProviderTrustAddress,
	)

	if err != nil {
		return tls.ConnectionState{}, err
	}

	defer conn.Close()

	return conn.(*tls.Conn).ConnectionState(), nil
}

func assertLiveProviderTLSIdentity(
	t *testing.T,
	roots *x509.CertPool,
) {
	t.Helper()

	state, err := liveProviderTLSProbe(
		roots,
		"localhost",
	)

	if err != nil {
		t.Fatalf("Verified TLS probe failed: %v", err)
	}

	if len(state.VerifiedChains) == 0 ||
		len(state.PeerCertificates) == 0 {

		t.Fatal("Verified certificate chain missing")
	}

	digest := sha256.Sum256(
		state.PeerCertificates[0].Raw,
	)

	if hex.EncodeToString(digest[:]) !=
		liveProviderTrustFingerprint {

		t.Fatal("Unexpected laboratory server identity")
	}

	t.Logf(
		"Verified laboratory TLS version: 0x%04x",
		state.Version,
	)
}

// The synthetic credential is deliberately unauthorized.
// A 401 or 403 establishes that the actual UCM client
// reached the HTTPS API without obtaining inventory.
func assertLiveProviderHTTPRejection(
	t *testing.T,
	roots *x509.CertPool,
) {
	t.Helper()

	client, err := ucm.New(
		liveProviderTrustOrigin,
		syntheticProviderCredential,
		roots,
	)

	if err != nil {
		t.Fatal("Native UCM client construction failed")
	}

	defer client.Close()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)

	defer cancel()

	records, err := client.Certificates(ctx)

	if err == nil || len(records) != 0 {
		t.Fatal("Unauthorized inventory unexpectedly accepted")
	}

	switch err.Error() {

	case "UCM HTTP status 401",
		"UCM HTTP status 403":

		t.Log("Native HTTPS reached API authentication")
		t.Log("Synthetic credential rejected")

	default:
		t.Fatalf(
			"Unexpected native client response: %v",
			err,
		)
	}
}

// Require a typed X.509 verification failure before
// accepting the native client's intentionally generic
// connection failure as supporting evidence.
func assertLiveProviderUnknownAuthority(
	t *testing.T,
	roots *x509.CertPool,
) {
	t.Helper()

	_, err := liveProviderTLSProbe(
		roots,
		"localhost",
	)

	var unknown x509.UnknownAuthorityError

	if !errors.As(err, &unknown) {
		t.Fatalf(
			"Expected unknown certificate authority: %v",
			err,
		)
	}

	client, err := ucm.New(
		liveProviderTrustOrigin,
		syntheticProviderCredential,
		roots,
	)

	if err != nil {
		t.Fatal("Native UCM client construction failed")
	}

	defer client.Close()

	ctx, cancel := context.WithTimeout(
		context.Background(),
		15*time.Second,
	)

	defer cancel()

	records, err := client.Certificates(ctx)

	if err == nil || len(records) != 0 {
		t.Fatal("Untrusted inventory unexpectedly accepted")
	}

	if err.Error() !=
		"UCM connection failed or cancelled" {

		t.Fatalf(
			"Unexpected untrusted client result: %v",
			err,
		)
	}

	t.Log("Typed X.509 unknown authority rejection: PASS")
	t.Log("Native UCM transport rejected connection")
}

func TestLiveProviderTrustBoundary(t *testing.T) {
	if os.Getenv(
		"HOMEPKI_PROVIDER_TRUST_LAB_TEST",
	) != "1" {
		t.Skip("Isolated native provider TLS test disabled")
	}

	directory := os.Getenv(
		"HOMEPKI_PROVIDER_TRUST_LAB_DIR",
	)

	if directory == "" ||
		!filepath.IsAbs(directory) ||
		filepath.Clean(directory) != directory {

		t.Fatal("Invalid protected laboratory fixture directory")
	}

	// The native client uses localhost for HTTPS identity.
	// Refuse the test if localhost resolves outside loopback.
	lookupCtx, cancelLookup := context.WithTimeout(
		context.Background(),
		5*time.Second,
	)
	defer cancelLookup()

	addresses, err := net.DefaultResolver.LookupIPAddr(
		lookupCtx,
		"localhost",
	)

	if err != nil || len(addresses) == 0 {
		t.Fatal("Localhost resolution unavailable")
	}

	for _, address := range addresses {
		if !address.IP.IsLoopback() {
			t.Fatal("Non-loopback localhost resolution")
		}
	}

	ctx := context.Background()

	correctPath := filepath.Join(
		directory,
		"transport-root.pem",
	)

	originalPath := filepath.Join(
		directory,
		"original-server.pem",
	)

	generated, err := os.MkdirTemp(
		directory,
		"generated-",
	)

	if err != nil {
		t.Fatal("Could not create protected test fixtures")
	}

	defer os.RemoveAll(generated)

	_, unrelatedPEM := providerTrustTestCertificate(
		t,
		"Unrelated laboratory test CA",
		true,
	)

	unrelatedPath := filepath.Join(
		generated,
		"unrelated.pem",
	)

	if err := os.WriteFile(
		unrelatedPath,
		unrelatedPEM,
		0600,
	); err != nil {
		t.Fatal("Could not write unrelated CA fixture")
	}

	config := emptyInfrastructureConfig()

	config.TrustProfiles =
		map[string]infrastructureTrustProfile{

			"transport-private": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: correctPath,
			},

			"transport-combined": {
				Mode:         infrastructureTrustCombined,
				CABundleFile: correctPath,
			},

			"transport-unrelated": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: unrelatedPath,
			},

			"transport-original": {
				Mode:         infrastructureTrustPrivate,
				CABundleFile: originalPath,
			},

			"transport-missing": {
				Mode: infrastructureTrustPrivate,
				CABundleFile: filepath.Join(
					generated,
					"missing.pem",
				),
			},

			"transport-malformed": {
				Mode: infrastructureTrustPrivate,
				CABundleFile: filepath.Join(
					directory,
					"malformed.pem",
				),
			},
		}

	load := func(
		t *testing.T,
		profile string,
	) *x509.CertPool {
		t.Helper()

		roots, err := loadProviderTrust(
			ctx,
			config,
			profile,
		)

		if err != nil || roots == nil {
			t.Fatalf(
				"Protected trust profile rejected: %s",
				profile,
			)
		}

		return roots
	}

	// Establish the pinned laboratory identity before
	// sending any synthetic HTTP authentication request.
	privateRoots := load(
		t,
		"transport-private",
	)

	assertLiveProviderTLSIdentity(t, privateRoots)

	if !t.Run("private_ca", func(t *testing.T) {
		assertLiveProviderHTTPRejection(
			t,
			privateRoots,
		)
	}) {
		t.Fatal("Positive native client baseline failed")
	}

	t.Run("combined_ca", func(t *testing.T) {
		roots := load(t, "transport-combined")

		assertLiveProviderTLSIdentity(t, roots)
		assertLiveProviderHTTPRejection(t, roots)
	})

	t.Run("system_only", func(t *testing.T) {
		roots := load(t, "system")

		assertLiveProviderUnknownAuthority(t, roots)
	})

	t.Run("unrelated_ca", func(t *testing.T) {
		roots := load(t, "transport-unrelated")

		assertLiveProviderUnknownAuthority(t, roots)
	})

	t.Run("original_certificate", func(t *testing.T) {
		data, err := os.ReadFile(originalPath)

		if err != nil {
			t.Fatal("Original public certificate unavailable")
		}

		// The original certificate may itself be an
		// invalid CA bundle. Either valid rejection stage
		// is acceptable, but unexplained loader failure
		// is not accepted as evidence.
		_, parseErr := parseInfrastructureCAs(data)

		roots, loadErr := loadProviderTrust(
			ctx,
			config,
			"transport-original",
		)

		if parseErr != nil {
			if loadErr == nil || roots != nil {
				t.Fatal("Invalid original CA bundle accepted")
			}

			t.Log("Original certificate rejected as CA bundle")
			return
		}

		if loadErr != nil || roots == nil {
			t.Fatal("Original trust loader failed unexpectedly")
		}

		assertLiveProviderUnknownAuthority(t, roots)
	})

	t.Run("incorrect_hostname", func(t *testing.T) {
		_, err := liveProviderTLSProbe(
			privateRoots,
			"incorrect.lab.invalid",
		)

		var hostname x509.HostnameError

		if !errors.As(err, &hostname) {
			t.Fatalf(
				"Expected typed hostname rejection: %v",
				err,
			)
		}

		t.Log("Native Go hostname verification rejection: PASS")
	})

	for _, profile := range []string{
		"transport-missing",
		"transport-malformed",
		"transport-unknown",
	} {
		t.Run(profile, func(t *testing.T) {
			roots, err := loadProviderTrust(
				ctx,
				config,
				profile,
			)

			if err == nil || roots != nil {
				t.Fatal("Invalid trust profile unexpectedly accepted")
			}

			t.Log("Invalid profile rejected without fallback")
		})
	}

	t.Run("invalid_configuration_isolation", func(t *testing.T) {

		// Structural invalidity must reject the entire
		// supplied profile configuration, including
		// otherwise valid private and system profiles.
		invalidConfig := emptyInfrastructureConfig()

		invalidConfig.TrustProfiles =
			map[string]infrastructureTrustProfile{

				"transport-private": {
					Mode:         infrastructureTrustPrivate,
					CABundleFile: correctPath,
				},

				"transport-invalid-mode": {
					Mode:         "invalid",
					CABundleFile: correctPath,
				},
			}

		for _, profile := range []string{
			"transport-invalid-mode",
			"transport-private",
			"system",
		} {
			roots, err := loadProviderTrust(
				ctx,
				invalidConfig,
				profile,
			)

			if err == nil || roots != nil {
				t.Fatalf(
					"Structurally invalid configuration accepted: %s",
					profile,
				)
			}

			t.Logf(
				"Invalid configuration rejected for profile: %s",
				profile,
			)
		}

		t.Log("Complete configuration fail-closed policy: PASS")
	})

	t.Run("positive_requalification", func(t *testing.T) {
		roots := load(t, "transport-private")

		assertLiveProviderTLSIdentity(t, roots)

		if !roots.Equal(privateRoots) {
			t.Fatal("Trust pool changed across profile selection")
		}

		t.Log("Provider trust profile isolation: PASS")
	})
}
