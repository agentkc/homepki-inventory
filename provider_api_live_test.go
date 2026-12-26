package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homepki.invalid/manager/providers"
)

const providerAPILiveID = "ucm-lab"

const providerAPILiveOrigin = "https://localhost:8443"

const providerAPILiveFingerprint = "1794937645f2cce9190d31bf8b4db61e968b2943a43c7bfe480937f10afb04d1" // gitleaks:allow - public laboratory certificate fingerprint

func TestLiveProtectedProviderAPIInventory(t *testing.T) {
	if os.Getenv(
		"HOMEPKI_PROVIDER_HTTP_LAB_TEST",
	) != "1" {

		t.Skip("Authenticated provider HTTP laboratory test disabled")
	}

	if os.Geteuid() != 0 ||
		os.Getegid() != 0 {

		t.Fatal("Protected laboratory execution requires root")
	}

	fixture := os.Getenv(
		"HOMEPKI_PROVIDER_HTTP_FIXTURE",
	)

	if !strings.HasPrefix(
		fixture,
		"/var/lib/homepki-api-live.",
	) ||
		filepath.Clean(fixture) != fixture ||
		filepath.Dir(fixture) != "/var/lib" {

		t.Fatal("Invalid laboratory fixture directory")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		60*time.Second,
	)

	defer cancel()

	// Verify that the configured laboratory hostname
	// resolves exclusively to loopback addresses.
	addresses, err := net.DefaultResolver.LookupIPAddr(
		ctx,
		"localhost",
	)

	if err != nil || len(addresses) == 0 {
		t.Fatal("Laboratory hostname resolution failed")
	}

	for _, address := range addresses {
		if !address.IP.IsLoopback() {
			t.Fatal("Laboratory hostname is not loopback")
		}
	}

	rootPath := filepath.Join(
		fixture,
		"transport-root.pem",
	)

	configPath := filepath.Join(
		fixture,
		"providers.json",
	)

	credentialDirectory := filepath.Join(
		fixture,
		"credentials",
	)

	operatorPath := filepath.Join(
		fixture,
		"operator.sha256",
	)

	// Independently establish the intended live
	// laboratory transport identity before dispatch.
	publicRoot, err := os.ReadFile(rootPath)

	if err != nil {
		t.Fatal("Laboratory transport root unavailable")
	}

	roots := x509.NewCertPool()

	if !roots.AppendCertsFromPEM(publicRoot) {
		t.Fatal("Laboratory transport root rejected")
	}

	connection, err := tls.DialWithDialer(
		&net.Dialer{
			Timeout: 5 * time.Second,
		},

		"tcp",
		"127.0.0.1:8443",

		&tls.Config{
			RootCAs:    roots,
			ServerName: "localhost",
			MinVersion: tls.VersionTLS12,
		},
	)

	if err != nil {
		t.Fatal("Laboratory TLS verification failed")
	}

	state := connection.ConnectionState()

	_ = connection.Close()

	if len(state.PeerCertificates) == 0 {
		t.Fatal("Laboratory certificate unavailable")
	}

	fingerprint := sha256.Sum256(
		state.PeerCertificates[0].Raw,
	)

	if hex.EncodeToString(fingerprint[:]) !=
		providerAPILiveFingerprint {

		t.Fatal("Unexpected laboratory certificate identity")
	}

	t.Logf(
		"Verified laboratory TLS version: 0x%04x",
		state.Version,
	)

	infrastructure := emptyInfrastructureConfig()

	infrastructure.TrustProfiles =
		map[string]infrastructureTrustProfile{
			"transport-private": {
				Mode: infrastructureTrustPrivate,

				CABundleFile: rootPath,
			},
		}

	configuration := providerConfig{
		SchemaVersion: providerSchemaVersion,

		Providers: []providerEnrollment{
			{
				ID: providerAPILiveID,

				Kind: providers.KindUCM,

				Enabled: true,

				Origin: providerAPILiveOrigin,

				CredentialRef: "read-only",

				TrustProfile: "transport-private",

				HealthPolicy: providerHealthPolicy{
					WarningHours:  720,
					CriticalHours: 168,
				},
			},
		},
	}

	data, err := json.Marshal(configuration)

	if err != nil {
		t.Fatal("Laboratory configuration encoding failed")
	}

	if err := os.WriteFile(
		configPath,
		data,
		0600,
	); err != nil {
		t.Fatal("Protected laboratory configuration unavailable")
	}

	if err := os.Chmod(
		configPath,
		0600,
	); err != nil {
		t.Fatal("Protected configuration permissions failed")
	}

	// Generate an independent temporary operator token.
	// Its original form is never written to a file.
	var tokenBytes [32]byte

	if _, err := rand.Read(tokenBytes[:]); err != nil {
		t.Fatal("Temporary operator token generation failed")
	}

	operatorToken := hex.EncodeToString(
		tokenBytes[:],
	)

	digest := sha256.Sum256(tokenBytes[:])

	clear(tokenBytes[:])

	digestText := hex.EncodeToString(digest[:])

	if err := os.WriteFile(
		operatorPath,
		[]byte(digestText+"\n"),
		0600,
	); err != nil {
		t.Fatal("Temporary protected authorization setup failed")
	}

	if err := os.Chmod(
		operatorPath,
		0600,
	); err != nil {
		t.Fatal("Temporary authorization permissions failed")
	}

	// Initialize the real application and provider
	// runtime, substituting only protected laboratory
	// paths for the permanent configuration paths.
	legacyToken := strings.Repeat("ef", 32)

	a, err := initializeProviderApplication(
		ctx,
		legacyToken,
		infrastructure,
		func(
			ctx context.Context,
			config string,
			credentials string,
			infrastructure infrastructureConfig,
		) (*providerRuntime, error) {
			return loadProviderRuntime(
				ctx,
				configPath,
				credentialDirectory,
				infrastructure,
			)
		},
	)

	if err != nil || a == nil {
		t.Fatal("Protected application initialization failed")
	}

	defer a.closeProviderRuntime()

	handler, err := a.initializeProviderAPI(
		ctx,
		func(
			ctx context.Context,
			requested string,
		) (providerAPIAuthorizer, error) {
			if requested != defaultProviderAPIAuthorizationPath {
				return nil, errProviderAPIActivation
			}

			// Exercise the actual protected digest loader.
			return loadProviderAPIAuthorization(
				ctx,
				operatorPath,
			)
		},
	)

	if err != nil || handler == nil {
		t.Fatal("Protected provider API activation failed")
	}

	t.Log("Production runtime loader: PASS")
	t.Log("Protected independent operator loader: PASS")
	t.Log("Application API activation: PASS")

	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	registerProviderAPIRoutes(mux, handler)

	// The application-facing test connection also uses
	// HTTPS, with the test server's own trusted public
	// certificate. No verification is disabled.
	server := httptest.NewUnstartedServer(mux)

	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
	}

	server.Config.ReadHeaderTimeout =
		10 * time.Second

	server.Config.WriteTimeout =
		30 * time.Second

	server.Config.IdleTimeout =
		60 * time.Second

	server.Config.MaxHeaderBytes = 16384

	server.StartTLS()

	defer server.Close()

	client := server.Client()

	client.Timeout = 25 * time.Second

	client.CheckRedirect = func(
		*http.Request,
		[]*http.Request,
	) error {
		return http.ErrUseLastResponse
	}

	defer client.CloseIdleConnections()

	request := func(
		method string,
		path string,
		authorization string,
		expected int,
	) []byte {
		t.Helper()

		r, err := http.NewRequestWithContext(
			ctx,
			method,
			server.URL+path,
			nil,
		)

		if err != nil {
			t.Fatal("Laboratory HTTP request creation failed")
		}

		if authorization != "" {
			r.Header.Set(
				"Authorization",
				"Bearer "+authorization,
			)
		}

		response, err := client.Do(r)

		if err != nil {
			t.Fatal("Laboratory HTTPS request failed")
		}

		defer response.Body.Close()

		if response.TLS == nil ||
			len(response.TLS.VerifiedChains) == 0 {

			t.Fatal("Application test HTTPS verification missing")
		}

		if response.StatusCode != expected {
			t.Fatalf(
				"Expected HTTP %d, received %d",
				expected,
				response.StatusCode,
			)
		}

		if response.Header.Get("Cache-Control") != "no-store" ||
			response.Header.Get("X-Content-Type-Options") != "nosniff" ||
			response.Header.Get("Content-Type") != "application/json" {

			t.Fatal("Application response security headers missing")
		}

		const maxFixtureResponse = 4 << 20

		data, err := io.ReadAll(
			io.LimitReader(
				response.Body,
				maxFixtureResponse+1,
			),
		)

		if err != nil ||
			len(data) > maxFixtureResponse ||
			!json.Valid(data) {

			t.Fatal("Invalid laboratory response")
		}

		if bytes.Contains(
			data,
			[]byte(operatorToken),
		) ||
			bytes.Contains(
				data,
				[]byte(digestText),
			) {

			t.Fatal("Operator authorization material disclosed")
		}

		if expected != http.StatusOK &&
			bytes.Contains(
				data,
				[]byte(`"certificates"`),
			) {

			t.Fatal("Rejected request returned inventory")
		}

		return data
	}

	path := providerAPIInventoryPath +
		"?provider_id=" +
		providerAPILiveID

	request(
		"GET",
		providerAPIListPath,
		"",
		http.StatusForbidden,
	)

	request(
		"GET",
		path,
		"",
		http.StatusForbidden,
	)

	request(
		"GET",
		path,
		legacyToken,
		http.StatusForbidden,
	)

	request(
		"GET",
		path,
		strings.Repeat("0", 64),
		http.StatusForbidden,
	)

	t.Log("Unauthenticated laboratory inventory rejected: PASS")
	t.Log("Legacy session authorization rejected: PASS")

	discoveryData := request(
		"GET",
		providerAPIListPath,
		operatorToken,
		http.StatusOK,
	)

	var discovery providerAPIListResponse

	if err := json.Unmarshal(
		discoveryData,
		&discovery,
	); err != nil {
		t.Fatal("Provider discovery decoding failed")
	}

	if !discovery.OK ||
		discovery.Total != 1 ||
		len(discovery.Providers) != 1 ||
		discovery.Providers[0].Identity.InstanceID !=
			providerAPILiveID ||
		discovery.Providers[0].Identity.Kind !=
			providers.KindUCM ||
		!discovery.Providers[0].Capabilities.Supports(
			providers.CapabilityInventory,
		) {

		t.Fatal("Unexpected live provider discovery")
	}

	for _, forbidden := range []string{
		`"origin"`,
		`"credential_ref"`,
		`"trust_profile"`,
		`"ca_bundle_file"`,
	} {
		if bytes.Contains(
			discoveryData,
			[]byte(forbidden),
		) {
			t.Fatal("Protected configuration disclosed")
		}
	}

	t.Log("Authenticated live provider discovery: PASS")

	request(
		"GET",
		providerAPIInventoryPath+
			"?provider_id=unknown",
		operatorToken,
		http.StatusNotFound,
	)

	for _, path := range []string{
		"/api/providers/issue",
		"/api/providers/renew",
		"/api/providers/revoke",
		"/api/providers/delete",
		"/api/providers/private-key",
		"/api/providers/credentials",
	} {
		request(
			"POST",
			path,
			operatorToken,
			http.StatusNotFound,
		)
	}

	t.Log("Privileged operations remain disconnected: PASS")

	inventoryData := request(
		"GET",
		path,
		operatorToken,
		http.StatusOK,
	)

	var inventory providerAPIInventoryResponse

	if err := json.Unmarshal(
		inventoryData,
		&inventory,
	); err != nil {
		t.Fatal("Canonical inventory JSON decoding failed")
	}

	if !inventory.OK ||
		!inventory.Complete ||
		inventory.ProviderID != providerAPILiveID ||
		inventory.Total != 13 ||
		len(inventory.Certificates) != 13 {

		t.Fatal("Laboratory inventory baseline changed")
	}

	seen := make(
		map[providers.RecordIdentity]bool,
	)

	properties := 0
	matched := 0
	mismatched := 0
	unavailable := 0
	notApplicable := 0

	for _, record := range inventory.Certificates {
		if record.Identity.ProviderID !=
			providerAPILiveID ||
			record.Source != providers.SourceCAInventory {

			t.Fatal("Canonical certificate provenance mismatch")
		}

		if seen[record.Identity] {
			t.Fatal("Duplicate canonical certificate identity")
		}

		seen[record.Identity] = true

		if err := record.Validate(); err != nil {
			t.Fatal("Invalid canonical certificate response")
		}

		d := record.Details

		if d == nil ||
			d.Reported == nil ||
			d.Inspected == nil ||
			d.Inspection == nil ||
			d.Comparison == nil ||
			d.Health == nil ||
			d.Trust == nil ||
			d.PrivateKey == nil ||
			d.Observed != nil {

			t.Fatal("Canonical evidence was lost in HTTP integration")
		}

		if err := d.ValidateAssessmentIntegrity(); err != nil {
			t.Fatal("Canonical HTTP assessment integrity failed")
		}

		if !d.Inspection.UsableDER() {
			t.Fatal("Usable DER inspection evidence missing")
		}

		if d.Reported.Fingerprint == nil ||
			d.Inspected.Fingerprint == nil ||
			*d.Reported.Fingerprint !=
				*d.Inspected.Fingerprint {

			t.Fatal("Canonical fingerprint evidence changed")
		}

		comparison := d.Comparison

		properties += len(comparison.Properties)
		matched += comparison.Matched
		mismatched += comparison.Mismatched
		unavailable += comparison.Unavailable
		notApplicable += comparison.NotApplicable
	}

	t.Logf(
		"HTTP inventory certificate records: %d",
		inventory.Total,
	)

	t.Logf("Comparison properties: %d", properties)
	t.Logf("Matched properties: %d", matched)
	t.Logf("Mismatched properties: %d", mismatched)
	t.Logf("Unavailable properties: %d", unavailable)
	t.Logf("Not-applicable properties: %d", notApplicable)

	if properties != 195 ||
		matched != 162 ||
		mismatched != 0 ||
		unavailable != 20 ||
		notApplicable != 13 {

		t.Fatal("HTTP canonical comparison baseline changed")
	}

	// Verify that neither public response contains the
	// genuine upstream credential. The protected reader
	// clears its buffer following this comparison.
	err = loadProviderCredential(
		ctx,
		credentialDirectory,
		"read-only",
		func(credential []byte) error {
			escaped, err := json.Marshal(
				string(credential),
			)

			if err != nil {
				return errProviderCredential
			}

			defer clear(escaped)

			escaped = escaped[1 : len(escaped)-1]

			if bytes.Contains(
				discoveryData,
				credential,
			) ||
				bytes.Contains(
					inventoryData,
					credential,
				) ||
				bytes.Contains(
					discoveryData,
					escaped,
				) ||
				bytes.Contains(
					inventoryData,
					escaped,
				) {

				return errProviderCredential
			}

			return nil
		},
	)

	if err != nil {
		t.Fatal("Upstream credential non-disclosure check failed")
	}

	for _, marker := range []string{
		"-----BEGIN PRIVATE KEY-----", // gitleaks:allow - PEM header detection marker only
		"-----BEGIN RSA PRIVATE KEY-----",
		"-----BEGIN EC PRIVATE KEY-----",
		"-----BEGIN ENCRYPTED PRIVATE KEY-----",
	} {
		if bytes.Contains(
			inventoryData,
			[]byte(marker),
		) {
			t.Fatal("Private key material disclosed")
		}
	}

	t.Log("Canonical inventory HTTP baseline: PASS")
	t.Log("Protected credential non-disclosure: PASS")
	t.Log("Private key material exclusion: PASS")

	a.closeProviderRuntime()

	request(
		"GET",
		providerAPIListPath,
		operatorToken,
		http.StatusServiceUnavailable,
	)

	request(
		"GET",
		path,
		operatorToken,
		http.StatusServiceUnavailable,
	)

	t.Log("Live HTTP shutdown isolation: PASS")
	t.Log("LIVE AUTHENTICATED PROVIDER HTTP INVENTORY: PASS")
}
