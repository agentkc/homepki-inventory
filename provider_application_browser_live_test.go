package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	plugin "homepki.invalid/manager/mod/zoraxy_plugin"
	"homepki.invalid/manager/providers"
)

func TestLiveProviderApplicationBrowser(t *testing.T) {
	if os.Getenv(
		"HOMEPKI_PROVIDER_APP_BROWSER_LIVE_TEST",
	) != "1" {

		t.Skip("Live application browser qualification disabled")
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
		120*time.Second,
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

	if len(certificateTargets) != 0 {
		t.Fatal("Unexpected legacy certificate targets")
	}

	ui := plugin.NewPluginEmbedUIRouter(
		pluginID,
		&assets,
		"/www",
		"/",
	)

	mux.Handle("/", ui.Handler())

	server := httptest.NewUnstartedServer(mux)

	server.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			applicationBrowserTLS(t),
		},
		MinVersion: tls.VersionTLS12,
	}

	server.Config.ReadHeaderTimeout = 10 * time.Second
	server.Config.WriteTimeout = 30 * time.Second
	server.Config.IdleTimeout = 60 * time.Second
	server.Config.MaxHeaderBytes = 16384

	server.StartTLS()

	defer server.Close()

	uid, err := strconv.ParseUint(
		os.Getenv("HOMEPKI_BROWSER_UID"), 10, 32,
	)

	if err != nil || uid == 0 {
		t.Fatal("Invalid unprivileged browser UID")
	}

	gid, err := strconv.ParseUint(
		os.Getenv("HOMEPKI_BROWSER_GID"), 10, 32,
	)

	if err != nil || gid == 0 {
		t.Fatal("Invalid unprivileged browser GID")
	}

	home := os.Getenv("HOMEPKI_BROWSER_HOME")
	node := os.Getenv("HOMEPKI_BROWSER_NODE")
	chrome := os.Getenv("HOMEPKI_BROWSER_CHROME")
	driver := os.Getenv("HOMEPKI_BROWSER_DRIVER")
	report := os.Getenv("HOMEPKI_BROWSER_REPORT")
	work := os.Getenv("HOMEPKI_BROWSER_WORK")

	for _, value := range []string{
		home, node, chrome, driver, report, work,
	} {
		if !filepath.IsAbs(value) {
			t.Fatal("Invalid browser execution path")
		}
	}

	pinDigest := sha256.Sum256(
		server.Certificate().RawSubjectPublicKeyInfo,
	)

	pin := base64.StdEncoding.EncodeToString(
		pinDigest[:],
	)

	// Transfer only the temporary downstream operator
	// token using the child's standard input.
	// The upstream provider credential is not supplied
	// to the browser process in any form.

	handoff, err := json.Marshal(
		map[string]string{
			"operator_token": operatorToken,
		},
	)

	if err != nil {
		t.Fatal("Browser authorization handoff failed")
	}

	defer clear(handoff)

	cmd := exec.CommandContext(
		ctx,
		node,
		driver,
		server.URL+"/",
		report,
		work,
		chrome,
		pin,
	)

	cmd.Stdin = bytes.NewReader(handoff)

	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	// Drop root privileges before executing Node.
	// Supplementary groups are not retained.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Credential: &syscall.Credential{
			Uid:    uint32(uid),
			Gid:    uint32(gid),
			Groups: []uint32{},
		},
	}

	cmd.Env = []string{
		"HOME=" + home,
		"PATH=" + filepath.Dir(node) + ":/usr/bin:/bin",
		"LC_ALL=C",
		"XDG_RUNTIME_DIR=/run/user/" + strconv.FormatUint(uid, 10),
		"TMPDIR=" + work,
	}

	cmd.Dir = filepath.Dir(filepath.Dir(driver))

	t.Log("Protected Go runtime initialized: PASS")
	t.Log("Live application UI and provider API attached: PASS")
	t.Log("Launching browser under non-root credentials")

	if err := cmd.Run(); err != nil {
		t.Fatalf("Live browser driver failed: %v", err)
	}

	t.Log("Unprivileged browser execution: PASS")
	t.Log("LIVE PROTECTED UCM APPLICATION BROWSER: PASS")
}
