package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	plugin "homepki.invalid/manager/mod/zoraxy_plugin"
	"homepki.invalid/manager/providers"
)

type applicationBrowserProvider struct {
	id    string
	count int
	calls atomic.Int32
}

func (p *applicationBrowserProvider) Identity() providers.ProviderIdentity {
	return providers.ProviderIdentity{
		InstanceID: p.id,
		Kind:       providers.KindUCM,
	}
}

func (p *applicationBrowserProvider) Capabilities() providers.CapabilitySet {
	return providers.CapabilitySet{
		providers.CapabilityInventory,
	}
}

func (p *applicationBrowserProvider) Inventory(
	ctx context.Context,
) ([]providers.CertificateRecord, error) {
	p.calls.Add(1)

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	records := make(
		[]providers.CertificateRecord,
		0,
		p.count,
	)

	for i := 1; i <= p.count; i++ {
		records = append(records, providers.CertificateRecord{
			Identity: providers.RecordIdentity{
				ProviderID: p.id,
				RecordID: fmt.Sprintf(
					"%s-%02d.example.test",
					p.id,
					i,
				),
			},
			Source: providers.SourceCAInventory,
		})
	}

	return records, nil
}

func applicationBrowserTLS(
	t *testing.T,
) tls.Certificate {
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
			CommonName: "HomePKI browser integration",
		},
		NotBefore: now.Add(-time.Minute),
		NotAfter:  now.Add(time.Hour),
		DNSNames:  []string{"localhost"},
		IPAddresses: []net.IP{
			net.ParseIP("127.0.0.1"),
		},
		KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
		BasicConstraintsValid: true,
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

	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
}

func TestIntegratedProviderApplicationBrowser(t *testing.T) {
	if os.Getenv(
		"HOMEPKI_PROVIDER_APP_BROWSER_TEST",
	) != "1" {
		t.Skip("Integrated application browser qualification disabled")
	}

	if os.Geteuid() == 0 {
		t.Fatal("Integrated browser test must not run as root")
	}

	report := os.Getenv(
		"HOMEPKI_PROVIDER_APP_BROWSER_REPORT",
	)

	if report == "" || !filepath.IsAbs(report) {
		t.Fatal("Missing absolute browser report directory")
	}

	info, err := os.Stat(report)

	if err != nil || !info.IsDir() {
		t.Fatal("Invalid browser report directory")
	}

	if len(certificateTargets) != 0 {
		t.Fatal("Unexpected legacy certificate targets")
	}

	node, err := exec.LookPath("node")

	if err != nil {
		t.Fatal("Node.js unavailable")
	}

	chrome, err := exec.LookPath("google-chrome")

	if err != nil {
		t.Fatal("Google Chrome unavailable")
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		120*time.Second,
	)

	defer cancel()

	alpha := &applicationBrowserProvider{
		id:    "browser-alpha",
		count: 31,
	}

	beta := &applicationBrowserProvider{
		id:    "browser-beta",
		count: 2,
	}

	runtime := providerAPITestRuntime(
		t,
		alpha,
		beta,
	)

	legacyToken := strings.Repeat("ef", 32)

	a, err := initializeProviderApplication(
		ctx,
		legacyToken,
		infrastructureConfig{},
		func(
			_ context.Context,
			configPath string,
			credentialDirectory string,
			_ infrastructureConfig,
		) (*providerRuntime, error) {
			if configPath != defaultProviderConfigPath ||
				credentialDirectory != defaultProviderCredentialDirectory {
				t.Fatal("Unexpected initialization paths")
			}

			return runtime, nil
		},
	)

	if err != nil || a == nil {
		t.Fatal("Application initialization failed")
	}

	defer a.closeProviderRuntime()

	// Fixed synthetic token; never used outside this
	// isolated loopback browser fixture.

	operatorToken := strings.Repeat("12ab", 16)

	tokenBytes, err := hex.DecodeString(operatorToken)

	if err != nil {
		t.Fatal(err)
	}

	digest := sha256.Sum256(tokenBytes)

	clear(tokenBytes)

	handler, err := a.initializeProviderAPI(
		ctx,
		func(
			_ context.Context,
			requested string,
		) (providerAPIAuthorizer, error) {
			if requested != defaultProviderAPIAuthorizationPath {
				t.Fatal("Unexpected authorization path")
			}

			return newProviderAPIBearerAuthorizer(
				[]byte(hex.EncodeToString(digest[:])),
			)
		},
	)

	if err != nil || handler == nil {
		t.Fatal("Real provider API initialization failed")
	}

	if alpha.calls.Load() != 0 ||
		beta.calls.Load() != 0 {
		t.Fatal("Unexpected inventory during initialization")
	}

	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	registerProviderAPIRoutes(mux, handler)

	ui := plugin.NewPluginEmbedUIRouter(
		pluginID,
		&assets,
		"/www",
		"/",
	)

	mux.Handle("/", ui.Handler())

	// The SDK handshake and process termination route
	// are deliberately not invoked in this fixture.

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

	t.Log("Real application initialization: PASS")
	t.Log("Real embedded UI router: PASS")
	t.Log("Real provider API and bearer authorization: PASS")

	// Confirm that Go serves the exact embedded
	// qualified static frontend assets.

	for _, filename := range []string{
		"inventory.js",
		"provider_inventory.js",
		"style.css",
	} {
		response, err := server.Client().Get(
			server.URL + "/" + filename,
		)

		if err != nil {
			t.Fatal(err)
		}

		body, err := io.ReadAll(
			io.LimitReader(response.Body, 2<<20),
		)

		response.Body.Close()

		if err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("Embedded asset request failed: %s", filename)
		}

		expected, err := assets.ReadFile(
			"www/" + filename,
		)

		if err != nil || !bytes.Equal(body, expected) {
			t.Fatalf("Embedded asset mismatch: %s", filename)
		}

		t.Logf("HTTP embedded asset %s: PASS", filename)
	}

	// The certificate exception is scoped to this
	// ephemeral certificate's public key in Chrome.

	pinDigest := sha256.Sum256(
		server.Certificate().RawSubjectPublicKeyInfo,
	)

	pin := base64.StdEncoding.EncodeToString(
		pinDigest[:],
	)

	work := t.TempDir()

	if err := os.Mkdir(
		filepath.Join(work, "profile"),
		0700,
	); err != nil {
		t.Fatal(err)
	}

	driver := filepath.Join(
		"frontend_tests",
		"provider_application_browser.cjs",
	)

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

	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if err := cmd.Run(); err != nil {
		t.Fatalf("Integrated browser driver failed: %v", err)
	}

	if alpha.calls.Load() != 1 {
		t.Fatalf(
			"Unexpected alpha inventory dispatch count: %d",
			alpha.calls.Load(),
		)
	}

	if beta.calls.Load() != 1 {
		t.Fatalf(
			"Unexpected beta inventory dispatch count: %d",
			beta.calls.Load(),
		)
	}

	t.Log("Exactly one authorized inventory dispatch per provider: PASS")
	t.Log("No additional runtime requests from local filtering: PASS")
	t.Log("INTEGRATED PROVIDER APPLICATION BROWSER: PASS")
}
