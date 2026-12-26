package main

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	plugin "homepki.invalid/manager/mod/zoraxy_plugin"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

const pluginID = "org.homepki.inventory"

//go:embed www/*
var assets embed.FS

type app struct {
	token           string
	scan            chan struct{}
	providerRuntime *providerRuntime
}

var certificateTargets = []certificateTarget{}

type certificateTarget struct {
	InspectionRoots   *x509.CertPool
	InspectionTrustID string
	InspectionTrust   infrastructureTrustProfile
	Fleet             bool
	FleetHostname     string
	FleetPort         int
	ID                string
	Name              string
	Hostname          string
	Port              int
	RenewalThreshold  time.Duration
	Provider          string
	Capabilities      []string
}

type certificateStatus struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Hostname          string   `json:"hostname"`
	Port              int      `json:"port"`
	Provider          string   `json:"provider"`
	Capabilities      []string `json:"capabilities"`
	Subject           string   `json:"subject"`
	Issuer            string   `json:"issuer"`
	DNSNames          []string `json:"dns_names"`
	NotBefore         string   `json:"not_before"`
	Expires           string   `json:"expires"`
	DaysRemaining     int      `json:"days_remaining"`
	TimeRemaining     string   `json:"time_remaining"`
	Threshold         string   `json:"renewal_threshold"`
	FingerprintSHA256 string   `json:"fingerprint_sha256"`
	SerialNumber      string   `json:"serial_number"`
	FingerprintSHA1   string   `json:"-"` // Native inventory can use SHA-1 identifiers; trust uses SHA-256.
	Trusted           bool     `json:"trusted"`
	ChainValid        bool     `json:"chain_valid"`
	HostnameValid     bool     `json:"hostname_valid"`
	VerificationError string   `json:"verification_error,omitempty"`
	Status            string   `json:"status"`
	Error             string   `json:"error,omitempty"`
}

func reply(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(value)
}

func method(w http.ResponseWriter, r *http.Request, expected string) bool {
	if r.Method == expected {
		return true
	}

	w.Header().Set("Allow", expected)
	reply(w, http.StatusMethodNotAllowed, map[string]any{
		"ok":    false,
		"error": "Method not allowed",
	})

	return false
}

func formatRemaining(d time.Duration) string {
	if d <= 0 {
		return "Expired"
	}

	hours := int(d.Hours())
	if hours >= 48 {
		days := hours / 24
		hours %= 24
		return fmt.Sprintf("%dd %dh", days, hours)
	}

	minutes := int(d.Minutes()) % 60
	return fmt.Sprintf("%dh %dm", hours, minutes)
}

func verifyPresentedCertificate(
	target certificateTarget,
	state tls.ConnectionState,
) (chainValid bool, hostnameValid bool, verificationError string) {
	if len(state.PeerCertificates) == 0 {
		return false, false, "server presented no certificates"
	}

	leaf := state.PeerCertificates[0]

	hostnameErr := leaf.VerifyHostname(target.Hostname)
	hostnameValid = hostnameErr == nil

	roots, err := certificateInspectionRoots(target)
	if err != nil {
		if hostnameErr != nil {
			return false, false, fmt.Sprintf(
				"%v; hostname verification: %v",
				err,
				hostnameErr,
			)
		}

		return false, hostnameValid, err.Error()
	}

	intermediates := x509.NewCertPool()

	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}

	_, chainErr := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
	})

	chainValid = chainErr == nil

	switch {
	case chainErr != nil && hostnameErr != nil:
		verificationError = fmt.Sprintf(
			"chain verification: %v; hostname verification: %v",
			chainErr,
			hostnameErr,
		)

	case chainErr != nil:
		verificationError = fmt.Sprintf(
			"chain verification: %v",
			chainErr,
		)

	case hostnameErr != nil:
		verificationError = fmt.Sprintf(
			"hostname verification: %v",
			hostnameErr,
		)
	}

	return chainValid, hostnameValid, verificationError
}

func inspectCertificate(ctx context.Context, target certificateTarget) certificateStatus {
	result := certificateStatus{
		ID:           target.ID,
		Name:         target.Name,
		Hostname:     target.Hostname,
		Port:         target.Port,
		Provider:     target.Provider,
		Capabilities: append([]string(nil), target.Capabilities...),
		Status:       "unreachable",
	}

	address := net.JoinHostPort(target.Hostname, fmt.Sprintf("%d", target.Port))

	dialer := &net.Dialer{
		Timeout: 5 * time.Second,
	}

	connRaw, err := (&tls.Dialer{NetDialer: dialer, Config: &tls.Config{
		ServerName:         target.Hostname,
		InsecureSkipVerify: true, // Inspect public certificate metadata; verify below.
		MinVersion:         tls.VersionTLS12,
	}}).DialContext(
		ctx,
		"tcp",
		address,
	)
	if err != nil {
		if ctx.Err() != nil {
			result.Error = "certificate inspection cancelled"
		} else {
			result.Error = err.Error()
		}
		return result
	}
	conn := connRaw.(*tls.Conn)
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		result.Status = "invalid"
		result.Error = "server did not present a certificate"
		return result
	}

	result.ChainValid,
		result.HostnameValid,
		result.VerificationError = verifyPresentedCertificate(target, state)

	result.Trusted = result.ChainValid && result.HostnameValid

	cert := state.PeerCertificates[0]
	result.SerialNumber = strings.ToUpper(cert.SerialNumber.Text(16))
	nativeFingerprint := sha1.Sum(cert.Raw)
	result.FingerprintSHA1 = hex.EncodeToString(nativeFingerprint[:])

	result.Subject = cert.Subject.CommonName
	result.Issuer = cert.Issuer.CommonName
	result.DNSNames = append([]string(nil), cert.DNSNames...)
	result.NotBefore = cert.NotBefore.UTC().Format(time.RFC3339)
	result.Expires = cert.NotAfter.UTC().Format(time.RFC3339)

	remaining := time.Until(cert.NotAfter)

	result.DaysRemaining = int(remaining.Hours() / 24)
	result.TimeRemaining = formatRemaining(remaining)
	result.Threshold = target.RenewalThreshold.String()

	fingerprint := sha256.Sum256(cert.Raw)
	result.FingerprintSHA256 = hex.EncodeToString(fingerprint[:])

	result.Status = certificateHealthStatus(result.Trusted, remaining, target.RenewalThreshold)

	return result
}

func (a *app) session(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}

	reply(w, http.StatusOK, map[string]string{
		"token": a.token,
	})
}

func (a *app) certificates(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}

	if a.scan != nil {
		select {
		case a.scan <- struct{}{}:
			defer func() { <-a.scan }()
		default:
			reply(w, http.StatusTooManyRequests, map[string]any{"ok": false, "error": "An inventory refresh is already running"})
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	results := make([]certificateStatus, 0, len(certificateTargets))

	for _, target := range certificateTargets {
		if ctx.Err() != nil {
			break
		}

		results = append(results, inspectCertificate(ctx, target))
	}

	reply(w, http.StatusOK, map[string]any{
		"ok":           true,
		"certificates": results,
		"total":        len(certificateTargets),
		"complete":     len(results) == len(certificateTargets) && ctx.Err() == nil,
	})
}

func certificateHealthStatus(trusted bool, remaining, threshold time.Duration) string {
	switch {
	case remaining <= 0:
		return "expired"
	case !trusted:
		return "invalid"
	case remaining <= threshold:
		return "renew_soon"
	default:
		return "healthy"
	}
}

func main() {
	cfg, err := plugin.ServeAndRecvSpec(&plugin.IntroSpect{
		ID: pluginID, Name: "HomePKI Inventory", Author: "Home, INC.",
		URL:         "https://github.com/agentkc/homepki-inventory",
		Description: "Read-only TLS and certificate authority inventory developer preview", Type: plugin.PluginType_Utilities,
		VersionMajor: 0, VersionMinor: 8, VersionPatch: 0, UIPath: "/",
		PermittedAPIEndpoints: []plugin.PermittedAPIEndpoint{},
	})
	if err != nil || cfg == nil || cfg.Port < 1 || cfg.Port > 65535 {
		log.Fatal("Invalid plugin configuration")
	}
	config, err := loadInfrastructureConfig(context.Background(), defaultInfrastructureConfigPath, true)
	if err != nil {
		log.Fatal("Infrastructure configuration rejected")
	}
	certificateTargets, err = infrastructureCertificateTargets(config)
	if err != nil {
		log.Fatal("Infrastructure inventory rejected")
	}
	certificateTargets, err = prepareInfrastructureInspectionTrust(context.Background(), certificateTargets, loadInfrastructureTrust)
	if err != nil {
		log.Fatal("Infrastructure inspection trust rejected")
	}
	var token [32]byte
	if _, err = rand.Read(token[:]); err != nil {
		log.Fatal("Could not initialize session")
	}
	signalCtx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	startupCtx, cancelStartup := context.WithTimeout(
		signalCtx,
		30*time.Second,
	)

	a, err := initializeProviderApplication(
		startupCtx,
		hex.EncodeToString(token[:]),
		config,
		loadProviderRuntime,
	)

	if err != nil {
		cancelStartup()
		log.Fatal("Provider runtime initialization rejected")
	}

	defer a.closeProviderRuntime()

	providerHandler, err := a.initializeProviderAPI(
		startupCtx,
		loadProviderAPIAuthorization,
	)

	cancelStartup()

	if err != nil {
		a.closeProviderRuntime()
		log.Fatal("Provider API authorization rejected")
	}

	mux := http.NewServeMux()
	a.registerInfrastructureRoutes(mux)
	registerProviderAPIRoutes(mux, providerHandler)
	ui := plugin.NewPluginEmbedUIRouter(pluginID, &assets, "/www", "/")
	ui.RegisterTerminateHandler(
		func() {
			a.terminateWithProviders(stop)
		},
		mux,
	)
	mux.Handle("/", ui.Handler())
	server := &http.Server{Addr: fmt.Sprintf("127.0.0.1:%d", cfg.Port), Handler: mux, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	log.Print("HomePKI Inventory 0.8.0 developer preview: inventory only")
	if err = a.serveProviderHTTP(
		signalCtx,
		server,
		server.ListenAndServe,
	); err != nil &&
		!errors.Is(err, http.ErrServerClosed) {

		a.closeProviderRuntime()

		log.Fatal(err)
	}
}
