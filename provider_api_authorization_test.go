package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// These deterministic values are exclusively synthetic
// test credentials and must never be deployed.
func providerAPIAuthorizationFixture() (
	string,
	string,
) {
	token := strings.Repeat("12ab", 16)

	decoded, err := hex.DecodeString(token)

	if err != nil {
		panic("invalid synthetic fixture")
	}

	digest := sha256.Sum256(decoded)

	return token, hex.EncodeToString(digest[:])
}

func TestProviderAPIBearerDigestValidation(t *testing.T) {
	_, digest := providerAPIAuthorizationFixture()

	for _, value := range []string{
		digest,
		digest + "\n",
	} {
		authorize, err := newProviderAPIBearerAuthorizer(
			[]byte(value),
		)

		if err != nil || authorize == nil {
			t.Fatal("Valid digest rejected")
		}
	}

	tests := []struct {
		name  string
		value string
	}{
		{"empty", ""},
		{"short", digest[:63]},
		{"long", digest + "a"},
		{"uppercase", strings.ToUpper(digest)},
		{"zero_digest", strings.Repeat("0", 64)},
		{"leading_space", " " + digest},
		{"trailing_space", digest + " "},
		{"multiple_newlines", digest + "\n\n"},
		{"carriage_return", digest + "\r\n"},
		{"embedded_nul", digest[:63] + "\x00"},
		{"invalid_hex", digest[:63] + "g"},
		{"oversized", strings.Repeat("a", 4096)},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			authorize, err := newProviderAPIBearerAuthorizer(
				[]byte(test.value),
			)

			if !errors.Is(
				err,
				errProviderAPIAuthorization,
			) || authorize != nil {

				t.Fatal("Invalid digest did not fail closed")
			}
		})
	}

	t.Log("Authorization digest validation: PASS")
}

func TestProviderAPIBearerAuthorization(t *testing.T) {
	token, digest := providerAPIAuthorizationFixture()

	authorize, err := newProviderAPIBearerAuthorizer(
		[]byte(digest),
	)

	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name     string
		headers  []string
		expected bool
	}{
		{
			"correct",
			[]string{"Bearer " + token},
			true,
		},
		{
			"missing",
			nil,
			false,
		},
		{
			"wrong_token",
			[]string{"Bearer " + strings.Repeat("34cd", 16)},
			false,
		},
		{
			"digest_as_token",
			[]string{"Bearer " + digest},
			false,
		},
		{
			"session_token",
			[]string{"Bearer " + strings.Repeat("ef", 32)},
			false,
		},
		{
			"missing_scheme",
			[]string{token},
			false,
		},
		{
			"basic_authentication",
			[]string{"Basic " + token},
			false,
		},
		{
			"lowercase_scheme",
			[]string{"bearer " + token},
			false,
		},
		{
			"uppercase_token",
			[]string{"Bearer " + strings.ToUpper(token)},
			false,
		},
		{
			"extra_space",
			[]string{"Bearer  " + token},
			false,
		},
		{
			"leading_space",
			[]string{" Bearer " + token},
			false,
		},
		{
			"trailing_space",
			[]string{"Bearer " + token + " "},
			false,
		},
		{
			"trailing_newline",
			[]string{"Bearer " + token + "\n"},
			false,
		},
		{
			"invalid_hex",
			[]string{"Bearer " + token[:63] + "z"},
			false,
		},
		{
			"short_token",
			[]string{"Bearer " + token[:63]},
			false,
		},
		{
			"long_token",
			[]string{"Bearer " + token + "a"},
			false,
		},
		{
			"oversized",
			[]string{"Bearer " + strings.Repeat("a", 16384)},
			false,
		},
		{
			"duplicate_correct",
			[]string{
				"Bearer " + token,
				"Bearer " + token,
			},
			false,
		},
		{
			"mixed_duplicate",
			[]string{
				"Bearer " + token,
				"Bearer " + strings.Repeat("0", 64),
			},
			false,
		},
		{
			"comma_combined",
			[]string{
				"Bearer " + token + ", Bearer " + token,
			},
			false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			r := httptest.NewRequest(
				"GET",
				providerAPIListPath,
				nil,
			)

			for _, value := range test.headers {
				r.Header.Add("Authorization", value)
			}

			if authorize(r) != test.expected {
				t.Fatal("Unexpected authorization decision")
			}
		})
	}

	if authorize(nil) {
		t.Fatal("Nil request authorized")
	}

	t.Log("Strict bearer authorization: PASS")
}

func TestProviderAPIBearerNoFallback(t *testing.T) {
	token, digest := providerAPIAuthorizationFixture()

	authorize, err := newProviderAPIBearerAuthorizer(
		[]byte(digest),
	)

	if err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest(
		"GET",
		providerAPIListPath+
			"?token="+token+
			"&api_key="+token,
		nil,
	)

	r.Header.Set(
		"X-Forwarded-Authorization",
		"Bearer "+token,
	)

	r.Header.Set("X-Forwarded-User", "administrator")

	r.Header.Set("X-HomePKI-Token", token)

	r.Header.Set("X-Session-Token", token)

	r.Header.Set("X-API-Key", token)

	r.Header.Set("Cookie", "session="+token)

	r.Header.Set("Origin", "https://example.invalid")

	r.RemoteAddr = "127.0.0.1:12345"

	if authorize(r) {
		t.Fatal("Alternate authorization source accepted")
	}

	t.Log("Forwarded authentication headers rejected: PASS")
	t.Log("Query and cookie credentials rejected: PASS")
	t.Log("Loopback address alone grants no authorization: PASS")
}

func TestProviderAPIBearerDigestOwnership(t *testing.T) {
	token, digest := providerAPIAuthorizationFixture()

	source := []byte(digest)

	authorize, err := newProviderAPIBearerAuthorizer(
		source,
	)

	if err != nil {
		t.Fatal(err)
	}

	clear(source)

	r := httptest.NewRequest(
		"GET",
		providerAPIListPath,
		nil,
	)

	r.Header.Set(
		"Authorization",
		"Bearer "+token,
	)

	if !authorize(r) {
		t.Fatal("Input buffer mutation changed authorization")
	}

	t.Log("Independent digest ownership: PASS")
}

func TestProviderAPIBearerRuntimeIntegration(t *testing.T) {
	token, digest := providerAPIAuthorizationFixture()

	authorize, err := newProviderAPIBearerAuthorizer(
		[]byte(digest),
	)

	if err != nil {
		t.Fatal(err)
	}

	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	api := newProviderAPI(
		runtime,
		authorize,
	)

	inventoryPath := providerAPIInventoryPath +
		"?provider_id=" +
		providerAPITestID

	denied := httptest.NewRequest(
		"GET",
		inventoryPath,
		nil,
	)

	denied.Header.Set(
		"Authorization",
		"Bearer "+strings.Repeat("34cd", 16),
	)

	response := providerAPITestPerform(
		t,
		api,
		denied,
		http.StatusForbidden,
	)

	if backend.calls.Load() != 0 {
		t.Fatal("Rejected credential reached provider")
	}

	if strings.Contains(
		response.Body.String(),
		token,
	) ||
		strings.Contains(
			response.Body.String(),
			digest,
		) {

		t.Fatal("Authorization material disclosed")
	}

	discovery := httptest.NewRequest(
		"GET",
		providerAPIListPath,
		nil,
	)

	discovery.Header.Set(
		"Authorization",
		"Bearer "+token,
	)

	providerAPITestPerform(
		t,
		api,
		discovery,
		http.StatusOK,
	)

	if backend.calls.Load() != 0 {
		t.Fatal("Discovery initiated provider inventory")
	}

	accepted := httptest.NewRequest(
		"GET",
		inventoryPath,
		nil,
	)

	accepted.Header.Set(
		"Authorization",
		"Bearer "+token,
	)

	response = providerAPITestPerform(
		t,
		api,
		accepted,
		http.StatusOK,
	)

	if backend.calls.Load() != 1 {
		t.Fatal("Authorized inventory dispatch failed")
	}

	if strings.Contains(
		response.Body.String(),
		token,
	) ||
		strings.Contains(
			response.Body.String(),
			digest,
		) {

		t.Fatal("Authorization material disclosed")
	}

	privileged := httptest.NewRequest(
		"POST",
		"/api/providers/revoke",
		nil,
	)

	privileged.Header.Set(
		"Authorization",
		"Bearer "+token,
	)

	providerAPITestPerform(
		t,
		api,
		privileged,
		http.StatusNotFound,
	)

	if backend.calls.Load() != 1 {
		t.Fatal("Privileged operation reached provider")
	}

	t.Log("Independent authorization and inventory integration: PASS")
	t.Log("Credential disclosure prevention: PASS")
	t.Log("Authorization grants read-only access: PASS")
}

func TestProviderAPIBearerRouteIsolation(t *testing.T) {
	token, _ := providerAPIAuthorizationFixture()

	backend := &providerAPITestBackend{}

	runtime := providerAPITestRuntime(
		t,
		backend,
	)

	a := &app{
		token:           token,
		providerRuntime: runtime,
	}

	mux := http.NewServeMux()

	a.registerInfrastructureRoutes(mux)

	r := httptest.NewRequest(
		"GET",
		providerAPIInventoryPath+
			"?provider_id="+
			providerAPITestID,
		nil,
	)

	r.Header.Set(
		"Authorization",
		"Bearer "+token,
	)

	providerAPITestPerform(
		t,
		mux,
		r,
		http.StatusNotFound,
	)

	if backend.calls.Load() != 0 {
		t.Fatal("Unregistered authorization reached provider")
	}

	t.Log("Production endpoint remains disconnected: PASS")
}
