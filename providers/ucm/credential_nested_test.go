package ucm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"testing"
)

func TestCredentialNestedFormatting(t *testing.T) {
	credential := newAPICredential(
		syntheticCredential,
	)

	client, err := New(
		"https://localhost",
		syntheticCredential,
		nil,
	)

	if err != nil {
		t.Fatal("Client construction failed")
	}

	defer client.Close()

	type privateCredentialWrapper struct {
		credential apiCredential
	}

	type privateClientWrapper struct {
		client Client
	}

	type exportedCredentialWrapper struct {
		Credential apiCredential
	}

	values := []struct {
		name  string
		value any
	}{
		{"direct_credential", credential},
		{"credential_pointer", &credential},
		{"direct_client", client},
		{
			"private_credential_field",
			privateCredentialWrapper{credential},
		},
		{
			"private_client_field",
			privateClientWrapper{*client},
		},
		{
			"exported_credential_field",
			exportedCredentialWrapper{credential},
		},
		{
			"nested_private_fields",
			struct {
				nested privateCredentialWrapper
			}{
				privateCredentialWrapper{credential},
			},
		},
		{
			"credential_slice",
			[]apiCredential{credential},
		},
		{
			"credential_array",
			[1]apiCredential{credential},
		},
		{
			"credential_map_value",
			map[string]apiCredential{
				"credential": credential,
			},
		},
		{
			"credential_map_key",
			map[apiCredential]string{
				credential: "value",
			},
		},
		{
			"private_pointer_wrapper",
			&privateCredentialWrapper{credential},
		},
		{
			"private_client_pointer",
			struct {
				client *Client
			}{client},
		},
	}

	formats := []string{
		"%v",
		"%+v",
		"%#v",
		"%s",
		"%q",
		"%x",
		"%X",
	}

	for _, tc := range values {
		t.Run(tc.name, func(t *testing.T) {
			for _, format := range formats {
				output := fmt.Sprintf(
					format,
					tc.value,
				)

				assertCredentialProtected(
					t, output,
				)
			}
		})
	}
}

func TestCredentialNestedJSON(t *testing.T) {
	credential := newAPICredential(
		syntheticCredential,
	)

	values := []any{
		credential,
		&credential,
		struct {
			Credential apiCredential `json:"credential"`
		}{credential},
		[]apiCredential{credential},
		map[string]apiCredential{
			"credential": credential,
		},
		map[apiCredential]string{
			credential: "value",
		},
	}

	for _, value := range values {
		encoded, err := json.Marshal(value)

		if err != nil {
			t.Fatal("Credential JSON encoding failed")
		}

		assertCredentialProtected(
			t, string(encoded),
		)
	}
}

func TestCredentialNestedStructuredLogging(t *testing.T) {
	credential := newAPICredential(
		syntheticCredential,
	)

	wrapped := struct {
		credential apiCredential
	}{credential}

	var output bytes.Buffer

	handlers := []slog.Handler{
		slog.NewTextHandler(&output, nil),
		slog.NewJSONHandler(&output, nil),
	}

	for _, handler := range handlers {
		output.Reset()

		logger := slog.New(handler)

		logger.Info(
			"synthetic credential test",
			"nested", wrapped,
			"map", map[string]any{
				"credential": wrapped,
			},
			"slice", []any{wrapped},
		)

		assertCredentialProtected(
			t, output.String(),
		)
	}
}

func TestCredentialNestedZeroValue(t *testing.T) {
	var empty apiCredential

	if empty.reveal() != "" {
		t.Fatal("Invalid zero-value credential")
	}

	if newAPICredential(
		syntheticCredential,
	).reveal() != syntheticCredential {

		t.Fatal("Credential retrieval changed")
	}

	assertCredentialProtected(
		t, fmt.Sprintf("%#v", empty),
	)
}
