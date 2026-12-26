package ucm

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"strings"
	"testing"
)

const syntheticCredential = "HOMEPKI-SYNTHETIC-SECRET-91F3"

func assertCredentialProtected(
	t *testing.T,
	output string,
) {
	t.Helper()

	encoded := []string{
		syntheticCredential,
		hex.EncodeToString([]byte(syntheticCredential)),
		strings.ToUpper(
			hex.EncodeToString([]byte(syntheticCredential)),
		),
		base64.StdEncoding.EncodeToString(
			[]byte(syntheticCredential),
		),
		base64.RawStdEncoding.EncodeToString(
			[]byte(syntheticCredential),
		),
	}

	for _, secret := range encoded {
		if strings.Contains(output, secret) {
			t.Fatal("Credential disclosure detected")
		}
	}
}

func TestCredentialSecurityFormatting(t *testing.T) {
	client, err := New(
		"https://localhost",
		syntheticCredential,
		nil,
	)

	if err != nil {
		t.Fatal("Synthetic client construction failed")
	}

	defer client.Close()

	subjects := []struct {
		name     string
		value    any
		expected string
	}{
		{"client_pointer", client, redactedClient},
		{"client_value", *client, redactedClient},
		{"credential", client.key, redactedCredential},
		{"credential_pointer", &client.key, redactedCredential},
	}

	formats := []string{
		"%v",
		"%+v",
		"%#v",
		"%s",
		"%q",
		"%x",
		"%X",
		"%20v",
		"%.8s",
	}

	for _, subject := range subjects {
		for _, format := range formats {
			t.Run(
				subject.name+"/"+format,
				func(t *testing.T) {
					output := fmt.Sprintf(
						format, subject.value,
					)

					assertCredentialProtected(t, output)

					if output != subject.expected {
						t.Fatal("Unexpected redacted representation")
					}
				},
			)
		}
	}

	t.Log("All credential formatting operations protected")
}

func TestCredentialSecuritySerialization(t *testing.T) {
	client, err := New(
		"https://localhost",
		syntheticCredential,
		nil,
	)

	if err != nil {
		t.Fatal(err)
	}

	defer client.Close()

	subjects := []struct {
		name     string
		value    any
		expected string
	}{
		{"client_pointer", client, "{}"},
		{"client_value", *client, "{}"},
		{"credential", client.key, `"[REDACTED]"`},
		{"credential_pointer", &client.key, `"[REDACTED]"`},
	}

	for _, subject := range subjects {
		t.Run(subject.name, func(t *testing.T) {
			output, err := json.Marshal(subject.value)

			if err != nil {
				t.Fatal("JSON serialization failed")
			}

			assertCredentialProtected(t, string(output))

			if string(output) != subject.expected {
				t.Fatal("Unexpected serialized representation")
			}
		})
	}

	text, err := client.key.MarshalText()

	if err != nil {
		t.Fatal("Text serialization failed")
	}

	assertCredentialProtected(t, string(text))

	if string(text) != redactedCredential {
		t.Fatal("Unexpected credential text")
	}

	t.Log("JSON and text serialization protected")
}

func TestCredentialSecurityLogging(t *testing.T) {
	client, err := New(
		"https://localhost",
		syntheticCredential,
		nil,
	)

	if err != nil {
		t.Fatal(err)
	}

	defer client.Close()

	subjects := []struct {
		name  string
		value any
	}{
		{"client_pointer", client},
		{"client_value", *client},
		{"credential", client.key},
		{"credential_pointer", &client.key},
	}

	for _, subject := range subjects {
		t.Run(subject.name, func(t *testing.T) {
			var output bytes.Buffer

			logger := log.New(&output, "", 0)

			logger.Printf("value=%+v", subject.value)

			assertCredentialProtected(
				t, output.String(),
			)

			if !strings.Contains(
				output.String(), redactedCredential,
			) {
				t.Fatal("Missing standard logger redaction")
			}

			output.Reset()

			structured := slog.New(
				slog.NewTextHandler(&output, nil),
			)

			structured.Info("probe", "value", subject.value)

			assertCredentialProtected(
				t, output.String(),
			)

			if !strings.Contains(
				output.String(), redactedCredential,
			) {
				t.Fatal("Missing structured text redaction")
			}

			output.Reset()

			structured = slog.New(
				slog.NewJSONHandler(&output, nil),
			)

			structured.Info("probe", "value", subject.value)

			assertCredentialProtected(
				t, output.String(),
			)

			if !strings.Contains(
				output.String(), redactedCredential,
			) {
				t.Fatal("Missing structured JSON redaction")
			}

			formattedError := fmt.Errorf(
				"synthetic failure: %+v",
				subject.value,
			)

			assertCredentialProtected(
				t, formattedError.Error(),
			)
		})
	}

	t.Log("Standard logging protected")
	t.Log("Structured text logging protected")
	t.Log("Structured JSON logging protected")
	t.Log("Formatted errors protected")
}

func TestCredentialSecurityValidation(t *testing.T) {
	tests := []struct {
		name     string
		key      string
		accepted bool
	}{
		{"empty", "", false},
		{"normal", "synthetic-key", true},
		{"printable_ascii", "abc123!@#$%^&*_-+=.", true},
		{"space", "synthetic key", false},
		{"tab", "synthetic\tkey", false},
		{"carriage_return", "synthetic\rkey", false},
		{"newline", "synthetic\nkey", false},
		{"nul", "synthetic\x00key", false},
		{"escape", "synthetic\x1bkey", false},
		{"delete", "synthetic\x7fkey", false},
		{"unicode", "synthetic\u00e9key", false},
		{"nonbreaking_space", "synthetic\u00a0key", false},
		{"invalid_utf8", "synthetic\xffkey", false},
		{
			"exact_length_limit",
			strings.Repeat("x", maxAPIKeyBytes),
			true,
		},
		{
			"oversized",
			strings.Repeat("x", maxAPIKeyBytes+1),
			false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client, err := New(
				"https://localhost",
				tc.key,
				nil,
			)

			if tc.accepted {
				if err != nil || client == nil {
					t.Fatal("Valid credential rejected")
				}

				defer client.Close()

				if client.key.reveal() != tc.key {
					t.Fatal("Credential transmission value changed")
				}

				return
			}

			if err == nil || client != nil {
				t.Fatal("Invalid credential accepted")
			}

			if err.Error() != "invalid UCM API key" {
				t.Fatal("Unexpected credential validation error")
			}

			if tc.key != "" &&
				strings.Contains(err.Error(), tc.key) {

				t.Fatal("Validation error exposed credential")
			}
		})
	}

	t.Log("Credential input validation: PASS")
}

func TestCredentialSecurityAllByteValues(t *testing.T) {
	for value := 0; value <= 255; value++ {
		key := string([]byte{byte(value)})

		expected := value >= 0x21 && value <= 0x7e

		if validAPICredential(key) != expected {
			t.Fatalf(
				"Incorrect credential byte classification: 0x%02x",
				value,
			)
		}
	}

	t.Log("All 256 byte values correctly classified")
}
