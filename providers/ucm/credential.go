package ucm

import (
	"fmt"
	"io"
	"log/slog"
)

const (
	maxAPIKeyBytes = 4096

	redactedCredential = "[REDACTED]"

	redactedClient = "ucm.Client{credentials:[REDACTED]}"
)

// apiCredential protects against accidental formatting.
// It is not encrypted memory or a secure memory container.
// apiCredential avoids embedding plaintext directly
// in structures that may be recursively formatted.
type apiCredential struct {
	value *string
}

func newAPICredential(value string) apiCredential {
	return apiCredential{value: &value}
}

func validAPICredential(value string) bool {
	if len(value) == 0 ||
		len(value) > maxAPIKeyBytes {

		return false
	}

	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}

	return true
}

// reveal is reserved for authenticated HTTP transmission.
func (k apiCredential) reveal() string {
	if k.value == nil {
		return ""
	}

	return *k.value
}

func (k apiCredential) String() string {
	return redactedCredential
}

func (k apiCredential) GoString() string {
	return redactedCredential
}

func (k apiCredential) Format(
	state fmt.State,
	verb rune,
) {
	_, _ = io.WriteString(
		state, redactedCredential,
	)
}

func (k apiCredential) LogValue() slog.Value {
	return slog.StringValue(
		redactedCredential,
	)
}

func (k apiCredential) MarshalJSON() ([]byte, error) {
	return []byte(`"[REDACTED]"`), nil
}

func (k apiCredential) MarshalText() ([]byte, error) {
	return []byte(redactedCredential), nil
}

// Value receivers protect both Client and *Client
// during ordinary formatting and structured logging.

func (c Client) String() string {
	return redactedClient
}

func (c Client) GoString() string {
	return redactedClient
}

func (c Client) Format(
	state fmt.State,
	verb rune,
) {
	_, _ = io.WriteString(
		state, redactedClient,
	)
}

func (c Client) LogValue() slog.Value {
	return slog.StringValue(
		redactedClient,
	)
}
