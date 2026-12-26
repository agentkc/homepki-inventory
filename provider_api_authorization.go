package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
)

var errProviderAPIAuthorization = errors.New(
	"invalid provider authorization configuration",
)

const providerAPIBearerPrefix = "Bearer "

const providerAPITokenHexLength = 64

// decodeProviderAPIHex256 accepts exactly 32 bytes
// encoded as 64 lowercase hexadecimal characters.
//
// Whitespace, alternate encodings and ambiguous
// representations are rejected.
func decodeProviderAPIHex256(
	value []byte,
) ([32]byte, bool) {
	var decoded [32]byte

	if len(value) != providerAPITokenHexLength {
		return decoded, false
	}

	for _, character := range value {
		if !((character >= '0' && character <= '9') ||
			(character >= 'a' && character <= 'f')) {

			return decoded, false
		}
	}

	count, err := hex.Decode(
		decoded[:],
		value,
	)

	if err != nil || count != len(decoded) {
		return [32]byte{}, false
	}

	return decoded, true
}

// newProviderAPIBearerAuthorizer constructs a detached
// operator authorization function.
//
// digestText contains the SHA-256 digest of the decoded
// 32-byte operator token, represented as lowercase hex.
//
// One optional terminal newline is permitted for
// compatibility with protected text files.
//
// The original operator token is not retained by the
// authorization function.
//
// This authorization is independent of Zoraxy session
// tokens and upstream provider API credentials.
func newProviderAPIBearerAuthorizer(
	digestText []byte,
) (providerAPIAuthorizer, error) {
	if len(digestText) == providerAPITokenHexLength+1 &&
		digestText[len(digestText)-1] == '\n' {

		digestText = digestText[:len(digestText)-1]
	}

	expected, valid := decodeProviderAPIHex256(
		digestText,
	)

	if !valid || expected == ([32]byte{}) {
		return nil, errProviderAPIAuthorization
	}

	return func(r *http.Request) bool {
		if r == nil {
			return false
		}

		// Only one explicit Authorization header is
		// accepted. No cookies, query parameters,
		// forwarding headers or session fallbacks.
		values := r.Header.Values("Authorization")

		if len(values) != 1 {
			return false
		}

		value := values[0]

		if len(value) !=
			len(providerAPIBearerPrefix)+providerAPITokenHexLength {

			return false
		}

		if !strings.HasPrefix(
			value,
			providerAPIBearerPrefix,
		) {
			return false
		}

		token, valid := decodeProviderAPIHex256(
			[]byte(value[len(providerAPIBearerPrefix):]),
		)

		if !valid {
			return false
		}

		actual := sha256.Sum256(token[:])

		// Best-effort clearing of the temporary decoded
		// token. The caller-owned HTTP header remains
		// outside this component's memory ownership.
		clear(token[:])

		return subtle.ConstantTimeCompare(
			actual[:],
			expected[:],
		) == 1
	}, nil
}
