package ucm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestJSONSecurityValidation(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		accepted bool
	}{
		{
			"valid",
			`{"data":[],"meta":{"total":0}}`,
			true,
		},
		{
			"unknown_fields",
			`{"data":[],"future":{"enabled":true}}`,
			true,
		},
		{
			"independent_objects",
			`[{"id":1},{"id":2}]`,
			true,
		},
		{
			"valid_unicode",
			`{"description":"Montréal"}`,
			true,
		},
		{
			"duplicate_root",
			`{"data":[],"data":[]}`,
			false,
		},
		{
			"duplicate_nested",
			`{"meta":{"total":1,"total":0}}`,
			false,
		},
		{
			"duplicate_record",
			`{"data":[{"id":1,"id":2}]}`,
			false,
		},
		{
			"case_alias",
			`{"id":1,"ID":2}`,
			false,
		},
		{
			"escaped_alias",
			`{"id":1,"\u0069d":2}`,
			false,
		},
		{
			"unicode_case_alias",
			`{"key":1,"\u212aey":2}`,
			false,
		},
		{
			"duplicate_unknown_field",
			`{"future":1,"future":2}`,
			false,
		},
		{
			"trailing_document",
			`{"data":[]} {"data":[]}`,
			false,
		},
		{
			"trailing_garbage",
			`{"data":[]} invalid`,
			false,
		},
		{
			"truncated",
			`{"data":[`,
			false,
		},
		{
			"invalid_utf8",
			"{\"name\":\"\xff\"}",
			false,
		},
		{
			"empty",
			"",
			false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateInventoryJSON(
				context.Background(),
				[]byte(tc.input),
			)

			if (err == nil) != tc.accepted {
				t.Fatal("Unexpected validation result")
			}

			if err != nil &&
				!errors.Is(
					err,
					ErrInvalidInventoryJSON,
				) {

				t.Fatal("Unexpected validation error")
			}
		})
	}
}

func TestJSONSecurityResourceLimits(t *testing.T) {
	deep := strings.Repeat("[", maxJSONDepth+1) +
		"0" +
		strings.Repeat("]", maxJSONDepth+1)

	excessiveTokens := "[" +
		strings.Repeat("0,", maxJSONTokens) +
		"0]"

	oversized := strings.Repeat(
		" ", maxBody+1,
	)

	for _, tc := range []struct {
		name  string
		input string
	}{
		{"nesting", deep},
		{"tokens", excessiveTokens},
		{"response_bytes", oversized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateInventoryJSON(
				context.Background(),
				[]byte(tc.input),
			)

			if !errors.Is(
				err,
				ErrInvalidInventoryJSON,
			) {
				t.Fatal("Resource limit not enforced")
			}
		})
	}
}

func TestJSONSecurityCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	err := validateInventoryJSON(
		ctx,
		[]byte(`{"data":[]}`),
	)

	if !errors.Is(err, context.Canceled) {
		t.Fatal("Cancelled validation accepted")
	}
}

func TestJSONSecurityInventoryRejection(t *testing.T) {
	fingerprint := strings.Repeat("ab", 32)

	tests := []struct {
		name string
		body string
	}{
		{
			"duplicate_revocation",
			`{"id":1,"revoked":true,"revoked":false}`,
		},
		{
			"case_insensitive_revocation",
			`{"id":1,"revoked":true,"REVOKED":false}`,
		},
		{
			"duplicate_private_key",
			`{"id":1,"has_private_key":false,"has_private_key":true}`,
		},
		{
			"duplicate_fingerprint",
			`{"id":1,"thumbprint_sha256":"invalid"}`,
		},
		{
			"invalid_utf8",
			"{\"id\":1,\"common_name\":\"\xff\"}",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			row := strings.TrimSuffix(
				tc.body, "}",
			)

			row += `,"thumbprint_sha256":"` +
				fingerprint + `"}`

			body := `{"data":[` + row +
				`],"meta":{"total":1,"page":1,"per_page":100}}`

			server := httptest.NewTLSServer(
				http.HandlerFunc(
					func(
						w http.ResponseWriter,
						r *http.Request,
					) {
						_, _ = io.WriteString(w, body)
					},
				),
			)

			defer server.Close()

			client := trusted(t, server)
			defer client.Close()

			rows, err := client.Certificates(
				context.Background(),
			)

			if rows != nil ||
				!errors.Is(
					err,
					ErrInvalidInventoryJSON,
				) {

				t.Fatal("Ambiguous inventory accepted")
			}
		})
	}
}

func TestJSONSecurityNoPartialInventory(t *testing.T) {
	server := httptest.NewTLSServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Query().Get("page") == "1" {
					writeConcurrentFixture(w, 1, 101)
					return
				}

				_, _ = io.WriteString(
					w,
					`{"data":[{"id":101,"ID":102}],"meta":{"total":101,"page":2,"per_page":100}}`,
				)
			},
		),
	)

	defer server.Close()

	client := trusted(t, server)
	defer client.Close()

	rows, err := client.Certificates(
		context.Background(),
	)

	if rows != nil ||
		!errors.Is(
			err,
			ErrInvalidInventoryJSON,
		) {

		t.Fatal("Partial inventory escaped invalid second page")
	}

	t.Log("Invalid second page rejected without partial inventory")
}
