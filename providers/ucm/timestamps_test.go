package ucm

import (
	"errors"
	"testing"
	"time"
)

func TestParseTimestamp(t *testing.T) {
	cases := []struct {
		name     string
		input    string
		expected string
		wantErr  error
	}{
		{
			"rfc3339",
			"2026-12-14T22:42:08Z",
			"2026-12-14T22:42:08Z",
			nil,
		},
		{
			"fractional",
			"2026-12-14T22:42:08.833153Z",
			"2026-12-14T22:42:08.833153Z",
			nil,
		},
		{
			"timezone-offset",
			"2026-12-14T17:42:08-05:00",
			"2026-12-14T22:42:08Z",
			nil,
		},
		{
			"ucm-utc",
			"2026-12-14 22:42:08 UTC",
			"2026-12-14T22:42:08Z",
			nil,
		},
		{
			"missing", "", "", ErrMissingTimestamp,
		},
		{
			"malformed", "not-a-date", "", ErrInvalidTimestamp,
		},
		{
			"invalid-month",
			"2026-13-14T22:42:08Z",
			"", ErrInvalidTimestamp,
		},
		{
			"missing-timezone",
			"2026-12-14T22:42:08",
			"", ErrInvalidTimestamp,
		},
		{
			"zero-time",
			"0001-01-01T00:00:00Z",
			"", ErrInvalidTimestamp,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseTimestamp(tc.input)

			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}

			if err != nil {
				t.Fatal(err)
			}

			if got.Format(time.RFC3339Nano) != tc.expected {
				t.Fatalf("unexpected timestamp: %v", got)
			}

			if got.Location() != time.UTC {
				t.Fatal("timestamp not normalized to UTC")
			}
		})
	}
}

func TestValidityPeriod(t *testing.T) {
	c := Certificate{
		ValidFrom: "2026-12-14T22:00:00Z",
		ValidTo:   "2027-03-14T22:00:00Z",
	}

	validity, err := c.ValidityPeriod()
	if err != nil {
		t.Fatal(err)
	}

	if validity.NotAfter.Sub(validity.NotBefore) != 90*24*time.Hour {
		t.Fatal("expected 90-day validity")
	}

	c.ValidTo = "2026-12-13T22:00:00Z"

	if _, err := c.ValidityPeriod(); !errors.Is(err, ErrInvalidValidity) {
		t.Fatal("reversed validity interval accepted")
	}

	c.ValidTo = c.ValidFrom

	if _, err := c.ValidityPeriod(); !errors.Is(err, ErrInvalidValidity) {
		t.Fatal("zero-duration validity interval accepted")
	}

	c.ValidTo = ""

	if _, err := c.ValidityPeriod(); !errors.Is(err, ErrMissingTimestamp) {
		t.Fatal("missing expiration accepted")
	}
}

func TestOptionalTimestamps(t *testing.T) {
	c := Certificate{}

	if _, err := c.RevocationTime(); !errors.Is(err, ErrMissingTimestamp) {
		t.Fatal("missing revocation timestamp not recognized")
	}

	if _, err := c.RenewalTime(); !errors.Is(err, ErrMissingTimestamp) {
		t.Fatal("missing renewal timestamp not recognized")
	}

	stamp := "2026-12-14T22:42:08.833153Z"

	c.RevokedAt = &stamp
	c.RenewedAt = &stamp

	revoked, err := c.RevocationTime()
	if err != nil {
		t.Fatal(err)
	}

	renewed, err := c.RenewalTime()
	if err != nil {
		t.Fatal(err)
	}

	if !revoked.Equal(renewed) {
		t.Fatal("optional timestamps normalized inconsistently")
	}
}
