package ucm

import (
	"errors"
	"strings"
	"time"
)

var (
	ErrMissingTimestamp = errors.New("missing UCM timestamp")
	ErrInvalidTimestamp = errors.New("invalid UCM timestamp")
	ErrInvalidValidity  = errors.New("invalid certificate validity interval")
)

// ParseTimestamp converts supported UCM timestamp formats to UTC.
func ParseTimestamp(value string) (time.Time, error) {
	value = strings.TrimSpace(value)

	if value == "" {
		return time.Time{}, ErrMissingTimestamp
	}

	layouts := []string{
		time.RFC3339Nano,
		"2006-01-02 15:04:05 UTC",
	}

	for _, layout := range layouts {
		parsed, err := time.Parse(layout, value)
		if err == nil {
			if parsed.IsZero() {
				return time.Time{}, ErrInvalidTimestamp
			}
			return parsed.UTC(), nil
		}
	}

	return time.Time{}, ErrInvalidTimestamp
}

// Validity contains normalized upstream certificate timestamps.
// These values have not yet been independently verified against DER.
type Validity struct {
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

// ValidityPeriod validates and normalizes the certificate validity interval.
func (c Certificate) ValidityPeriod() (Validity, error) {
	before, err := ParseTimestamp(c.ValidFrom)
	if err != nil {
		return Validity{}, err
	}

	after, err := ParseTimestamp(c.ValidTo)
	if err != nil {
		return Validity{}, err
	}

	if !after.After(before) {
		return Validity{}, ErrInvalidValidity
	}

	return Validity{
		NotBefore: before,
		NotAfter:  after,
	}, nil
}

// RevocationTime returns a normalized optional revocation timestamp.
func (c Certificate) RevocationTime() (time.Time, error) {
	if c.RevokedAt == nil {
		return time.Time{}, ErrMissingTimestamp
	}

	return ParseTimestamp(*c.RevokedAt)
}

// RenewalTime returns a normalized optional renewal timestamp.
func (c Certificate) RenewalTime() (time.Time, error) {
	if c.RenewedAt == nil {
		return time.Time{}, ErrMissingTimestamp
	}

	return ParseTimestamp(*c.RenewedAt)
}
