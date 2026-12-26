package ucm

import (
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
)

var ErrInvalidSAN = errors.New("invalid UCM SAN metadata")

// decodeSAN accepts native JSON arrays and JSON-encoded arrays.
// Missing, null and empty values represent absent SAN metadata.
func decodeSAN(raw json.RawMessage) ([]string, error) {
	if !validJSONUnicode(raw) {
		return nil, ErrInvalidSAN
	}

	value := strings.TrimSpace(string(raw))

	if value == "" || value == "null" {
		return nil, nil
	}

	if value[0] == '"' {
		var encoded string

		if err := json.Unmarshal(raw, &encoded); err != nil {
			return nil, ErrInvalidSAN
		}

		value = strings.TrimSpace(encoded)

		if value == "" || value == "null" {
			return nil, nil
		}
	}

	if value[0] != '[' {
		return nil, ErrInvalidSAN
	}

	if !validJSONUnicode([]byte(value)) {
		return nil, ErrInvalidSAN
	}

	var entries []*string

	if err := json.Unmarshal([]byte(value), &entries); err != nil {
		return nil, ErrInvalidSAN
	}

	names := make([]string, 0, len(entries))

	for _, entry := range entries {
		if entry == nil {
			return nil, ErrInvalidSAN
		}

		name := *entry

		if strings.TrimSpace(name) == "" ||
			strings.ContainsAny(name, "\x00\r\n") {
			return nil, ErrInvalidSAN
		}

		names = append(names, name)
	}

	return names, nil
}

// decodeIPSAN additionally validates IPv4 and IPv6 addresses.
// Original address representations are preserved.
func decodeIPSAN(raw json.RawMessage) ([]string, error) {
	addresses, err := decodeSAN(raw)

	if err != nil {
		return nil, err
	}

	for _, address := range addresses {
		ip, err := netip.ParseAddr(address)

		if err != nil || ip.Zone() != "" {
			return nil, ErrInvalidSAN
		}
	}

	return addresses, nil
}
