package ucm

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"maps"
	"strings"
	"unicode"
	"unicode/utf8"
)

// DNAttributes is a restricted inventory representation.
// It does not preserve RDN ordering and must never be
// used for certificate path validation or identity authorization.
type DNAttributes map[string]string

func normalizeDNAttribute(value string) string {
	switch strings.ToUpper(strings.TrimSpace(value)) {
	case "CN", "2.5.4.3":
		return "2.5.4.3"
	case "C", "2.5.4.6":
		return "2.5.4.6"
	case "L", "2.5.4.7":
		return "2.5.4.7"
	case "ST", "2.5.4.8":
		return "2.5.4.8"
	case "O", "2.5.4.10":
		return "2.5.4.10"
	case "OU", "2.5.4.11":
		return "2.5.4.11"
	default:
		return ""
	}
}

func supportedDNValue(value string) bool {
	if value == "" ||
		!utf8.ValidString(value) ||
		strings.TrimSpace(value) != value ||
		strings.HasPrefix(value, "#") ||
		strings.ContainsAny(value, ",+\\\";<>=") {

		return false
	}

	for _, char := range value {
		if unicode.IsControl(char) {
			return false
		}
	}

	return true
}

// parseSimpleDN deliberately supports only unambiguous,
// single-valued attributes in the observed UCM format.
func parseSimpleDN(value string) DNAttributes {
	if value == "" || len(value) > 16384 {
		return nil
	}

	result := make(DNAttributes)

	for _, component := range strings.Split(value, ",") {
		name, attribute, found :=
			strings.Cut(component, "=")

		if !found {
			return nil
		}

		oid := normalizeDNAttribute(name)

		if oid == "" || !supportedDNValue(attribute) {
			return nil
		}

		if _, exists := result[oid]; exists {
			return nil
		}

		result[oid] = attribute
	}

	return result
}

// extractSimpleDN reads attributes from the raw ASN.1
// distinguished name instead of a formatted display string.
func extractSimpleDN(raw []byte) DNAttributes {
	if len(raw) == 0 || len(raw) > 16384 {
		return nil
	}

	var sequence pkix.RDNSequence

	rest, err := asn1.Unmarshal(raw, &sequence)

	if err != nil || len(rest) != 0 ||
		len(sequence) == 0 {
		return nil
	}

	result := make(DNAttributes)

	for _, rdn := range sequence {
		if len(rdn) != 1 {
			return nil
		}

		attribute := rdn[0]

		oid := normalizeDNAttribute(
			attribute.Type.String(),
		)

		value, ok := attribute.Value.(string)

		if oid == "" || !ok ||
			!supportedDNValue(value) {
			return nil
		}

		if _, exists := result[oid]; exists {
			return nil
		}

		result[oid] = value
	}

	return result
}

// compareDNAttributes compares inventory attribute content.
// A match does not establish full X.500 name equivalence.
func compareDNAttributes(
	upstream string,
	actual DNAttributes,
) ComparisonStatus {

	if len(actual) == 0 {
		return ComparisonUnavailable
	}

	reported := parseSimpleDN(upstream)

	if reported == nil {
		return ComparisonUnavailable
	}

	return comparisonResult(
		maps.Equal(reported, actual),
	)
}
