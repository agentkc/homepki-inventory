package ucm

import (
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"strings"
	"unicode/utf8"
)

var ErrInvalidUPNEncoding = errors.New(
	"invalid certificate UPN encoding",
)

var (
	oidSubjectAltName = asn1.ObjectIdentifier{
		2, 5, 29, 17,
	}

	oidMicrosoftUPN = asn1.ObjectIdentifier{
		1, 3, 6, 1, 4, 1, 311, 20, 2, 3,
	}
)

// extractCertificateUPNs examines the raw SAN extension
// for Microsoft UPN otherName entries.
func extractCertificateUPNs(
	cert *x509.Certificate,
) ([]string, error) {

	var result []string

	for _, extension := range cert.Extensions {
		if !extension.Id.Equal(oidSubjectAltName) {
			continue
		}

		names, err := decodeUPNSAN(extension.Value)

		if err != nil {
			return nil, err
		}

		result = append(result, names...)
	}

	return result, nil
}

func decodeUPNSAN(data []byte) ([]string, error) {
	var sequence asn1.RawValue

	rest, err := asn1.Unmarshal(data, &sequence)

	if err != nil ||
		len(rest) != 0 ||
		sequence.Class != asn1.ClassUniversal ||
		sequence.Tag != asn1.TagSequence ||
		!sequence.IsCompound {

		return nil, ErrInvalidUPNEncoding
	}

	var result []string

	if len(sequence.Bytes) == 0 {
		return nil, ErrInvalidUPNEncoding
	}

	remaining := sequence.Bytes

	for len(remaining) != 0 {
		var name asn1.RawValue

		next, err := asn1.Unmarshal(
			remaining, &name,
		)

		if err != nil {
			return nil, ErrInvalidUPNEncoding
		}

		remaining = next

		if name.Class != asn1.ClassContextSpecific ||
			name.Tag < 0 || name.Tag > 8 {

			return nil, ErrInvalidUPNEncoding
		}

		if name.Tag != 0 {
			expectedCompound := name.Tag == 3 ||
				name.Tag == 4 ||
				name.Tag == 5

			if name.IsCompound != expectedCompound {
				return nil, ErrInvalidUPNEncoding
			}
		}

		// Other SAN categories are handled by crypto/x509.
		if name.Tag != 0 {
			continue
		}

		if !name.IsCompound {
			return nil, ErrInvalidUPNEncoding
		}

		var oid asn1.ObjectIdentifier

		value, err := asn1.Unmarshal(
			name.Bytes, &oid,
		)

		if err != nil {
			return nil, ErrInvalidUPNEncoding
		}

		var wrapper asn1.RawValue

		tail, err := asn1.Unmarshal(
			value, &wrapper,
		)

		if err != nil ||
			len(tail) != 0 ||
			wrapper.Class != asn1.ClassContextSpecific ||
			wrapper.Tag != 0 ||
			!wrapper.IsCompound {

			return nil, ErrInvalidUPNEncoding
		}

		var encoded asn1.RawValue

		tail, err = asn1.Unmarshal(
			wrapper.Bytes, &encoded,
		)

		if err != nil ||
			len(tail) != 0 ||
			len(encoded.FullBytes) == 0 ||
			(encoded.Class == asn1.ClassUniversal &&
				encoded.Tag == 0) {

			return nil, ErrInvalidUPNEncoding
		}

		// Unknown otherName types remain supported
		// after validating the enclosed ASN.1 value.
		if !oid.Equal(oidMicrosoftUPN) {
			continue
		}

		if encoded.Class != asn1.ClassUniversal ||
			encoded.Tag != asn1.TagUTF8String ||
			encoded.IsCompound ||
			!utf8.Valid(encoded.Bytes) {

			return nil, ErrInvalidUPNEncoding
		}

		principal := string(encoded.Bytes)

		if strings.TrimSpace(principal) == "" ||
			strings.ContainsAny(principal, "\x00\r\n") {

			return nil, ErrInvalidUPNEncoding
		}

		result = append(result, principal)
	}

	return result, nil
}
