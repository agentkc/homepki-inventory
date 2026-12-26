package ucm

import (
	"math/big"
	"net/netip"
	"slices"
	"strings"
	"time"
)

type ComparisonStatus string

const (
	ComparisonMatch         ComparisonStatus = "match"
	ComparisonMismatch      ComparisonStatus = "mismatch"
	ComparisonUnavailable   ComparisonStatus = "unavailable"
	ComparisonNotApplicable ComparisonStatus = "not_applicable"
)

type PropertyComparison struct {
	Property string           `json:"property"`
	Status   ComparisonStatus `json:"status"`
}

type MetadataComparison struct {
	Compared      int `json:"compared"`
	Matched       int `json:"matched"`
	Mismatched    int `json:"mismatched"`
	Unavailable   int `json:"unavailable"`
	NotApplicable int `json:"not_applicable"`

	Properties []PropertyComparison `json:"properties"`
}

func (m *MetadataComparison) add(
	property string,
	status ComparisonStatus,
) {
	m.Properties = append(
		m.Properties,
		PropertyComparison{
			Property: property,
			Status:   status,
		},
	)

	switch status {
	case ComparisonMatch:
		m.Compared++
		m.Matched++

	case ComparisonMismatch:
		m.Compared++
		m.Mismatched++

	case ComparisonUnavailable:
		m.Unavailable++

	case ComparisonNotApplicable:
		m.NotApplicable++
	}
}

func comparisonResult(equal bool) ComparisonStatus {
	if equal {
		return ComparisonMatch
	}

	return ComparisonMismatch
}

func compareText(a, b string) ComparisonStatus {
	if a == "" || b == "" {
		return ComparisonUnavailable
	}

	return comparisonResult(a == b)
}

// compareCommonName distinguishes a missing upstream
// claim from a claim contradicted by the inspected DER.
func compareCommonName(upstream, actual string) ComparisonStatus {
	if upstream == "" {
		return ComparisonUnavailable
	}

	return comparisonResult(upstream == actual)
}

// Defensive processing limits, not certificate
// standards compliance assertions.
const (
	maxSerialInputBytes = 1024
	maxSerialBits       = 256
)

func normalizeSerial(value string) (string, bool) {
	if len(value) > maxSerialInputBytes {
		return "", false
	}

	value = strings.TrimSpace(value)

	value = strings.TrimPrefix(value, "0x")
	value = strings.TrimPrefix(value, "0X")
	value = strings.ReplaceAll(value, ":", "")

	if value == "" {
		return "", false
	}

	for _, char := range value {
		if !strings.ContainsRune(
			"0123456789abcdefABCDEF", char,
		) {
			return "", false
		}
	}

	number, ok := new(big.Int).SetString(value, 16)

	if !ok || number.Sign() <= 0 || number.BitLen() > maxSerialBits {
		return "", false
	}

	return strings.ToUpper(number.Text(16)), true
}

// normalizeUCMSerial converts the decimal integer supplied
// by UCM into the canonical hexadecimal DER representation.
func normalizeUCMSerial(value string) (string, bool) {
	if len(value) > maxSerialInputBytes {
		return "", false
	}

	value = strings.TrimSpace(value)

	if value == "" {
		return "", false
	}

	for _, char := range value {
		if char < '0' || char > '9' {
			return "", false
		}
	}

	number, ok := new(big.Int).SetString(value, 10)

	if !ok || number.Sign() <= 0 || number.BitLen() > maxSerialBits {
		return "", false
	}

	return strings.ToUpper(number.Text(16)), true
}

func compareSerial(a, b string) ComparisonStatus {
	// Enforce raw input limits before whitespace
	// normalization or missing-value classification.
	if len(a) > maxSerialInputBytes ||
		len(b) > maxSerialInputBytes {

		return ComparisonMismatch
	}

	if strings.TrimSpace(a) == "" ||
		strings.TrimSpace(b) == "" {
		return ComparisonUnavailable
	}

	left, leftOK := normalizeUCMSerial(a)
	right, rightOK := normalizeSerial(b)

	if !leftOK || !rightOK {
		return ComparisonMismatch
	}

	return comparisonResult(left == right)
}

func compareTimestamp(
	upstream string,
	actual *time.Time,
) ComparisonStatus {

	if actual == nil ||
		strings.TrimSpace(upstream) == "" {
		return ComparisonUnavailable
	}

	parsed, err := ParseTimestamp(upstream)

	if err != nil {
		return ComparisonMismatch
	}

	return comparisonResult(
		parsed.Truncate(time.Second).Equal(*actual),
	)
}

func normalizeSANList(
	input []string,
	normalize func(string) string,
) []string {

	result := make([]string, 0, len(input))

	for _, value := range input {
		result = append(result, normalize(value))
	}

	slices.Sort(result)

	return result
}

func compareSANLists(
	upstream []string,
	actual []string,
	normalize func(string) string,
) ComparisonStatus {

	// A nil upstream list may represent a missing or
	// null API field rather than an explicitly empty SAN.
	if upstream == nil {
		return ComparisonUnavailable
	}

	a := normalizeSANList(upstream, normalize)
	b := normalizeSANList(actual, normalize)

	return comparisonResult(slices.Equal(a, b))
}

func identitySAN(value string) string {
	return value
}

func canonicalIPSAN(value string) string {
	ip, err := netip.ParseAddr(value)

	if err != nil {
		return value
	}

	return ip.Unmap().String()
}

// CompareCertificateMetadata compares upstream claims
// against successfully inspected public certificate data.
//
// It does not verify certificate signatures, trust chains,
// private key possession or revocation status.
func CompareCertificateMetadata(
	upstream Certificate,
	actual CertificateInspection,
) MetadataComparison {

	var result MetadataComparison

	if !actual.hasUsableDER() {

		result.add(
			"certificate_inspection",
			ComparisonUnavailable,
		)

		return result
	}

	result.add(
		"common_name",
		compareCommonName(upstream.CommonName, actual.CommonName),
	)

	result.add(
		"serial_number",
		compareSerial(upstream.SerialNumber, actual.SerialNumber),
	)

	result.add(
		"not_before",
		compareTimestamp(upstream.ValidFrom, actual.NotBefore),
	)

	result.add(
		"not_after",
		compareTimestamp(upstream.ValidTo, actual.NotAfter),
	)

	result.add(
		"dns_sans",
		compareSANLists(
			upstream.DNSNames,
			actual.DNSNames,
			strings.ToLower,
		),
	)

	result.add(
		"ip_sans",
		compareSANLists(
			upstream.IPAddresses,
			actual.IPAddresses,
			canonicalIPSAN,
		),
	)

	result.add(
		"email_sans",
		compareSANLists(
			upstream.EmailAddresses,
			actual.EmailAddresses,
			identitySAN,
		),
	)

	result.add(
		"uri_sans",
		compareSANLists(
			upstream.URIs,
			actual.URIs,
			identitySAN,
		),
	)

	crypto := upstream.Cryptography()

	algorithmStatus := ComparisonUnavailable

	if crypto.Recognized && actual.AlgorithmIdentified {
		algorithmStatus = comparisonResult(
			strings.EqualFold(
				crypto.Algorithm,
				actual.PublicKeyAlgorithm,
			),
		)
	}

	keySizeStatus, curveStatus :=
		compareKeyApplicability(
			upstream,
			actual,
			crypto,
			algorithmStatus,
		)

	additionalConflict := applyCryptoConflicts(
		crypto,
		&algorithmStatus,
		&keySizeStatus,
		&curveStatus,
	)

	result.add("public_key_algorithm", algorithmStatus)
	result.add("public_key_bits", keySizeStatus)
	result.add("curve", curveStatus)

	if additionalConflict {
		result.add(
			"cryptographic_metadata_conflict",
			ComparisonMismatch,
		)
	}

	result.add(
		"signature_algorithm",
		compareText(
			algorithmToken(upstream.SignatureAlgorithm),
			algorithmToken(actual.SignatureAlgorithm),
		),
	)

	result.add(
		"subject_dn",
		compareDNAttributes(
			upstream.Subject,
			actual.SubjectAttributes,
		),
	)

	result.add(
		"issuer_dn",
		compareDNAttributes(
			upstream.Issuer,
			actual.IssuerAttributes,
		),
	)

	result.add(
		"upn_sans",
		compareSANLists(
			upstream.UPNs,
			actual.UPNs,
			identitySAN,
		),
	)

	return result
}
