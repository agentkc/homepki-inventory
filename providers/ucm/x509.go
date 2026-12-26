package ucm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"
	"time"
)

type InspectionStatus string

const (
	InspectionMetadataOnly         InspectionStatus = "metadata_only"
	InspectionFingerprintVerified  InspectionStatus = "fingerprint_verified"
	InspectionX509Parsed           InspectionStatus = "x509_parsed"
	InspectionMetadataVerified     InspectionStatus = "metadata_verified"
	InspectionAlgorithmUnsupported InspectionStatus = "algorithm_unsupported"
	InspectionMetadataMismatch     InspectionStatus = "metadata_mismatch"
	InspectionInvalid              InspectionStatus = "invalid"
)

var (
	ErrInvalidCertificatePEM = errors.New(
		"invalid certificate PEM",
	)

	ErrInvalidCertificateFingerprint = errors.New(
		"invalid certificate fingerprint",
	)

	ErrCertificateFingerprintMismatch = errors.New(
		"certificate fingerprint mismatch",
	)

	ErrInvalidCertificateDER = errors.New(
		"invalid certificate DER",
	)
)

const maxCertificatePEMSize = 1 << 20

// CertificateInspection contains information obtained
// directly from the public certificate.
//
// It does not establish trust-chain validity or
// independently determine revocation status.
type CertificateInspection struct {
	SubjectAttributes DNAttributes `json:"subject_attributes,omitempty"`
	IssuerAttributes  DNAttributes `json:"issuer_attributes,omitempty"`

	Status InspectionStatus `json:"status"`

	FingerprintVerified bool `json:"fingerprint_verified"`
	X509Parsed          bool `json:"x509_parsed"`
	NativeKeySupported  bool `json:"native_key_supported"`
	AlgorithmIdentified bool `json:"algorithm_identified"`

	Fingerprint string `json:"fingerprint,omitempty"`
	DERSize     int    `json:"der_size,omitempty"`

	Subject      string `json:"subject,omitempty"`
	Issuer       string `json:"issuer,omitempty"`
	CommonName   string `json:"common_name,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`

	NotBefore *time.Time `json:"not_before,omitempty"`
	NotAfter  *time.Time `json:"not_after,omitempty"`

	DNSNames       []string `json:"dns_names,omitempty"`
	IPAddresses    []string `json:"ip_addresses,omitempty"`
	EmailAddresses []string `json:"email_addresses,omitempty"`
	URIs           []string `json:"uris,omitempty"`

	UPNs []string `json:"upns,omitempty"`

	PublicKeyAlgorithm string `json:"public_key_algorithm,omitempty"`
	PublicKeyOID       string `json:"public_key_oid,omitempty"`
	PublicKeyBits      *int   `json:"public_key_bits,omitempty"`
	EncodedKeyBits     *int   `json:"encoded_key_bits,omitempty"`
	Curve              string `json:"curve,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`

	IsCA                  bool `json:"is_ca"`
	BasicConstraintsValid bool `json:"basic_constraints_valid"`

	KeyUsage         []string `json:"key_usage,omitempty"`
	ExtendedKeyUsage []string `json:"extended_key_usage,omitempty"`
	UnknownEKUs      []string `json:"unknown_ekus,omitempty"`

	OCSPServers           []string `json:"ocsp_servers,omitempty"`
	CRLDistributionPoints []string `json:"crl_distribution_points,omitempty"`

	UnhandledCriticalExtensions []string `json:"unhandled_critical_extensions,omitempty"`

	Warnings []string `json:"warnings,omitempty"`
}

// decodeCertificatePEM accepts exactly one public certificate.
// Private keys, certificate bundles, additional PEM blocks
// and trailing non-whitespace data are rejected.
func decodeCertificatePEM(value string) ([]byte, error) {
	if len(value) == 0 || len(value) > maxCertificatePEMSize {
		return nil, ErrInvalidCertificatePEM
	}

	data := bytes.TrimSpace([]byte(value))

	begin := []byte("-----BEGIN CERTIFICATE-----")
	end := []byte("-----END CERTIFICATE-----")

	if !bytes.HasPrefix(data, begin) ||
		!bytes.HasSuffix(data, end) ||
		bytes.Count(data, []byte("-----BEGIN ")) != 1 ||
		bytes.Count(data, []byte("-----END ")) != 1 {

		return nil, ErrInvalidCertificatePEM
	}

	block, rest := pem.Decode(data)

	if block == nil ||
		block.Type != "CERTIFICATE" ||
		len(block.Headers) != 0 ||
		len(block.Bytes) == 0 ||
		len(bytes.TrimSpace(rest)) != 0 {

		return nil, ErrInvalidCertificatePEM
	}

	return block.Bytes, nil
}

func verifyCertificateFingerprint(
	der []byte,
	expected string,
) (string, error) {

	normalized := strings.ToLower(
		strings.ReplaceAll(
			strings.TrimSpace(expected), ":", "",
		),
	)

	decoded, err := hex.DecodeString(normalized)

	if err != nil || len(decoded) != sha256.Size {
		return "", ErrInvalidCertificateFingerprint
	}

	digest := sha256.Sum256(der)
	actual := hex.EncodeToString(digest[:])

	if !bytes.Equal(decoded, digest[:]) {
		return actual, ErrCertificateFingerprintMismatch
	}

	return actual, nil
}
