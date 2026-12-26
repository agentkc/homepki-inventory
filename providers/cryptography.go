package providers

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

var ErrInvalidCryptography = errors.New(
	"invalid certificate cryptographic metadata",
)

// AlgorithmFamily identifies a normalized public key
// algorithm family, not its verified security strength.
type AlgorithmFamily string

const (
	AlgorithmRSA     AlgorithmFamily = "RSA"
	AlgorithmECDSA   AlgorithmFamily = "ECDSA"
	AlgorithmEdDSA   AlgorithmFamily = "EdDSA"
	AlgorithmMLDSA   AlgorithmFamily = "ML-DSA"
	AlgorithmSLHDSA  AlgorithmFamily = "SLH-DSA"
	AlgorithmMLKEM   AlgorithmFamily = "ML-KEM"
	AlgorithmXDH     AlgorithmFamily = "XDH"
	AlgorithmHybrid  AlgorithmFamily = "Hybrid"
	AlgorithmUnknown AlgorithmFamily = "Unknown"
)

func (f AlgorithmFamily) Validate() error {
	switch f {
	case AlgorithmRSA,
		AlgorithmECDSA,
		AlgorithmEdDSA,
		AlgorithmMLDSA,
		AlgorithmSLHDSA,
		AlgorithmMLKEM,
		AlgorithmXDH,
		AlgorithmHybrid,
		AlgorithmUnknown:

		return nil

	default:
		return ErrInvalidCryptography
	}
}

// CryptographicMetadata describes cryptographic
// properties from one certificate evidence source.
//
// Nil optional fields mean information is unavailable.
//
// Recognition and native support do not establish
// signature validity, trust or lifecycle authorization.
type CryptographicMetadata struct {
	Family AlgorithmFamily `json:"family"`

	Algorithm *string `json:"algorithm,omitempty"`

	PublicKeyBits *int `json:"public_key_bits,omitempty"`

	EncodedKeyBits *int `json:"encoded_key_bits,omitempty"`

	Curve *string `json:"curve,omitempty"`

	PublicKeyOID *string `json:"public_key_oid,omitempty"`

	SignatureAlgorithm *string `json:"signature_algorithm,omitempty"`

	PostQuantum *bool `json:"post_quantum,omitempty"`

	SecurityCategory *int `json:"security_category,omitempty"`

	HybridRole *string `json:"hybrid_role,omitempty"`

	AlgorithmIdentified *bool `json:"algorithm_identified,omitempty"`

	NativeKeySupported *bool `json:"native_key_supported,omitempty"`

	OriginalKeyType                 *string `json:"original_key_type,omitempty"`
	OriginalKeyAlgorithm            *string `json:"original_key_algorithm,omitempty"`
	ReportedNormalizationRecognized *bool   `json:"reported_normalization_recognized,omitempty"`

	Conflicts []CryptoConflict `json:"conflicts,omitempty"`
	Warnings  []string         `json:"warnings,omitempty"`
}

func validCryptographicText(value *string) bool {
	if value == nil {
		return true
	}

	s := *value

	if len(s) == 0 ||
		len(s) > 256 ||
		!utf8.ValidString(s) ||
		strings.TrimSpace(s) != s {

		return false
	}

	for _, character := range s {
		if unicode.IsControl(character) {
			return false
		}
	}

	return true
}

func validPublicKeyOID(value *string) bool {
	if value == nil {
		return true
	}

	if !validCryptographicText(value) {
		return false
	}

	parts := strings.Split(*value, ".")

	if len(parts) < 2 {
		return false
	}

	for _, part := range parts {
		if part == "" ||
			(len(part) > 1 && part[0] == '0') {

			return false
		}

		for _, character := range part {
			if character < '0' || character > '9' {
				return false
			}
		}
	}

	switch parts[0] {
	case "0", "1":
		if len(parts[1]) > 2 ||
			(len(parts[1]) == 2 &&
				parts[1] > "39") {

			return false
		}

	case "2":

	default:
		return false
	}

	return true
}

func (m CryptographicMetadata) Validate() error {
	if err := m.Family.Validate(); err != nil {
		return err
	}

	for _, value := range []*string{
		m.Algorithm,
		m.Curve,
		m.SignatureAlgorithm,
		m.HybridRole,
	} {
		if !validCryptographicText(value) {
			return ErrInvalidCryptography
		}
	}

	if !validPublicKeyOID(m.PublicKeyOID) {
		return ErrInvalidCryptography
	}

	if m.PublicKeyBits != nil &&
		*m.PublicKeyBits <= 0 {

		return ErrInvalidCryptography
	}

	if m.EncodedKeyBits != nil &&
		*m.EncodedKeyBits <= 0 {

		return ErrInvalidCryptography
	}

	// NIST post-quantum security categories.
	if m.SecurityCategory != nil &&
		(*m.SecurityCategory < 1 ||
			*m.SecurityCategory > 5) {

		return ErrInvalidCryptography
	}

	if m.NativeKeySupported != nil &&
		*m.NativeKeySupported {

		if m.AlgorithmIdentified == nil ||
			!*m.AlgorithmIdentified {

			return ErrInvalidCryptography
		}
	}

	if !validCryptographicText(m.OriginalKeyType) ||
		!validCryptographicText(m.OriginalKeyAlgorithm) {

		return ErrInvalidCryptography
	}

	if err := validateCryptoConflicts(m.Conflicts); err != nil {
		return err
	}

	return nil
}
