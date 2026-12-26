package ucmadapter

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

func TestCryptoAlgorithmFamilies(t *testing.T) {
	cases := map[ucm.AlgorithmFamily]providers.AlgorithmFamily{
		ucm.AlgorithmRSA:     providers.AlgorithmRSA,
		ucm.AlgorithmECDSA:   providers.AlgorithmECDSA,
		ucm.AlgorithmEdDSA:   providers.AlgorithmEdDSA,
		ucm.AlgorithmMLDSA:   providers.AlgorithmMLDSA,
		ucm.AlgorithmUnknown: providers.AlgorithmUnknown,
		"future":             providers.AlgorithmUnknown,
	}

	for input, expected := range cases {
		if translateAlgorithmFamily(input) != expected {
			t.Fatal("Incorrect algorithm family")
		}
	}
}

func TestCryptoInspectedFamilies(t *testing.T) {
	cases := map[string]providers.AlgorithmFamily{
		"RSA":       providers.AlgorithmRSA,
		"ECDSA":     providers.AlgorithmECDSA,
		"Ed25519":   providers.AlgorithmEdDSA,
		"Ed448":     providers.AlgorithmEdDSA,
		"X25519":    providers.AlgorithmXDH,
		"X448":      providers.AlgorithmXDH,
		"ML-DSA-44": providers.AlgorithmMLDSA,
		"ML-DSA-65": providers.AlgorithmMLDSA,
		"ML-DSA-87": providers.AlgorithmMLDSA,
		"":          providers.AlgorithmUnknown,
		"future":    providers.AlgorithmUnknown,
	}

	for input, expected := range cases {
		if inspectedAlgorithmFamily(input) != expected {
			t.Fatalf("Incorrect inspected family: %s", input)
		}
	}
}

func TestCryptoRSATranslation(t *testing.T) {
	certificate := derFixture()

	certificate.KeyType = "RSA"
	certificate.KeyAlgorithm = "RSA"
	certificate.KeySize = pointer(2048)
	certificate.PostQuantum = pointer(false)

	certificate.Inspection.PublicKeyAlgorithm = "RSA"
	certificate.Inspection.PublicKeyBits = pointer(2048)
	certificate.Inspection.PublicKeyOID = "1.2.840.113549.1.1.1"
	certificate.Inspection.SignatureAlgorithm = "SHA256-RSA"
	certificate.Inspection.NativeKeySupported = true
	certificate.Inspection.AlgorithmIdentified = true

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	reported := record.Details.Reported.Cryptography
	inspected := record.Details.Inspected.Cryptography

	if reported == nil || inspected == nil {
		t.Fatal("Cryptographic information missing")
	}

	if reported.Family != providers.AlgorithmRSA ||
		inspected.Family != providers.AlgorithmRSA {

		t.Fatal("Incorrect RSA classification")
	}

	if reported.PublicKeyBits == nil ||
		*reported.PublicKeyBits != 2048 ||
		inspected.PublicKeyBits == nil ||
		*inspected.PublicKeyBits != 2048 {

		t.Fatal("RSA key size lost")
	}

	if reported.NativeKeySupported != nil ||
		reported.AlgorithmIdentified != nil {

		t.Fatal("API claims promoted to local support")
	}

	if inspected.NativeKeySupported == nil ||
		!*inspected.NativeKeySupported {

		t.Fatal("Local native support lost")
	}

	if inspected.PostQuantum != nil ||
		inspected.ReportedNormalizationRecognized != nil ||
		inspected.OriginalKeyType != nil {

		t.Fatal("API normalization leaked into DER evidence")
	}
}

func TestCryptoPQCTranslation(t *testing.T) {
	certificate := derFixture()

	certificate.KeyType = "ML-DSA-65"
	certificate.KeyAlgorithm = "ML-DSA-65"
	certificate.KeySize = nil
	certificate.PostQuantum = pointer(true)
	certificate.SecurityLevel = pointer(3)

	actual := certificate.Inspection

	actual.Status = ucm.InspectionAlgorithmUnsupported
	actual.PublicKeyAlgorithm = "ML-DSA-65"
	actual.PublicKeyOID = "2.16.840.1.101.3.4.3.18"
	actual.PublicKeyBits = nil
	actual.EncodedKeyBits = pointer(1952 * 8)
	actual.NativeKeySupported = false
	actual.AlgorithmIdentified = true

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	reported := record.Details.Reported.Cryptography
	inspected := record.Details.Inspected.Cryptography

	if reported.Family != providers.AlgorithmMLDSA ||
		inspected.Family != providers.AlgorithmMLDSA {

		t.Fatal("ML-DSA family lost")
	}

	if reported.SecurityCategory == nil ||
		*reported.SecurityCategory != 3 ||
		reported.PostQuantum == nil ||
		!*reported.PostQuantum {

		t.Fatal("Reported PQ metadata lost")
	}

	if inspected.PublicKeyBits != nil ||
		inspected.EncodedKeyBits == nil ||
		*inspected.EncodedKeyBits != 15616 {

		t.Fatal("Encoded key size confused with public key bits")
	}

	if inspected.NativeKeySupported == nil ||
		*inspected.NativeKeySupported ||
		inspected.AlgorithmIdentified == nil ||
		!*inspected.AlgorithmIdentified {

		t.Fatal("Structural algorithm identification changed")
	}

	if inspected.SecurityCategory != nil ||
		inspected.PostQuantum != nil {

		t.Fatal("API security claims promoted to DER")
	}
}

func TestCryptoConflictPreservation(t *testing.T) {
	certificate := metadataFixture()

	certificate.KeyType = "RSA"
	certificate.KeyAlgorithm = "ECDSA"
	certificate.KeySize = pointer(2048)

	normalized := certificate.Cryptography()

	if len(normalized.Conflicts) == 0 {
		t.Fatal("Synthetic fixture did not produce a conflict")
	}

	translated, err := reportedCryptography(
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	if len(translated.Conflicts) != len(normalized.Conflicts) {
		t.Fatal("Typed conflict count changed")
	}

	for index, conflict := range normalized.Conflicts {
		if string(translated.Conflicts[index]) !=
			string(conflict) {

			t.Fatal("Typed conflict changed")
		}
	}

	if !reflect.DeepEqual(
		translated.Warnings,
		normalized.Warnings,
	) {
		t.Fatal("Normalization warnings changed")
	}

	if translated.OriginalKeyType == nil ||
		*translated.OriginalKeyType != "RSA" ||
		translated.OriginalKeyAlgorithm == nil ||
		*translated.OriginalKeyAlgorithm != "ECDSA" {

		t.Fatal("Original contradictory claims lost")
	}

	data, err := json.Marshal(translated)

	if err != nil {
		t.Fatal(err)
	}

	var decoded providers.CryptographicMetadata

	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(
		decoded.Conflicts,
		translated.Conflicts,
	) {
		t.Fatal("Serialization changed conflict identifiers")
	}
}

func TestCryptoMissingOptionalValues(t *testing.T) {
	for _, value := range []int{-1, 0} {
		if positiveBits(&value) != nil {
			t.Fatal("Invalid key size accepted")
		}
	}

	for _, value := range []int{-1, 0, 6} {
		if securityCategory(&value) != nil {
			t.Fatal("Invalid category accepted")
		}
	}

	if positiveBits(nil) != nil ||
		securityCategory(nil) != nil ||
		copyOptional[int](nil) != nil {

		t.Fatal("Missing optional values fabricated")
	}

	for _, value := range []string{
		"",
		" RSA",
		"RSA ",
		"RSA\n",
		"RSA\x00",
		strings.Repeat("a", 257),
		string([]byte{0xff}),
	} {
		if safeCryptoText(value) != nil {
			t.Fatal("Invalid optional text accepted")
		}
	}

	if result := safeCryptoText("RSA"); result == nil ||
		*result != "RSA" {

		t.Fatal("Valid optional text lost")
	}
}

func TestCryptoPointerOwnership(t *testing.T) {
	certificate := derFixture()

	certificate.KeyType = "RSA"
	certificate.KeyAlgorithm = "RSA"
	certificate.KeySize = pointer(2048)
	certificate.PostQuantum = pointer(false)

	certificate.Inspection.PublicKeyAlgorithm = "RSA"
	certificate.Inspection.PublicKeyBits = pointer(2048)

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	reported := record.Details.Reported.Cryptography
	inspected := record.Details.Inspected.Cryptography

	*reported.PublicKeyBits = 4096
	*reported.PostQuantum = true
	*inspected.PublicKeyBits = 4096

	if *certificate.KeySize != 2048 ||
		*certificate.PostQuantum ||
		*certificate.Inspection.PublicKeyBits != 2048 {

		t.Fatal("Canonical mutation modified source values")
	}
}

func TestCryptoInvalidInspectionIsolation(t *testing.T) {
	certificate := derFixture()

	certificate.Inspection.Status = ucm.InspectionInvalid
	certificate.Inspection.PublicKeyAlgorithm = "RSA"
	certificate.Inspection.PublicKeyBits = pointer(2048)

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err != nil {
		t.Fatal(err)
	}

	if record.Details.Inspected != nil {
		t.Fatal("Invalid DER supplied cryptographic evidence")
	}
}

func TestCryptoInvalidLocalSupport(t *testing.T) {
	certificate := derFixture()

	certificate.Inspection.NativeKeySupported = true
	certificate.Inspection.AlgorithmIdentified = false

	record, err := translateCertificate(
		testIdentity(),
		certificate,
	)

	if err == nil || record.Details != nil {
		t.Fatal("Contradictory local support accepted")
	}
}
