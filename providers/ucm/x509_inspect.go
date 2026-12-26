package ucm

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
)

type certificateSPKI struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

// InspectCertificate independently examines a public
// certificate and checks its expected SHA256 fingerprint.
//
// An unsupported public key algorithm does not prevent
// inspection of other successfully parsed properties.
func InspectCertificate(
	certificatePEM string,
	expectedFingerprint string,
) (CertificateInspection, error) {

	result := CertificateInspection{
		Status: InspectionMetadataOnly,
	}

	if certificatePEM == "" {
		return result, nil
	}

	der, err := decodeCertificatePEM(certificatePEM)

	if err != nil {
		result.Status = InspectionInvalid
		return result, err
	}

	result.DERSize = len(der)

	fingerprint, err := verifyCertificateFingerprint(
		der, expectedFingerprint,
	)

	result.Fingerprint = fingerprint

	if err != nil {
		result.Status = InspectionInvalid
		return result, err
	}

	result.FingerprintVerified = true
	result.Status = InspectionFingerprintVerified

	cert, err := x509.ParseCertificate(der)

	if err != nil {
		result.Status = InspectionInvalid
		return result, ErrInvalidCertificateDER
	}

	// Reject unsupported serial sizes before converting
	// arbitrary-precision integers into strings.
	if cert.SerialNumber == nil ||
		cert.SerialNumber.Sign() <= 0 ||
		cert.SerialNumber.BitLen() > maxSerialBits {

		result.Status = InspectionInvalid
		return result, ErrInvalidCertificateDER
	}

	result.X509Parsed = true
	result.Status = InspectionX509Parsed

	result.Subject = cert.Subject.String()

	result.SubjectAttributes = extractSimpleDN(cert.RawSubject)
	result.IssuerAttributes = extractSimpleDN(cert.RawIssuer)

	result.Issuer = cert.Issuer.String()
	result.CommonName = cert.Subject.CommonName
	result.SerialNumber = strings.ToUpper(
		cert.SerialNumber.Text(16),
	)

	notBefore := cert.NotBefore.UTC()
	notAfter := cert.NotAfter.UTC()

	result.NotBefore = &notBefore
	result.NotAfter = &notAfter

	result.DNSNames = append(
		[]string(nil), cert.DNSNames...,
	)

	result.EmailAddresses = append(
		[]string(nil), cert.EmailAddresses...,
	)

	for _, ip := range cert.IPAddresses {
		result.IPAddresses = append(
			result.IPAddresses, ip.String(),
		)
	}

	for _, uri := range cert.URIs {
		result.URIs = append(
			result.URIs, uri.String(),
		)
	}

	result.UPNs, err = extractCertificateUPNs(cert)

	if err != nil {
		result.Status = InspectionInvalid
		return result, err
	}

	if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		result.Warnings = append(
			result.Warnings,
			"Certificate signature algorithm is unknown or unsupported",
		)
	} else {
		result.SignatureAlgorithm = cert.SignatureAlgorithm.String()
	}

	result.IsCA = cert.IsCA
	result.BasicConstraintsValid = cert.BasicConstraintsValid

	result.OCSPServers = append(
		[]string(nil), cert.OCSPServer...,
	)

	result.CRLDistributionPoints = append(
		[]string(nil), cert.CRLDistributionPoints...,
	)

	for _, oid := range cert.UnhandledCriticalExtensions {
		result.UnhandledCriticalExtensions = append(
			result.UnhandledCriticalExtensions,
			oid.String(),
		)
	}

	if len(result.UnhandledCriticalExtensions) != 0 {
		result.Warnings = append(
			result.Warnings,
			"Certificate contains unhandled critical extensions",
		)
	}

	if !notAfter.After(notBefore) {
		result.Warnings = append(
			result.Warnings,
			"Certificate validity interval is invalid",
		)
	}

	var spki certificateSPKI

	rest, err := asn1.Unmarshal(
		cert.RawSubjectPublicKeyInfo,
		&spki,
	)

	if err != nil || len(rest) != 0 {
		result.Status = InspectionInvalid
		return result, ErrInvalidCertificateDER
	}

	result.PublicKeyOID = spki.Algorithm.Algorithm.String()

	result.EncodedKeyBits = intPointer(
		spki.PublicKey.BitLength,
	)

	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		result.PublicKeyAlgorithm = "RSA"
		result.PublicKeyBits = intPointer(key.N.BitLen())
		result.NativeKeySupported = true
		result.AlgorithmIdentified = true

	case *ecdsa.PublicKey:
		result.PublicKeyAlgorithm = "ECDSA"
		result.Curve = key.Curve.Params().Name
		result.PublicKeyBits = intPointer(
			key.Curve.Params().BitSize,
		)
		result.NativeKeySupported = true
		result.AlgorithmIdentified = true

	case ed25519.PublicKey:
		result.PublicKeyAlgorithm = "Ed25519"
		result.Curve = "Ed25519"
		result.NativeKeySupported = true
		result.AlgorithmIdentified = true

	default:
		if err := inspectUnsupportedPublicKey(
			spki, &result,
		); err != nil {
			return result, err
		}
	}

	result.KeyUsage = inspectKeyUsage(cert.KeyUsage)

	result.ExtendedKeyUsage = inspectExtendedKeyUsage(
		cert.ExtKeyUsage,
	)

	for _, oid := range cert.UnknownExtKeyUsage {
		result.UnknownEKUs = append(
			result.UnknownEKUs, oid.String(),
		)
	}

	return result, nil
}

func inspectKeyUsage(usage x509.KeyUsage) []string {
	definitions := []struct {
		flag x509.KeyUsage
		name string
	}{
		{x509.KeyUsageDigitalSignature, "digital_signature"},
		{x509.KeyUsageContentCommitment, "content_commitment"},
		{x509.KeyUsageKeyEncipherment, "key_encipherment"},
		{x509.KeyUsageDataEncipherment, "data_encipherment"},
		{x509.KeyUsageKeyAgreement, "key_agreement"},
		{x509.KeyUsageCertSign, "certificate_signing"},
		{x509.KeyUsageCRLSign, "crl_signing"},
		{x509.KeyUsageEncipherOnly, "encipher_only"},
		{x509.KeyUsageDecipherOnly, "decipher_only"},
	}

	var result []string

	for _, item := range definitions {
		if usage&item.flag != 0 {
			result = append(result, item.name)
		}
	}

	return result
}

func inspectExtendedKeyUsage(
	usages []x509.ExtKeyUsage,
) []string {

	var result []string

	for _, usage := range usages {
		var name string

		switch usage {
		case x509.ExtKeyUsageAny:
			name = "any"

		case x509.ExtKeyUsageServerAuth:
			name = "server_auth"

		case x509.ExtKeyUsageClientAuth:
			name = "client_auth"

		case x509.ExtKeyUsageCodeSigning:
			name = "code_signing"

		case x509.ExtKeyUsageEmailProtection:
			name = "email_protection"

		case x509.ExtKeyUsageIPSECEndSystem:
			name = "ipsec_end_system"

		case x509.ExtKeyUsageIPSECTunnel:
			name = "ipsec_tunnel"

		case x509.ExtKeyUsageIPSECUser:
			name = "ipsec_user"

		case x509.ExtKeyUsageTimeStamping:
			name = "timestamping"

		case x509.ExtKeyUsageOCSPSigning:
			name = "ocsp_signing"

		case x509.ExtKeyUsageMicrosoftServerGatedCrypto:
			name = "microsoft_server_gated_crypto"

		case x509.ExtKeyUsageNetscapeServerGatedCrypto:
			name = "netscape_server_gated_crypto"

		case x509.ExtKeyUsageMicrosoftCommercialCodeSigning:
			name = "microsoft_commercial_code_signing"

		case x509.ExtKeyUsageMicrosoftKernelCodeSigning:
			name = "microsoft_kernel_code_signing"

		default:
			name = "unknown"
		}

		result = append(result, name)
	}

	return result
}
