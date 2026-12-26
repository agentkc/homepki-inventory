package ucm

import "testing"

func TestComparisonApplicability(t *testing.T) {
	cases := []struct {
		name      string
		cert      Certificate
		algorithm string
		bits      *int
		curve     string

		wantAlgorithm ComparisonStatus
		wantBits      ComparisonStatus
		wantCurve     ComparisonStatus
	}{
		{
			name: "rsa-not-applicable-curve",
			cert: Certificate{
				KeyAlgorithm: "RSA",
				KeySize:      intPointer(2048),
			},
			algorithm: "RSA",
			bits:      intPointer(2048),

			wantAlgorithm: ComparisonMatch,
			wantBits:      ComparisonMatch,
			wantCurve:     ComparisonNotApplicable,
		},
		{
			name: "rsa-missing-key-size",
			cert: Certificate{
				KeyAlgorithm: "RSA",
			},
			algorithm: "RSA",
			bits:      intPointer(2048),

			wantAlgorithm: ComparisonMatch,
			wantBits:      ComparisonUnavailable,
			wantCurve:     ComparisonNotApplicable,
		},
		{
			name: "rsa-unexpected-curve",
			cert: Certificate{
				KeyAlgorithm: "RSA",
				KeyType:      "RSA P-256",
				KeySize:      intPointer(2048),
			},
			algorithm: "RSA",
			bits:      intPointer(2048),

			wantAlgorithm: ComparisonMatch,
			wantBits:      ComparisonMatch,
			wantCurve:     ComparisonMismatch,
		},
		{
			name: "rsa-conflicting-key-sizes",
			cert: Certificate{
				KeyAlgorithm: "RSA",
				KeyType:      "RSA 4096",
				KeySize:      intPointer(2048),
			},
			algorithm: "RSA",
			bits:      intPointer(2048),

			wantAlgorithm: ComparisonMatch,
			wantBits:      ComparisonMismatch,
			wantCurve:     ComparisonNotApplicable,
		},
		{
			name: "ecdsa-matching-curve",
			cert: Certificate{
				KeyAlgorithm: "EC",
				KeyType:      "EC secp256r1",
			},
			algorithm: "ECDSA",
			bits:      intPointer(256),
			curve:     "P-256",

			wantAlgorithm: ComparisonMatch,
			wantBits:      ComparisonMatch,
			wantCurve:     ComparisonMatch,
		},
		{
			name: "ecdsa-missing-curve",
			cert: Certificate{
				KeyAlgorithm: "EC",
			},
			algorithm: "ECDSA",
			bits:      intPointer(256),
			curve:     "P-256",

			wantAlgorithm: ComparisonMatch,
			wantBits:      ComparisonUnavailable,
			wantCurve:     ComparisonUnavailable,
		},
		{
			name: "ecdsa-conflicting-curves",
			cert: Certificate{
				KeyAlgorithm: "EC P-256",
				KeyType:      "EC P-384",
			},
			algorithm: "ECDSA",
			bits:      intPointer(256),
			curve:     "P-256",

			wantAlgorithm: ComparisonUnavailable,
			wantBits:      ComparisonUnavailable,
			wantCurve:     ComparisonMismatch,
		},
		{
			name: "ecdsa-conflicting-key-size",
			cert: Certificate{
				KeyAlgorithm: "EC",
				KeyType:      "EC P-256",
				KeySize:      intPointer(384),
			},
			algorithm: "ECDSA",
			bits:      intPointer(256),
			curve:     "P-256",

			wantAlgorithm: ComparisonMatch,
			wantBits:      ComparisonMismatch,
			wantCurve:     ComparisonMatch,
		},
		{
			name: "mldsa-non-applicable-properties",
			cert: Certificate{
				KeyAlgorithm: "ML-DSA-65",
			},
			algorithm: "ML-DSA-65",

			wantAlgorithm: ComparisonMatch,
			wantBits:      ComparisonNotApplicable,
			wantCurve:     ComparisonNotApplicable,
		},
		{
			name: "mldsa-unexpected-key-size",
			cert: Certificate{
				KeyAlgorithm: "ML-DSA-65",
				KeySize:      intPointer(2048),
			},
			algorithm: "ML-DSA-65",

			wantAlgorithm: ComparisonMatch,
			wantBits:      ComparisonMismatch,
			wantCurve:     ComparisonNotApplicable,
		},
		{
			name: "mldsa-parameter-conflict",
			cert: Certificate{
				KeyAlgorithm: "ML-DSA-65",
				KeyType:      "ML-DSA-87",
			},
			algorithm: "ML-DSA-65",

			wantAlgorithm: ComparisonMismatch,
			wantBits:      ComparisonUnavailable,
			wantCurve:     ComparisonUnavailable,
		},
		{
			name: "algorithm-family-conflict",
			cert: Certificate{
				KeyAlgorithm: "RSA",
				KeyType:      "ECDSA",
			},
			algorithm: "RSA",
			bits:      intPointer(2048),

			wantAlgorithm: ComparisonMismatch,
			wantBits:      ComparisonUnavailable,
			wantCurve:     ComparisonUnavailable,
		},
		{
			name:      "unidentified-algorithm",
			cert:      Certificate{},
			algorithm: "Unknown",

			wantAlgorithm: ComparisonUnavailable,
			wantBits:      ComparisonUnavailable,
			wantCurve:     ComparisonUnavailable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			actual := CertificateInspection{
				Status:              InspectionX509Parsed,
				FingerprintVerified: true,
				X509Parsed:          true,
				AlgorithmIdentified: tc.algorithm != "Unknown",
				PublicKeyAlgorithm:  tc.algorithm,
				PublicKeyBits:       tc.bits,
				Curve:               tc.curve,
			}

			result := CompareCertificateMetadata(
				tc.cert,
				actual,
			)

			statuses := make(map[string]ComparisonStatus)

			for _, property := range result.Properties {
				statuses[property.Property] = property.Status
			}

			expected := map[string]ComparisonStatus{
				"public_key_algorithm": tc.wantAlgorithm,
				"public_key_bits":      tc.wantBits,
				"curve":                tc.wantCurve,
			}

			for property, want := range expected {
				if statuses[property] != want {
					t.Errorf(
						"%s=%s want=%s",
						property,
						statuses[property],
						want,
					)
				}
			}

			if result.Compared !=
				result.Matched+result.Mismatched {

				t.Error("Compared accounting mismatch")
			}

			if len(result.Properties) !=
				result.Compared+
					result.Unavailable+
					result.NotApplicable {

				t.Error("Total property accounting mismatch")
			}
		})
	}
}

func TestComparisonNotApplicableAccounting(t *testing.T) {
	var result MetadataComparison

	result.add("matched", ComparisonMatch)
	result.add("mismatched", ComparisonMismatch)
	result.add("unavailable", ComparisonUnavailable)
	result.add("not-applicable", ComparisonNotApplicable)

	if result.Compared != 2 ||
		result.Matched != 1 ||
		result.Mismatched != 1 ||
		result.Unavailable != 1 ||
		result.NotApplicable != 1 ||
		len(result.Properties) != 4 {

		t.Fatal("Incorrect applicability accounting")
	}
}

func TestComparisonAdditionalCryptoConflict(t *testing.T) {
	cert := Certificate{
		KeyAlgorithm: "RSA",
		KeySize:      intPointer(2048),
		PostQuantum:  boolPointer(true),
	}

	actual := CertificateInspection{
		Status:              InspectionX509Parsed,
		FingerprintVerified: true,
		X509Parsed:          true,
		AlgorithmIdentified: true,
		PublicKeyAlgorithm:  "RSA",
		PublicKeyBits:       intPointer(2048),
	}

	result := CompareCertificateMetadata(cert, actual)

	for _, property := range result.Properties {
		if property.Property == "cryptographic_metadata_conflict" &&
			property.Status == ComparisonMismatch {
			return
		}
	}

	t.Fatal("Conflicting PQ metadata was not reported")
}
