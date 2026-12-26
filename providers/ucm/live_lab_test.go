package ucm

import (
	"context"
	"crypto/x509"
	"os"
	"reflect"
	"testing"
	"time"
)

func TestLiveUCMLab(t *testing.T) {
	if os.Getenv("UCM_LAB_TEST") != "1" {
		t.Skip("Live UCM laboratory test not enabled")
	}

	key := os.Getenv("UCM_LAB_KEY")
	if key == "" {
		t.Fatal("Missing laboratory API key")
	}

	data, err := os.ReadFile(os.Getenv("UCM_LAB_CERT"))
	if err != nil {
		t.Fatal("Unable to read laboratory trust certificate")
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		t.Fatal("Invalid laboratory trust certificate")
	}

	c, err := New("https://localhost:8443", key, roots)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	rows, err := c.Certificates(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	fixtureMode := os.Getenv("UCM_LAB_FIXTURE_MODE")

	rows, extendedFixtures, err :=
		partitionLabFixtures(rows, fixtureMode)

	if err != nil {
		t.Fatal(err)
	}

	t.Logf(
		"FIXTURE PARTITION: baseline=%d extended=%d",
		len(rows),
		len(extendedFixtures),
	)

	byID := make(map[int64]Certificate)

	for _, row := range rows {
		byID[row.ID] = row

		t.Logf("ID=%d CN=%s Algorithm=%s Status=%s",
			row.ID, row.CommonName,
			row.KeyAlgorithm, row.UpstreamStatus)
	}

	for id := int64(1); id <= 11; id++ {
		if _, ok := byID[id]; !ok {
			t.Fatalf("Missing fixture ID %d", id)
		}
	}

	if !byID[4].Revoked {
		t.Fatal("Revocation metadata missing")
	}

	ecc := byID[8]
	if ecc.KeyAlgorithm != "EC" ||
		ecc.KeySize == nil || *ecc.KeySize != 0 {
		t.Fatal("ECC metadata mismatch")
	}

	pqc := byID[10]
	if pqc.KeyAlgorithm != "ML-DSA-65" ||
		pqc.PostQuantum == nil || !*pqc.PostQuantum ||
		pqc.SecurityLevel == nil || *pqc.SecurityLevel != 3 ||
		pqc.KeySize != nil {
		t.Fatal("PQC metadata mismatch")
	}

	csr := byID[11]
	if csr.HasPrivateKey == nil || *csr.HasPrivateKey ||
		csr.CertificateType != "server_cert" {
		t.Fatal("CSR metadata mismatch")
	}

	// FIXTURE TIMESTAMP VERIFICATION
	validity := make(map[int64]Validity)

	for _, row := range rows {
		period, err := row.ValidityPeriod()

		if err != nil {
			t.Fatalf("ID=%d invalid validity: %v", row.ID, err)
		}

		validity[row.ID] = period

		t.Logf(
			"ID=%d NotBefore=%s NotAfter=%s",
			row.ID,
			period.NotBefore.Format(time.RFC3339Nano),
			period.NotAfter.Format(time.RFC3339Nano),
		)
	}

	// Fixed reference instant after all fixtures were issued.
	reference := time.Date(
		2026, 12, 15, 3, 0, 0, 0, time.UTC,
	)

	if !validity[3].NotAfter.Before(reference) {
		t.Fatal("Expired fixture timestamp mismatch")
	}

	remaining := validity[2].NotAfter.Sub(reference)

	if remaining <= 0 || remaining > 15*24*time.Hour {
		t.Fatal("Expiring fixture timestamp mismatch")
	}

	remaining = validity[7].NotAfter.Sub(reference)

	if remaining <= 0 || remaining > 3*24*time.Hour {
		t.Fatal("Critical fixture timestamp mismatch")
	}

	revokedAt, err := byID[4].RevocationTime()

	if err != nil {
		t.Fatal("Revocation timestamp could not be normalized")
	}

	if revokedAt.Before(validity[4].NotBefore) ||
		revokedAt.After(reference) {
		t.Fatal("Unexpected revocation timestamp")
	}

	t.Logf("Revoked fixture timestamp: %s",
		revokedAt.Format(time.RFC3339Nano))

	t.Log("LIVE UCM TIMESTAMP VERIFICATION: PASS")

	// FIXTURE SAN VERIFICATION
	sanCases := []struct {
		name string
		got  []string
		want []string
	}{
		{
			"Wildcard DNS",
			byID[5].DNSNames,
			[]string{"*.lab.example"},
		},
		{
			"Multiple DNS",
			byID[6].DNSNames,
			[]string{
				"multi.lab.example",
				"api.lab.example",
				"web.lab.example",
			},
		},
		{
			"IPv4 and IPv6",
			byID[6].IPAddresses,
			[]string{"192.0.2.10", "2001:db8::10"},
		},
		{
			"Client email",
			byID[9].EmailAddresses,
			[]string{"client01@lab.example"},
		},
		{
			"Post-quantum DNS",
			byID[10].DNSNames,
			[]string{"pqc.lab.example"},
		},
		{
			"External CSR DNS",
			byID[11].DNSNames,
			[]string{"csr.lab.example"},
		},
	}

	for _, tc := range sanCases {
		if !reflect.DeepEqual(tc.got, tc.want) {
			t.Errorf("%s: got %v, want %v",
				tc.name, tc.got, tc.want)
		} else {
			t.Logf("%s: PASS %v", tc.name, tc.got)
		}
	}

	if t.Failed() {
		t.FailNow()
	}

	t.Log("LIVE UCM SAN VERIFICATION: PASS")

	// FIXTURE HEALTH VERIFICATION
	policy := DefaultHealthPolicy()

	healthCases := []struct {
		id       int64
		status   HealthStatus
		severity HealthSeverity
	}{
		{1, HealthValid, SeverityHealthy},
		{2, HealthExpiring, SeverityWarning},
		{3, HealthExpired, SeverityCritical},
		{4, HealthRevoked, SeverityCritical},
		{5, HealthValid, SeverityHealthy},
		{6, HealthValid, SeverityHealthy},
		{7, HealthCritical, SeverityCritical},
		{8, HealthValid, SeverityHealthy},
		{9, HealthValid, SeverityHealthy},
		{10, HealthValid, SeverityHealthy},
		{11, HealthValid, SeverityHealthy},
	}

	counts := make(map[HealthStatus]int)

	for _, tc := range healthCases {
		cert := byID[tc.id]

		health, err := cert.HealthAt(reference, policy)

		if err != nil {
			t.Fatalf("ID=%d health evaluation failed: %v",
				tc.id, err)
		}

		if health.Status != tc.status ||
			health.Severity != tc.severity {
			t.Errorf(
				"ID=%d status=%s severity=%s expected=%s/%s",
				tc.id, health.Status, health.Severity,
				tc.status, tc.severity,
			)
		}

		if health.DaysRemaining == nil {
			t.Fatalf("ID=%d missing calculated remaining days", tc.id)
		}

		counts[health.Status]++

		t.Logf(
			"ID=%02d CN=%s UCM=%s HomePKI=%s Severity=%s Days=%d",
			tc.id,
			cert.CommonName,
			cert.UpstreamStatus,
			health.Status,
			health.Severity,
			*health.DaysRemaining,
		)
	}

	if counts[HealthValid] != 7 ||
		counts[HealthExpiring] != 1 ||
		counts[HealthCritical] != 1 ||
		counts[HealthExpired] != 1 ||
		counts[HealthRevoked] != 1 {
		t.Fatal("Unexpected certificate health distribution")
	}

	// Confirm that misleading upstream metadata cannot
	// suppress a critical expiration assessment.
	urgent := byID[7]
	urgent.UpstreamStatus = "valid"

	misleadingDays := 999
	urgent.DaysRemaining = &misleadingDays

	urgentHealth, err := urgent.HealthAt(reference, policy)

	if err != nil || urgentHealth.Status != HealthCritical {
		t.Fatal("Independent critical classification failed")
	}

	if t.Failed() {
		t.FailNow()
	}

	t.Log("HEALTH SUMMARY: 7 valid, 1 expiring, 1 critical, 1 expired, 1 revoked")
	t.Log("LIVE UCM HEALTH VERIFICATION: PASS")

	// FIXTURE CRYPTOGRAPHIC VERIFICATION
	algorithmCounts := make(map[AlgorithmFamily]int)

	for _, cert := range rows {
		crypto := cert.Cryptography()

		if !crypto.Recognized {
			t.Fatalf("ID=%d algorithm not recognized", cert.ID)
		}

		if len(crypto.Warnings) != 0 {
			t.Fatalf("ID=%d unexpected warnings: %v",
				cert.ID, crypto.Warnings)
		}

		algorithmCounts[crypto.Family]++

		bits := 0
		if crypto.KeyBits != nil {
			bits = *crypto.KeyBits
		}

		category := 0
		if crypto.SecurityCategory != nil {
			category = *crypto.SecurityCategory
		}

		t.Logf(
			"ID=%02d CN=%s Algorithm=%s Bits=%d Curve=%s Category=%d Signature=%s",
			cert.ID,
			cert.CommonName,
			crypto.Algorithm,
			bits,
			crypto.Curve,
			category,
			crypto.SignatureAlgorithm,
		)
	}

	if algorithmCounts[AlgorithmRSA] != 9 ||
		algorithmCounts[AlgorithmECDSA] != 1 ||
		algorithmCounts[AlgorithmMLDSA] != 1 {
		t.Fatal("Unexpected algorithm distribution")
	}

	for _, id := range []int64{1, 2, 3, 4, 6, 7, 9, 11} {
		crypto := byID[id].Cryptography()

		if crypto.KeyBits == nil || *crypto.KeyBits != 2048 {
			t.Fatalf("ID=%d unexpected RSA key size", id)
		}
	}

	wildcardCrypto := byID[5].Cryptography()

	if wildcardCrypto.KeyBits == nil ||
		*wildcardCrypto.KeyBits != 4096 {
		t.Fatal("Wildcard RSA key size mismatch")
	}

	eccCrypto := byID[8].Cryptography()

	if eccCrypto.Curve != "P-256" ||
		eccCrypto.KeyBits == nil ||
		*eccCrypto.KeyBits != 256 {
		t.Fatal("ECC normalization mismatch")
	}

	pqcCrypto := byID[10].Cryptography()

	if pqcCrypto.Algorithm != "ML-DSA-65" ||
		pqcCrypto.SecurityCategory == nil ||
		*pqcCrypto.SecurityCategory != 3 ||
		pqcCrypto.KeyBits != nil ||
		pqcCrypto.PostQuantum == nil ||
		!*pqcCrypto.PostQuantum {
		t.Fatal("Post-quantum normalization mismatch")
	}

	if pqcCrypto.SignatureAlgorithm != "SHA256-RSA" {
		t.Fatal("Issuer signature metadata mismatch")
	}

	t.Log("ALGORITHM SUMMARY: 9 RSA, 1 ECDSA, 1 ML-DSA")
	t.Log("LIVE UCM CRYPTOGRAPHIC VERIFICATION: PASS")

	// FIXTURE X509 INSPECTION VERIFICATION
	nativeSupported := 0
	algorithmsIdentified := 0
	totalMatched := 0
	totalMismatched := 0
	totalUnavailable := 0

	for _, row := range rows {
		inspection := row.Inspection

		if inspection == nil ||
			!inspection.FingerprintVerified ||
			!inspection.X509Parsed {

			t.Fatalf("ID=%d incomplete X509 inspection", row.ID)
		}

		if inspection.NativeKeySupported {
			nativeSupported++
		}

		if inspection.AlgorithmIdentified {
			algorithmsIdentified++
		}

		comparison := row.MetadataComparison

		if comparison == nil {
			t.Fatalf("ID=%d missing metadata comparison", row.ID)
		}

		totalMatched += comparison.Matched
		totalMismatched += comparison.Mismatched
		totalUnavailable += comparison.Unavailable

		if comparison.Mismatched != 0 {
			for _, property := range comparison.Properties {
				if property.Status == ComparisonMismatch {
					t.Errorf(
						"ID=%d mismatched property: %s",
						row.ID, property.Property,
					)
				}
			}
		}

		required := map[string]bool{
			"common_name":          false,
			"serial_number":        false,
			"not_before":           false,
			"not_after":            false,
			"dns_sans":             false,
			"public_key_algorithm": false,
			"signature_algorithm":  false,
		}

		for _, property := range comparison.Properties {
			if _, exists := required[property.Property]; exists {
				required[property.Property] =
					property.Status == ComparisonMatch
			}
		}

		for name, matched := range required {
			if !matched {
				t.Errorf("ID=%d required property not matched: %s",
					row.ID, name)
			}
		}

		expectedStatus := InspectionX509Parsed

		if row.ID == 10 {
			expectedStatus = InspectionAlgorithmUnsupported
		}

		if inspection.Status != expectedStatus {
			t.Errorf("ID=%d inspection=%s expected=%s",
				row.ID, inspection.Status, expectedStatus)
		}

		t.Logf(
			"ID=%02d Algorithm=%s Inspection=%s Matched=%d Mismatched=%d Unavailable=%d",
			row.ID,
			inspection.PublicKeyAlgorithm,
			inspection.Status,
			comparison.Matched,
			comparison.Mismatched,
			comparison.Unavailable,
		)
	}

	if nativeSupported != 10 ||
		algorithmsIdentified != 11 {
		t.Fatal("Unexpected X509 algorithm coverage")
	}

	pqcInspection := byID[10].Inspection

	if pqcInspection.PublicKeyAlgorithm != "ML-DSA-65" ||
		pqcInspection.NativeKeySupported ||
		pqcInspection.PublicKeyOID != "2.16.840.1.101.3.4.3.18" ||
		pqcInspection.EncodedKeyBits == nil ||
		*pqcInspection.EncodedKeyBits != 15616 ||
		pqcInspection.PublicKeyBits != nil {
		t.Fatal("Independent ML-DSA inspection mismatch")
	}

	clientInspection := byID[9].Inspection

	if !reflect.DeepEqual(
		clientInspection.ExtendedKeyUsage,
		[]string{"client_auth"},
	) {
		t.Fatal("Client certificate EKU mismatch")
	}

	for _, id := range []int64{1, 2, 3, 4, 5, 6, 7, 8, 10, 11} {
		if !reflect.DeepEqual(
			byID[id].Inspection.ExtendedKeyUsage,
			[]string{"server_auth"},
		) {
			t.Errorf("ID=%d server authentication EKU mismatch", id)
		}
	}

	if totalMismatched != 0 {
		t.Fatal("Unexpected certificate metadata discrepancies")
	}

	if t.Failed() {
		t.FailNow()
	}

	t.Logf(
		"X509 SUMMARY: matched=%d mismatched=%d unavailable=%d",
		totalMatched,
		totalMismatched,
		totalUnavailable,
	)

	t.Log("LIVE UCM X509 INSPECTION VERIFICATION: PASS")

	// FIXTURE PRIVATE KEY VERIFICATION
	storedKeys := 0
	keyConflicts := 0
	keyCandidates := 0
	verifiedPossession := 0

	for _, row := range rows {
		assessment := row.PrivateKey()

		if assessment.Status == PrivateKeyStored {
			storedKeys++
		}

		if assessment.Consistency == KeyMetadataInconsistent {
			keyConflicts++
		}

		if assessment.ProviderKeyCandidate {
			keyCandidates++
		}

		if assessment.PossessionVerified {
			verifiedPossession++
		}

		if assessment.PossessionVerified ||
			assessment.Exportable != nil ||
			assessment.RenewalEligibility != "not_evaluated" {

			t.Fatalf(
				"ID=%d unverified key capabilities asserted",
				row.ID,
			)
		}

		if assessment.ReportedHasPrivateKey == nil {
			t.Fatalf(
				"ID=%d missing private key availability",
				row.ID,
			)
		}

		if assessment.ReportedLocation != "stored" {
			t.Fatalf(
				"ID=%d unexpected upstream storage label",
				row.ID,
			)
		}

		if row.ID == 11 {
			if assessment.Status != PrivateKeyInconsistent ||
				assessment.Availability != KeyUnavailable ||
				assessment.Storage != KeyStorageStored ||
				assessment.Consistency != KeyMetadataInconsistent ||
				assessment.ProviderKeyCandidate ||
				*assessment.ReportedHasPrivateKey ||
				len(assessment.Warnings) == 0 {

				t.Fatal("External CSR key conflict not detected")
			}
		} else {
			if assessment.Status != PrivateKeyStored ||
				assessment.Availability != KeyAvailable ||
				assessment.Storage != KeyStorageStored ||
				assessment.Consistency != KeyMetadataConsistent ||
				!*assessment.ReportedHasPrivateKey {

				t.Fatalf(
					"ID=%d incorrect stored key classification",
					row.ID,
				)
			}

			expectedCandidate := row.ID != 4

			if assessment.ProviderKeyCandidate != expectedCandidate {
				t.Fatalf(
					"ID=%d incorrect preliminary candidate status",
					row.ID,
				)
			}
		}

		t.Logf(
			"ID=%02d CN=%s Status=%s Availability=%s Storage=%s Consistency=%s Candidate=%t",
			row.ID,
			row.CommonName,
			assessment.Status,
			assessment.Availability,
			assessment.Storage,
			assessment.Consistency,
			assessment.ProviderKeyCandidate,
		)

		for _, warning := range assessment.Warnings {
			t.Logf("ID=%02d Warning: %s", row.ID, warning)
		}
	}

	if storedKeys != 10 ||
		keyConflicts != 1 ||
		keyCandidates != 9 ||
		verifiedPossession != 0 {

		t.Fatal("Unexpected private key classification distribution")
	}

	revokedKey := byID[4].PrivateKey()

	if !revokedKey.Revoked ||
		revokedKey.Availability != KeyAvailable ||
		revokedKey.ProviderKeyCandidate {

		t.Fatal("Revoked certificate key exclusion failed")
	}

	pqcKey := byID[10].PrivateKey()

	if pqcKey.Status != PrivateKeyStored ||
		!pqcKey.ProviderKeyCandidate ||
		pqcKey.PossessionVerified {

		t.Fatal("PQC private key classification failed")
	}

	t.Logf(
		"PRIVATE KEY SUMMARY: stored=%d inconsistent=%d candidates=%d possession_verified=%d",
		storedKeys,
		keyConflicts,
		keyCandidates,
		verifiedPossession,
	)

	t.Log("LIVE UCM PRIVATE KEY VERIFICATION: PASS")

	// FIXTURE APPLICABILITY VERIFICATION
	applicableMatches := 0
	applicableMismatches := 0
	unavailableProperties := 0
	nonApplicableProperties := 0

	for _, row := range rows {
		comparison := row.MetadataComparison

		if comparison == nil {
			t.Fatalf("ID=%d missing comparison", row.ID)
		}

		if comparison.Compared !=
			comparison.Matched+comparison.Mismatched {

			t.Fatalf("ID=%d compared accounting mismatch", row.ID)
		}

		if len(comparison.Properties) !=
			comparison.Compared+
				comparison.Unavailable+
				comparison.NotApplicable {

			t.Fatalf("ID=%d total accounting mismatch", row.ID)
		}

		applicableMatches += comparison.Matched
		applicableMismatches += comparison.Mismatched
		unavailableProperties += comparison.Unavailable
		nonApplicableProperties += comparison.NotApplicable

		expectedNA := 1

		switch row.ID {
		case 8:
			expectedNA = 0
		case 10:
			expectedNA = 2
		}

		if comparison.NotApplicable != expectedNA {
			t.Errorf(
				"ID=%d not_applicable=%d expected=%d",
				row.ID,
				comparison.NotApplicable,
				expectedNA,
			)
		}

		t.Logf(
			"ID=%02d Matched=%d Mismatched=%d Unavailable=%d NotApplicable=%d",
			row.ID,
			comparison.Matched,
			comparison.Mismatched,
			comparison.Unavailable,
			comparison.NotApplicable,
		)
	}

	if applicableMatches != 140 ||
		applicableMismatches != 0 ||
		unavailableProperties != 14 ||
		nonApplicableProperties != 11 {

		t.Fatal("Unexpected comparison applicability distribution")
	}

	if t.Failed() {
		t.FailNow()
	}

	t.Logf(
		"APPLICABILITY SUMMARY: matched=%d mismatched=%d unavailable=%d not_applicable=%d",
		applicableMatches,
		applicableMismatches,
		unavailableProperties,
		nonApplicableProperties,
	)

	t.Log("LIVE UCM APPLICABILITY VERIFICATION: PASS")

	// FIXTURE DER HEALTH VERIFICATION
	derCount := 0

	for _, row := range rows {
		health, err := row.HealthAt(
			reference,
			DefaultHealthPolicy(),
		)

		if err != nil {
			t.Fatal(err)
		}

		if health.ValiditySource != ValiditySourceDER ||
			health.ValidityConsistency != ComparisonMatch ||
			health.TrustVerified ||
			health.RevocationSource != "ucm_api" {

			t.Fatalf("ID=%d incorrect DER health assessment", row.ID)
		}

		if row.Inspection == nil ||
			row.Inspection.NotBefore == nil ||
			row.Inspection.NotAfter == nil ||
			health.NotBefore == nil ||
			health.NotAfter == nil {

			t.Fatalf("ID=%d missing validity interval", row.ID)
		}

		if !health.NotBefore.Equal(*row.Inspection.NotBefore) ||
			!health.NotAfter.Equal(*row.Inspection.NotAfter) {

			t.Fatalf("ID=%d validity differs from DER", row.ID)
		}

		derCount++

		t.Logf(
			"ID=%02d ValiditySource=%s Consistency=%s Health=%s",
			row.ID,
			health.ValiditySource,
			health.ValidityConsistency,
			health.Status,
		)
	}

	if derCount != 11 {
		t.Fatal("Incomplete DER validity coverage")
	}

	misleadingExpiry := byID[7]

	misleadingExpiry.ValidTo =
		reference.Add(365 * 24 * time.Hour).Format(time.RFC3339)

	inspectedHealth, err := misleadingExpiry.HealthAt(
		reference,
		DefaultHealthPolicy(),
	)

	if err != nil {
		t.Fatal(err)
	}

	if inspectedHealth.Status != HealthCritical ||
		inspectedHealth.ValiditySource != ValiditySourceDER ||
		inspectedHealth.ValidityConsistency != ComparisonMismatch ||
		len(inspectedHealth.Warnings) == 0 {

		t.Fatal("DER health failed to override misleading API dates")
	}

	t.Logf("DER HEALTH SUMMARY: verified=%d", derCount)
	t.Log("LIVE UCM DER HEALTH VERIFICATION: PASS")

	// FIXTURE DN VERIFICATION
	subjectMatches := 0
	issuerMatches := 0

	for _, row := range rows {
		if row.Inspection == nil ||
			len(row.Inspection.SubjectAttributes) != 6 ||
			len(row.Inspection.IssuerAttributes) != 6 {

			t.Fatalf("ID=%d incomplete DN extraction", row.ID)
		}

		subject := ComparisonUnavailable
		issuer := ComparisonUnavailable

		for _, property := range row.MetadataComparison.Properties {
			switch property.Property {
			case "subject_dn":
				subject = property.Status

			case "issuer_dn":
				issuer = property.Status
			}
		}

		if subject != ComparisonMatch ||
			issuer != ComparisonMatch {

			t.Fatalf(
				"ID=%d subject=%s issuer=%s",
				row.ID, subject, issuer,
			)
		}

		subjectMatches++
		issuerMatches++

		t.Logf(
			"ID=%02d SubjectDN=%s IssuerDN=%s",
			row.ID, subject, issuer,
		)
	}

	if subjectMatches != 11 ||
		issuerMatches != 11 {

		t.Fatal("Incomplete DN comparison coverage")
	}

	// Confirm changed identity metadata is detected.
	alteredIdentity := byID[1]
	alteredIdentity.Subject = "CN=incorrect.lab.example"

	alteredComparison := CompareCertificateMetadata(
		alteredIdentity,
		*alteredIdentity.Inspection,
	)

	identityMismatch := false

	for _, property := range alteredComparison.Properties {
		if property.Property == "subject_dn" &&
			property.Status == ComparisonMismatch {

			identityMismatch = true
		}
	}

	if !identityMismatch {
		t.Fatal("Altered subject identity was not detected")
	}

	t.Logf(
		"DN SUMMARY: subjects=%d issuers=%d",
		subjectMatches, issuerMatches,
	)

	t.Log("LIVE UCM DN VERIFICATION: PASS")

	if len(extendedFixtures) > 0 {
		verifyExtendedSANFixtures(t, extendedFixtures)

		if t.Failed() {
			t.FailNow()
		}

		t.Logf(
			"EXTENDED SAN SUMMARY: verified=%d",
			len(extendedFixtures),
		)

		t.Log("LIVE UCM EXTENDED SAN VERIFICATION: PASS")
	}

	verifyInventoryConsistency(
		t,
		rows,
		extendedFixtures,
	)

	t.Log("LIVE UCM METADATA VERIFICATION: PASS")
}
