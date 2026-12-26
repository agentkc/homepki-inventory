package providers

import (
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestCanonicalTrustVerificationMatrix(t *testing.T) {
	states := []VerificationResult{
		VerificationNotEvaluated,
		VerificationPassed,
		VerificationFailed,
	}

	for _, chain := range states {
		for _, hostname := range states {
			name := string(chain) + "/" + string(hostname)

			t.Run(name, func(t *testing.T) {
				assessment := TrustAssessment{
					Evidence: EvidenceTLSObservation,
					Chain:    chain,
					Hostname: hostname,
					EvaluatedAt: cryptoTestPointer(
						assessmentTime(),
					),
				}

				if hostname != VerificationNotEvaluated {
					assessment.ReferenceHostname =
						cryptoTestPointer("server.lab.example")
				}

				if chain == VerificationNotEvaluated &&
					hostname == VerificationNotEvaluated {

					assessment.Evidence = EvidenceUnknown
					assessment.EvaluatedAt = nil
				}

				if err := assessment.Validate(); err != nil {
					t.Fatal("Valid trust assessment rejected")
				}

				expected :=
					chain == VerificationPassed &&
						hostname == VerificationPassed

				if assessment.EndpointTrusted() != expected {
					t.Fatal("Incorrect endpoint trust conclusion")
				}
			})
		}
	}
}

func TestCanonicalTrustInvalidAssessment(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*TrustAssessment)
	}{
		{
			"provider_claim",
			func(a *TrustAssessment) {
				a.Evidence = EvidenceProviderAPI
			},
		},
		{
			"unknown_evidence",
			func(a *TrustAssessment) {
				a.Evidence = EvidenceUnknown
			},
		},
		{
			"missing_time",
			func(a *TrustAssessment) {
				a.EvaluatedAt = nil
			},
		},
		{
			"zero_time",
			func(a *TrustAssessment) {
				a.EvaluatedAt = &time.Time{}
			},
		},
		{
			"missing_hostname",
			func(a *TrustAssessment) {
				a.ReferenceHostname = nil
			},
		},
		{
			"empty_hostname",
			func(a *TrustAssessment) {
				a.ReferenceHostname = cryptoTestPointer("")
			},
		},
		{
			"invalid_result",
			func(a *TrustAssessment) {
				a.Chain = "verified"
			},
		},
		{
			"der_hostname_claim",
			func(a *TrustAssessment) {
				a.Evidence = EvidenceCertificateDER
			},
		},
		{
			"hostname_not_evaluated",
			func(a *TrustAssessment) {
				a.Hostname = VerificationNotEvaluated
			},
		},
		{
			"unevaluated_with_evidence",
			func(a *TrustAssessment) {
				a.Chain = VerificationNotEvaluated
				a.Hostname = VerificationNotEvaluated
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assessment := TrustAssessment{
				Evidence: EvidenceTLSObservation,
				Chain:    VerificationPassed,
				Hostname: VerificationPassed,
				ReferenceHostname: cryptoTestPointer(
					"server.lab.example",
				),
				EvaluatedAt: cryptoTestPointer(
					assessmentTime(),
				),
			}

			tc.modify(&assessment)

			if err := assessment.Validate(); err == nil {
				t.Fatal("Invalid trust assessment accepted")
			}

			if assessment.EndpointTrusted() {
				t.Fatal("Invalid assessment established trust")
			}
		})
	}
}

func TestCanonicalTrustDERChain(t *testing.T) {
	assessment := TrustAssessment{
		Evidence:    EvidenceCertificateDER,
		Chain:       VerificationPassed,
		Hostname:    VerificationNotEvaluated,
		EvaluatedAt: cryptoTestPointer(assessmentTime()),
	}

	if err := assessment.Validate(); err != nil {
		t.Fatal("Independent chain verification rejected")
	}

	if assessment.EndpointTrusted() {
		t.Fatal("Chain verification implied endpoint trust")
	}
}

func TestCanonicalTrustProvenance(t *testing.T) {
	details := CertificateDetails{
		Trust: &TrustAssessment{
			Evidence: EvidenceTLSObservation,
			Chain:    VerificationPassed,
			Hostname: VerificationPassed,
			ReferenceHostname: cryptoTestPointer(
				"server.lab.example",
			),
			EvaluatedAt: cryptoTestPointer(assessmentTime()),
		},
	}

	if !errors.Is(
		details.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("Trust accepted without supporting observation")
	}

	details.Observed = &CertificateMetadata{
		Evidence: EvidenceTLSObservation,
	}

	if err := details.Validate(); err != nil {
		t.Fatal("Supported trust assessment rejected")
	}

	record := CertificateRecord{
		Identity: RecordIdentity{
			ProviderID: "ucm-lab",
			RecordID:   "42",
		},
		Source:  SourceCAInventory,
		Details: &details,
	}

	if !errors.Is(
		record.Validate(),
		ErrInvalidProvenance,
	) {
		t.Fatal("CA record fabricated endpoint trust")
	}
}

func TestCanonicalTrustJSON(t *testing.T) {
	original := TrustAssessment{
		Evidence: EvidenceUnknown,
		Chain:    VerificationNotEvaluated,
		Hostname: VerificationNotEvaluated,
	}

	data, err := json.Marshal(original)

	if err != nil {
		t.Fatal(err)
	}

	var decoded TrustAssessment

	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}

	if decoded.Chain != VerificationNotEvaluated ||
		decoded.Hostname != VerificationNotEvaluated ||
		decoded.EndpointTrusted() {

		t.Fatal("Unevaluated trust changed during serialization")
	}

	if err := decoded.Validate(); err != nil {
		t.Fatal(err)
	}
}
