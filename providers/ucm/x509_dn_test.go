package ucm

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"testing"
)

func TestDNAttributeComparison(t *testing.T) {
	actual := DNAttributes{
		"2.5.4.3":  "server01.lab.example",
		"2.5.4.6":  "CA",
		"2.5.4.7":  "Toronto",
		"2.5.4.8":  "Ontario",
		"2.5.4.10": "HomePKI Lab",
		"2.5.4.11": "Development",
	}

	cases := []struct {
		name string
		api  string
		want ComparisonStatus
	}{
		{
			"ucm-order",
			"L=Toronto,ST=Ontario,C=CA,OU=Development,O=HomePKI Lab,CN=server01.lab.example",
			ComparisonMatch,
		},
		{
			"go-display-order",
			"CN=server01.lab.example,OU=Development,O=HomePKI Lab,L=Toronto,ST=Ontario,C=CA",
			ComparisonMatch,
		},
		{
			"numeric-oids",
			"2.5.4.3=server01.lab.example,C=CA,L=Toronto,ST=Ontario,O=HomePKI Lab,OU=Development",
			ComparisonMatch,
		},
		{
			"changed-common-name",
			"CN=incorrect.lab.example,C=CA,L=Toronto,ST=Ontario,O=HomePKI Lab,OU=Development",
			ComparisonMismatch,
		},
		{
			"changed-organization",
			"CN=server01.lab.example,C=CA,L=Toronto,ST=Ontario,O=Other Lab,OU=Development",
			ComparisonMismatch,
		},
		{
			"attribute-value-case",
			"CN=server01.lab.example,C=CA,L=toronto,ST=Ontario,O=HomePKI Lab,OU=Development",
			ComparisonMismatch,
		},
		{
			"missing-attribute",
			"CN=server01.lab.example,C=CA",
			ComparisonMismatch,
		},
		{
			"empty",
			"",
			ComparisonUnavailable,
		},
		{
			"duplicate-attribute",
			"CN=server01.lab.example,CN=server01.lab.example",
			ComparisonUnavailable,
		},
		{
			"duplicate-alias",
			"CN=server01.lab.example,2.5.4.3=server01.lab.example",
			ComparisonUnavailable,
		},
		{
			"multi-valued-rdn",
			"CN=server01.lab.example+OU=Development",
			ComparisonUnavailable,
		},
		{
			"escaped-comma",
			`CN=Smith\, John`,
			ComparisonUnavailable,
		},
		{
			"unsupported-attribute",
			"DC=example,CN=server01.lab.example",
			ComparisonUnavailable,
		},
		{
			"hex-encoded-value",
			"CN=#0C03616263",
			ComparisonUnavailable,
		},
		{
			"empty-value",
			"CN=",
			ComparisonUnavailable,
		},
		{
			"control-character",
			"CN=server\nname",
			ComparisonUnavailable,
		},
		{
			"malformed-component",
			"CN=server01.lab.example,INVALID",
			ComparisonUnavailable,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := compareDNAttributes(tc.api, actual)

			if got != tc.want {
				t.Fatalf(
					"comparison=%s expected=%s",
					got, tc.want,
				)
			}
		})
	}
}

func TestExtractSimpleDN(t *testing.T) {
	cn := pkix.AttributeTypeAndValue{
		Type:  asn1.ObjectIdentifier{2, 5, 4, 3},
		Value: "server01.lab.example",
	}

	org := pkix.AttributeTypeAndValue{
		Type:  asn1.ObjectIdentifier{2, 5, 4, 10},
		Value: "HomePKI Lab",
	}

	unknown := pkix.AttributeTypeAndValue{
		Type:  asn1.ObjectIdentifier{1, 2, 3, 4},
		Value: "unsupported",
	}

	cases := []struct {
		name      string
		sequence  pkix.RDNSequence
		supported bool
	}{
		{
			"single-valued-rdns",
			pkix.RDNSequence{
				{cn},
				{org},
			},
			true,
		},
		{
			"multi-valued-rdn",
			pkix.RDNSequence{
				{cn, org},
			},
			false,
		},
		{
			"repeated-attribute",
			pkix.RDNSequence{
				{cn},
				{cn},
			},
			false,
		},
		{
			"unsupported-oid",
			pkix.RDNSequence{
				{cn},
				{unknown},
			},
			false,
		},
		{
			"empty-sequence",
			pkix.RDNSequence{},
			false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := asn1.Marshal(tc.sequence)

			if err != nil {
				t.Fatal(err)
			}

			got := extractSimpleDN(raw)

			if (got != nil) != tc.supported {
				t.Fatal("Incorrect DN support classification")
			}

			if tc.supported {
				if got["2.5.4.3"] != "server01.lab.example" ||
					got["2.5.4.10"] != "HomePKI Lab" {

					t.Fatal("Incorrect extracted attributes")
				}
			}
		})
	}
}

func TestDNUnavailableWhenDERUnsupported(t *testing.T) {
	result := compareDNAttributes(
		"CN=server01.lab.example",
		nil,
	)

	if result != ComparisonUnavailable {
		t.Fatal("Unsupported DER identity was compared")
	}
}

func TestDNRejectTrailingDER(t *testing.T) {
	sequence := pkix.RDNSequence{
		{
			{
				Type:  asn1.ObjectIdentifier{2, 5, 4, 3},
				Value: "example",
			},
		},
	}

	raw, err := asn1.Marshal(sequence)

	if err != nil {
		t.Fatal(err)
	}

	raw = append(raw, 0)

	if extractSimpleDN(raw) != nil {
		t.Fatal("Trailing DER data accepted")
	}
}
