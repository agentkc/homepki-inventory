package ucm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

func TestInventorySANs(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{
						"id":                1,
						"thumbprint_sha256": strings.Repeat("ab", 32),
						"san_dns":           `["*.lab.example","api.lab.example"]`,
						"san_ip": []string{
							"192.0.2.10",
							"2001:db8::10",
						},
						"san_email": `["client01@lab.example"]`,
						"san_uri": []string{
							"spiffe://lab.example/server01",
						},
						"san_upn": `["client01@lab.example"]`,
					},
				},
				"meta": map[string]int{
					"page":     1,
					"per_page": 100,
					"total":    1,
				},
			})
		},
	))
	defer s.Close()

	c := trusted(t, s)
	rows, err := c.Certificates(context.Background())

	if err != nil || len(rows) != 1 {
		t.Fatalf("inventory count=%d error=%v", len(rows), err)
	}

	cert := rows[0]

	cases := []struct {
		name string
		got  []string
		want []string
	}{
		{"DNS", cert.DNSNames,
			[]string{"*.lab.example", "api.lab.example"}},
		{"IP", cert.IPAddresses,
			[]string{"192.0.2.10", "2001:db8::10"}},
		{"Email", cert.EmailAddresses,
			[]string{"client01@lab.example"}},
		{"URI", cert.URIs,
			[]string{"spiffe://lab.example/server01"}},
		{"UPN", cert.UPNs,
			[]string{"client01@lab.example"}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if !reflect.DeepEqual(tc.got, tc.want) {
				t.Fatalf("got %v, want %v", tc.got, tc.want)
			}
		})
	}
}

func TestInventoryRejectsInvalidSANs(t *testing.T) {
	cases := []struct {
		field string
		value any
	}{
		{"san_dns", []any{nil}},
		{"san_ip", []string{"999.0.0.1"}},
		{"san_email", []int{123}},
		{"san_uri", map[string]string{"invalid": "value"}},
		{"san_upn", []string{"bad\nprincipal"}},
	}

	for _, tc := range cases {
		t.Run(tc.field, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(
				func(w http.ResponseWriter, r *http.Request) {
					json.NewEncoder(w).Encode(map[string]any{
						"data": []map[string]any{
							{
								"id":                1,
								"thumbprint_sha256": strings.Repeat("ab", 32),
							},
							{
								"id":                2,
								"thumbprint_sha256": strings.Repeat("cd", 32),
								tc.field:            tc.value,
							},
						},
						"meta": map[string]int{
							"page":     1,
							"per_page": 100,
							"total":    2,
						},
					})
				},
			))
			defer s.Close()

			c := trusted(t, s)
			rows, err := c.Certificates(context.Background())

			if err == nil || rows != nil {
				t.Fatal("Malformed SAN inventory was accepted")
			}
		})
	}
}
