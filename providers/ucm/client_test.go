package ucm

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func trusted(t *testing.T, s *httptest.Server) *Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(s.Certificate())
	c, e := New(s.URL, "test-key", roots)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(c.Close)
	return c
}
func TestInventory(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/api/v2/certificates" || r.Header.Get("X-API-Key") != "test-key" || r.URL.Query().Get("per_page") != "100" {
			t.Error("unexpected request")
			w.WriteHeader(400)
			return
		}
		p := 1
		if r.URL.Query().Get("page") == "2" {
			p = 2
		}
		rows := []map[string]any{}
		for i := (p-1)*100 + 1; i <= 101 && i <= p*100; i++ {
			rows = append(rows, map[string]any{"id": i, "thumbprint_sha256": strings.Repeat("AB:", 31) + "AB", "prv": "must-not-propagate", "san_dns": `["example.invalid"]`})
		}
		json.NewEncoder(w).Encode(map[string]any{"data": rows, "meta": map[string]int{"total": 101, "page": p, "per_page": 100}})
	}))
	defer s.Close()
	c := trusted(t, s)
	rows, e := c.Certificates(context.Background())
	if e != nil || len(rows) != 101 {
		t.Fatalf("rows=%d err=%v", len(rows), e)
	}
	if len(rows[0].DNSNames) != 1 || rows[0].DNSNames[0] != "example.invalid" {
		t.Fatal("SAN decoding failed")
	}
	if rows[0].Fingerprint != strings.Repeat("ab", 32) {
		t.Fatal("fingerprint normalization failed")
	}
	b, _ := json.Marshal(rows)
	if strings.Contains(string(b), "must-not-propagate") {
		t.Fatal("private field leaked")
	}
	untrusted, _ := New(s.URL, "test-key", nil)
	defer untrusted.Close()
	if _, e = untrusted.Certificates(context.Background()); e == nil {
		t.Fatal("untrusted TLS accepted")
	}
}
func TestFailures(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
	}{{"unauthorized", "test-key", 401}, {"redirect", "", 302}, {"missing-data", `{"meta":{"total":0,"page":1,"per_page":100}}`, 200}, {"partial", `{"data":[],"meta":{"total":1,"page":1,"per_page":100}}`, 200}, {"bad-fingerprint", `{"data":[{"id":1,"thumbprint_sha256":"bad"}],"meta":{"total":1,"page":1,"per_page":100}}`, 200}} {
		t.Run(tc.name, func(t *testing.T) {
			s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/v2/certificates" {
					t.Error("redirect followed")
				}
				w.Header().Set("Location", "/other")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer s.Close()
			c := trusted(t, s)
			rows, e := c.Certificates(context.Background())
			if e == nil || rows != nil || strings.Contains(e.Error(), "test-key") {
				t.Fatalf("unexpected result: %v %v", rows, e)
			}
		})
	}
}
func TestOrigins(t *testing.T) {
	for _, u := range []string{"http://example.invalid", "https://user@example.invalid", "https://example.invalid/path", "https://example.invalid?x=1"} {
		if _, e := New(u, "key", nil); e == nil {
			t.Errorf("accepted %s", u)
		}
	}
}
