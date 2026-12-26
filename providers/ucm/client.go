// Package ucm provides read-only access to UCM certificate inventory.
package ucm

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	pageSize               = 100
	maxRecords             = 10000
	maxBody                = 8 << 20
	maxInventoryBytes      = 64 << 20
	maxConcurrentScans     = 4
	maxConnectionsPerHost  = 4
	maxResponseHeaderBytes = 64 << 10
)

// Client is configured by trusted server-side code only. Never accept an origin
// or API key from a browser request. A nil root pool uses system trust.
type Client struct {
	origin    url.URL
	key       apiCredential
	http      *http.Client
	scanSlots chan struct{}
}

type Certificate struct {
	// Existing inventory fields.
	ID             int64    `json:"id"`
	Subject        string   `json:"subject"`
	Issuer         string   `json:"issuer"`
	CARef          string   `json:"caref"`
	DNSNames       []string `json:"san_dns"`
	IPAddresses    []string `json:"san_ip,omitempty"`
	EmailAddresses []string `json:"san_email,omitempty"`
	URIs           []string `json:"san_uri,omitempty"`
	UPNs           []string `json:"san_upn,omitempty"`

	ValidFrom   string `json:"valid_from"`
	ValidTo     string `json:"valid_to"`
	Revoked     bool   `json:"revoked"`
	Fingerprint string `json:"thumbprint_sha256"`

	// Locally generated certificate inspection results.
	Inspection         *CertificateInspection `json:"inspection,omitempty"`
	MetadataComparison *MetadataComparison    `json:"metadata_comparison,omitempty"`

	// Certificate identity.
	RefID        string `json:"refid,omitempty"`
	CommonName   string `json:"common_name,omitempty"`
	SerialNumber string `json:"serial_number,omitempty"`
	Description  string `json:"descr,omitempty"`
	IssuerName   string `json:"issuer_name,omitempty"`

	// Upstream classification.
	CertificateType string `json:"cert_type,omitempty"`
	Source          string `json:"source,omitempty"`
	UpstreamStatus  string `json:"status,omitempty"`
	DaysRemaining   *int   `json:"days_remaining,omitempty"`
	Archived        bool   `json:"archived"`

	// Cryptographic metadata.
	KeyType            string `json:"key_type,omitempty"`
	KeyAlgorithm       string `json:"key_algorithm,omitempty"`
	KeySize            *int   `json:"key_size,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`

	// Post-quantum metadata.
	PostQuantum   *bool   `json:"post_quantum,omitempty"`
	SecurityLevel *int    `json:"security_level,omitempty"`
	HybridRole    *string `json:"hybrid_role,omitempty"`

	// Revocation metadata.
	RevokedAt    *string `json:"revoked_at,omitempty"`
	RevokeReason *string `json:"revoke_reason,omitempty"`

	// Private key availability only; never key material.
	HasPrivateKey      *bool  `json:"has_private_key,omitempty"`
	PrivateKeyLocation string `json:"private_key_location,omitempty"`

	// Lifecycle metadata.
	RenewedAt    *string `json:"renewed_at,omitempty"`
	RenewedTimes *int    `json:"renewed_times,omitempty"`

	// Upstream compliance assessment.
	ComplianceGrade string `json:"compliance_grade,omitempty"`
	ComplianceScore *int   `json:"compliance_score,omitempty"`
}

func New(origin, key string, roots *x509.CertPool) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return nil, errors.New("UCM requires an HTTPS origin without credentials, path, query or fragment")
	}
	if !validAPICredential(key) {
		return nil, errors.New("invalid UCM API key")
	}
	if roots != nil {
		roots = roots.Clone()
	}
	tr := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,

		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
		},

		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       30 * time.Second,

		MaxIdleConnsPerHost:    2,
		MaxIdleConns:           maxConnectionsPerHost,
		MaxConnsPerHost:        maxConnectionsPerHost,
		MaxResponseHeaderBytes: maxResponseHeaderBytes,
	}
	return &Client{
		origin:    *u,
		key:       newAPICredential(key),
		scanSlots: make(chan struct{}, maxConcurrentScans), http: &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *Client) Close() { c.http.CloseIdleConnections() }

// Certificates returns a complete bounded inventory or an error, never a partial
// result. Pagination is not an atomic snapshot; concurrent upstream changes may
// still affect results even with the consistency checks below.
func (c *Client) Certificates(ctx context.Context) ([]Certificate, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	select {
	case c.scanSlots <- struct{}{}:
		defer func() {
			<-c.scanSlots
		}()
	case <-ctx.Done():
		return nil, errors.New(
			"UCM inventory scan cancelled",
		)
	}

	if ctx.Err() != nil {
		return nil, errors.New(
			"UCM inventory scan cancelled",
		)
	}

	out := make([]Certificate, 0)
	seen := make(map[int64]bool)
	total := -1
	remainingBytes := int64(maxInventoryBytes)
	for page := 1; page <= maxRecords/pageSize; page++ {
		u := c.origin
		u.Path = "/api/v2/certificates"
		u.RawQuery = fmt.Sprintf("page=%d&per_page=%d", page, pageSize)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, errors.New("UCM request construction failed")
		}
		req.Header.Set("X-API-Key", c.key.reveal())
		req.Header.Set("Accept", "application/json")
		res, err := c.http.Do(req)
		if err != nil {
			return nil, errors.New("UCM connection failed or cancelled")
		}
		if res.StatusCode != http.StatusOK {
			res.Body.Close()
			return nil, fmt.Errorf("UCM HTTP status %d", res.StatusCode)
		}

		limit := int64(maxBody)

		if remainingBytes < limit {
			limit = remainingBytes
		}

		body, err := io.ReadAll(
			io.LimitReader(res.Body, limit+1),
		)

		res.Body.Close()

		if err != nil || len(body) > maxBody {
			return nil, errors.New("UCM response unreadable or too large")
		}

		if int64(len(body)) > remainingBytes {
			return nil, errors.New("UCM inventory byte budget exceeded")
		}

		remainingBytes -= int64(len(body))

		if ctx.Err() != nil {
			return nil, errors.New("UCM inventory scan cancelled")
		}

		if err := validateInventoryJSON(ctx, body); err != nil {
			if ctx.Err() != nil {
				return nil, errors.New("UCM inventory scan cancelled")
			}

			return nil, ErrInvalidInventoryJSON
		}

		var envelope struct {
			Data []struct {
				Certificate
				PEM string `json:"pem"`

				IgnoredInspection json.RawMessage `json:"inspection"`
				IgnoredComparison json.RawMessage `json:"metadata_comparison"`

				SANDNS   json.RawMessage `json:"san_dns"`
				SANIP    json.RawMessage `json:"san_ip"`
				SANEmail json.RawMessage `json:"san_email"`
				SANURI   json.RawMessage `json:"san_uri"`
				SANUPN   json.RawMessage `json:"san_upn"`
			} `json:"data"`
			Meta *struct {
				Total   *int `json:"total"`
				Page    int  `json:"page"`
				PerPage int  `json:"per_page"`
			} `json:"meta"`
		}
		if json.Unmarshal(body, &envelope) != nil || envelope.Data == nil || envelope.Meta == nil || envelope.Meta.Total == nil {
			return nil, errors.New("invalid UCM inventory response")
		}
		m := envelope.Meta
		if *m.Total < 0 || *m.Total > maxRecords || m.Page != page || m.PerPage != pageSize {
			return nil, errors.New("invalid UCM pagination")
		}
		if total == -1 {
			total = *m.Total
		}
		if total != *m.Total {
			return nil, errors.New("UCM inventory changed during scan")
		}
		expected := total - len(out)
		if expected > pageSize {
			expected = pageSize
		}
		if len(envelope.Data) != expected {
			return nil, errors.New("incomplete UCM inventory page")
		}
		for _, row := range envelope.Data {
			if ctx.Err() != nil {
				return nil, errors.New("UCM inventory scan cancelled")
			}

			cert := row.Certificate

			cert.DNSNames, err = decodeSAN(row.SANDNS)
			if err != nil {
				return nil, errors.New("invalid UCM DNS names")
			}

			cert.IPAddresses, err = decodeIPSAN(row.SANIP)
			if err != nil {
				return nil, errors.New("invalid UCM IP addresses")
			}

			cert.EmailAddresses, err = decodeSAN(row.SANEmail)
			if err != nil {
				return nil, errors.New("invalid UCM email names")
			}

			cert.URIs, err = decodeSAN(row.SANURI)
			if err != nil {
				return nil, errors.New("invalid UCM URI names")
			}

			cert.UPNs, err = decodeSAN(row.SANUPN)
			if err != nil {
				return nil, errors.New("invalid UCM principal names")
			}

			if cert.ID <= 0 || seen[cert.ID] {
				return nil, errors.New("invalid or duplicate UCM record ID")
			}
			seen[cert.ID] = true
			fp := strings.ToLower(strings.ReplaceAll(cert.Fingerprint, ":", ""))
			decoded, e := hex.DecodeString(fp)
			if e != nil || len(decoded) != sha256.Size {
				return nil, errors.New("invalid UCM certificate fingerprint")
			}

			cert.Fingerprint = fp

			inspection, err := InspectCertificate(
				row.PEM,
				cert.Fingerprint,
			)

			if err != nil {
				return nil, fmt.Errorf(
					"UCM certificate ID=%d inspection failed: %w",
					cert.ID, err,
				)
			}

			cert.MetadataComparison = nil

			if inspection.X509Parsed {
				comparison := CompareCertificateMetadata(
					cert,
					inspection,
				)

				if comparison.Mismatched > 0 {
					inspection.Status = InspectionMetadataMismatch
				} else if comparison.Compared > 0 &&
					comparison.Unavailable == 0 &&
					inspection.NativeKeySupported &&
					len(inspection.Warnings) == 0 {

					inspection.Status = InspectionMetadataVerified
				}

				cert.MetadataComparison = &comparison
			}

			cert.Inspection = &inspection

			out = append(out, cert)
		}
		if len(out) == total {
			if ctx.Err() != nil {
				return nil, errors.New("UCM inventory scan cancelled")
			}

			return out, nil
		}

		if remainingBytes == 0 {
			return nil, errors.New("UCM inventory byte budget exceeded")
		}
	}
	return nil, errors.New("UCM pagination limit exceeded")
}
