// Package providers defines provider-neutral certificate
// inventory contracts for HomePKI Inventory.
//
// It does not authorize privileged certificate operations.
package providers

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	ErrInvalidProviderIdentity = errors.New(
		"invalid provider identity",
	)

	ErrInvalidRecordIdentity = errors.New(
		"invalid certificate record identity",
	)

	ErrInvalidRecordSource = errors.New(
		"invalid certificate record source",
	)
)

var identifierPattern = regexp.MustCompile(
	`^[a-z0-9][a-z0-9_-]{0,63}$`,
)

// ProviderKind identifies an implementation family.
// It does not identify a configured provider instance.
type ProviderKind string

const (
	KindInventory ProviderKind = "inventory"
	KindUCM       ProviderKind = "ucm"
	KindSmallstep ProviderKind = "smallstep"
)

// ProviderIdentity identifies a configured provider.
// InstanceID must be unique within the application.
type ProviderIdentity struct {
	InstanceID string       `json:"instance_id"`
	Kind       ProviderKind `json:"kind"`
}

func (p ProviderIdentity) Validate() error {
	if !identifierPattern.MatchString(p.InstanceID) ||
		!identifierPattern.MatchString(string(p.Kind)) {

		return ErrInvalidProviderIdentity
	}

	return nil
}

// RecordIdentity identifies a provider-owned inventory
// record, not necessarily a unique certificate.
//
// RecordID is an opaque provider-native identifier.
// It must not contain credentials or key material.
type RecordIdentity struct {
	ProviderID string `json:"provider_id"`
	RecordID   string `json:"record_id"`
}

func (r RecordIdentity) Validate() error {
	if !identifierPattern.MatchString(r.ProviderID) ||
		len(r.RecordID) == 0 ||
		len(r.RecordID) > 256 ||
		!utf8.ValidString(r.RecordID) ||
		strings.TrimSpace(r.RecordID) != r.RecordID {

		return ErrInvalidRecordIdentity
	}

	for _, character := range r.RecordID {
		if unicode.IsControl(character) {
			return ErrInvalidRecordIdentity
		}
	}

	return nil
}

// RecordSource distinguishes provider inventory from
// observations of certificates presented by endpoints.
type RecordSource string

const (
	SourceCAInventory RecordSource = "ca_inventory"

	SourceTLSEndpoint RecordSource = "tls_endpoint"
)

func (s RecordSource) Validate() error {
	switch s {
	case SourceCAInventory, SourceTLSEndpoint:
		return nil

	default:
		return ErrInvalidRecordSource
	}
}

// CertificateRecord represents a provider-owned
// inventory record with explicitly sourced metadata.
type CertificateRecord struct {
	Identity RecordIdentity `json:"identity"`
	Source   RecordSource   `json:"source"`

	Details *CertificateDetails `json:"details,omitempty"`
}

func (r CertificateRecord) Validate() error {
	if err := r.Identity.Validate(); err != nil {
		return err
	}

	if err := r.Source.Validate(); err != nil {
		return err
	}

	if r.Details == nil {
		return nil
	}

	switch r.Source {
	case SourceCAInventory:
		if r.Details.Observed != nil {
			return ErrInvalidProvenance
		}

	case SourceTLSEndpoint:
		if r.Details.Reported != nil {
			return ErrInvalidProvenance
		}
	}

	return r.Details.Validate()
}

// InventoryProvider provides read-only certificate
// inventory access.
//
// Implementations must honor context cancellation and
// must not return partial inventories on provider-level
// failures.
//
// Implementations must not expose credentials or private
// key material through returned records or errors.
//
// Inventory access does not imply authorization to issue,
// renew, revoke, deploy or export certificates.
type InventoryProvider interface {
	Identity() ProviderIdentity

	Inventory(
		ctx context.Context,
	) ([]CertificateRecord, error)
}
