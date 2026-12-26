package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"homepki.invalid/manager/providers"
	"homepki.invalid/manager/providers/ucm"
)

const (
	providerSchemaVersion = 1

	providerConfigMaxBytes = 128 * 1024

	defaultProviderConfigPath = "/etc/homepki-inventory/providers.json"

	defaultProviderCredentialDirectory = "/etc/homepki-inventory/credentials"

	providerMaxOriginBytes = 1024

	providerMaxHealthHours = 8760
)

var errProviderConfig = errors.New(
	"invalid provider configuration",
)

// Provider configuration contains references only.
// API credentials must never be embedded here.
type providerConfig struct {
	SchemaVersion int `json:"schema_version"`

	Providers []providerEnrollment `json:"providers"`
}

type providerEnrollment struct {
	ID string `json:"id"`

	Kind providers.ProviderKind `json:"kind"`

	Enabled bool `json:"enabled"`

	Origin string `json:"origin"`

	CredentialRef string `json:"credential_ref"`

	TrustProfile string `json:"trust_profile"`

	HealthPolicy providerHealthPolicy `json:"health_policy"`
}

type providerHealthPolicy struct {
	WarningHours int `json:"warning_hours"`

	CriticalHours int `json:"critical_hours"`
}

func (p providerHealthPolicy) policy() (
	ucm.HealthPolicy,
	error,
) {
	if p.WarningHours < 1 ||
		p.WarningHours > providerMaxHealthHours ||
		p.CriticalHours < 1 ||
		p.CriticalHours > p.WarningHours {

		return ucm.HealthPolicy{}, errProviderConfig
	}

	result := ucm.HealthPolicy{
		WarningThreshold: time.Duration(
			p.WarningHours,
		) * time.Hour,

		CriticalThreshold: time.Duration(
			p.CriticalHours,
		) * time.Hour,
	}

	if err := result.Validate(); err != nil {
		return ucm.HealthPolicy{}, errProviderConfig
	}

	return result, nil
}

// validProviderOrigin performs offline syntax validation.
//
// It does not resolve DNS, open a network connection or
// establish that a destination is administratively approved.
func validProviderOrigin(origin string) bool {
	if len(origin) == 0 ||
		len(origin) > providerMaxOriginBytes ||
		!strings.HasPrefix(origin, "https://") ||
		strings.ContainsAny(origin, "?#%\\") {

		return false
	}

	for _, r := range origin {
		if r <= 0x20 || r >= 0x7f {
			return false
		}
	}

	parsed, err := url.Parse(origin)

	if err != nil ||
		parsed.Scheme != "https" ||
		parsed.Host == "" ||
		parsed.User != nil ||
		parsed.Opaque != "" ||
		parsed.RawQuery != "" ||
		parsed.ForceQuery ||
		parsed.Fragment != "" ||
		parsed.RawPath != "" ||
		(parsed.Path != "" && parsed.Path != "/") {

		return false
	}

	host := parsed.Hostname()

	if !validInfrastructureHostname(host) {
		return false
	}

	port := parsed.Port()

	if port != "" {
		number, err := strconv.Atoi(port)

		if err != nil ||
			number < 1 ||
			number > 65535 ||
			strconv.Itoa(number) != port {

			return false
		}
	}

	// Require an unambiguous authority representation.
	expectedHost := host

	if strings.Contains(host, ":") {
		if net.ParseIP(host) == nil {
			return false
		}

		expectedHost = "[" + host + "]"
	}

	if port != "" {
		expectedHost = net.JoinHostPort(host, port)
	}

	return parsed.Host == expectedHost
}

func (p providerEnrollment) validate(
	infrastructure infrastructureConfig,
) error {
	identity := providers.ProviderIdentity{
		InstanceID: p.ID,
		Kind:       p.Kind,
	}

	if err := identity.Validate(); err != nil {
		return errProviderConfig
	}

	// Only implemented provider types can be enrolled.
	if p.Kind != providers.KindUCM ||
		!validProviderOrigin(p.Origin) ||
		!infrastructureIDPattern.MatchString(p.CredentialRef) ||
		!infrastructureIDPattern.MatchString(p.TrustProfile) {

		return errProviderConfig
	}

	// A trust profile must be explicitly selected.
	// The existing reserved "system" profile is supported.
	if _, err := findInfrastructureTrustProfile(
		infrastructure,
		p.TrustProfile,
	); err != nil {
		return errProviderConfig
	}

	if _, err := p.HealthPolicy.policy(); err != nil {
		return errProviderConfig
	}

	return nil
}

func (c providerConfig) validate(
	infrastructure infrastructureConfig,
) error {
	if c.SchemaVersion != providerSchemaVersion ||
		c.Providers == nil ||
		len(c.Providers) > providers.MaxRegisteredProviders {

		return errProviderConfig
	}

	seenIDs := make(map[string]bool)

	seenCredentials := make(map[string]bool)

	for _, enrollment := range c.Providers {
		if err := enrollment.validate(infrastructure); err != nil {
			return errProviderConfig
		}

		if seenIDs[enrollment.ID] ||
			seenCredentials[enrollment.CredentialRef] {

			return errProviderConfig
		}

		seenIDs[enrollment.ID] = true

		// Initially require independently managed credential
		// references for each provider instance.
		seenCredentials[enrollment.CredentialRef] = true
	}

	return nil
}

// validateProviderConfigJSON rejects unknown, duplicate,
// case-variant, missing and null fields before decoding.
func validateProviderConfigJSON(data []byte) error {
	if len(data) == 0 ||
		len(data) > providerConfigMaxBytes {

		return errProviderConfig
	}

	root, err := infrastructureExactObject(
		data,
		"schema_version",
		"providers",
	)

	if err != nil {
		return errProviderConfig
	}

	var records []json.RawMessage

	if err := json.Unmarshal(
		root["providers"],
		&records,
	); err != nil ||
		records == nil ||
		len(records) > providers.MaxRegisteredProviders {

		return errProviderConfig
	}

	for _, record := range records {
		fields, err := infrastructureExactObject(
			record,
			"id",
			"kind",
			"enabled",
			"origin",
			"credential_ref",
			"trust_profile",
			"health_policy",
		)

		if err != nil {
			return errProviderConfig
		}

		if _, err := infrastructureExactObject(
			fields["health_policy"],
			"warning_hours",
			"critical_hours",
		); err != nil {
			return errProviderConfig
		}
	}

	return nil
}

func decodeProviderConfig(
	data []byte,
	infrastructure infrastructureConfig,
) (providerConfig, error) {
	if err := validateProviderConfigJSON(data); err != nil {
		return providerConfig{}, errProviderConfig
	}

	var result providerConfig

	decoder := json.NewDecoder(bytes.NewReader(data))

	decoder.DisallowUnknownFields()

	if err := decoder.Decode(&result); err != nil {
		return providerConfig{}, errProviderConfig
	}

	if err := result.validate(infrastructure); err != nil {
		return providerConfig{}, errProviderConfig
	}

	return result, nil
}

func emptyProviderConfig() providerConfig {
	return providerConfig{
		SchemaVersion: providerSchemaVersion,

		Providers: []providerEnrollment{},
	}
}
