package main

import (
	"context"
	"crypto/x509"
	"errors"

	"homepki.invalid/manager/dns/secureconfig"
)

var errProviderTrust = errors.New(
	"provider trust configuration rejected",
)

// resolveProviderTrust resolves an explicitly selected
// infrastructure trust profile for provider HTTPS traffic.
//
// It never falls back to another profile after failure.
// No network connection or credential read is performed.
func resolveProviderTrust(
	ctx context.Context,
	infrastructure infrastructureConfig,
	profileID string,
	systemRoots infrastructureSystemRoots,
	reader infrastructureConfigReader,
) (roots *x509.CertPool, err error) {
	if ctx == nil {
		return nil, errProviderTrust
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	defer func() {
		if canceled := ctx.Err(); canceled != nil {
			roots = nil
			err = canceled
		}
	}()

	if !infrastructureIDPattern.MatchString(profileID) {
		return nil, errProviderTrust
	}

	profile, err := findInfrastructureTrustProfile(
		infrastructure,
		profileID,
	)

	if err != nil {
		return nil, errProviderTrust
	}

	roots, err = resolveInfrastructureTrust(
		ctx,
		profile,
		systemRoots,
		reader,
	)

	if err != nil || roots == nil {
		return nil, errProviderTrust
	}

	return roots, nil
}

// loadProviderTrust requires protected filesystem
// traversal for explicitly configured private CA bundles.
//
// The existing infrastructure trust loader remains
// unchanged for legacy TLS inventory targets.
func loadProviderTrust(
	ctx context.Context,
	infrastructure infrastructureConfig,
	profileID string,
) (*x509.CertPool, error) {
	return resolveProviderTrust(
		ctx,
		infrastructure,
		profileID,
		x509.SystemCertPool,
		secureconfig.ReadProtected,
	)
}
