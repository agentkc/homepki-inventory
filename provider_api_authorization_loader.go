package main

import (
	"context"

	"homepki.invalid/manager/dns/secureconfig"
)

const defaultProviderAPIAuthorizationPath = "/etc/homepki-inventory/provider-access/operator.sha256"

// A SHA-256 digest consists of 64 hexadecimal
// characters and one optional terminal newline.
const providerAPIAuthorizationMaxBytes int64 = 65

// resolveProviderAPIAuthorization loads an independently
// protected operator authorization digest.
//
// The supplied path is administrator-selected and
// must never originate from an HTTP request.
//
// The reader transfers ownership of its returned buffer.
// That buffer is cleared following retrieval.
//
// Missing, malformed or inaccessible authorization
// configuration is rejected without fallback.
func resolveProviderAPIAuthorization(
	ctx context.Context,
	path string,
	reader infrastructureConfigReader,
) (authorize providerAPIAuthorizer, err error) {
	if ctx == nil || reader == nil {
		return nil, errProviderAPIAuthorization
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	defer func() {
		if cancelled := ctx.Err(); cancelled != nil {
			authorize = nil
			err = cancelled
		}
	}()

	if !validInfrastructureConfigPath(path) {
		return nil, errProviderAPIAuthorization
	}

	data, readErr := reader(
		ctx,
		path,
		providerAPIAuthorizationMaxBytes,
	)

	defer clear(data)

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if readErr != nil ||
		int64(len(data)) > providerAPIAuthorizationMaxBytes {

		return nil, errProviderAPIAuthorization
	}

	authorize, err = newProviderAPIBearerAuthorizer(data)

	if err != nil || authorize == nil {
		return nil, errProviderAPIAuthorization
	}

	return authorize, nil
}

// loadProviderAPIAuthorization requires the same
// descriptor-based filesystem protections used for
// provider credentials and private CA trust files.
//
// No original bearer token is required or loaded.
func loadProviderAPIAuthorization(
	ctx context.Context,
	path string,
) (providerAPIAuthorizer, error) {
	return resolveProviderAPIAuthorization(
		ctx,
		path,
		secureconfig.ReadProtected,
	)
}
