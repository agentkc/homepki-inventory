package main

import (
	"context"
	"errors"
	"os"

	"homepki.invalid/manager/dns/secureconfig"
)

var errProviderConfigFile = errors.New(
	"provider configuration file rejected",
)

// resolveProviderConfig reads and validates an independently
// protected provider configuration.
//
// Only genuine absence may produce an empty optional
// configuration. Invalid or inaccessible files fail closed.
//
// The reader transfers ownership of returned bytes to this
// function. Its buffer is cleared after processing.
func resolveProviderConfig(
	ctx context.Context,
	path string,
	optional bool,
	infrastructure infrastructureConfig,
	reader infrastructureConfigReader,
) (config providerConfig, err error) {
	if ctx == nil {
		return providerConfig{}, errProviderConfigFile
	}

	if err := ctx.Err(); err != nil {
		return providerConfig{}, err
	}

	defer func() {
		if canceled := ctx.Err(); canceled != nil {
			config = providerConfig{}
			err = canceled
		}
	}()

	if reader == nil ||
		!validInfrastructureConfigPath(path) {

		return providerConfig{}, errProviderConfigFile
	}

	data, readErr := reader(
		ctx,
		path,
		int64(providerConfigMaxBytes),
	)

	defer clear(data)

	if readErr != nil {
		if optional &&
			len(data) == 0 &&
			errors.Is(readErr, os.ErrNotExist) {

			return emptyProviderConfig(), nil
		}

		return providerConfig{}, errProviderConfigFile
	}

	config, err = decodeProviderConfig(
		data,
		infrastructure,
	)

	if err != nil {
		return providerConfig{}, errProviderConfigFile
	}

	return config, nil
}

// loadProviderConfig reuses the qualified descriptor-based
// secure configuration reader.
//
// It performs no credential retrieval, provider construction,
// network connection or configuration write.
func loadProviderConfig(
	ctx context.Context,
	path string,
	optional bool,
	infrastructure infrastructureConfig,
) (providerConfig, error) {
	return resolveProviderConfig(
		ctx,
		path,
		optional,
		infrastructure,
		secureconfig.Read,
	)
}
