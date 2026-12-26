package main

import (
	"context"
	"errors"
	"path/filepath"

	"homepki.invalid/manager/dns/secureconfig"
)

const providerCredentialMaxBytes = 4096

var errProviderCredential = errors.New(
	"provider credential unavailable or rejected",
)

// providerCredentialPath resolves an opaque credential
// reference under an administrator-selected directory.
//
// Neither the directory nor the reference may come from
// an unauthenticated application request.
func providerCredentialPath(
	directory string,
	reference string,
) (string, error) {
	if !validInfrastructureConfigPath(directory) ||
		!infrastructureIDPattern.MatchString(reference) {

		return "", errProviderCredential
	}

	return filepath.Join(directory, reference), nil
}

// validateProviderCredential accepts a single nonempty
// visible ASCII credential.
//
// One trailing LF is accepted for administrator-managed
// text files. All other whitespace is rejected.
//
// The returned slice aliases the original buffer.
func validateProviderCredential(
	data []byte,
) ([]byte, error) {
	if len(data) == 0 ||
		len(data) > providerCredentialMaxBytes {

		return nil, errProviderCredential
	}

	if data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}

	if len(data) == 0 {
		return nil, errProviderCredential
	}

	for _, value := range data {
		if value < 0x21 || value > 0x7e {
			return nil, errProviderCredential
		}
	}

	return data, nil
}

// providerCredentialConsumer is trusted internal code.
//
// It must not retain the supplied byte slice, log its
// contents or expose credentials through returned errors.
//
// An authorized provider client may construct its own
// internal credential representation during consumption.
type providerCredentialConsumer func([]byte) error

// resolveProviderCredential retrieves a protected
// credential and supplies it to a trusted consumer.
//
// The reader transfers ownership of its returned buffer.
// That complete buffer is cleared on every return path
// following retrieval.
//
// No credential value is returned by this function.
func resolveProviderCredential(
	ctx context.Context,
	directory string,
	reference string,
	reader infrastructureConfigReader,
	consumer providerCredentialConsumer,
) (err error) {
	if ctx == nil ||
		reader == nil ||
		consumer == nil {

		return errProviderCredential
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	defer func() {
		if canceled := ctx.Err(); canceled != nil {
			err = canceled
		}
	}()

	path, err := providerCredentialPath(
		directory,
		reference,
	)

	if err != nil {
		return errProviderCredential
	}

	data, readErr := reader(
		ctx,
		path,
		int64(providerCredentialMaxBytes),
	)

	defer clear(data)

	if err := ctx.Err(); err != nil {
		return err
	}

	if readErr != nil {
		return errProviderCredential
	}

	credential, err := validateProviderCredential(data)

	if err != nil {
		return errProviderCredential
	}

	if err := ctx.Err(); err != nil {
		return err
	}

	if err := consumer(credential); err != nil {
		return errProviderCredential
	}

	return nil
}

// loadProviderCredential reuses the existing protected
// file reader, including descriptor-based path traversal,
// root ownership checks and file snapshot verification.
//
// Parent-directory security is enforced during traversal.
func loadProviderCredential(
	ctx context.Context,
	directory string,
	reference string,
	consumer providerCredentialConsumer,
) error {
	return resolveProviderCredential(
		ctx,
		directory,
		reference,
		secureconfig.ReadProtected,
		consumer,
	)
}
