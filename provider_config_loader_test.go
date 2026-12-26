package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"homepki.invalid/manager/dns/secureconfig"
)

func TestProviderConfigLoaderValid(t *testing.T) {
	data := []byte(providerConfigFixture)

	calls := 0

	reader := func(
		ctx context.Context,
		path string,
		limit int64,
	) ([]byte, error) {
		calls++

		if ctx == nil ||
			path != defaultProviderConfigPath ||
			limit != int64(providerConfigMaxBytes) {

			t.Fatal("Incorrect protected reader parameters")
		}

		return data, nil
	}

	config, err := resolveProviderConfig(
		context.Background(),
		defaultProviderConfigPath,
		false,
		emptyInfrastructureConfig(),
		reader,
	)

	if err != nil ||
		len(config.Providers) != 1 ||
		calls != 1 {

		t.Fatal("Valid configuration loading failed")
	}

	if config.Providers[0].ID != "ucm-lab" {
		t.Fatal("Decoded configuration changed")
	}

	for _, value := range data {
		if value != 0 {
			t.Fatal("Input buffer was not cleared")
		}
	}
}

func TestProviderConfigLoaderMissing(t *testing.T) {
	reader := func(
		context.Context,
		string,
		int64,
	) ([]byte, error) {
		return nil, os.ErrNotExist
	}

	for _, optional := range []bool{true, false} {
		config, err := resolveProviderConfig(
			context.Background(),
			defaultProviderConfigPath,
			optional,
			emptyInfrastructureConfig(),
			reader,
		)

		if optional {
			if err != nil ||
				!reflect.DeepEqual(
					config,
					emptyProviderConfig(),
				) {

				t.Fatal("Optional absence mishandled")
			}
		} else {
			if !errors.Is(err, errProviderConfigFile) ||
				config.Providers != nil {

				t.Fatal("Required absence accepted")
			}
		}
	}
}

func TestProviderConfigLoaderFailures(t *testing.T) {
	cases := []struct {
		name string
		data []byte
		err  error
	}{
		{
			"permission_denied",
			nil,
			os.ErrPermission,
		},
		{
			"unsafe_file",
			nil,
			secureconfig.ErrUnsafe,
		},
		{
			"sensitive_error",
			nil,
			errors.New("synthetic-sensitive-error"),
		},
		{
			"partial_missing",
			[]byte(providerConfigFixture),
			os.ErrNotExist,
		},
		{
			"empty_file",
			[]byte{},
			nil,
		},
		{
			"invalid_json",
			[]byte(`{"invalid":true}`),
			nil,
		},
		{
			"oversized_file",
			[]byte(strings.Repeat(
				" ",
				providerConfigMaxBytes+1,
			)),
			nil,
		},
		{
			"embedded_credential",
			[]byte(strings.Replace(
				providerConfigFixture,
				`"enabled": true`,
				`"enabled": true, "api_key":"synthetic-secret"`,
				1,
			)),
			nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := append([]byte(nil), tc.data...)

			reader := func(
				context.Context,
				string,
				int64,
			) ([]byte, error) {
				return data, tc.err
			}

			config, err := resolveProviderConfig(
				context.Background(),
				defaultProviderConfigPath,
				true,
				emptyInfrastructureConfig(),
				reader,
			)

			if !errors.Is(err, errProviderConfigFile) ||
				config.SchemaVersion != 0 ||
				config.Providers != nil {

				t.Fatal("Unsafe configuration was accepted")
			}

			if err.Error() != errProviderConfigFile.Error() {
				t.Fatal("Upstream error details exposed")
			}

			for _, value := range data {
				if value != 0 {
					t.Fatal("Failed read buffer was not cleared")
				}
			}
		})
	}
}

func TestProviderConfigLoaderInvalidPaths(t *testing.T) {
	reader := func(
		context.Context,
		string,
		int64,
	) ([]byte, error) {
		t.Fatal("Invalid path reached protected reader")
		return nil, nil
	}

	for _, path := range []string{
		"",
		"/",
		"providers.json",
		"/tmp/../providers.json",
		"/tmp//providers.json",
		"/tmp/providers.json\x00",
	} {
		config, err := resolveProviderConfig(
			context.Background(),
			path,
			true,
			emptyInfrastructureConfig(),
			reader,
		)

		if !errors.Is(err, errProviderConfigFile) ||
			config.Providers != nil {

			t.Fatal("Invalid configuration path accepted")
		}
	}
}

func TestProviderConfigLoaderInvalidDependencies(t *testing.T) {
	config, err := resolveProviderConfig(
		context.Background(),
		defaultProviderConfigPath,
		true,
		emptyInfrastructureConfig(),
		nil,
	)

	if !errors.Is(err, errProviderConfigFile) ||
		config.Providers != nil {

		t.Fatal("Nil configuration reader accepted")
	}

	config, err = resolveProviderConfig(
		nil,
		defaultProviderConfigPath,
		true,
		emptyInfrastructureConfig(),
		nil,
	)

	if !errors.Is(err, errProviderConfigFile) ||
		config.Providers != nil {

		t.Fatal("Nil context accepted")
	}
}

func TestProviderConfigLoaderCanceledBeforeRead(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	reader := func(
		context.Context,
		string,
		int64,
	) ([]byte, error) {
		t.Fatal("Canceled request reached reader")
		return nil, nil
	}

	config, err := resolveProviderConfig(
		ctx,
		defaultProviderConfigPath,
		true,
		emptyInfrastructureConfig(),
		reader,
	)

	if !errors.Is(err, context.Canceled) ||
		config.Providers != nil {

		t.Fatal("Canceled request was accepted")
	}
}

func TestProviderConfigLoaderCanceledDuringRead(t *testing.T) {
	for _, readErr := range []error{
		nil,
		os.ErrNotExist,
		secureconfig.ErrUnsafe,
	} {
		ctx, cancel := context.WithCancel(
			context.Background(),
		)

		data := []byte(providerConfigFixture)

		reader := func(
			context.Context,
			string,
			int64,
		) ([]byte, error) {
			cancel()
			return data, readErr
		}

		config, err := resolveProviderConfig(
			ctx,
			defaultProviderConfigPath,
			true,
			emptyInfrastructureConfig(),
			reader,
		)

		cancel()

		if !errors.Is(err, context.Canceled) ||
			config.SchemaVersion != 0 ||
			config.Providers != nil {

			t.Fatal("Cancellation returned configuration")
		}

		for _, value := range data {
			if value != 0 {
				t.Fatal("Canceled read buffer was not cleared")
			}
		}
	}
}

func TestProviderConfigLoaderRealMissingFile(t *testing.T) {
	path := filepath.Join(
		t.TempDir(),
		"providers.json",
	)

	config, err := loadProviderConfig(
		context.Background(),
		path,
		true,
		emptyInfrastructureConfig(),
	)

	if err != nil ||
		!reflect.DeepEqual(
			config,
			emptyProviderConfig(),
		) {

		t.Fatal("Real optional missing file rejected")
	}
}

func TestProviderConfigLoaderRealUnsafeFile(t *testing.T) {
	path := filepath.Join(
		t.TempDir(),
		"providers.json",
	)

	if err := os.WriteFile(
		path,
		[]byte(providerConfigFixture),
		0644,
	); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}

	config, err := loadProviderConfig(
		context.Background(),
		path,
		true,
		emptyInfrastructureConfig(),
	)

	if !errors.Is(err, errProviderConfigFile) ||
		config.Providers != nil {

		t.Fatal("Unsafe real file accepted")
	}
}

func TestProviderConfigLoaderRealSymlink(t *testing.T) {
	dir := t.TempDir()

	target := filepath.Join(dir, "missing.json")
	link := filepath.Join(dir, "providers.json")

	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	config, err := loadProviderConfig(
		context.Background(),
		link,
		true,
		emptyInfrastructureConfig(),
	)

	if !errors.Is(err, errProviderConfigFile) ||
		config.Providers != nil {

		t.Fatal("Dangling symlink treated as optional absence")
	}
}

func TestProviderConfigLoaderRealHardlink(t *testing.T) {
	dir := t.TempDir()

	target := filepath.Join(dir, "original.json")
	link := filepath.Join(dir, "providers.json")

	if err := os.WriteFile(
		target,
		[]byte(providerConfigFixture),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	if err := os.Link(target, link); err != nil {
		t.Fatal(err)
	}

	config, err := loadProviderConfig(
		context.Background(),
		link,
		true,
		emptyInfrastructureConfig(),
	)

	if !errors.Is(err, errProviderConfigFile) ||
		config.Providers != nil {

		t.Fatal("Unsafe linked configuration accepted")
	}
}
