package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"homepki.invalid/manager/dns/secureconfig"
)

const syntheticProviderCredential = "synthetic-api-credential-123"

func assertProviderCredentialCleared(
	t *testing.T,
	data []byte,
) {
	t.Helper()

	for _, value := range data {
		if value != 0 {
			t.Fatal("Credential buffer not cleared")
		}
	}
}

func TestProviderCredentialPath(t *testing.T) {
	path, err := providerCredentialPath(
		defaultProviderCredentialDirectory,
		"ucm-primary-readonly",
	)

	if err != nil ||
		path != "/etc/homepki-inventory/credentials/ucm-primary-readonly" {

		t.Fatal("Credential reference resolution failed")
	}
}

func TestProviderCredentialInvalidReferences(t *testing.T) {
	for _, reference := range []string{
		"",
		".",
		"..",
		"../secret",
		"../../secret",
		"/etc/shadow",
		"folder/credential",
		"folder\\credential",
		"UPPERCASE",
		"credential.json",
		"credential\n",
		"credential\x00",
		"credential ",
		strings.Repeat("a", 65),
	} {
		path, err := providerCredentialPath(
			defaultProviderCredentialDirectory,
			reference,
		)

		if path != "" ||
			!errors.Is(err, errProviderCredential) {

			t.Fatal("Invalid credential reference accepted")
		}
	}
}

func TestProviderCredentialInvalidDirectories(t *testing.T) {
	for _, directory := range []string{
		"",
		"/",
		"credentials",
		"/tmp/../credentials",
		"/tmp//credentials",
		"/tmp/credentials/",
		"/tmp/credentials\x00",
	} {
		path, err := providerCredentialPath(
			directory,
			"ucm-readonly",
		)

		if path != "" ||
			!errors.Is(err, errProviderCredential) {

			t.Fatal("Invalid credential directory accepted")
		}
	}
}

func TestProviderCredentialContentValid(t *testing.T) {
	for _, input := range []string{
		syntheticProviderCredential,
		syntheticProviderCredential + "\n",
		"abc-ABC_123+/=",
		strings.Repeat("a", providerCredentialMaxBytes),
	} {
		expected := strings.TrimSuffix(input, "\n")

		credential, err := validateProviderCredential(
			[]byte(input),
		)

		if err != nil ||
			string(credential) != expected {

			t.Fatal("Valid credential representation rejected")
		}
	}
}

func TestProviderCredentialContentInvalid(t *testing.T) {
	cases := [][]byte{
		nil,
		{},
		[]byte("\n"),
		[]byte(" credential"),
		[]byte("credential "),
		[]byte("credential\r\n"),
		[]byte("credential\n\n"),
		[]byte("credential\nother"),
		[]byte("credential\t"),
		[]byte("credential\x00"),
		[]byte("credential\x7f"),
		[]byte("credential\u00e9"),
		{0xff},
		[]byte(strings.Repeat(
			"a",
			providerCredentialMaxBytes+1,
		)),
	}

	for _, data := range cases {
		credential, err :=
			validateProviderCredential(data)

		if credential != nil ||
			!errors.Is(err, errProviderCredential) {

			t.Fatal("Invalid credential content accepted")
		}
	}
}

func TestProviderCredentialRetrieval(t *testing.T) {
	data := []byte(
		syntheticProviderCredential + "\n",
	)

	calls := 0

	reader := func(
		ctx context.Context,
		path string,
		limit int64,
	) ([]byte, error) {
		if ctx == nil ||
			path != "/etc/homepki-inventory/credentials/ucm-readonly" ||
			limit != providerCredentialMaxBytes {

			t.Fatal("Incorrect credential reader parameters")
		}

		return data, nil
	}

	consumer := func(credential []byte) error {
		calls++

		if !bytes.Equal(
			credential,
			[]byte(syntheticProviderCredential),
		) {
			t.Fatal("Credential changed during retrieval")
		}

		return nil
	}

	err := resolveProviderCredential(
		context.Background(),
		defaultProviderCredentialDirectory,
		"ucm-readonly",
		reader,
		consumer,
	)

	if err != nil || calls != 1 {
		t.Fatal("Protected credential retrieval failed")
	}

	assertProviderCredentialCleared(t, data)
}

func TestProviderCredentialReadFailures(t *testing.T) {
	for _, readErr := range []error{
		os.ErrNotExist,
		os.ErrPermission,
		secureconfig.ErrUnsafe,
		errors.New(syntheticProviderCredential),
	} {
		data := []byte(syntheticProviderCredential)

		reader := func(
			context.Context,
			string,
			int64,
		) ([]byte, error) {
			return data, readErr
		}

		consumer := func([]byte) error {
			t.Fatal("Failed retrieval reached consumer")
			return nil
		}

		err := resolveProviderCredential(
			context.Background(),
			defaultProviderCredentialDirectory,
			"ucm-readonly",
			reader,
			consumer,
		)

		if err != errProviderCredential {
			t.Fatal("Credential retrieval error not sanitized")
		}

		assertProviderCredentialCleared(t, data)
	}
}

func TestProviderCredentialInvalidContentRetrieval(t *testing.T) {
	data := []byte(
		syntheticProviderCredential + "\nother",
	)

	err := resolveProviderCredential(
		context.Background(),
		defaultProviderCredentialDirectory,
		"ucm-readonly",
		func(context.Context, string, int64) ([]byte, error) {
			return data, nil
		},
		func([]byte) error {
			t.Fatal("Invalid credential reached consumer")
			return nil
		},
	)

	if err != errProviderCredential {
		t.Fatal("Invalid credential was accepted")
	}

	assertProviderCredentialCleared(t, data)
}

func TestProviderCredentialConsumerFailure(t *testing.T) {
	data := []byte(syntheticProviderCredential)

	err := resolveProviderCredential(
		context.Background(),
		defaultProviderCredentialDirectory,
		"ucm-readonly",
		func(context.Context, string, int64) ([]byte, error) {
			return data, nil
		},
		func([]byte) error {
			return errors.New(syntheticProviderCredential)
		},
	)

	if err != errProviderCredential {
		t.Fatal("Consumer error exposed upstream information")
	}

	assertProviderCredentialCleared(t, data)
}

func TestProviderCredentialInvalidDependencies(t *testing.T) {
	reader := func(
		context.Context,
		string,
		int64,
	) ([]byte, error) {
		t.Fatal("Invalid request reached reader")
		return nil, nil
	}

	consumer := func([]byte) error {
		t.Fatal("Invalid request reached consumer")
		return nil
	}

	tests := []struct {
		ctx       context.Context
		reader    infrastructureConfigReader
		consumer  providerCredentialConsumer
		reference string
	}{
		{nil, reader, consumer, "ucm-readonly"},
		{context.Background(), nil, consumer, "ucm-readonly"},
		{context.Background(), reader, nil, "ucm-readonly"},
		{context.Background(), reader, consumer, "../secret"},
	}

	for _, tc := range tests {
		err := resolveProviderCredential(
			tc.ctx,
			defaultProviderCredentialDirectory,
			tc.reference,
			tc.reader,
			tc.consumer,
		)

		if err != errProviderCredential {
			t.Fatal("Invalid credential retrieval accepted")
		}
	}
}

func TestProviderCredentialCanceledBeforeRead(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	err := resolveProviderCredential(
		ctx,
		defaultProviderCredentialDirectory,
		"ucm-readonly",
		func(context.Context, string, int64) ([]byte, error) {
			t.Fatal("Canceled request reached reader")
			return nil, nil
		},
		func([]byte) error {
			t.Fatal("Canceled request reached consumer")
			return nil
		},
	)

	if !errors.Is(err, context.Canceled) {
		t.Fatal("Cancellation not preserved")
	}
}

func TestProviderCredentialCanceledDuringRead(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	defer cancel()

	data := []byte(syntheticProviderCredential)

	err := resolveProviderCredential(
		ctx,
		defaultProviderCredentialDirectory,
		"ucm-readonly",
		func(context.Context, string, int64) ([]byte, error) {
			cancel()
			return data, nil
		},
		func([]byte) error {
			t.Fatal("Canceled retrieval reached consumer")
			return nil
		},
	)

	if !errors.Is(err, context.Canceled) {
		t.Fatal("Read cancellation not preserved")
	}

	assertProviderCredentialCleared(t, data)
}

func TestProviderCredentialCanceledDuringConsumption(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	defer cancel()

	data := []byte(syntheticProviderCredential)

	err := resolveProviderCredential(
		ctx,
		defaultProviderCredentialDirectory,
		"ucm-readonly",
		func(context.Context, string, int64) ([]byte, error) {
			return data, nil
		},
		func([]byte) error {
			cancel()
			return nil
		},
	)

	if !errors.Is(err, context.Canceled) {
		t.Fatal("Consumer cancellation not preserved")
	}

	assertProviderCredentialCleared(t, data)
}

func TestProviderCredentialPanicClearsBuffer(t *testing.T) {
	data := []byte(syntheticProviderCredential)

	defer func() {
		if recover() == nil {
			t.Fatal("Unexpected panic suppression")
		}

		assertProviderCredentialCleared(t, data)
	}()

	_ = resolveProviderCredential(
		context.Background(),
		defaultProviderCredentialDirectory,
		"ucm-readonly",
		func(context.Context, string, int64) ([]byte, error) {
			return data, nil
		},
		func([]byte) error {
			panic("synthetic consumer failure")
		},
	)
}

func TestProviderCredentialRealFilesystemRejection(t *testing.T) {
	dir := t.TempDir()

	path := filepath.Join(dir, "unsafe")

	if err := os.WriteFile(
		path,
		[]byte(syntheticProviderCredential),
		0644,
	); err != nil {
		t.Fatal("Unable to create synthetic fixture")
	}

	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal("Unable to set fixture mode")
	}

	if err := os.Symlink(
		path,
		filepath.Join(dir, "linked"),
	); err != nil {
		t.Fatal("Unable to create symlink fixture")
	}

	if err := os.Link(
		path,
		filepath.Join(dir, "hardlinked"),
	); err != nil {
		t.Fatal("Unable to create hardlink fixture")
	}

	for _, reference := range []string{
		"missing",
		"unsafe",
		"linked",
		"hardlinked",
	} {
		err := loadProviderCredential(
			context.Background(),
			dir,
			reference,
			func([]byte) error {
				t.Fatal("Unsafe filesystem credential accepted")
				return nil
			},
		)

		if err != errProviderCredential {
			t.Fatal("Unsafe credential not rejected")
		}
	}
}
