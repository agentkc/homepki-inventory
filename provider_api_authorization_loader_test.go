package main

import (
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func providerAPILoaderAssertCleared(
	t *testing.T,
	data []byte,
) {
	t.Helper()

	for _, value := range data {
		if value != 0 {
			t.Fatal("Reader buffer was not cleared")
		}
	}
}

func TestProviderAPILoaderValidDigest(t *testing.T) {
	token, digest := providerAPIAuthorizationFixture()

	path := defaultProviderAPIAuthorizationPath

	for _, text := range []string{
		digest,
		digest + "\n",
	} {
		data := []byte(text)

		calls := 0

		authorize, err := resolveProviderAPIAuthorization(
			context.Background(),
			path,
			func(
				ctx context.Context,
				requested string,
				limit int64,
			) ([]byte, error) {
				calls++

				if requested != path {
					t.Fatal("Unexpected authorization path")
				}

				if limit != 65 {
					t.Fatal("Incorrect authorization byte limit")
				}

				return data, nil
			},
		)

		if err != nil ||
			authorize == nil ||
			calls != 1 {

			t.Fatal("Valid authorization configuration rejected")
		}

		providerAPILoaderAssertCleared(t, data)

		request := httptest.NewRequest(
			"GET",
			providerAPIListPath,
			nil,
		)

		request.Header.Set(
			"Authorization",
			"Bearer "+token,
		)

		if !authorize(request) {
			t.Fatal("Loaded authorization decision failed")
		}
	}

	t.Log("Bounded protected digest loading: PASS")
	t.Log("Reader buffer clearing: PASS")
}

func TestProviderAPILoaderInvalidConfiguration(t *testing.T) {
	_, digest := providerAPIAuthorizationFixture()

	tests := []struct {
		name    string
		value   string
		readErr error
	}{
		{
			name:    "missing",
			readErr: os.ErrNotExist,
		},
		{
			name:    "inaccessible",
			readErr: os.ErrPermission,
		},
		{
			name:    "reader_failure_with_buffer",
			value:   digest,
			readErr: errors.New("synthetic-sensitive-file-error"),
		},
		{
			name: "empty",
		},
		{
			name:  "malformed",
			value: "invalid",
		},
		{
			name:  "oversized",
			value: strings.Repeat("a", 66),
		},
		{
			name:  "zero_digest",
			value: strings.Repeat("0", 64),
		},
		{
			name:  "invalid_hex",
			value: digest[:63] + "g",
		},
		{
			name:  "uppercase",
			value: strings.ToUpper(digest),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			data := []byte(test.value)

			authorize, err := resolveProviderAPIAuthorization(
				context.Background(),
				defaultProviderAPIAuthorizationPath,
				func(
					context.Context,
					string,
					int64,
				) ([]byte, error) {
					return data, test.readErr
				},
			)

			if authorize != nil ||
				!errors.Is(
					err,
					errProviderAPIAuthorization,
				) {

				t.Fatal("Invalid configuration did not fail closed")
			}

			providerAPILoaderAssertCleared(t, data)
		})
	}

	t.Log("Missing configuration rejected: PASS")
	t.Log("Malformed configuration rejected: PASS")
	t.Log("File error sanitization: PASS")
	t.Log("No authorization fallback: PASS")
}

func TestProviderAPILoaderInvalidPaths(t *testing.T) {
	paths := []string{
		"",
		"/",
		"operator.sha256",
		"/etc/../operator.sha256",
		"/etc//operator.sha256",
		"/etc/operator.sha256/",
		"/etc/operator\x00.sha256",
	}

	for _, path := range paths {
		calls := 0

		authorize, err := resolveProviderAPIAuthorization(
			context.Background(),
			path,
			func(
				context.Context,
				string,
				int64,
			) ([]byte, error) {
				calls++

				return nil, nil
			},
		)

		if calls != 0 ||
			authorize != nil ||
			!errors.Is(
				err,
				errProviderAPIAuthorization,
			) {

			t.Fatal("Invalid path reached reader")
		}
	}

	t.Log("Invalid protected paths rejected: PASS")
}

func TestProviderAPILoaderCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	calls := 0

	authorize, err := resolveProviderAPIAuthorization(
		ctx,
		defaultProviderAPIAuthorizationPath,
		func(
			context.Context,
			string,
			int64,
		) ([]byte, error) {
			calls++

			return nil, nil
		},
	)

	if calls != 0 ||
		authorize != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Pre-cancelled request reached reader")
	}

	_, digest := providerAPIAuthorizationFixture()

	data := []byte(digest)

	ctx, cancel = context.WithCancel(
		context.Background(),
	)

	defer cancel()

	authorize, err = resolveProviderAPIAuthorization(
		ctx,
		defaultProviderAPIAuthorizationPath,
		func(
			context.Context,
			string,
			int64,
		) ([]byte, error) {
			cancel()

			return data, nil
		},
	)

	if authorize != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Cancelled retrieval returned authorization")
	}

	providerAPILoaderAssertCleared(t, data)

	t.Log("Authorization loading cancellation: PASS")
}

func TestProviderAPILoaderInvalidDependencies(t *testing.T) {
	reader := func(
		context.Context,
		string,
		int64,
	) ([]byte, error) {
		t.Fatal("Invalid dependency reached reader")
		return nil, nil
	}

	authorize, err := resolveProviderAPIAuthorization(
		nil,
		defaultProviderAPIAuthorizationPath,
		reader,
	)

	if authorize != nil ||
		!errors.Is(err, errProviderAPIAuthorization) {

		t.Fatal("Nil context accepted")
	}

	authorize, err = resolveProviderAPIAuthorization(
		context.Background(),
		defaultProviderAPIAuthorizationPath,
		nil,
	)

	if authorize != nil ||
		!errors.Is(err, errProviderAPIAuthorization) {

		t.Fatal("Nil reader accepted")
	}
}

// TestProviderAPILoaderProtectedFilesystem is explicitly
// opt-in and uses temporary root-owned synthetic files.
//
// It performs no network access and does not read or
// modify /etc/homepki-inventory.
func TestProviderAPILoaderProtectedFilesystem(t *testing.T) {
	if os.Getenv(
		"HOMEPKI_PROVIDER_API_PRIVILEGED_TEST",
	) != "1" {

		t.Skip("Protected API filesystem qualification disabled")
	}

	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("Root-owned fixture qualification required")
	}

	base := os.Getenv("HOMEPKI_PROVIDER_API_FIXTURE")

	if !strings.HasPrefix(
		base,
		"/var/lib/homepki-api-auth.",
	) ||
		filepath.Clean(base) != base {

		t.Fatal("Unexpected protected fixture directory")
	}

	dir, err := os.MkdirTemp(base, "fixtures-")

	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error("Synthetic fixture cleanup failed")
		}
	})

	token, digest := providerAPIAuthorizationFixture()

	ctx := context.Background()

	write := func(
		name string,
		text string,
		mode os.FileMode,
	) string {
		t.Helper()

		path := filepath.Join(dir, name)

		if err := os.WriteFile(
			path,
			[]byte(text),
			0600,
		); err != nil {
			t.Fatal(err)
		}

		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}

		return path
	}

	path := write(
		"operator.sha256",
		digest+"\n",
		0600,
	)

	authorize, err := loadProviderAPIAuthorization(
		ctx,
		path,
	)

	if err != nil || authorize == nil {
		t.Fatal("Protected synthetic digest rejected")
	}

	request := httptest.NewRequest(
		"GET",
		providerAPIListPath,
		nil,
	)

	request.Header.Set(
		"Authorization",
		"Bearer "+token,
	)

	if !authorize(request) {
		t.Fatal("Protected digest authorization failed")
	}

	t.Log("Root-owned protected digest: PASS")

	reject := func(
		name string,
		path string,
	) {
		t.Helper()

		authorize, err := loadProviderAPIAuthorization(
			ctx,
			path,
		)

		if authorize != nil ||
			!errors.Is(
				err,
				errProviderAPIAuthorization,
			) {

			t.Fatalf("Unsafe fixture accepted: %s", name)
		}

		t.Log(name + ": rejected")
	}

	reject(
		"Missing digest",
		filepath.Join(dir, "missing.sha256"),
	)

	reject(
		"Malformed digest",
		write("malformed", "invalid", 0600),
	)

	reject(
		"Oversized digest",
		write(
			"oversized",
			strings.Repeat("a", 66),
			0600,
		),
	)

	reject(
		"Insecure file permissions",
		write("public", digest, 0644),
	)

	wrongOwner := write(
		"wrong-owner",
		digest,
		0600,
	)

	if err := os.Chown(
		wrongOwner,
		65534,
		65534,
	); err != nil {
		t.Fatal(err)
	}

	reject("Incorrect file ownership", wrongOwner)

	link := filepath.Join(dir, "symbolic")

	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}

	reject("Symbolic link", link)

	hardlink := filepath.Join(dir, "hardlink")

	if err := os.Link(path, hardlink); err != nil {
		t.Fatal(err)
	}

	reject("Hard link", hardlink)
	reject("Multiply linked original", path)

	if err := os.Remove(hardlink); err != nil {
		t.Fatal(err)
	}

	unsafeParent := filepath.Join(dir, "unsafe-parent")

	if err := os.Mkdir(
		unsafeParent,
		0700,
	); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(
		unsafeParent,
		0755,
	); err != nil {
		t.Fatal(err)
	}

	unsafePath := filepath.Join(
		unsafeParent,
		"operator.sha256",
	)

	if err := os.WriteFile(
		unsafePath,
		[]byte(digest),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	reject("Non-private parent directory", unsafePath)

	ancestor := filepath.Join(dir, "unsafe-ancestor")

	if err := os.Mkdir(
		ancestor,
		0700,
	); err != nil {
		t.Fatal(err)
	}

	child := filepath.Join(ancestor, "private")

	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}

	ancestorPath := filepath.Join(
		child,
		"operator.sha256",
	)

	if err := os.WriteFile(
		ancestorPath,
		[]byte(digest),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	if err := os.Chmod(
		ancestor,
		0777,
	); err != nil {
		t.Fatal(err)
	}

	reject("Writable ancestor directory", ancestorPath)

	authorize, err = loadProviderAPIAuthorization(
		ctx,
		path,
	)

	if err != nil ||
		authorize == nil ||
		!authorize(request) {

		t.Fatal("Valid protected fixture recovery failed")
	}

	t.Log("Protected authorization filesystem boundary: PASS")
}
