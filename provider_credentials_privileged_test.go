package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"homepki.invalid/manager/providers/ucm"
)

type privilegedCredentialFixture struct {
	root       string
	ancestor   string
	directory  string
	credential string
}

func newPrivilegedCredentialFixture(
	t *testing.T,
) privilegedCredentialFixture {
	t.Helper()

	root, err := os.MkdirTemp(
		"/run",
		"homepki-f11c3-",
	)

	if err != nil {
		t.Fatal("Unable to create isolated root fixture")
	}

	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error("Unable to remove isolated fixture")
		}
	})

	ancestor := filepath.Join(root, "protected")
	directory := filepath.Join(ancestor, "credentials")

	for _, path := range []string{
		ancestor,
		directory,
	} {
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal("Unable to create protected directory")
		}
	}

	credential := filepath.Join(directory, "fixture")

	if err := os.WriteFile(
		credential,
		[]byte(syntheticProviderCredential+"\n"),
		0600,
	); err != nil {
		t.Fatal("Unable to create synthetic credential")
	}

	return privilegedCredentialFixture{
		root:       root,
		ancestor:   ancestor,
		directory:  directory,
		credential: credential,
	}
}

func countPrivilegedFixtureDescriptors(
	t *testing.T,
	root string,
) int {
	t.Helper()

	entries, err := os.ReadDir("/proc/self/fd")

	if err != nil {
		t.Fatal("Unable to inspect open descriptors")
	}

	count := 0

	for _, entry := range entries {
		target, err := os.Readlink(
			filepath.Join(
				"/proc/self/fd",
				entry.Name(),
			),
		)

		if err != nil {
			continue
		}

		if target == root ||
			strings.HasPrefix(target, root+"/") {

			count++
		}
	}

	return count
}

func TestProviderCredentialPrivilegedFilesystem(t *testing.T) {
	if os.Getenv("HOMEPKI_PRIVILEGED_TEST") != "1" {
		t.Skip("Explicit privileged qualification required")
	}

	if os.Geteuid() != 0 || os.Getegid() != 0 {
		t.Fatal("Qualification requires root:root")
	}

	ctx := context.Background()

	t.Run("valid_root_owned_credential", func(t *testing.T) {
		fixture := newPrivilegedCredentialFixture(t)

		calls := 0

		err := loadProviderCredential(
			ctx,
			fixture.directory,
			"fixture",
			func(data []byte) error {
				calls++

				if !bytes.Equal(
					data,
					[]byte(syntheticProviderCredential),
				) {
					t.Fatal("Credential content changed")
				}

				return nil
			},
		)

		if err != nil || calls != 1 {
			t.Fatal("Valid protected credential rejected")
		}

		if countPrivilegedFixtureDescriptors(
			t,
			fixture.root,
		) != 0 {
			t.Fatal("Protected retrieval leaked descriptors")
		}
	})

	t.Run("valid_root_owned_configuration", func(t *testing.T) {
		fixture := newPrivilegedCredentialFixture(t)

		path := filepath.Join(
			fixture.ancestor,
			"providers.json",
		)

		if err := os.WriteFile(
			path,
			[]byte(providerConfigFixture),
			0600,
		); err != nil {
			t.Fatal("Unable to create configuration fixture")
		}

		config, err := loadProviderConfig(
			ctx,
			path,
			false,
			emptyInfrastructureConfig(),
		)

		if err != nil ||
			len(config.Providers) != 1 ||
			config.Providers[0].ID != "ucm-lab" {

			t.Fatal("Valid root-owned configuration rejected")
		}
	})

	cases := []struct {
		name   string
		mutate func(privilegedCredentialFixture) error
	}{
		{
			"missing_credential",
			func(f privilegedCredentialFixture) error {
				return os.Remove(f.credential)
			},
		},
		{
			"incorrect_file_owner",
			func(f privilegedCredentialFixture) error {
				return os.Chown(f.credential, 65534, 0)
			},
		},
		{
			"incorrect_file_group",
			func(f privilegedCredentialFixture) error {
				return os.Chown(f.credential, 0, 65534)
			},
		},
		{
			"incorrect_directory_owner",
			func(f privilegedCredentialFixture) error {
				return os.Chown(f.directory, 65534, 0)
			},
		},
		{
			"incorrect_directory_group",
			func(f privilegedCredentialFixture) error {
				return os.Chown(f.directory, 0, 65534)
			},
		},
		{
			"incorrect_ancestor_owner",
			func(f privilegedCredentialFixture) error {
				return os.Chown(f.ancestor, 65534, 0)
			},
		},
		{
			"writable_ancestor",
			func(f privilegedCredentialFixture) error {
				return os.Chmod(f.ancestor, 0775)
			},
		},
		{
			"incorrect_private_directory_mode",
			func(f privilegedCredentialFixture) error {
				return os.Chmod(f.directory, 0755)
			},
		},
		{
			"broad_file_permissions",
			func(f privilegedCredentialFixture) error {
				return os.Chmod(f.credential, 0644)
			},
		},
		{
			"credential_symlink",
			func(f privilegedCredentialFixture) error {
				target := f.credential + "-original"

				if err := os.Rename(
					f.credential,
					target,
				); err != nil {
					return err
				}

				return os.Symlink(
					target,
					f.credential,
				)
			},
		},
		{
			"ancestor_symlink",
			func(f privilegedCredentialFixture) error {
				target := f.ancestor + "-original"

				if err := os.Rename(
					f.ancestor,
					target,
				); err != nil {
					return err
				}

				return os.Symlink(
					target,
					f.ancestor,
				)
			},
		},
		{
			"credential_directory_symlink",
			func(f privilegedCredentialFixture) error {
				target := f.directory + "-original"

				if err := os.Rename(
					f.directory,
					target,
				); err != nil {
					return err
				}

				return os.Symlink(
					target,
					f.directory,
				)
			},
		},
		{
			"credential_hardlink",
			func(f privilegedCredentialFixture) error {
				return os.Link(
					f.credential,
					f.credential+"-hardlink",
				)
			},
		},
		{
			"credential_fifo",
			func(f privilegedCredentialFixture) error {
				if err := os.Remove(
					f.credential,
				); err != nil {
					return err
				}

				return syscall.Mkfifo(
					f.credential,
					0600,
				)
			},
		},
		{
			"credential_is_directory",
			func(f privilegedCredentialFixture) error {
				if err := os.Remove(
					f.credential,
				); err != nil {
					return err
				}

				return os.Mkdir(
					f.credential,
					0700,
				)
			},
		},
		{
			"oversized_credential",
			func(f privilegedCredentialFixture) error {
				return os.WriteFile(
					f.credential,
					bytes.Repeat(
						[]byte("a"),
						providerCredentialMaxBytes+1,
					),
					0600,
				)
			},
		},
		{
			"empty_credential",
			func(f privilegedCredentialFixture) error {
				return os.Truncate(f.credential, 0)
			},
		},
		{
			"malformed_credential",
			func(f privilegedCredentialFixture) error {
				return os.WriteFile(
					f.credential,
					[]byte("first\nsecond"),
					0600,
				)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newPrivilegedCredentialFixture(t)

			if err := tc.mutate(fixture); err != nil {
				t.Fatal("Unable to prepare rejection fixture")
			}

			for i := 0; i < 16; i++ {
				err := loadProviderCredential(
					ctx,
					fixture.directory,
					"fixture",
					func([]byte) error {
						t.Fatal("Unsafe credential reached consumer")
						return nil
					},
				)

				if err != errProviderCredential {
					t.Fatal("Unsafe credential not rejected")
				}
			}

			if countPrivilegedFixtureDescriptors(
				t,
				fixture.root,
			) != 0 {
				t.Fatal("Failed retrieval leaked descriptors")
			}
		})
	}

	t.Run("repeated_successful_retrieval", func(t *testing.T) {
		fixture := newPrivilegedCredentialFixture(t)

		calls := 0

		for i := 0; i < 1024; i++ {
			err := loadProviderCredential(
				ctx,
				fixture.directory,
				"fixture",
				func(data []byte) error {
					calls++

					if !bytes.Equal(
						data,
						[]byte(syntheticProviderCredential),
					) {
						t.Fatal("Repeated credential changed")
					}

					return nil
				},
			)

			if err != nil {
				t.Fatal("Repeated protected retrieval failed")
			}
		}

		if calls != 1024 {
			t.Fatal("Incorrect successful retrieval count")
		}

		if countPrivilegedFixtureDescriptors(
			t,
			fixture.root,
		) != 0 {
			t.Fatal("Repeated retrieval leaked descriptors")
		}
	})

	t.Logf(
		"Independent filesystem rejection scenarios: %d",
		len(cases),
	)

	t.Log("Successful repeated retrievals: 1024")
	t.Log("Fixture descriptor leaks: 0")
	t.Log("PRIVILEGED FILESYSTEM QUALIFICATION: PASS")
}

func TestProviderCredentialUCMCompatibility(t *testing.T) {
	for _, raw := range []string{
		syntheticProviderCredential,
		syntheticProviderCredential + "\n",
	} {
		data := []byte(raw)

		err := resolveProviderCredential(
			context.Background(),
			defaultProviderCredentialDirectory,
			"ucm-readonly",
			func(context.Context, string, int64) ([]byte, error) {
				return data, nil
			},
			func(credential []byte) error {
				// Construction only. No network request.
				client, err := ucm.New(
					"https://localhost:8443",
					string(credential),
					nil,
				)

				if err != nil {
					return err
				}

				defer client.Close()

				return nil
			},
		)

		if err != nil {
			t.Fatal("Credential incompatible with UCM constructor")
		}

		assertProviderCredentialCleared(t, data)
	}

	t.Log("UCM synthetic credential compatibility: PASS")
}
