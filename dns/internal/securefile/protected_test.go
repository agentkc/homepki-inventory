package securefile

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestProtectedDirectoryPolicy(t *testing.T) {
	cases := []struct {
		name    string
		mode    uint32
		uid     uint32
		gid     uint32
		private bool
		allowed bool
	}{
		{"root_0755", 0755, 0, 0, false, true},
		{"root_0750", 0750, 0, 0, false, true},
		{"root_0700", 0700, 0, 0, false, true},
		{"private_0700", 0700, 0, 0, true, true},
		{"private_0755", 0755, 0, 0, true, false},
		{"private_0750", 0750, 0, 0, true, false},
		{"private_0600", 0600, 0, 0, true, false},
		{"group_write", 0775, 0, 0, false, false},
		{"other_write", 0757, 0, 0, false, false},
		{"world_write", 0777, 0, 0, false, false},
		{"sticky_directory", 01777, 0, 0, false, false},
		{"setgid_directory", 02750, 0, 0, false, false},
		{"setuid_directory", 04700, 0, 0, true, false},
		{"nonroot_owner", 0700, 1000, 0, true, false},
		{"nonroot_group", 0700, 0, 1000, true, false},
		{"nonroot_ancestor", 0755, 1000, 0, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stat := syscall.Stat_t{
				Mode: syscall.S_IFDIR | tc.mode,
				Uid:  tc.uid,
				Gid:  tc.gid,
			}

			actual := safeProtectedDirectory(
				&stat,
				tc.private,
			)

			if actual != tc.allowed {
				t.Fatal("Incorrect directory security decision")
			}
		})
	}
}

func TestProtectedDirectoryInvalidType(t *testing.T) {
	if safeProtectedDirectory(nil, false) {
		t.Fatal("Nil directory metadata accepted")
	}

	for _, mode := range []uint32{
		syscall.S_IFREG,
		syscall.S_IFLNK,
		syscall.S_IFIFO,
		syscall.S_IFSOCK,
		syscall.S_IFCHR,
	} {
		stat := syscall.Stat_t{
			Mode: mode | 0700,
		}

		if safeProtectedDirectory(&stat, true) {
			t.Fatal("Non-directory accepted")
		}
	}
}

func TestProtectedDirectoryInvalidDescriptor(t *testing.T) {
	if err := checkProtectedDirectory(-1, true); err != ErrUnavailable {

		t.Fatal("Invalid descriptor accepted")
	}
}

func TestProtectedOpenInvalidPath(t *testing.T) {
	for _, path := range []string{
		"",
		"/",
		"/credential",
		"relative/credential",
		"/etc/../credential",
		"/etc//credential",
		"/etc/credential/",
		"/etc/credential\x00",
	} {
		file, err := OpenProtected(
			context.Background(),
			path,
		)

		if file != nil || err != ErrUnavailable {
			if file != nil {
				file.Close()
			}

			t.Fatal("Invalid protected path accepted")
		}
	}
}

func TestProtectedOpenCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(
		context.Background(),
	)

	cancel()

	file, err := OpenProtected(
		ctx,
		"/etc/homepki-inventory/credentials/example",
	)

	if file != nil ||
		!errors.Is(err, context.Canceled) {

		t.Fatal("Canceled protected open accepted")
	}

	file, err = OpenProtected(
		nil,
		"/etc/homepki-inventory/credentials/example",
	)

	if file != nil || err != ErrUnavailable {
		t.Fatal("Nil context accepted")
	}
}

func TestProtectedOpenUnsafeAncestor(t *testing.T) {
	dir, err := os.MkdirTemp(
		"/tmp",
		"homepki-protected-test-",
	)

	if err != nil {
		t.Fatal(err)
	}

	defer os.RemoveAll(dir)

	private := filepath.Join(dir, "credentials")

	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(private, "fixture")

	if err := os.WriteFile(
		path,
		[]byte("synthetic"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	// Even a private immediate parent cannot make an
	// untrusted ancestor such as /tmp acceptable.
	file, err := OpenProtected(
		context.Background(),
		path,
	)

	if file != nil {
		file.Close()
		t.Fatal("Unsafe ancestor accepted")
	}

	if err != ErrUnavailable {
		t.Fatal("Unsafe ancestor not rejected")
	}
}
