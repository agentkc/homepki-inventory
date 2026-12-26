package securefile

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// safeProtectedDirectory validates an opened directory.
//
// Every ancestor must be root-owned and must not permit
// group or other users to modify its directory entries.
//
// The immediate credential directory must additionally
// have exactly 0700 permissions.
func safeProtectedDirectory(
	stat *syscall.Stat_t,
	private bool,
) bool {
	if stat == nil ||
		stat.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
		stat.Uid != 0 ||
		stat.Gid != 0 {

		return false
	}

	mode := stat.Mode & 07777

	if private {
		return mode == 0700
	}

	// Reject writable group/other permissions and
	// special permission bits.
	return mode&07022 == 0
}

func checkProtectedDirectory(
	fd int,
	private bool,
) error {
	var stat syscall.Stat_t

	if err := syscall.Fstat(fd, &stat); err != nil {
		return ErrUnavailable
	}

	if !safeProtectedDirectory(&stat, private) {
		return ErrUnavailable
	}

	return nil
}

// OpenProtected opens a file beneath a root-owned,
// non-writable directory hierarchy.
//
// All directory checks are performed on descriptors.
// The immediate parent must have exactly 0700 permissions.
//
// Existing Open behavior remains unchanged.
//
// This policy assumes a trusted root administrator,
// kernel and underlying filesystem.
func OpenProtected(
	ctx context.Context,
	path string,
) (*os.File, error) {
	if ctx == nil {
		return nil, ErrUnavailable
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	if path == "" ||
		path == "/" ||
		!filepath.IsAbs(path) ||
		filepath.Clean(path) != path ||
		strings.ContainsRune(path, 0) {

		return nil, ErrUnavailable
	}

	parts := strings.Split(
		strings.TrimPrefix(path, "/"),
		"/",
	)

	// Do not allow a credential directly under /.
	if len(parts) < 2 {
		return nil, ErrUnavailable
	}

	const directoryFlags = syscall.O_RDONLY |
		syscall.O_DIRECTORY |
		syscall.O_NOFOLLOW |
		syscall.O_CLOEXEC

	dir, err := syscall.Open(
		"/",
		directoryFlags,
		0,
	)

	if err != nil {
		return nil, ErrUnavailable
	}

	defer func() {
		_ = syscall.Close(dir)
	}()

	if err := checkProtectedDirectory(
		dir,
		false,
	); err != nil {
		return nil, err
	}

	for index, part := range parts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if index == len(parts)-1 {
			fd, err := syscall.Openat(
				dir,
				part,
				syscall.O_RDONLY|
					syscall.O_NOFOLLOW|
					syscall.O_NONBLOCK|
					syscall.O_CLOEXEC,
				0,
			)

			if err != nil {
				return nil, ErrUnavailable
			}

			if err := ctx.Err(); err != nil {
				_ = syscall.Close(fd)
				return nil, err
			}

			return os.NewFile(
				uintptr(fd),
				"protected-file",
			), nil
		}

		next, err := syscall.Openat(
			dir,
			part,
			directoryFlags,
			0,
		)

		if err != nil {
			return nil, ErrUnavailable
		}

		private := index == len(parts)-2

		if err := checkProtectedDirectory(
			next,
			private,
		); err != nil {
			_ = syscall.Close(next)
			return nil, err
		}

		_ = syscall.Close(dir)

		dir = next
	}

	return nil, ErrUnavailable
}
