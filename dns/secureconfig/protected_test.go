package secureconfig

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestReadProtectedRejectsUnsafeHierarchy(t *testing.T) {
	dir, err := os.MkdirTemp(
		"/tmp",
		"homepki-credential-test-",
	)

	if err != nil {
		t.Fatal(err)
	}

	defer os.RemoveAll(dir)

	path := filepath.Join(dir, "credential")

	if err := os.WriteFile(
		path,
		[]byte("synthetic-credential"),
		0600,
	); err != nil {
		t.Fatal(err)
	}

	data, err := ReadProtected(
		context.Background(),
		path,
		4096,
	)

	if data != nil || err != ErrUnsafe {
		t.Fatal("Unsafe hierarchy accepted")
	}
}

func TestReadProtectedInvalidDependencies(t *testing.T) {
	data, err := ReadProtected(
		nil,
		"/etc/credentials/example",
		4096,
	)

	if data != nil || err != ErrUnsafe {
		t.Fatal("Nil context accepted")
	}

	data, err = readWithOpen(
		context.Background(),
		"/etc/credentials/example",
		4096,
		nil,
	)

	if data != nil || err != ErrUnsafe {
		t.Fatal("Nil opener accepted")
	}
}

func TestReadProtectedInvalidLimits(t *testing.T) {
	for _, limit := range []int64{
		-1,
		0,
		(1 << 20) + 1,
	} {
		data, err := ReadProtected(
			context.Background(),
			"/etc/credentials/example",
			limit,
		)

		if data != nil || err != ErrUnsafe {
			t.Fatal("Invalid protected read limit accepted")
		}
	}
}
