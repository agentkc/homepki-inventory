package providers

import (
	"encoding/json"
	"errors"
	"reflect"
	"time"
	"unicode/utf8"
)

const (
	MaxCanonicalRecordBytes = 256 * 1024

	MaxCanonicalInventoryBytes = 64 * 1024 * 1024

	MaxCanonicalStringBytes = 16 * 1024

	MaxCanonicalRecordStringBytes = 128 * 1024

	MaxCanonicalCollectionEntries = 1024

	maxCanonicalTraversalDepth = 24

	maxCanonicalTraversalNodes = 32768
)

var (
	ErrCanonicalResourceLimit = errors.New(
		"canonical certificate resource limit exceeded",
	)

	ErrCanonicalEncoding = errors.New(
		"invalid canonical certificate encoding",
	)
)

var canonicalTimeType = reflect.TypeOf(time.Time{})

type canonicalResourceCounter struct {
	stringBytes int

	nodes int
}

// inspect bounds the fixed canonical model before JSON
// serialization. Unknown field types fail closed.
//
// time.Time is treated as a bounded scalar rather than
// traversing its internal timezone implementation.
func (c *canonicalResourceCounter) inspect(
	value reflect.Value,
	depth int,
) error {
	if depth > maxCanonicalTraversalDepth {
		return ErrCanonicalResourceLimit
	}

	c.nodes++

	if c.nodes > maxCanonicalTraversalNodes {
		return ErrCanonicalResourceLimit
	}

	if !value.IsValid() {
		return ErrCanonicalEncoding
	}

	if value.Type() == canonicalTimeType {
		return nil
	}

	switch value.Kind() {
	case reflect.Pointer:
		if value.IsNil() {
			return nil
		}

		return c.inspect(
			value.Elem(),
			depth+1,
		)

	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			if err := c.inspect(
				value.Field(i),
				depth+1,
			); err != nil {
				return err
			}
		}

	case reflect.String:
		size := value.Len()

		if size > MaxCanonicalStringBytes ||
			size > MaxCanonicalRecordStringBytes-c.stringBytes {

			return ErrCanonicalResourceLimit
		}

		if !utf8.ValidString(value.String()) {
			return ErrCanonicalEncoding
		}

		c.stringBytes += size

	case reflect.Slice, reflect.Array:
		if value.Len() > MaxCanonicalCollectionEntries {
			return ErrCanonicalResourceLimit
		}

		for i := 0; i < value.Len(); i++ {
			if err := c.inspect(
				value.Index(i),
				depth+1,
			); err != nil {
				return err
			}
		}

	case reflect.Bool,
		reflect.Int,
		reflect.Int8,
		reflect.Int16,
		reflect.Int32,
		reflect.Int64,
		reflect.Uint,
		reflect.Uint8,
		reflect.Uint16,
		reflect.Uint32,
		reflect.Uint64,
		reflect.Float32,
		reflect.Float64:

		return nil

	default:
		return ErrCanonicalEncoding
	}

	return nil
}

// CanonicalRecordSize returns the compact JSON size
// of a resource-bounded certificate record.
//
// Resource validation is separate from semantic
// assessment validation.
func CanonicalRecordSize(
	record CertificateRecord,
) (int, error) {
	counter := canonicalResourceCounter{}

	if err := counter.inspect(
		reflect.ValueOf(record),
		0,
	); err != nil {
		return 0, err
	}

	encoded, err := json.Marshal(record)

	if err != nil {
		return 0, ErrCanonicalEncoding
	}

	if len(encoded) > MaxCanonicalRecordBytes {
		return 0, ErrCanonicalResourceLimit
	}

	return len(encoded), nil
}

// InventoryBudget accounts for the compact JSON
// representation of an entire inventory array.
//
// The zero value is an empty inventory budget.
// Use a separate budget for each inventory request.
type InventoryBudget struct {
	records int

	bytes int
}

func (b InventoryBudget) Records() int {
	return b.records
}

func (b InventoryBudget) Bytes() int {
	// Account for opening and closing array brackets.
	return b.bytes + 2
}

// Add rejects records exceeding either individual or
// aggregate limits. Failure leaves the budget unchanged.
func (b *InventoryBudget) Add(
	record CertificateRecord,
) error {
	if b == nil {
		return ErrCanonicalResourceLimit
	}

	if b.records >= MaxInventoryRecords {
		return ErrCanonicalResourceLimit
	}

	size, err := CanonicalRecordSize(record)

	if err != nil {
		return err
	}

	separator := 0

	if b.records > 0 {
		separator = 1
	}

	if size+separator >
		MaxCanonicalInventoryBytes-b.Bytes() {

		return ErrCanonicalResourceLimit
	}

	b.bytes += size + separator
	b.records++

	return nil
}
