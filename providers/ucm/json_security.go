package ucm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode"
)

const (
	maxJSONDepth  = 64
	maxJSONTokens = 500000
)

var ErrInvalidInventoryJSON = errors.New(
	"invalid or ambiguous UCM inventory JSON",
)

// foldJSONKey produces a canonical Unicode simple-fold
// representation for detecting case-insensitive field aliases.
func foldJSONKey(value string) string {
	return strings.Map(func(r rune) rune {
		lowest := r

		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {

			if next < lowest {
				lowest = next
			}
		}

		return lowest
	}, value)
}

// validateInventoryJSON rejects ambiguous objects before
// the standard decoder can overwrite duplicate fields.
//
// Unknown fields remain permitted for forward compatibility.
// Error messages never include upstream-controlled values.
func validateInventoryJSON(
	ctx context.Context,
	data []byte,
) error {
	if len(data) == 0 ||
		len(data) > maxBody ||
		!validJSONUnicode(data) {

		return ErrInvalidInventoryJSON
	}

	decoder := json.NewDecoder(
		bytes.NewReader(data),
	)

	decoder.UseNumber()

	tokens := 0

	readToken := func() (json.Token, error) {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		tokens++

		if tokens > maxJSONTokens {
			return nil, ErrInvalidInventoryJSON
		}

		return decoder.Token()
	}

	var walk func(int) error

	walk = func(depth int) error {
		if depth > maxJSONDepth {
			return ErrInvalidInventoryJSON
		}

		token, err := readToken()

		if err != nil {
			return err
		}

		delimiter, compound := token.(json.Delim)

		if !compound {
			return nil
		}

		switch delimiter {
		case '{':
			seen := make(map[string]struct{})

			for decoder.More() {
				keyToken, err := readToken()

				if err != nil {
					return err
				}

				key, ok := keyToken.(string)

				if !ok {
					return ErrInvalidInventoryJSON
				}

				folded := foldJSONKey(key)

				if _, exists := seen[folded]; exists {
					return ErrInvalidInventoryJSON
				}

				seen[folded] = struct{}{}

				if err := walk(depth + 1); err != nil {
					return err
				}
			}

			end, err := readToken()

			if err != nil || end != json.Delim('}') {
				return ErrInvalidInventoryJSON
			}

		case '[':
			for decoder.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}

			end, err := readToken()

			if err != nil || end != json.Delim(']') {
				return ErrInvalidInventoryJSON
			}

		default:
			return ErrInvalidInventoryJSON
		}

		return nil
	}

	if err := walk(1); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		return ErrInvalidInventoryJSON
	}

	if _, err := decoder.Token(); err != io.EOF {
		return ErrInvalidInventoryJSON
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}

	return nil
}
