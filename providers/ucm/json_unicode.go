package ucm

import "unicode/utf8"

// readJSONHex4 decodes exactly four hexadecimal digits.
func readJSONHex4(data []byte) (uint16, bool) {
	if len(data) < 4 {
		return 0, false
	}

	var result uint16

	for _, ch := range data[:4] {
		result <<= 4

		switch {
		case ch >= '0' && ch <= '9':
			result |= uint16(ch - '0')

		case ch >= 'a' && ch <= 'f':
			result |= uint16(ch - 'a' + 10)

		case ch >= 'A' && ch <= 'F':
			result |= uint16(ch - 'A' + 10)

		default:
			return 0, false
		}
	}

	return result, true
}

// validJSONUnicode rejects malformed UTF-8 and unpaired
// escaped UTF-16 surrogates.
//
// This supplements JSON syntax validation rather than
// replacing the standard JSON decoder.
func validJSONUnicode(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}

	insideString := false

	for i := 0; i < len(data); i++ {
		switch data[i] {
		case '"':
			insideString = !insideString

		case '\\':
			if !insideString {
				continue
			}

			i++

			if i >= len(data) {
				return false
			}

			if data[i] != 'u' {
				continue
			}

			if len(data)-i < 5 {
				return false
			}

			first, ok := readJSONHex4(
				data[i+1 : i+5],
			)

			if !ok {
				return false
			}

			i += 4

			// A low surrogate cannot appear alone.
			if first >= 0xdc00 &&
				first <= 0xdfff {

				return false
			}

			// A high surrogate must immediately be
			// followed by an escaped low surrogate.
			if first >= 0xd800 &&
				first <= 0xdbff {

				if len(data)-i < 7 ||
					data[i+1] != '\\' ||
					data[i+2] != 'u' {

					return false
				}

				second, ok := readJSONHex4(
					data[i+3 : i+7],
				)

				if !ok ||
					second < 0xdc00 ||
					second > 0xdfff {

					return false
				}

				i += 6
			}
		}
	}

	return !insideString
}
