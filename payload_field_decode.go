package secvec

import "unicode/utf8"

func maskHas(m *[4]uint64, c byte) bool {
	return m[c>>6]&(uint64(1)<<(c&63)) != 0
}

// Case-preserving views may contain either ASCII case. The mask is a
// necessary condition only. Exact matching still decides the outcome.
func maskLetter(m *[4]uint64, lower byte) bool {
	return m[1]&(uint64(0x100000001)<<(lower-'a'+1)) != 0
}

func decodeHexNibble(c byte) byte {
	v, _ := hexNibble(c)
	return v
}

func singlePercentDecodeUTF8(raw []byte, queryPlus bool, dst []byte) ([]byte, bool) {
	if cap(dst) < len(raw) {
		if len(raw) > 16384 {
			return nil, false
		}
		dst = make([]byte, 0, len(raw))
	}
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if ch == '%' {
			if i+2 >= len(raw) || !isHexChar(raw[i+1]) || !isHexChar(raw[i+2]) {
				return nil, false
			}
			b := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			if (b < 0x20 && b != '\t' && b != '\n' && b != '\r') || b == 0x7f {
				return nil, false
			}
			dst = append(dst, b)
			i += 2
			continue
		}
		if queryPlus && ch == '+' {
			dst = append(dst, ' ')
			continue
		}
		if (ch < 0x20 && ch != '\t' && ch != '\n' && ch != '\r') || ch == 0x7f {
			return nil, false
		}
		dst = append(dst, ch)
	}
	if !utf8.Valid(dst) {
		return nil, false
	}
	return dst, true
}

func isSafeJSONUnicodeCodepoint(cp uint16) bool {
	if cp < 0x80 {
		b := byte(cp)
		return b >= 0x20 && b < 0x7f && !isASCIIAlphaByte(b) && !jsonDigit(b) &&
			b != '_' && b != '"' && b != '\'' && b != '`' && b != '\\'
	}
	if cp < 0x00a0 || cp == 0x00ad || cp == 0x061c || cp == 0x180e ||
		(cp >= 0x2000 && cp <= 0x200f) || (cp >= 0x2028 && cp <= 0x206f) || cp >= 0xd800 {
		return false
	}
	return true
}

// Benign proofs reject escapes that can introduce identifiers or
// change quoting. A positive grammar may consume the literal spelling
// of that same field. Never use the latter to suppress a decision.
func decodeJSONField(raw []byte, dst []byte, benign bool) ([]byte, bool) {
	if cap(dst) < len(raw) {
		if len(raw) > 16384 {
			return nil, false
		}
		dst = make([]byte, 0, len(raw))
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			dst = append(dst, raw[i])
			continue
		}
		if i+1 >= len(raw) {
			return nil, false
		}
		i++
		switch raw[i] {
		case '"', '\\', '/':
			dst = append(dst, raw[i])
		case 'b', 'f':
			if benign {
				return nil, false
			}
			if raw[i] == 'b' {
				dst = append(dst, '\b')
			} else {
				dst = append(dst, '\f')
			}
		case 'n':
			dst = append(dst, '\n')
		case 'r':
			dst = append(dst, '\r')
		case 't':
			dst = append(dst, '\t')
		case 'u':
			if i+4 >= len(raw) || !isHexChar(raw[i+1]) || !isHexChar(raw[i+2]) || !isHexChar(raw[i+3]) || !isHexChar(raw[i+4]) {
				return nil, false
			}
			hi := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			lo := (decodeHexNibble(raw[i+3]) << 4) | decodeHexNibble(raw[i+4])
			cp := (uint16(hi) << 8) | uint16(lo)
			// Escaped line separators are legal values in JSON. A positive
			// field grammar may bind them to a new token. They remain
			// ineligible for data-only or template exemptions.
			line := cp == '\r' || cp == '\n' || cp == '\b' || cp == '\f' || cp == 0x85 || cp == 0x2028 || cp == 0x2029
			format := cp == 0x00ad || (cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2060 && cp <= 0x2069)
			if !isSafeJSONUnicodeCodepoint(cp) && (benign || !line && !format && (cp < 0x20 || cp > 0x7e)) {
				return nil, false
			}
			dst = utf8.AppendRune(dst, rune(cp))
			i += 4
		default:
			return nil, false
		}
	}
	return dst, true
}
