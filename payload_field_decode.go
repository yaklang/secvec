package secvec

import "unicode/utf8"

func maskHas(m *[4]uint64, c byte) bool {
	return m[c>>6]&(uint64(1)<<(c&63)) != 0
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
