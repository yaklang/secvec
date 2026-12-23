package secvec

var scalarB64LUT = func() [256]uint16 {
	var t [256]uint16
	for i := range t {
		t[i] = 0x100
	}
	for i := 0; i < 26; i++ {
		t['A'+i] = uint16(i)
		t['a'+i] = uint16(26 + i)
	}
	for i := 0; i < 10; i++ {
		t['0'+i] = uint16(52 + i)
	}
	t['+'] = 62 | 0x40
	t['/'] = 63 | 0x40
	t['-'] = 62 | 0x80
	t['_'] = 63 | 0x80
	return t
}()

func isPrintableScalarByte(c byte) bool {
	return (c >= ' ' && c <= 126) || c == '\t'
}

// Decode only complete token encodings. Each step must shrink the
// spelling and yield printable data. No decoded view is pooled with
// another field, used as a negative signal, or retained for reporting.
func encodedScalar(raw []byte) scalarProof {
	if encodedCommand(raw) {
		return scalarProof{ClassCMDi, "encoded_command"}
	}
	if len(raw) < 8 || len(raw) > 344 {
		return scalarProof{}
	}
	var buf [2][258]byte
	b := raw
	sawBase64 := false
	for depth := 0; depth < 3; depth++ {
		if len(b) < 4 {
			break
		}
		dst := buf[depth&1][:]
		var n int
		var checkedPrintable bool
		markup := sawBase64 && b[0] == '\\'
		switch {
		case markup:
			// A complete byte-escaped token can occupy one of the
			// existing layers. Leave no unfinished escape for another
			// interpretation, and require an active document below.
			n = foldUnicodeHexEscapes(b, dst)
			if n < 8 || n == len(dst) || findByte(dst[:n], '\\') >= 0 || dst[0] != '<' || dst[n-1] != '>' {
				return scalarProof{}
			}
		case findByte(b, '%') >= 0:
			// Preserve plus in decoded data. At the transport boundary
			// leave ambiguous form separators to the field parser.
			if len(b) > len(dst) || !sawBase64 && findByte(b, '+') >= 0 {
				return scalarProof{}
			}
			view, ok := singlePercentDecodeUTF8(b, false, dst[:0])
			if !ok {
				return scalarProof{}
			}
			n = len(view)
		case sawBase64 && encodedHexWord(b, depth < 2):
			n = len(b) / 2
			for i := 0; i < n; i++ {
				dst[i] = decodeHexNibble(b[2*i])<<4 | decodeHexNibble(b[2*i+1])
			}
		default:
			n = printableASCIIBase64Token(b, dst)
			sawBase64 = true
			checkedPrintable = true
		}
		if n < 3 || n > maxNumericView || n >= len(b) {
			break
		}
		b = dst[:n]
		if !checkedPrintable {
			for _, c := range b {
				if !isPrintableScalarByte(c) {
					return scalarProof{}
				}
			}
		}
		if markup {
			if p := decodedScalarOperation(b); p.family == ClassXSS {
				return p
			}
			return scalarProof{}
		}
		if sawBase64 {
			if p := decodedScalarOperation(trimScalar(b)); p.family != "" {
				return p
			}
		}
	}
	return scalarProof{}
}

func encodedHexWord(b []byte, intermediate bool) bool {
	if len(b) < 6 || len(b)%2 != 0 {
		return false
	}
	letter := false
	for _, c := range b {
		if !isHexChar(c) {
			return false
		}
		letter = letter || !jsonDigit(c)
	}
	// Hex digits encoded as hex again can have an entirely decimal
	// spelling. Only admit that form as an intermediate representation
	// of another hex token, never as an operation or raw identifier.
	if !letter && intermediate && len(b)%4 == 0 {
		for i := 0; i < len(b); i += 2 {
			if !isHexChar(decodeHexNibble(b[i])<<4 | decodeHexNibble(b[i+1])) {
				return false
			}
		}
		return true
	}
	return letter
}

func printableBase64Token(b, dst []byte) int {
	return decodeStrictBase64Token(b, dst, false)
}

func printableASCIIBase64Token(b, dst []byte) int {
	return decodeStrictBase64Token(b, dst, true)
}

func decodeStrictBase64Token(b, dst []byte, requirePrintable bool) int {
	if len(b) < 4 || len(b) > 344 || len(b)%4 == 1 {
		return 0
	}
	if b[0] != 'C' && !(b[0] >= 'I' && b[0] <= 'Z' || b[0] >= 'a' && b[0] <= 'f') {
		return 0
	}
	src := b
	for n := 0; n < 2 && len(src) > 0 && src[len(src)-1] == '='; n++ {
		src = src[:len(src)-1]
	}
	if len(src) != len(b) && len(b)%4 != 0 {
		return 0
	}
	if len(src)%4 == 1 {
		return 0
	}
	decLen := (len(src) * 3) / 4
	if decLen > len(dst) {
		return 0
	}
	var alphaFlags uint16
	di, si := 0, 0
	for si+4 <= len(src) {
		u0, u1, u2, u3 := scalarB64LUT[src[si]], scalarB64LUT[src[si+1]], scalarB64LUT[src[si+2]], scalarB64LUT[src[si+3]]
		alphaFlags |= (u0 | u1 | u2 | u3) & 0x1c0
		if alphaFlags >= 0xc0 {
			return 0
		}
		v0, v1, v2, v3 := byte(u0&0x3f), byte(u1&0x3f), byte(u2&0x3f), byte(u3&0x3f)
		b0 := (v0 << 2) | (v1 >> 4)
		b1 := (v1 << 4) | (v2 >> 2)
		b2 := (v2 << 6) | v3
		if requirePrintable && (!isPrintableScalarByte(b0) || !isPrintableScalarByte(b1) || !isPrintableScalarByte(b2)) {
			return 0
		}
		dst[di], dst[di+1], dst[di+2] = b0, b1, b2
		di += 3
		si += 4
	}
	switch len(src) - si {
	case 2:
		u0, u1 := scalarB64LUT[src[si]], scalarB64LUT[src[si+1]]
		alphaFlags |= (u0 | u1) & 0x1c0
		if alphaFlags >= 0xc0 || (u1&0x0f) != 0 {
			return 0
		}
		b0 := byte((u0&0x3f)<<2 | (u1&0x3f)>>4)
		if requirePrintable && !isPrintableScalarByte(b0) {
			return 0
		}
		dst[di] = b0
		di++
	case 3:
		u0, u1, u2 := scalarB64LUT[src[si]], scalarB64LUT[src[si+1]], scalarB64LUT[src[si+2]]
		alphaFlags |= (u0 | u1 | u2) & 0x1c0
		if alphaFlags >= 0xc0 || (u2&0x03) != 0 {
			return 0
		}
		v0, v1, v2 := byte(u0&0x3f), byte(u1&0x3f), byte(u2&0x3f)
		b0 := (v0 << 2) | (v1 >> 4)
		b1 := (v1 << 4) | (v2 >> 2)
		if requirePrintable && (!isPrintableScalarByte(b0) || !isPrintableScalarByte(b1)) {
			return 0
		}
		dst[di], dst[di+1] = b0, b1
		di += 2
	}
	return di
}

func decodedScalarOperation(b []byte) scalarProof {
	if len(b) < 3 {
		return scalarProof{}
	}
	if interruptedOperation(b) || completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "encoded_command"}
	}
	if internalEndpoint(b, fetchDestination) {
		return scalarProof{ClassSSRF, "encoded_endpoint"}
	}
	if b[0] == '<' && (browserScalar(b) != "" || inlineBrowserAction(b)) {
		return scalarProof{ClassXSS, "encoded_markup"}
	}
	if role := templateOperation(b); role != "" {
		return scalarProof{ClassSSTI, role}
	}
	if transportedSQL(b, false) {
		return scalarProof{ClassSQLi, "encoded_statement"}
	}
	return scalarProof{}
}

// Fold ASCII byte escapes into the caller-owned destination. A full
// buffer must be treated as a potentially truncated result.
func foldUnicodeHexEscapes(src, dst []byte) int {
	n := 0
	for i := 0; i < len(src) && n < len(dst); i++ {
		if src[i] == '\\' && i+3 < len(src) {
			if (src[i+1] == 'u' || src[i+1] == 'U') && i+5 < len(src) && src[i+2] == '0' && src[i+3] == '0' {
				hi, ok1 := hexNibble(src[i+4])
				lo, ok2 := hexNibble(src[i+5])
				if ok1 && ok2 {
					dst[n] = (hi << 4) | lo
					n++
					i += 5
					continue
				}
			} else if src[i+1] == 'x' || src[i+1] == 'X' {
				hi, ok1 := hexNibble(src[i+2])
				lo, ok2 := hexNibble(src[i+3])
				if ok1 && ok2 {
					dst[n] = (hi << 4) | lo
					n++
					i += 3
					continue
				}
			}
		}
		dst[n] = src[i]
		n++
	}
	return n
}
