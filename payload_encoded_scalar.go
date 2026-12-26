package secvec

import "encoding/base64"

var (
	strictRawStdB64 = base64.RawStdEncoding.Strict()
	strictRawURLB64 = base64.RawURLEncoding.Strict()
)

// Decode only complete token encodings. Each step must shrink the
// spelling and yield printable data. No decoded view is pooled with
// another field, used as a negative signal, or retained for reporting.
func encodedScalar(raw []byte) scalarProof {
	return encodedScalarMasked(raw, nil)
}

func encodedScalarMasked(raw []byte, m *[4]uint64) scalarProof {
	if encodedCommand(raw) {
		return scalarProof{ClassCMDi, "encoded_command"}
	}
	if len(raw) < 8 || len(raw) > 344 {
		return scalarProof{}
	}
	b := raw
	if eq := findByte(b, '='); eq >= 1 && eq <= 24 && eq+8 <= len(b) && b[eq+1] != '=' && isASCIIAlphaByte(b[0]) {
		validKey := true
		for _, kc := range b[1:eq] {
			if !sqlNameByte(kc) {
				validKey = false
				break
			}
		}
		if validKey {
			b = b[eq+1:]
		}
	}
	// Fast O(1) prefix gate avoiding 516-byte stack duffzero when the first layer cannot decode.
	if findByte(b, '%') < 0 {
		if len(b) < 4 || len(b) > 344 || len(b)%4 == 1 {
			return scalarProof{}
		}
		c0 := b[0]
		if c0 != 'C' && !(c0 >= 'I' && c0 <= 'Z' || c0 >= 'a' && c0 <= 'f') {
			return scalarProof{}
		}
		x, y := scalarBase64Digits[c0], scalarBase64Digits[b[1]]
		z, w := scalarBase64Digits[b[2]], scalarBase64Digits[b[3]]
		if x|y|z|w > 63 || !scalarPrintable(x<<2|y>>4) || !scalarPrintable(y<<4|z>>2) || !scalarPrintable(z<<6|w) {
			return scalarProof{}
		}
	} else if len(b) > 258 || findByte(b, '+') >= 0 {
		return scalarProof{}
	}
	var buf [2][258]byte
	sawBase64 := false
	for depth := 0; depth < 3; depth++ {
		if len(b) < 4 {
			break
		}
		dst := buf[depth&1][:]
		var n int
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
		case scalarHasPercent(b, depth, m):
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
			n = printableBase64Token(b, dst)
			sawBase64 = true
		}
		if n < 3 || n > maxNumericView || n >= len(b) {
			break
		}
		b = dst[:n]
		var dm [4]uint64
		for _, c := range b {
			if !scalarPrintable(c) {
				return scalarProof{}
			}
			dm[c>>6] |= uint64(1) << (c & 63)
		}
		if markup {
			if p := decodedScalarOperationMasked(b, &dm); p.family == ClassXSS {
				return p
			}
			return scalarProof{}
		}
		if sawBase64 {
			if p := decodedScalarOperationMasked(trimScalar(b), &dm); p.family != "" {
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

func scalarHasPercent(b []byte, depth int, m *[4]uint64) bool {
	if depth == 0 && m != nil {
		return maskHas(m, '%')
	}
	return findByte(b, '%') >= 0
}

var scalarBase64Digits = func() [256]byte {
	d := stdB64DecLUT
	d['-'], d['_'] = 62, 63
	return d
}()

func scalarPrintable(c byte) bool { return c == '\t' || (c >= ' ' && c <= '~') }

func printableBase64Token(b, dst []byte) int {
	if len(b) < 4 || len(b) > 344 || len(b)%4 == 1 {
		return 0
	}
	if b[0] != 'C' && !(b[0] >= 'I' && b[0] <= 'Z' || b[0] >= 'a' && b[0] <= 'f') {
		return 0
	}
	// A usable layer must decode to at least three printable bytes.
	// Reject impossible first groups before checking the entire alphabet.
	x, y := scalarBase64Digits[b[0]], scalarBase64Digits[b[1]]
	z, w := scalarBase64Digits[b[2]], scalarBase64Digits[b[3]]
	if x|y|z|w > 63 || !scalarPrintable(x<<2|y>>4) || !scalarPrintable(y<<4|z>>2) || !scalarPrintable(z<<6|w) {
		return 0
	}
	src := b
	for n := 0; n < 2 && len(src) > 0 && src[len(src)-1] == '='; n++ {
		src = src[:len(src)-1]
	}
	if len(src) < 4 || len(src)%4 == 1 || len(src) != len(b) && len(b)%4 != 0 {
		return 0
	}
	codec := strictRawStdB64
	for _, c := range src {
		if c == '-' || c == '_' {
			codec = strictRawURLB64
			continue
		}
		if !isBase64AlphaNum(c) && c != '+' && c != '/' {
			return 0
		}
	}
	if codec.DecodedLen(len(src)) > len(dst) {
		return 0
	}
	n, err := codec.Decode(dst, src)
	if err != nil {
		return 0
	}
	return n
}

func decodedScalarOperation(b []byte) scalarProof {
	return decodedScalarOperationMasked(b, nil)
}

func decodedScalarOperationMasked(b []byte, m *[4]uint64) scalarProof {
	if len(b) < 3 {
		return scalarProof{}
	}
	if interruptedOperationMasked(b, m) || completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "encoded_command"}
	}
	if (m == nil || m[0]&(1<<':'|1<<'/') != 0 || m[1]&(1<<('\\'&63)) != 0) && internalEndpoint(b, fetchDestination) {
		return scalarProof{ClassSSRF, "encoded_endpoint"}
	}
	if b[0] == '<' && (browserScalar(b) != "" || inlineBrowserAction(b)) {
		return scalarProof{ClassXSS, "encoded_markup"}
	}
	if role := templateOperation(b); role != "" {
		return scalarProof{ClassSSTI, role}
	}
	if (m == nil || (m[0]&(1<<':'|1<<'"') == (1<<':'|1<<'"') && (maskLetter(m, 'o') || maskLetter(m, 'c')))) &&
		matchPHPSerializedObject(b) {
		return scalarProof{ClassDeserialization, "encoded_php_object"}
	}
	if m != nil {
		if ser, _, _ := matchHexOrLatin1JavaStreamState(b, *m, true); ser != 0 {
			return scalarProof{ClassDeserialization, "encoded_hex_java_stream"}
		}
	} else if ser, _, _ := matchHexOrLatin1JavaStreamState(b, [4]uint64{}, false); ser != 0 {
		return scalarProof{ClassDeserialization, "encoded_hex_java_stream"}
	}
	if ser, _, _ := peelCleanBase64DeserWithFixedState(b, false, allFixedPrefixBits); ser != 0 {
		return scalarProof{ClassDeserialization, "double_base64_serialized_stream"}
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
