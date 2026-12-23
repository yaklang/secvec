package secvec

import "encoding/base64"

// Normalize one complete, canonical encoding. A projection on an
// identifier path and a regular scanner must require the same evidence.
// Do not decode substrings of a longer token or keep decoded field data.
func encodedScalar(raw []byte) scalarProof {
	if encodedCommand(raw) {
		return scalarProof{ClassCMDi, "encoded_command"}
	}
	if len(raw) < 8 || len(raw) > 344 || len(raw)%4 == 1 {
		return scalarProof{}
	}
	// Only printable inputs starting with a plausible argument can
	// satisfy any of the grammars below.
	if raw[0] != 'C' && !(raw[0] >= 'I' && raw[0] <= 'Z' || raw[0] >= 'a' && raw[0] <= 'f') {
		return scalarProof{}
	}
	var buf [258]byte
	src := raw
	for n := 0; n < 2 && len(src) > 0 && src[len(src)-1] == '='; n++ {
		src = src[:len(src)-1]
	}
	if len(src) != len(raw) && len(raw)%4 != 0 {
		return scalarProof{}
	}
	for _, c := range src {
		if !isBase64AlphaNum(c) && c != '+' && c != '/' {
			return scalarProof{}
		}
	}
	n, err := base64.RawStdEncoding.Strict().Decode(buf[:], src)
	if err != nil || n < 4 || n > maxNumericView {
		return scalarProof{}
	}
	b := buf[:n]
	for _, c := range b {
		if c < ' ' && c != '\t' || c > 126 {
			return scalarProof{}
		}
	}
	b = trimScalar(b)
	if len(b) < 4 {
		return scalarProof{}
	}
	if interruptedOperation(b) || completeLaunchBytes(b) {
		return scalarProof{ClassCMDi, "encoded_command"}
	}
	if internalEndpoint(b, fetchDestination) {
		return scalarProof{ClassSSRF, "encoded_endpoint"}
	}
	if b[0] == '<' && browserScalar(b) != "" {
		return scalarProof{ClassXSS, "encoded_markup"}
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
