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
