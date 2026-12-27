package secvec

import "github.com/yaklang/minirehs/ragel"

// A hex-only scalar can take the identifier path in HTTP. Decode only
// when its first byte would give a command a syntactic role. Digests,
// arbitrary binary data and a single decoded word are not evidence.
// Keep the decoded view local and the original field for attribution.
func encodedCommand(raw []byte) bool {
	// Do not infer hexadecimal encoding from a decimal identifier or
	// a six-digit colour value.
	if len(raw) < 8 || len(raw) > 384 || len(raw)&1 != 0 {
		return false
	}
	token := scalarTransfers.Hex(raw)
	if token.Kind() == ragel.NoTransfer {
		return false
	}
	var buf [192]byte
	f := token.Decode(buf[:])
	return f.Status == 0 && f.HexLetter && scalarTransfers.Allows(&f.Mask) && interruptedOperation(buf[:f.Written])
}
