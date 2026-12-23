package secvec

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
	switch raw[0] {
	case '2', '3', '6', '7':
	default:
		return false
	}
	first := unhex(raw[0])<<4 | unhex(raw[1])
	switch first {
	case ';', '&', '|', '$', 0x60:
	default:
		return false
	}
	var decoded [192]byte
	decoded[0] = byte(first)
	hasLetter := !jsonDigit(raw[1])
	for i := 2; i < len(raw); i += 2 {
		a, b := unhex(raw[i]), unhex(raw[i+1])
		c := a<<4 | b
		if c < ' ' && c != '\t' || c > 126 {
			return false
		}
		hasLetter = hasLetter || b >= 10
		decoded[i/2] = byte(c)
	}
	return hasLetter && interruptedOperation(decoded[:len(raw)/2])
}
