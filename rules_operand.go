package secvec

// The reducers pass only the current bounded token, never a concatenated
// stream. Each delimiter consumes a single prefix. Subsequent operands
// start at rest, so quoted text or another field cannot supply the suffix.
func takeOperand(token []byte, sep byte) (value, rest []byte, ok bool) {
	if i := findByte(token, sep); i >= 0 {
		return token[:i], token[i+1:], true
	}
	return token, nil, false
}

func operandStarts(token []byte, head string) bool {
	return len(token) >= len(head) && string(token[:len(head)]) == head
}

func withoutTerminator(b []byte) []byte {
	if n := len(b); n != 0 && b[n-1] == ';' {
		return b[:n-1]
	}
	return b
}
