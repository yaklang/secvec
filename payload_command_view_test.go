package secvec

import (
	"encoding/hex"
	"strings"
	"testing"
)

func TestEncodedCommandShape(t *testing.T) {
	encode := func(s string) string { return hex.EncodeToString([]byte(s)) }
	for _, op := range []string{"; pwd", "|\tuname -s", "&& whoami"} {
		s := encode(op)
		if !encodedCommand([]byte(s)) || !encodedCommand([]byte(strings.ToUpper(s))) {
			t.Errorf("lost command role %q", op)
		}
		for _, v := range []string{s[:len(s)-1], s + "0G", s + "00", s + encode(" book"), "00" + s} {
			if encodedCommand([]byte(v)) {
				t.Errorf("accepted partial or binary input %q", v)
			}
		}
	}
	for _, s := range []string{encode("whoami"), encode("&& id"), encode(";id"), encode("item|id"), "0000000000000000",
		"3b219f", "3beaddae0c4c4e96994652ffe29b6391", encode("; " + strings.Repeat(" ", 192) + "pwd")} {
		if encodedCommand([]byte(s)) {
			t.Errorf("ambiguous literal %q", s)
		}
	}
}
