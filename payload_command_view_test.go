package secvec

import (
	"encoding/base64"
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

func TestEncodedScalarProof(t *testing.T) {
	for _, plain := range []string{"17 OR 3=17", "-43 AND 27=28"} {
		for _, codec := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
			text := codec.EncodeToString([]byte(plain))
			if proof := encodedScalar([]byte(text)); proof.family != ClassSQLi {
				t.Errorf("missing complete numeric predicate for %q", plain)
			}
			for _, broken := range []string{"@" + text, text + "!", text + "===", text[:4] + "\r\n" + text[4:]} {
				if proof := encodedScalar([]byte(broken)); proof.family != "" {
					t.Errorf("accepted incomplete encoding %q", broken)
				}
			}
		}
	}
	for _, plain := range []string{"invoice-91", "cost = 13", "17 OR", "SELECT sku FROM inventory", "phone: 555-0141", "mail;id", "42.250", "title | id", "notes\x00"} {
		if p := encodedScalar([]byte(base64.StdEncoding.EncodeToString([]byte(plain)))); p.family != "" {
			t.Errorf("unexpected proof for %q", plain)
		}
	}
}
