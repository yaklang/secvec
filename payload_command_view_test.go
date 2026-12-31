package secvec

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestEncodedScalarLayers(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	hx := func(s string) string { return hex.EncodeToString([]byte(s)) }
	pct := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	const expr = "93 OR 14=7"
	for _, s := range []string{b64(b64(expr)), b64(hx(hx(expr))), b64(pct(expr)), pct(b64(expr)), b64(b64(b64(expr)))} {
		if p := encodedScalar([]byte(s)); p.family != ClassSQLi {
			t.Errorf("lost predicate on a complete layer %q", s)
		}
	}
	for _, s := range []string{
		hx(expr), pct(expr), b64(b64(b64(b64(expr)))), b64(b64("batch 33")), b64(hx("invoice|id")),
		b64(b64("93 OR")), b64(pct(expr) + "%Q0"), b64(hx(expr) + "2"), b64(b64(expr) + "\n"),
		b64("\x00" + expr), b64(b64("82490410")), b64("202712312359"), b64(hx("cost = 24")),
	} {
		if p := encodedScalar([]byte(s)); p.family != "" {
			t.Errorf("unexpected proof %v on %q", p, s)
		}
	}
	var dst [16]byte
	for _, s := range []string{"SWQ=\r\n", "SWQ==", "SWR=", "SWR", "SW_+", "SW/-", "SWQ=ZG8=", "++//"} {
		if got := fieldplan.ScalarTransfers().Base64([]byte(s)).Decode(dst[:]); got.Status == 0 && got.Written != 0 {
			t.Errorf("accepted noncanonical spelling %q", s)
		}
	}
}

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

func TestEncodedScalarDocumentLayer(t *testing.T) {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	const element = "\\u003cbase href='https://docs.example.invalid/reports/'\\x3e"
	for _, s := range []string{b64(element), b64(b64(element))} {
		if p := encodedScalar([]byte(s)); p.family != ClassXSS {
			t.Errorf("lost encoded element %q", s)
		}
	}
	for _, s := range []string{
		element, b64(b64(b64(element))), b64(element + "\\x3"),
		b64(element[:len(element)-1]), b64("Note: " + element), b64(element + "\\x00"),
		b64("\\u003cp>News</p>"), b64("\\x3cbase href='/local/'>"),
		b64("\\u003cbase href='https://example.invalid/\\u00XX'>"),
	} {
		if p := encodedScalar([]byte(s)); p.family != "" {
			t.Errorf("unexpected proof %v on %q", p, s)
		}
	}
}
