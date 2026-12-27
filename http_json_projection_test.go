package secvec

import (
	"bytes"
	"math/rand"
	"strings"
	"testing"

	"github.com/yaklang/secvec/morpheme"
)

func TestJSONKeyProjectionKeepsIdentity(t *testing.T) {
	var q jsonKeyProjection
	var b jsonMemberBindings
	for _, tc := range []struct{ src, decoded, mixed, alias string }{
		{"p\\u0430th", "pаth", "path", ""},
		{"\\u0070ath", "path", "", ""},
		{"p\\u0430\\nth", "pа\nth", "", ""},
		{"pаt\\u0068", "pаth", "", ""},
		{"\\u4e40type", "乀type", "", "@type"},
		{"\\u4e40Type", "乀Type", "", ""},
		{"\\u4e40typeX", "乀typeX", "", ""},
		{"\\u0040type", "@type", "", ""},
		{"\\uD800", "�", "", ""},
		{"\\uD83D\\uDCD9", "📙", "", ""},
		{strings.Repeat("b", 32) + "\\u0430", strings.Repeat("b", 32) + "а", "", ""},
	} {
		var g jsonGrammar
		g.value('{')
		raw := []byte("\"" + tc.src + "\":0")
		text, end := g.readProjectedString(raw, 0, nil, false, false, &q)
		if !q.projected || string(text) != tc.src || end != len(raw)-2 || g.bad || !q.facts.Escaped {
			t.Fatalf("%q projected=%v bytes=%q end=%d bad=%v", tc.src, q.projected, text, end, g.bad)
		}
		decoded := q.data[:q.facts.Bytes]
		b.projectedKey(&q)
		b.key(text, decoded, &g)
		if string(decoded) != tc.decoded || q.spelling.Exact != tc.alias || string(b.mixed[:b.mixedLen]) != tc.mixed {
			t.Fatalf("%q canonical=%q mixed=%q alias=%q", tc.src, decoded, b.mixed[:b.mixedLen], q.spelling.Exact)
		}
		if g.keySurrogate && b.name != nil || !g.keySurrogate && len(text) <= 6*morpheme.MaxVerifySpanBytes && !bytes.Equal(b.name, decoded) {
			t.Fatalf("wrong canonical identity for %q", tc.src)
		}
	}
	for _, in := range []string{"\\x41", "\\u00XY", strings.Repeat("k", 256) + "\\u0061"} {
		var g jsonGrammar
		g.value('{')
		g.readProjectedString([]byte("\""+in+"\""), 0, nil, false, false, &q)
		if q.projected {
			t.Fatal("partial or extended spelling exposed as complete")
		}
	}
}

// A permissive quote-boundary consumer does not validate JSON. Check
// that its end offsets are unchanged on log fragments and broken UTF-8.
func TestJSONPermissiveBoundaries(t *testing.T) {
	rng := rand.New(rand.NewSource(170))
	alphabet := []byte("ab\\\"\x00u\\5f\"é🚲\r\n")
	for i := 0; i < 6000; i++ {
		b := make([]byte, 1+rng.Intn(141))
		b[0] = '"'
		for z := 1; z < len(b); z++ {
			b[z] = alphabet[rng.Intn(len(alphabet))]
		}
		key, next := readJSONStringBytes(b, 0)
		j := 1
		for j < len(b) && b[j] != '"' {
			if b[j] == '\\' && j+1 < len(b) {
				j++
			}
			j++
		}
		if !bytes.Equal(key, b[1:j]) || next != min(j+1, len(b)) {
			t.Fatalf("boundary at %d for %q want %d", next, b, j)
		}
	}
}
