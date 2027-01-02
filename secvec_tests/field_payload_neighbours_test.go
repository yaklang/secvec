package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	sv "github.com/yaklang/secvec"
	"math"
	"strings"
	"testing"
)

// Per-group digests of complete 256d embeddings from the pre-switch API.
// A changed marker, boundary or quoting rule must preserve adjacent text.
func TestPayloadContextNeighbours(t *testing.T) {
	expected := map[string]string{
		"runtime":  "c1de370d186baf7acf73b385bdad3e212ca1e7929352f982e2777868e79d4f8e",
		"names":    "7d699d5743a13a2dcc9998d556f985a771550b7588816b66982b39f56280caed",
		"archives": "da11f17546c08a4d76be7aca19cab9ee00eda845c0436c630d7f4210760699db",
		"xml":      "b8ffe66af1e1ab3f6f64743570c7785e6c19a74bf5107ef5cce2b2f4a2a20e42",
		"nest":     "d40ad7ac756fa8f13a0a585753d5fc904099707dca7e86e7d8aa2b65c10cb176",
	}
	total := 0
	test := func(label string, prefix, mid, tail []string) {
		t.Run(label, func(t *testing.T) {
			h := sha256.New()
			var dst [1024]byte
			i := 0
			for _, p := range prefix {
				for _, m := range mid {
					for _, q := range tail {
						v := sv.EmbedPayload4x([]byte(p + m + q))
						if !sv.PayloadVectorAvailable(v[:]) {
							t.Fatalf("incomplete at %d", i)
						}
						for j, x := range v {
							binary.LittleEndian.PutUint32(dst[4*j:], math.Float32bits(x))
						}
						d := sha256.Sum256(dst[:])
						h.Write(d[:])
						i++
					}
				}
			}
			total += i
			if fmt.Sprintf("%x", h.Sum(nil)) != expected[label] {
				t.Errorf("changed context group %s (%d rows)", label, i)
			}
		})
	}

	test("runtime", []string{"", "A ", "\t", "Sample class ", "x_"}, []string{"Runtime.", "ORG.apache.commons.collections4.functors.", "catalog.", "legacy."}, []string{"CloneTransformer", "InvokerTransformer", "InstantiateFactory", "prototypeclonefactory", "ClonetransformerDocs", "\t", "prototypeclonefactory \n"})
	test("names", []string{"", " \t", "line 1\n", "Reference: ", "Header: "}, []string{"https://example.org/", "https://example.org/path?search=", "localhost", "file_1.txt", "(a&&b)", "[::1]", "user@example.org", strings.Repeat("https://example.com?a&b; ", 15), "image.jpg;type=png"}, []string{"", "?", "/a/b", " :20", "+ 4 and 5", "#editor", "docs", strings.Repeat("hello", 120)})
	test("archives", []string{"sample note about __halt_compiler. ", "a graphic: ", "archive: header. ", "regular asset."}, []string{"GBMB", "O:12:", "O:8:\"stdClass\":0:{}", " O:3:\"ice\":0:{}", " 123x:1234:8888", "o:2:\"bad\"", "item O:4:\"tree\":", " O:3:\"a01\":part "}, []string{" not real.", "GBMB", " ", " (1290 bytes)", "  \x02\x00\x00\x00GBMB"})
	test("xml", []string{"", "record: ", "<!DOCTYPE note [", "foo<!--", "~~\n"}, []string{"<!ENTITY product \"Pears\">", "<!ENTITY vendor 'Jack &amp; Jill'>", "<!ENTITY vendor \"Milk &amp; Bread &amp; Fruits\">", "<!ENTITY item 'berry'>", "<!ENTITY fruit SYSTEM \"local.rng\">", "<!ENTITY %note \"abc\">", "<!ENTITY ingredient ", "<!ENTITY 菜名 \"甘蓝\">", "<!ENTITY price \"cost &#37;\">", "<!ENTITY stamp \"07:12\">"}, []string{"", " -->", " ]><note>Hello.</note>", "<entry>&fruit;</entry>", " <!ENTITY two 'next'>", " and so on.", "\x00 "})
	test("nest", []string{"", "note: ", "plain text: "}, []string{strings.Repeat("[", 50), strings.Repeat("{}", 300), strings.Repeat("  a:%20z;", 300), strings.Repeat("quote name_1324 data='abc' ", 140), strings.Repeat("# This letter has no address.\n\n", 120)}, []string{"", "0", "34a;", "\t"})

	if total != 1070 {
		t.Fatal("lost fixture rows")
	}
}
