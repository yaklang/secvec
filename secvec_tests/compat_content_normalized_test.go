package secvec_tests

import (
	"bytes"
	"math"
	"reflect"
	"testing"
	"unicode/utf8"

	"github.com/yaklang/secvec"
)

func TestNormalizedContentViews(t *testing.T) {
	model, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("SELECT%20name%20FROM%20books%20WHERE%20id%3D1%3B")
	full, err := secvec.EmbedContentViews(raw)
	if err != nil || full.NormalizedBytes != len("select name from books where id=1;") || full.Incomplete || full.Layers == 0 {
		t.Fatal("missing decoder output", err, full.NormalizedBytes, full.Layers)
	}
	plain, err := secvec.EmbedContent(raw)
	if err != nil || plain != full.Raw.Vector {
		t.Fatal("legacy projection changed", err)
	}
	scores, err := full.Normalized.Scores()
	if err != nil || scores[secvec.ContentSQL] < .5 || full.Normalized[14] != 1 || full.Normalized[26] != 1 || full.Normalized[28] != 1 {
		t.Fatal("missing query features", scores[secvec.ContentSQL], err)
	}
	want, err := model.DetectPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []secvec.ContentMode{secvec.ContentCompact, secvec.ContentDetailed} {
		count := 0
		got, err := model.DetectPayloadWithViews(raw, mode, func(off int, v secvec.ContentViews) {
			count++
			if off != 0 || v.Raw.Mode != mode || v.Normalized != full.Normalized || v.NormalizedBytes != full.NormalizedBytes || v.Incomplete {
				t.Fatal("segment differs from embedding")
			}
		})
		if err != nil || count != 1 || !reflect.DeepEqual(want, got) {
			t.Fatal("observation changed detection", err, count)
		}
	}
	if _, err := model.DetectPayloadWithViews(raw, secvec.ContentOff, func(int, secvec.ContentViews) {}); err == nil {
		t.Fatal("missing mode")
	}
	if _, err := model.DetectPayloadWithViews(raw, secvec.ContentCompact, nil); err == nil {
		t.Fatal("missing visitor")
	}
	for _, b := range [][]byte{[]byte("plain text"), bytes.Repeat(raw, 1000)} {
		p, err := secvec.EmbedContentViews(b)
		if err != nil || p.Incomplete != (len(b) > 8192) || p.NormalizedBytes != 0 || p.Normalized != (secvec.NormalizedContentVector{}) {
			t.Fatal("manufactured normalized view", err)
		}
		if _, err = p.Normalized.Scores(); err == nil {
			t.Fatal("scored unavailable view")
		}
	}
}

func TestNormalizedContentModelIntegrity(t *testing.T) {
	contentWeights := contentAsset(t, "content_v2.svc")
	normalizedWeights := contentAsset(t, "content_normalized.svc")
	probe := secvec.NormalizedContentVector{0: .2}
	if _, err := probe.Scores(); err != nil {
		t.Fatal(err)
	}
	b := bytes.Clone(normalizedWeights)
	b[len(b)-1] ^= 1
	for _, bad := range [][]byte{nil, contentWeights, b, b[:len(b)-1]} {
		if err := secvec.ValidateNormalizedClassifier(bad); err == nil {
			t.Fatal("accepted invalid normalized content model")
		}
	}
	if _, err := secvec.DecodeContentClassifier(normalizedWeights); err == nil {
		t.Fatal("accepted normalized weights as a raw classifier")
	}
	var v secvec.NormalizedContentVector
	v[0] = .2
	for _, x := range []float32{-1, 1.1, float32(math.NaN()), float32(math.Inf(1))} {
		v[39] = x
		if _, err := v.Scores(); err == nil {
			t.Fatal("accepted invalid normalized coordinate")
		}
	}
}

// Compare to an independent byte count in tests only. In production the
// projection has no access to the field bytes or to a second scan.
func FuzzNormalizedContent(f *testing.F) {
	for _, s := range []string{"%20", "%253B%252E", "a%20b ,;=:[ ]{}()+<>\"'\\.#*$|&!-", "你好%20café", "%FFa%00%09%0A", "&amp;", "A%20Z", "title%20" + string(bytes.Repeat([]byte("word "), 350))} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > secvec.ContentDecodeLimit {
			t.Skip()
		}
		var observation secvec.ContentObservation
		views, err := observation.ReadDerived(b, secvec.ContentCompact, false)
		if err != nil {
			t.Fatal(err)
		}
		p := observation.Views()
		data := views.Normalized
		n := len(data)
		if p.NormalizedBytes != n || p.Incomplete {
			t.Fatal("coverage mismatch")
		}
		if n == 0 {
			if p.Normalized != (secvec.NormalizedContentVector{}) {
				t.Fatal("empty decoder output")
			}
			return
		}
		var count [256]int
		for _, c := range data {
			count[c]++
		}
		var alpha, digit, vowel, punct, space, high, distinct, alphabet, ctrl int
		for c, q := range count {
			if q == 0 {
				continue
			}
			alphabet++
			switch {
			case c >= 128:
				high += q
			case c >= '0' && c <= '9':
				digit += q
			case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
				alpha += q
				if bytes.IndexByte([]byte("AEIOUaeiou"), byte(c)) >= 0 {
					vowel += q
				}
			case c == ' ' || c >= 9 && c <= 13:
				space += q
			case c < 32 || c == 127:
				ctrl += q
			default:
				punct += q
				distinct++
			}
		}
		var want secvec.NormalizedContentVector
		ratio := 1 / float32(n)
		want[0] = float32(math.Log2(float64(n+1)) / 32)
		want[1] = referenceContentBit(utf8.Valid(data))
		want[2] = float32(alpha) * ratio
		want[3] = float32(digit) * ratio
		want[4] = float32(space) * ratio
		want[5] = float32(count[10]) * ratio
		want[22] = float32(punct) * ratio
		want[23] = float32(count['/']) * ratio
		want[24] = float32(high) * ratio
		want[25] = float32(vowel) / float32(max(1, alpha))
		for j, set := range []string{";", ",", "=", ":", "(){}[]", "<>", "'\"\x60", "\\", ".", "#*\x60", "$|&!+-"} {
			want[26+j] = referenceContentBit(bytes.ContainsAny(data, set))
		}
		want[37] = referenceContentBit(ctrl != 0)
		want[38] = float32(distinct) * ratio
		want[39] = float32(alphabet) * ratio
		for j, x := range want {
			if j >= 6 && j < 22 {
				continue
			}
			if diff := math.Abs(float64(p.Normalized[j] - x)); !(diff < 1e-6) {
				t.Fatalf("normalized d%d %v want %v", j, p.Normalized[j], x)
			}
		}
		if _, err := p.Normalized.Scores(); err != nil {
			t.Fatal(err)
		}
	})
}

func BenchmarkNormalizedContentScores(b *testing.B) {
	p, err := secvec.EmbedContentViews([]byte("SELECT%20name%20FROM%20books%20WHERE%20id%3D1%3B"))
	if err != nil {
		b.Fatal(err)
	}
	if _, err = p.Normalized.Scores(); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := p.Normalized.Scores(); err != nil {
			b.Fatal(err)
		}
	}
}
