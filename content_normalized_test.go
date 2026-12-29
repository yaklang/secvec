package secvec

import (
	"bytes"
	"math"
	"testing"
	"unicode/utf8"
)

func TestNormalizedContentModelIntegrity(t *testing.T) {
	if _, err := normalizedModel(); err != nil {
		t.Fatal(err)
	}
	b := bytes.Clone(normalizedWeights)
	b[len(b)-1] ^= 1
	for _, bad := range [][]byte{nil, contentWeights, b, b[:len(b)-1]} {
		if _, err := decodeContentLayout(bad, "SVCNM001", normalizedColumns[:]); err == nil {
			t.Fatal("accepted invalid normalized content model")
		}
	}
	if _, err := decodeContent(normalizedWeights); err == nil {
		t.Fatal("accepted normalized weights as a raw classifier")
	}
	var v NormalizedContentVector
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
		if len(b) == 0 || len(b) > summaryDecodeBytes {
			t.Skip()
		}
		e := getRulesEngine()
		w := e.acquireWorkspace()
		defer e.releaseWorkspace(w)
		opt := summaryStreamOptions(e, len(b))
		if _, err := e.prog.ScanStream(b, 0, opt, w.sc); err != nil {
			t.Fatal(err)
		}
		p := describeViews(e, w.sc, opt.MaxDecodeBytes, ContentCompact)
		data := w.sc.NormBytes()
		n := len(data)
		if p.NormalizedBytes != n || p.Incomplete {
			t.Fatal("coverage mismatch")
		}
		if n == 0 {
			if p.Normalized != (NormalizedContentVector{}) {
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
		var want NormalizedContentVector
		ratio := 1 / float32(n)
		want[0] = float32(math.Log2(float64(n+1)) / 32)
		want[1] = contentBit(utf8.Valid(data))
		want[2] = float32(alpha) * ratio
		want[3] = float32(digit) * ratio
		want[4] = float32(space) * ratio
		want[5] = float32(count[10]) * ratio
		want[22] = float32(punct) * ratio
		want[23] = float32(count['/']) * ratio
		want[24] = float32(high) * ratio
		want[25] = float32(vowel) / float32(max(1, alpha))
		for j, set := range []string{";", ",", "=", ":", "(){}[]", "<>", "'\"\x60", "\\", ".", "#*\x60", "$|&!+-"} {
			want[26+j] = contentBit(bytes.ContainsAny(data, set))
		}
		want[37] = contentBit(ctrl != 0)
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
