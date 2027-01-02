//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

// Compare every bit including the sign of zero. A length mismatch is a
// difference, even when the shorter vector is an intentional prefix in
// some other API. Callers specify the common schema explicitly.
func nextDifference(a, b []float32) int {
	for i := 0; i < min(len(a), len(b)); i++ {
		if math.Float32bits(a[i]) != math.Float32bits(b[i]) {
			return i
		}
	}
	if len(a) != len(b) {
		return min(len(a), len(b))
	}
	return -1
}

// The vector carries the byte distribution of the input spelling. Count
// bytes in ascending byte order, without a scanner, tokenizer or decoder.
func nextByteMetrics(s string) (float64, float64) {
	var count [256]int
	for i := 0; i < len(s); i++ {
		count[s[i]]++
	}
	h := 0.0
	for _, n := range count {
		if n > 0 {
			p := float64(n) / float64(len(s))
			h -= p * math.Log2(p)
		}
	}
	return h / 8, min(1, math.Log1p(float64(len(s)))/math.Log(4097))
}

func TestNextCoverageMixedText(t *testing.T) {
	cases := []struct{ name, s string }{
		{"identifier", "priceTotal"},
		{"ascii-neighbor", "price_Total2"},
		{"precomposed", "café"},
		{"decomposed", "cafe\u0301"},
		{"width", "茶ＡＢ１２"},
		{"unit", "12.5\u00a0kg"},
		{"thin-space", "1\u202f250.25"},
		{"emoji", "tea🍵white"},
		{"joiner", "a👩\u200d💻b"},
		{"line-pair", "商品\t数量\r\n茶\t21\r\n"},
		{"quoted-cells", "\"茶, 青\",\"café\"\r\n\"梨\",\"2\""},
		{"punctuation", "春夏，秋冬。Box-7"},
		{"plain-space", "  "},
		{"line-space", "\t\r\n"},
	}
	var a [4]sv.PVec
	var b [4]sv.PVec2x
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.s)
			inputs := [][]byte{raw, []byte("4096"), []byte("item(group(unit))"), raw}
			one := sv.EmbedPayload(raw)
			two := sv.EmbedPayload2x(raw)
			wide := sv.EmbedPayload4x(raw)
			str := sv.EmbedPayload2xString(tc.s)
			small := sv.EmbedPayloadBatch(inputs, a[:])
			large := sv.EmbedPayload2xBatch(inputs, b[:])
			if len(small) != len(inputs) || len(large) != len(inputs) {
				t.Fatal("lost an active batch lane")
			}
			if nextDifference(one[:], wide[:len(one)]) >= 0 || nextDifference(two[:], wide[:len(two)]) >= 0 || nextDifference(two[:], str[:]) >= 0 {
				t.Errorf("mixed text scalar, string and wide projections disagree")
			}
			for _, i := range []int{0, 3} {
				if nextDifference(one[:], small[i][:]) >= 0 || nextDifference(two[:], large[i][:]) >= 0 {
					t.Errorf("mixed text changed in repeated lane %d", i)
				}
			}
			if large[1][sv.DimNumericPurity] != 1 || large[2][sv.DimBracketNesting] != .28 {
				t.Error("ordinary text changed a neighboring numeric or nested lane")
			}
			entropy, length := nextByteMetrics(tc.s)
			if math.Abs(float64(wide[sv.DimPayloadLenLog])-length) > 1e-6 || math.Abs(float64(wide[sv.DimShannonEntropy])-entropy) > 1e-6 {
				t.Errorf("byte distribution changed at %d bytes, length=%g entropy=%g", len(raw), wide[sv.DimPayloadLenLog], wide[sv.DimShannonEntropy])
			}
			if string(raw) != tc.s {
				t.Fatal("projection mutated caller text")
			}
			checkExplanation(t, wide[:])
		})
	}
}

func TestNextCoverageByteOrder(t *testing.T) {
	// Equal multisets force the same length and entropy, but the order
	// changes. No equivalence is required of order-sensitive coordinates.
	for _, tc := range []struct{ a, b string }{
		{"aabbcccdeeeee", "edaccbeaceeeb"},
		{"a茶b茶éa🍵", "🍵é茶ab茶a"},
		{"box\t2\r\npear", "pear\r\n2\tbox"},
		{"(apple) (lime)", "(lime) (apple)"},
	} {
		ha, la := nextByteMetrics(tc.a)
		hb, lb := nextByteMetrics(tc.b)
		if ha != hb || la != lb {
			t.Fatal("invalid byte permutation fixture")
		}
		va := sv.EmbedPayload4x([]byte(tc.a))
		vb := sv.EmbedPayload4x([]byte(tc.b))
		if va[sv.DimPayloadLenLog] != vb[sv.DimPayloadLenLog] || va[sv.DimShannonEntropy] != vb[sv.DimShannonEntropy] ||
			math.Abs(float64(va[sv.DimShannonEntropy])-ha) > 1e-6 || math.Abs(float64(va[sv.DimPayloadLenLog])-la) > 1e-6 {
			t.Errorf("changing byte encounter order changed the length or entropy for %d bytes", len(tc.a))
		}
	}
}

func TestNextCoverageScalarWidths(t *testing.T) {
	// A final character can straddle a scanner block or arrive directly
	// at EOF. The same reusable input also crosses the length clamp.
	var input [4097]byte
	for _, width := range []int{7, 8, 9, 23, 24, 25, 47, 48, 49, 95, 96, 97, 255, 256, 257, 1023, 1024, 1025, 4095, 4096, 4097, 9} {
		t.Run(strconv.Itoa(width), func(t *testing.T) {
			for _, suffix := range []string{"Z", "é", "茶", "🍵"} {
				s := strings.Repeat("a", width-len(suffix)) + suffix
				copy(input[:], s)
				b := input[:width:width]
				entropy, length := nextByteMetrics(s)
				v := sv.EmbedPayload2x(b)
				if math.Abs(float64(v[sv.DimPayloadLenLog])-length) > 1e-6 || math.Abs(float64(v[sv.DimShannonEntropy])-entropy) > 1e-6 {
					t.Errorf("scalar tail width=%d octets=%d length=%g entropy=%g", width, len(suffix), v[sv.DimPayloadLenLog], v[sv.DimShannonEntropy])
				}
				u := sv.EmbedPayload2xString(s)
				if j := nextDifference(u[:], v[:]); j >= 0 {
					t.Errorf("tail changed string/byte coordinate %d at width %d", j, width)
				}
				var stream ragel.GrammarStream
				stream.Reset(vecplan.AnyText(), nil)
				f := commit(t, &stream, 1, base, s[:width-1], s[width-1:])
				if f.Raw.Bytes != width || f.Raw.Mask != coverageAlphabet(s) || f.RawEnd != base+width || stream.Stats().MatcherSteps != width || stream.Stats().IslandStarts != 0 {
					t.Errorf("terminal byte lost or processed twice at width %d, suffix=%d", width, len(suffix))
				}
			}
		})
	}
}

// Empty and whitespace-only inputs are distinct. A previously occupied
// output lane must not contribute even a sketch bit to an empty lane.
func TestNextCoverageEmptyLanes(t *testing.T) {
	var a [6]sv.PVec
	var b [6]sv.PVec2x
	empty := sv.EmbedPayload4x(nil)
	for turn, rows := range [][][]byte{
		{[]byte("tea"), []byte("34"), []byte("map(unit)"), []byte("茶"), []byte("30.1"), []byte("tea")},
		{nil, {}, []byte(" "), []byte("\t"), []byte("\r\n"), nil},
		{[]byte(" "), nil, {}, []byte("tea"), nil, []byte("34")},
		{nil, nil, nil, nil, nil, nil},
	} {
		small := sv.EmbedPayloadBatch(rows, a[:])
		large := sv.EmbedPayload2xBatch(rows, b[:])
		if len(small) != len(rows) || len(large) != len(rows) {
			t.Fatalf("empty lanes compacted on pass %d", turn)
		}
		for i, raw := range rows {
			scalar := sv.EmbedPayload2xString(string(raw))
			full := sv.EmbedPayload4x(raw)
			if nextDifference(small[i][:], full[:len(small[i])]) >= 0 || nextDifference(large[i][:], full[:len(large[i])]) >= 0 ||
				nextDifference(large[i][:], scalar[:]) >= 0 {
				t.Errorf("stale scalar or sketch coordinates in lane %d after pass %d", i, turn)
			}
			if len(raw) == 0 && (nextDifference(empty[:], full[:]) >= 0 || full[sv.DimShannonEntropy] != 0 || full[sv.DimPayloadLenLog] != 0 || full[sv.DimBracketNesting] != 0) {
				t.Errorf("nil and zero-width payloads disagree in lane %d pass %d", i, turn)
			}
			if len(raw) > 0 && full[sv.DimPayloadLenLog] <= 0 {
				t.Errorf("nonempty lane collapsed to empty at %d on pass %d", i, turn)
			}
		}
	}
}
