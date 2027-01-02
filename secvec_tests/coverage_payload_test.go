//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

// This oracle has no dependency on the production byte classifier.
func coverageAlphabet(text string) (set [4]uint64) {
	for i := 0; i < len(text); i++ {
		value := text[i]
		set[value/64] |= uint64(1) << (value % 64)
	}
	return
}

func TestCoveragePayloadViewOrigins(t *testing.T) {
	for _, tc := range []struct {
		name          string
		view          ragel.GrammarView
		wire, decoded string
		prefix        int
	}{
		{"form", ragel.FormView, "blue+sky", "blue sky", 4},
		{"literal-plus", ragel.PercentView, "blue+sky", "blue+sky", 8},
		{"escaped-plus", ragel.FormView, "blue%2Bsky", "blue+sky", 4},
		{"unicode", ragel.PercentView, "tea%E8%8C%B6", "tea茶", 3},
		{"percent", ragel.PercentView, "sugar%25", "sugar%", 5},
		{"one-layer", ragel.PercentView, "blue%2520sky", "blue%20sky", 4},
		{"json-unicode", ragel.JSONView, "tea\\u8336", "tea茶", 3},
		{"json-pair", ragel.JSONView, "tea\\ud83c\\udf75", "tea🍵", 3},
		{"json-newline", ragel.JSONView, "green\\nblue", "green\nblue", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := vecplan.View(tc.view)
			got := observe(t, p, tc.wire, ragel.EvidenceOutput, true)
			d := got.facts.Derived
			if d.View != tc.view || d.Transform != 0 || d.Bytes != len(tc.decoded) || d.Mask != coverageAlphabet(tc.decoded) ||
				got.facts.Raw.Mask != coverageAlphabet(tc.wire) || got.facts.Raw.Bytes != len(tc.wire) {
				t.Errorf("declared transform differs: view=%d bytes=%d want=%d transform=%d", d.View, d.Bytes, len(tc.decoded), d.Transform)
			}
			if got.stats.JoinedBytes != tc.prefix || got.stats.MatcherSteps != len(tc.wire)+len(tc.decoded)-tc.prefix {
				t.Errorf("shared prefix length=%d want=%d matcher=%d", got.stats.JoinedBytes, tc.prefix, got.stats.MatcherSteps)
			}
			if !reflect.DeepEqual(observe(t, p, tc.wire, ragel.TreeOutput, false), got) {
				t.Error("split changed derived evidence or attribution")
			}
		})
	}
}

// The pair of surrounding quote tokens belongs to the decoded spelling.
// Raw spans cover the whole original escape at both ends.
func TestCoveragePayloadQuotedOrigins(t *testing.T) {
	for _, tc := range []struct {
		name  string
		view  ragel.GrammarView
		quote string
	}{
		{"raw", ragel.RawView, "\""},
		{"percent", ragel.PercentView, "%22"},
		{"form", ragel.FormView, "%22"},
		{"json", ragel.JSONView, "\\\""},
		{"unicode", ragel.JSONView, "\\u0022"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const prefix = "colour: "
			const body = "mint"
			wire := prefix + tc.quote + body + tc.quote + " end"
			got := observe(t, vecplan.View(tc.view), wire, ragel.TreeOutput, true)
			quotes := 0
			for _, e := range got.events {
				if e.Kind != ragel.GrammarQuoted || e.View != tc.view {
					continue
				}
				quotes++
				if e.Start != len(prefix) || e.End != len(prefix)+2+len(body) || e.RawStart != base+len(prefix) || e.RawEnd != base+len(wire)-4 {
					t.Errorf("quoted span detached: view=[%d,%d) wire=[%d,%d)", e.Start, e.End, e.RawStart, e.RawEnd)
				}
			}
			if quotes != 1 {
				t.Errorf("quoted terms=%d want one", quotes)
			}
		})
	}
}

func TestCoveragePayloadOperatorGaps(t *testing.T) {
	for _, tc := range []struct {
		name, wire       string
		view             ragel.GrammarView
		flag             ragel.GapFlags
		start, width, at int
	}{
		{"adjacent", "6+7", ragel.RawView, ragel.GapAdjacent, 1, 1, 1},
		{"space", "6 + 7", ragel.RawView, ragel.GapSpace, 2, 1, 2},
		{"line", "6\n+\n7", ragel.RawView, ragel.GapLine, 2, 1, 2},
		{"percent", "6%2B7", ragel.PercentView, ragel.GapEncoded, 1, 3, 1},
		{"form", "6+%2B+7", ragel.FormView, ragel.GapEncoded | ragel.GapSpace, 2, 3, 2},
		{"json", "6\\u002b7", ragel.JSONView, ragel.GapEncoded, 1, 6, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := observe(t, vecplan.View(tc.view), tc.wire, ragel.TreeOutput, true)
			v := x.facts.Raw
			if tc.view != ragel.RawView {
				v = x.facts.Derived
			}
			if v.Expr.Last != (ragel.Constant{Numerator: 13, Denominator: 1}) || v.Expr.Gaps&tc.flag != tc.flag || v.Expr.Reductions != 1 {
				t.Errorf("effective arithmetic gaps=%d want %d, constant=%+v", v.Expr.Gaps, tc.flag, v.Expr.Last)
			}
			n := 0
			for _, e := range x.events {
				if e.Kind != ragel.GrammarArithmetic || e.View != tc.view {
					continue
				}
				n++
				op := e.Operator
				if e.Op != ragel.Add || op.RawStart != base+tc.start || op.RawEnd != base+tc.start+tc.width || op.Start != tc.at || op.End != tc.at+1 ||
					e.Left <= 0 || e.Right <= 0 || e.Left >= e.Node || e.Right >= e.Node {
					t.Errorf("operator evidence lost source interval or operands: %+v", op)
				}
			}
			if n != 1 {
				t.Errorf("expected one arithmetic reduction, got %d", n)
			}
		})
	}
}

func TestCoveragePayloadWideWords(t *testing.T) {
	const width = 64
	word := strings.Repeat("a", width-1) + "z"
	words, err := ragel.JoinWords([]ragel.Word{{ID: 64, Text: word, Match: ragel.WordBoundary, FoldASCII: true, Class: 1}},
		[]ragel.Word{{ID: 64, Text: strings.ToUpper(word), Match: ragel.WordBoundary, FoldASCII: true, Class: 8}})
	if err != nil || len(words) != 1 {
		t.Fatal("valid maximum spelling did not merge", err)
	}
	if _, err = ragel.JoinWords([]ragel.Word{{ID: 64, Text: word + "z"}}); err == nil {
		t.Error("overlength dictionary word was accepted")
	}
	p, err := ragel.CompileSchema(ragel.Schema{Words: words})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, before, after string
		matches             bool
	}{
		{"exact", "", "", true}, {"late", strings.Repeat("b", 71) + " ", "!", true},
		{"word-before", "x", "", false}, {"numeric-after", "", "9", false}, {"unicode-before", "茶", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.before + strings.ToUpper(word) + tc.after
			for cut := 0; cut <= len(raw); cut++ {
				var s ragel.GrammarStream
				var events []ragel.GrammarEvent
				s.Reset(p, func(e ragel.GrammarEvent) { events = append(events, e) })
				f := commit(t, &s, 1, base, raw[:cut], raw[cut:])
				if f.Raw.Has(64) != tc.matches || len(events) > 1 || (len(events) == 1) != tc.matches {
					t.Fatalf("maximum word at cut=%d matched=%t events=%d", cut, f.Raw.Has(64), len(events))
				}
				if len(events) == 1 {
					e := events[0]
					if e.Kind != ragel.GrammarWord || e.Word != 64 || e.Class != 9 || e.RawStart != base+len(tc.before) || e.RawEnd != base+len(tc.before)+width {
						t.Fatalf("wide-word circular span changed at cut=%d", cut)
					}
				}
			}
		})
	}
}

// Catch hidden histogram truncation, count saturation and stale transitions
// without using any classifier to compute the reference result.
func TestCoveragePayloadHistogramEdges(t *testing.T) {
	for _, n := range []int{1, 2, 3, 15, 16, 31, 32, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511, 512, 513} {
		t.Run(strconv.Itoa(n), func(t *testing.T) {
			raw := strings.Repeat("a", n) + "b"
			reverse := "b" + strings.Repeat("a", n)
			small := [][]byte{[]byte(raw), []byte("27"), []byte(reverse), []byte("a"), []byte(raw)}
			got := sv.EmbedPayload2xBatch(small, make([]sv.PVec2x, len(small)))
			if len(got) != len(small) || got[0] != got[4] || got[1][sv.DimNumericPurity] != 1 || got[3][sv.DimShannonEntropy] != 0 {
				t.Fatal("short or repeated lane acquired stale counts")
			}
			q := 1 / float64(n+1)
			p := 1 - q
			h := -(q*math.Log2(q) + p*math.Log2(p)) / 8
			for _, i := range []int{0, 2, 4} {
				v := got[i]
				if math.Abs(float64(v[sv.DimShannonEntropy])-h) > 1e-6 || math.Abs(float64(v[sv.DimPayloadLenLog])-math.Log1p(float64(n+1))/math.Log(4097)) > 1e-6 {
					t.Errorf("histogram n=%d lane=%d entropy=%g want=%g", n, i, v[sv.DimShannonEntropy], h)
				}
				if v != sv.EmbedPayload2x(small[i]) || v.ToPVec() != sv.EmbedPayload(small[i]) {
					t.Fatalf("scalar and batch projections disagree in lane %d", i)
				}
			}
		})
	}
}

// In every case below the transform emits the original UTF-8 spelling
// byte for byte. A decoder may validate or buffer a scalar; this does not
// by itself require an additional pass through the word matcher.
func TestCoveragePayloadPlainUnicodeViews(t *testing.T) {
	for _, mode := range []struct {
		name string
		view ragel.GrammarView
	}{
		{"percent", ragel.PercentView}, {"form", ragel.FormView}, {"json", ragel.JSONView},
	} {
		t.Run(mode.name, func(t *testing.T) {
			p := vecplan.View(mode.view)
			for _, tc := range []struct{ name, s string }{
				{"ascii", "mint"}, {"two", "é"}, {"three", "茶"}, {"four", "🍵"}, {"middle", "a茶mint"}, {"two-letters", "茶茶"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					full := observe(t, p, tc.s, ragel.TreeOutput, false)
					if !reflect.DeepEqual(full, observe(t, p, tc.s, ragel.EvidenceOutput, true)) {
						t.Fatal("scalar split changed evidence or work")
					}
					n := len(tc.s)
					raw, derived := full.facts.Raw, full.facts.Derived
					if raw.Bytes != n || derived.Bytes != n || derived.Transform != 0 || raw.Mask != coverageAlphabet(tc.s) || derived.Mask != raw.Mask {
						t.Fatalf("unescaped Unicode did not retain its alphabet: raw=%d derived=%d status=%d", raw.Bytes, derived.Bytes, derived.Transform)
					}
					// Compare committed facts independently of matcher counters.
					// A view identifier is the only intended difference here.
					if derived.View != mode.view {
						t.Errorf("expected view %d, got %d", mode.view, derived.View)
					}
					derived.View = raw.View
					if derived != raw {
						t.Errorf("unescaped facts changed after normalizing the view ID, boundaries=%x/%x", raw.Boundaries, derived.Boundaries)
					}
					if full.stats.JoinedBytes != n || full.stats.MatcherSteps != n {
						t.Errorf("identity view raw=%d derived=%d joined=%d matcher=%d", n, full.stats.DerivedBytes, full.stats.JoinedBytes, full.stats.MatcherSteps)
					}
				})
			}
		})
	}
}

// Restrict the table to ordinary ASCII letters and a literal at sign.
// Both nibble cases must decode to the same byte using a fresh budget
// after each message. Invalid half-pairs cannot take a digit from the
// following physical field.
func TestCoveragePayloadPercentAlphabet(t *testing.T) {
	const upper = "0123456789ABCDEF"
	const lower = "0123456789abcdef"
	const values = "@ABCDEFGHIJKLMNO"
	for _, tc := range []struct {
		name string
		view ragel.GrammarView
	}{{"percent", ragel.PercentView}, {"form", ragel.FormView}} {
		t.Run(tc.name, func(t *testing.T) {
			p := vecplan.View(tc.view)
			var s ragel.GrammarStream
			for _, spelling := range []string{upper, lower} {
				for i := 0; i < len(values); i++ {
					s.Reset(p, nil)
					v := commit(t, &s, 1, base, "x%", "4", spelling[i:i+1], "y")
					expected := "x" + values[i:i+1] + "y"
					if v.Derived.Transform != 0 || v.Derived.Bytes != 3 || v.Derived.Mask != coverageAlphabet(expected) || v.RawEnd != base+5 {
						t.Errorf("wrong low nibble %d in view %d", i, tc.view)
					}
					if s.Stats().JoinedBytes != 1 || s.Stats().MatcherSteps != 7 {
						t.Errorf("escape prefix work differs at nibble %d", i)
					}
				}
			}
			for i, part := range []string{"tea%", "tea%4", "tea%4g", "tea%g4"} {
				s.Reset(p, nil)
				bad := commit(t, &s, 1, base, part)
				next := commit(t, &s, 2, bad.RawEnd+1, "1")
				if bad.Derived.Transform&(ragel.Invalid|ragel.Recovered) != ragel.Invalid|ragel.Recovered ||
					next.Status != 0 || next.Derived.Transform != 0 || next.Derived.Bytes != 1 || next.Derived.Mask != coverageAlphabet("1") || s.Stats().Fields != 2 {
					t.Errorf("malformed escape %d contaminated adjacent field or lacked status=%d", i, bad.Derived.Transform)
				}
			}
		})
	}
}
