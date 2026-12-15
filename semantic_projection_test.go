package secvec

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Compare each possible single-coordinate consumer with the complete
// interpretation, including partial views and a token cut inside a word.
func TestSemanticProjectionCoordinates(t *testing.T) {
	groups := map[interpretationPlan][]int{}
	for j := range semanticWidth {
		k := interpretationDemand(uint16(j))
		groups[k] = append(groups[k], j)
	}
	for _, budget := range []int{0, 3} {
		o := rankInterpretationOptions(true)
		o.MaxTokens, o.FieldGrams = budget, true
		newState := func(o ragel.SyntaxOptions) *ragel.SyntaxState {
			s, err := ragel.NewSyntaxState(o, nil)
			if err != nil {
				t.Fatal(err)
			}
			return s
		}
		all := newState(o)
		for plan, indices := range groups {
			partial := o
			plan.observers(&partial)
			thin := newState(partial)
			for _, row := range []string{
				"", "a", "9", "book%20note+red", "sky%2520blue", "two éditions",
				"a%2", "a\\u0020b &amp; x", "ZW50cnk6IHJlY29yZCAxMjM=",
				"<p class='notice'>new</p>", "SELECT title FROM books WHERE id = 1",
				"for (let i of items) { log(i.name) }", `{"color":"blue","weight":2}`,
				"a\x00\xffb", strings.Repeat("cat &amp; dog ", 74),
			} {
				for _, s := range []*ragel.SyntaxState{all, thin} {
					s.Reset()
					s.Push([]byte(row[:len(row)/2]))
					s.Push([]byte(row[len(row)/2:]))
					s.Finish()
				}
				for mode := ragel.FieldIdentity; mode <= ragel.FieldHTMLReferences; mode++ {
					a, ok := all.FieldView(mode)
					b, has := thin.FieldView(mode)
					if !ok || !has || !reflect.DeepEqual(a.Summary, b.Summary) || *a.Grams != *b.Grams || *a.Profile != *b.Profile {
						t.Fatalf("plan %x mode %d budget %d changed observations for %q", plan, mode, budget, row)
					}
					var ref InterpretationVector
					var part semanticInput
					ref.project(&a)
					(*InterpretationVector)(part.values[:semanticWidth]).projectSelected(&b, plan)
					if plan.separated(&part, b.Profile) != (ref[4] > 0 && ref[6] > 0) {
						t.Fatalf("plan %x changed spacing for %q", plan, row)
					}
					for _, j := range indices {
						if math.Float32bits(ref[j]) != math.Float32bits(part.values[j]) {
							t.Fatalf("plan %x coordinate %d got %g want %g for mode %d %q", plan, j, part.values[j], ref[j], mode, row)
						}
					}
				}
			}
		}
	}
}

func TestSemanticResultDetached(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	ranker, err := DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	var worker PayloadWorker
	defer worker.Close()
	input := []byte("red+blue%20sky")
	first, _, err := worker.DetectSemanticResult(m, input, ranker)
	if err != nil || first.Syntax == nil || first.Confidence == nil {
		t.Fatal("missing observations", err)
	}
	syntax, confidence := *first.Syntax, *first.Confidence
	var next DetectionResult
	n := testing.AllocsPerRun(50, func() {
		next, _, err = worker.DetectSemanticResult(m, input, ranker)
	})
	if err != nil || n > 1 || !reflect.DeepEqual(first, next) {
		t.Fatalf("allocations %g, err %v, equal %t", n, err, reflect.DeepEqual(first, next))
	}
	*next.Syntax, *next.Confidence = DetectionSyntax{}, ClassConfidence{}
	if *first.Syntax != syntax || *first.Confidence != confidence {
		t.Fatal("observations alias a later result")
	}
}

// Use all seven consumers and interleave compact and compiled forests.
// Each score must match a fresh full projection, including keys first
// encountered in a scalar tree and used later in a compiled replica.
func TestSemanticBlockDemand(t *testing.T) {
	o := rankInterpretationOptions(true)
	o.FieldGrams = true
	sc, err := ragel.NewSyntaxState(o, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"", "sky%20blue+book", "a%252Fb", "(item, count)", "SELECT title FROM library WHERE id=4", strings.Repeat("世界 &amp; shop ", 75)} {
		sc.Reset()
		sc.Push([]byte(raw))
		sc.Finish()
		for mode := ragel.FieldIdentity; mode <= ragel.FieldHTMLReferences; mode++ {
			v, ok := sc.FieldView(mode)
			if !ok {
				t.Fatal(raw, mode)
			}
			var full [semanticWidth + semanticSelect]float32
			(*InterpretationVector)(full[:semanticWidth]).project(&v)
			var m PayloadSemanticRankModel
			for j := range m.columns {
				bit := uint16(84 + 21*j)
				m.columns[j] = bit
				full[semanticWidth+j] = float32(v.Grams[bit>>6] >> (bit & 63) & 1)
			}
			var prefix, seen semanticSeen
			x := semanticInput{view: &v}
			x.eager()
			var saved semanticInput
			for h, n := range []int{1, 8, 24, 9, 32, 8, 40} {
				if h == 3 {
					prefix = seen
					saved = x
				}
				f := &httpForest{width: semanticWidth, bias: 1.0 / 7}
				var grams *ragel.FieldGrams
				if h == 6 {
					f.width += semanticSelect
					seen = prefix
					x = saved
					grams = v.Grams
				}
				for i := 0; i < n; i++ {
					tree := make([]httpParamNode, 31)
					for j := range tree {
						if j < 15 {
							col := (h*109 + i*15 + j) % f.width
							if i < 2 && j == 0 {
								col = 19
							}
							tree[j] = httpParamNode{feature: uint16(col), left: uint8(2*j + 1), right: uint8(2*j + 2), value: float64((i+j)%5) / 16}
						} else {
							tree[j] = httpParamNode{feature: httpParamLeaf, value: float64(j-22+i) / 17}
						}
					}
					f.trees = append(f.trees, tree)
				}
				head := m.compile(f, &seen)
				if got, want := head.margin(&x, &m, grams), f.margin(full[:]); math.Float64bits(got) != math.Float64bits(want) {
					t.Fatalf("mode %d replica %d trees %d score=%g want %g", mode, h, n, got, want)
				}
				for _, tree := range f.trees {
					for _, node := range tree {
						j := node.feature
						if j == httpParamLeaf {
							continue
						}
						if math.Float32bits(x.values[j]) != math.Float32bits(full[j]) || head.fallback == nil && x.keys[j] != rankKey(full[j]) {
							t.Fatalf("mode %d replica %d feature %d got %g want %g", mode, h, j, x.values[j], full[j])
						}
					}
				}
			}
		}
	}
}
