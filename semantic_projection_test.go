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
