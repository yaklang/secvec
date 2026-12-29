package secvec_tests

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestRankInterpretationParity(t *testing.T) {
	for _, limit := range []int{0, 7, 64} {
		all := secvec.PayloadInterpretationOptions()
		for _, grid := range []bool{false, true} {
			rank := secvec.PayloadRankInterpretationOptions(grid)
			var states [2]*ragel.SyntaxState
			for i, o := range []ragel.SyntaxOptions{all, rank} {
				o.FieldGrams, o.MaxBytes = true, limit
				s, err := ragel.NewSyntaxState(o, nil)
				if err != nil {
					t.Fatal(err)
				}
				states[i] = s
			}
			for _, w := range []string{
				"plain", "hello%20world", "a+b%2520c", "a%2+", "Ymx1ZQ%3D%3D", "AAECAw==",
				`word\u0020word&amp;test`, "<a href='doc%20id'>example &amp; more</a>",
				`{"key":"value","tags":["one","two"]}`, "abc\x00\xff", strings.Repeat("a%20z%20mid%20tail", 120),
			} {
				var exported secvec.PayloadInterpretations
				var borrowed secvec.PayloadReadings
				for j, s := range states {
					s.Reset()
					s.Push([]byte(w))
					s.Finish()
					for i := range exported {
						v, ok := s.FieldView(ragel.FieldEncoding(i))
						if !ok {
							t.Fatal("missing view", i)
						}
						if j == 0 {
							exported[i], ok = secvec.ProjectInterpretation(v)
							if !ok {
								t.Fatal("projection", i)
							}
							continue
						}
						borrowed[i] = v
						projection, ok := secvec.ProjectInterpretation(v)
						if !ok {
							t.Fatal("rank view", i)
						}
						got := projection.Vector
						for z, x := range exported[i].Vector {
							if (grid || z < 352) && got[z] != x {
								t.Fatalf("limit %d grid %v lane %d feature %d", limit, grid, i, z)
							}
						}
					}
				}
				allModes, terminal := exported.Alternatives()
				var limited ragel.FieldSet
				for i := range exported {
					if (i == 0 || allModes&(1<<i) != 0) && !exported[i].Complete() {
						limited |= 1 << i
					}
				}
				if a, b, c := borrowed.Selection(); a != allModes || b != terminal || c != limited {
					t.Fatalf("selection %v %d %d %d vs %d %d %d", grid, a, b, c, allModes, terminal, limited)
				}
			}
		}
	}
}

func TestRankModelGrid(t *testing.T) {
	for _, i := range []int{0, 87, 88, 88 + 351, 88 + 352, 88 + 383, 88 + 384, 88 + 384 + 351, 88 + 384 + 352, len(secvec.PayloadViewVector{}) - 1} {
		m, err := secvec.DecodePayloadViewRankModel(viewSet(viewMember(uint16(i), 0)))
		want := i >= 88 && (i-88)%len(secvec.InterpretationVector{}) >= 352
		if err != nil || m.UsesGrid() != want {
			t.Fatal(i, err)
		}
	}
}

func TestMultiSegmentRankStillExportsEveryView(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	f, err := secvec.DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{bytes.Repeat([]byte("a"), 8192+1), bytes.Repeat([]byte("example paragraph.\n\n"), 1800)} {
		var slots int
		native, err := m.DetectPayloadWithGrams(b, func(v secvec.PayloadInterpretation, g ragel.FieldGrams) {
			if int(v.Encoding) != slots%len(secvec.PayloadInterpretations{}) {
				t.Fatal("interpretation order")
			}
			slots++
		})
		if err != nil || native.Segments < 2 || slots != native.Segments*len(secvec.PayloadInterpretations{}) {
			t.Fatal("export", native.Segments, slots, err)
		}
		d, q, err := m.DetectPayloadSemanticResult(b, f)
		if err != nil || q.Available || d.Syntax != nil || d.Coverage.Segments != native.Segments || !d.Coverage.Complete || d.RiskSource != secvec.PayloadSemanticRisk || d.Alert != native.Alert || d.Review != native.Review {
			t.Fatal("segmented inference", q, err)
		}
	}
}
