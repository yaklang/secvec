package secvec

import (
	"math"
	"reflect"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

// Build two close classes without retaining any evaluation sample. Identical
// prototypes and neural heads differ only by the bias on class zero. A
// nonzero lexical projection just cancels that bias. Omitting the projection,
// applying it twice or using vector calibration changes the comparison.
func headTieFixture(t testing.TB, dim int) (*Model, PVec2x, []byte) {
	t.Helper()
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	if dim == 64 {
		m, err = m.Downgrade(dim)
		if err != nil {
			t.Fatal(err)
		}
	}
	raw := []byte("Day")
	n := len(m.Classes)
	q := &quantizedLexical{classes: n, scale: 0.25, weights: make([]int8, n*lexicalBuckets)}
	var f vecplan.LexicalKeys
	f.Collect(raw)
	k := f.Index[0]
	w := int8(4)
	if k>>15 != 0 {
		w = -w
	}
	q.weights[int(k&(lexicalBuckets-1))*n] = w
	var proj [64]float32
	q.ProjectResidualLogits(raw, proj[:n])
	if proj[0] == 0 {
		t.Fatal("empty projection")
	}
	m.lexical, m.logitFusion, m.dampLexical = q, true, false
	m.MLPTemp = 1
	clear(m.DeepV3.W3)
	clear(m.DeepV3.B3)
	clear(m.DeepV3.SubUnit)
	clear(m.TreeV3.LeafValues)
	m.TreeV3.ClassBias = make([]float32, n)
	m.vectorCal = &neuralCalibration{Temp: 1, Bias: make([]float32, n)}
	m.Classes[0].Meta = LookupClassMeta(ClassBenignAlphaIdent)
	m.Classes[1].Meta = LookupClassMeta(ClassSQLi)
	var v PVec2x
	v[0] = 1
	for i := range m.Classes {
		m.Classes[i].Prototypes = []Prototype{{UnitCenter: append([]float32(nil), v[:dim]...)}}
		if i >= 2 {
			m.TreeV3.ClassBias[i] = -25
			m.vectorCal.Bias[i] = -25
		}
	}
	m.TreeV3.ClassBias[0] = -proj[0] + 1e-6
	m.vectorCal.Bias[0] = -1e-6
	m.refreshProtoNormCache()
	return m, v, raw
}

func TestHeadTieParity(t *testing.T) {
	for _, dim := range []int{64, 128} {
		m, v, b := headTieFixture(t, dim)
		frames := [][]byte{b, b, nil, []byte("a"), b, []byte("x"), nil, b}
		vecs := make([]PVec2x, len(frames))
		var wire []byte
		ends := make([]uintptr, len(frames))
		for i, x := range frames {
			vecs[i] = v
			wire = append(wire, x...)
			ends[i] = uintptr(len(wire))
			if m.cFast != nil {
				var got, want [64]float32
				_, tie := m.cFast.runCFusedFastVerdict(v[:], dim, x, &got)
				m.projectLexical(x, &want, len(m.Classes))
				if tie != (len(x) != 1) || got != want {
					t.Fatalf("dim %d slot %d: tie %v, projection match %v", dim, i, tie, got == want)
				}
			}
			for _, explain := range []bool{false, true} {
				got := m.predictWithPayload(v[:], x, explain, true)
				want := m.predictWithPayload(v[:], x, explain, false)
				if got.Label != want.Label || got.Tier != want.Tier || math.Abs(float64(got.Confidence-want.Confidence)) >= 1e-5 ||
					len(x) != 1 && !reflect.DeepEqual(got, want) {
					t.Fatalf("dim %d slot %d explain %v: %v vs %v", dim, i, explain, got.Label, want.Label)
				}
			}
		}
		if m.predictWithPayload(v[:], b, false, true).Label == m.PredictFast2x(v).Label {
			t.Fatal("fixture does not distinguish vector and payload")
		}
		out := m.PredictFast2xBatch(vecs, nil)
		for i, p := range out {
			if !reflect.DeepEqual(p, m.PredictFast2x(v)) {
				t.Fatalf("dim %d slot %d vector cache", dim, i)
			}
		}
		if m.cFast != nil {
			for _, end := range []int{len(frames), 4, 1, len(frames)} {
				m.predictBatchViaC(vecs[:end], out[:end], wire, ends[:end])
				for i, p := range out[:end] {
					if !reflect.DeepEqual(p, m.predictWithPayload(v[:], frames[i], false, true)) {
						t.Fatalf("dim %d slot %d resumed batch", dim, i)
					}
				}
			}
		}
	}
}

func TestHeadTieFallback(t *testing.T) {
	m := Model{Space: SpacePayload, Classes: make([]ClassEntry, 4)}
	m.Classes[0].Meta.IsAttack = true
	m.Classes[2].Meta.IsAttack = true
	order := []int{0, 2, 3, 1}
	s := []float64{0.45, 0.15, 0.25, 0.15}
	if !m.nearHeadTie(order, s, 0.7) || m.nearHeadTie(order, s, 0.91) {
		t.Fatal("missed or unreachable benign fallback")
	}
	s[1] -= 0.01
	if m.nearHeadTie(order, s, 0.7) {
		t.Fatal("well separated")
	}
	m.Classes[2].Meta.IsAttack = false
	s[2] = s[0] - 1e-6
	if !m.nearHeadTie(order, s, 0.45) {
		t.Fatal("near tie at winner")
	}
}

type countingProjection struct {
	calls int
	q     LexicalResidualProjector
}

func (p *countingProjection) ProjectResidualLogits(raw []byte, out []float32) {
	p.calls++
	p.q.ProjectResidualLogits(raw, out)
}

func TestHeadTieProjectsOnce(t *testing.T) {
	m, v, raw := headTieFixture(t, 128)
	c := &countingProjection{q: m.lexical}
	m.lexical = c
	for _, explain := range []bool{false, true} {
		want := m.predictWithPayload(v[:], raw, explain, false)
		c.calls = 0
		got := m.predictWithPayload(v[:], raw, explain, true)
		if c.calls != 1 || !reflect.DeepEqual(got, want) {
			t.Fatalf("explain=%v calls=%d: %s vs %s", explain, c.calls, got.Label, want.Label)
		}
	}
}

// A tie returns the actual residual computed by the native head. Keep the
// two leading classes tied, then check every other column independently,
// including the overlap of the two vectorized blocks and any unused tail.
func TestLexicalProjectionWidths(t *testing.T) {
	if !hasCFastNN {
		t.Skip("native projection is disabled")
	}
	m, v, _ := headTieFixture(t, 128)
	m.TreeV3.ClassBias[0] = 1e-6
	for _, width := range []int{8, 16, 17, 23, 24, 25, 29, 32, 37, 64} {
		q := &quantizedLexical{classes: width, scale: .0013, weights: make([]int8, lexicalBuckets*width)}
		for i := range q.weights {
			if i%width >= 2 {
				q.weights[i] = int8((i*41+i/23)%255 - 127)
			}
		}
		m.lexical = q
		m.cFast = buildCFastModel(m)
		if m.cFast == nil {
			t.Fatalf("native head missing at width %d", width)
		}
		var buf [2051]byte
		for i := range buf {
			buf[i] = byte(i*29 + i/31)
		}
		check := func(raw []byte) {
			t.Helper()
			var got, want [64]float32
			_, tie := m.cFast.runCFusedFastVerdict(v[:], 128, raw, &got)
			if !tie {
				t.Fatalf("expected tie at width %d length %d", width, len(raw))
			}
			q.ProjectResidualLogits(raw, want[:m.DeepV3.OutClasses])
			for c, x := range got {
				// C may fuse the multiply-add where Go rounds twice.
				if math.IsNaN(float64(x)) || math.Abs(float64(x-want[c])) >= 1e-5 {
					t.Fatalf("width=%d length=%d class=%d got=%g want=%g", width, len(raw), c, x, want[c])
				}
			}
		}
		// Cover the whole byte table in three short, densely sampled
		// inputs. A long buffer alone only visits a subset of offsets.
		if width == 29 {
			for block := 0; block < 3; block++ {
				var raw [96]byte
				for i := range raw {
					raw[i] = byte(block*len(raw) + i)
				}
				check(raw[:])
			}
		}
		for _, size := range []int{1, 2, 3, 4, 5, 6, 17, 93, 97, 98, 99, 100, 129, 191, 192, 321, 2051} {
			check(buf[:size:size])
		}
		// The same width with many empty buckets exercises compaction
		// in both native kernels. Include an entirely empty index.
		for _, step := range []int{3, 0} {
			clear(q.weights)
			if step > 0 {
				for i := 0; i < lexicalBuckets; i += step {
					q.weights[i*width+2] = int8(i%37 - 18)
				}
			}
			q.indexRows()
			m.cFast = buildCFastModel(m)
			for _, size := range []int{3, 4, 5, 17, 98, 99, 129, 2051} {
				check(buf[:size:size])
			}
		}
	}
}
