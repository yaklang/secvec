package secvec_tests

import (
	"math"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/vecplan"
)

// Build two close classes without retaining any evaluation sample. Identical
// prototypes and neural heads differ only by the bias on class zero. A
// nonzero lexical projection just cancels that bias. Omitting the projection,
// applying it twice or using vector calibration changes the comparison.
func headTieFixture(t testing.TB, dim int) (*secvec.Model, secvec.PVec2x, []byte) {
	t.Helper()
	m, err := secvec.DefaultPayloadModel()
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
	weights := make([]int8, n*vecplan.LexicalBuckets)
	var f vecplan.LexicalKeys
	f.Collect(raw)
	k := f.Index[0]
	w := int8(4)
	if k>>15 != 0 {
		w = -w
	}
	weights[int(k&(vecplan.LexicalBuckets-1))*n] = w
	q := residualTable(t, n, .25, weights)
	var proj [64]float32
	q.ProjectResidualLogits(raw, proj[:n])
	if proj[0] == 0 {
		t.Fatal("empty projection")
	}

	m.MLPTemp = 1
	clear(m.DeepV3.W3)
	clear(m.DeepV3.B3)
	clear(m.DeepV3.SubUnit)
	clear(m.TreeV3.LeafValues)
	m.TreeV3.ClassBias = make([]float32, n)
	bias := make([]float32, n)
	m.Classes[0].Meta = secvec.LookupClassMeta(secvec.ClassBenignAlphaIdent)
	m.Classes[1].Meta = secvec.LookupClassMeta(secvec.ClassSQLi)
	var v secvec.PVec2x
	v[0] = 1
	for i := range m.Classes {
		m.Classes[i].Prototypes = []secvec.Prototype{{UnitCenter: append([]float32(nil), v[:dim]...)}}
		if i >= 2 {
			m.TreeV3.ClassBias[i] = -25
			bias[i] = -25
		}
	}
	m.TreeV3.ClassBias[0] = -proj[0] + 1e-6
	bias[0] = -1e-6
	m = lexicalSnapshot(t, m, secvec.LexicalConfig{Projector: q, VectorTemperature: 1, VectorBias: bias})
	return m, v, raw
}

func TestHeadTieParity(t *testing.T) {
	for _, dim := range []int{64, 128} {
		m, v, b := headTieFixture(t, dim)
		frames := [][]byte{b, b, nil, []byte("a"), b, []byte("x"), nil, b}
		vecs := make([]secvec.PVec2x, len(frames))
		var wire []byte
		ends := make([]uintptr, len(frames))
		for i, x := range frames {
			vecs[i] = v
			wire = append(wire, x...)
			ends[i] = uintptr(len(wire))
			if m.InferenceKernels().Prepared {
				var got, want [64]float32
				probe := m.NativeLexical(v[:], x)
				if !probe.Available {
					t.Fatal("missing native observation")
				}
				got, want = probe.Saved, m.ProjectResidual(x)
				tie := probe.Tie
				if tie != (len(x) != 1) || got != want {
					t.Fatalf("dim %d slot %d: tie %v, projection match %v", dim, i, tie, got == want)
				}
			}
			for _, explain := range []bool{false, true} {
				got := m.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: x}, explain, false)
				want := m.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: x}, explain, true)
				if got.Label != want.Label || got.Tier != want.Tier || math.Abs(float64(got.Confidence-want.Confidence)) >= 1e-5 ||
					len(x) != 1 && !reflect.DeepEqual(got, want) {
					t.Fatalf("dim %d slot %d explain %v: %v vs %v", dim, i, explain, got.Label, want.Label)
				}
			}
		}
		if m.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: b}, false, false).Label == m.PredictFast2x(v).Label {
			t.Fatal("fixture does not distinguish vector and payload")
		}
		out := m.PredictFast2xBatch(vecs, nil)
		for i, p := range out {
			if !reflect.DeepEqual(p, m.PredictFast2x(v)) {
				t.Fatalf("dim %d slot %d vector cache", dim, i)
			}
		}
		if m.InferenceKernels().Prepared {
			for _, end := range []int{len(frames), 4, 1, len(frames)} {
				if !m.PredictNativeBatchInto(vecs[:end], out[:end], wire, ends[:end]) {
					t.Fatal("missing batch kernel")
				}
				for i, p := range out[:end] {
					if !reflect.DeepEqual(p, m.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: frames[i]}, false, false)) {
						t.Fatalf("dim %d slot %d resumed batch", dim, i)
					}
				}
			}
		}
	}
}

func TestHeadTieFallback(t *testing.T) {
	m := secvec.Model{Space: secvec.SpacePayload, Classes: make([]secvec.ClassEntry, 4)}
	m.Classes[0].Meta.IsAttack = true
	m.Classes[2].Meta.IsAttack = true
	order := []int{0, 2, 3, 1}
	s := []float64{0.45, 0.15, 0.25, 0.15}
	if !m.NeedsTieResolution(order, s, 0.7) || m.NeedsTieResolution(order, s, 0.91) {
		t.Fatal("missed or unreachable benign fallback")
	}
	s[1] -= 0.01
	if m.NeedsTieResolution(order, s, 0.7) {
		t.Fatal("well separated")
	}
	m.Classes[2].Meta.IsAttack = false
	s[2] = s[0] - 1e-6
	if !m.NeedsTieResolution(order, s, 0.45) {
		t.Fatal("near tie at winner")
	}
}

type countingProjection struct {
	calls int
	q     secvec.LexicalResidualProjector
}

func (p *countingProjection) ProjectResidualLogits(raw []byte, out []float32) {
	p.calls++
	p.q.ProjectResidualLogits(raw, out)
}

func TestHeadTieProjectsOnce(t *testing.T) {
	m, v, raw := headTieFixture(t, 128)
	q, ok := m.LexicalHead()
	if !ok {
		t.Fatal("missing residual")
	}
	c := &countingProjection{q: q}
	m = lexicalSnapshot(t, m, secvec.LexicalConfig{Projector: c})
	for _, explain := range []bool{false, true} {
		want := m.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: raw}, explain, true)
		c.calls = 0
		got := m.PredictSample(&secvec.Sample{VecSlice: v[:], RawPayload: raw}, explain, false)
		if c.calls != 1 || !reflect.DeepEqual(got, want) {
			t.Fatalf("explain=%v calls=%d: %s vs %s", explain, c.calls, got.Label, want.Label)
		}
	}
}

// A tie returns the actual residual computed by the native head. Keep the
// two leading classes tied, then check every other column independently,
// including the overlap of the two vectorized blocks and any unused tail.
func TestLexicalProjectionWidths(t *testing.T) {
	if !(&secvec.Model{}).InferenceKernels().Compiled {
		t.Skip("native projection is disabled")
	}
	m, v, _ := headTieFixture(t, 128)
	m.TreeV3.ClassBias[0] = 1e-6
	for _, width := range []int{8, 16, 17, 23, 24, 25, 29, 32, 37, 64} {
		weights := make([]int8, vecplan.LexicalBuckets*width)
		for i := range weights {
			if i%width >= 2 {
				weights[i] = int8((i*41+i/23)%255 - 127)
			}
		}
		q := residualTable(t, width, .0013, weights)
		kernel, ok := q.CompileKernel(m, true)
		if !ok {
			t.Fatalf("native head missing at width %d", width)
		}
		var buf [2051]byte
		for i := range buf {
			buf[i] = byte(i*29 + i/31)
		}
		check := func(raw []byte) {
			t.Helper()
			var got, want [64]float32
			obs := kernel.Inspect(v[:], raw)
			if !obs.Available {
				t.Fatal("missing native projection")
			}
			got = obs.Saved
			tie := obs.Tie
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
			clear(weights)
			if step > 0 {
				for i := 0; i < vecplan.LexicalBuckets; i += step {
					weights[i*width+2] = int8(i%37 - 18)
				}
			}
			q = residualTable(t, width, .0013, weights)
			kernel, ok = q.CompileKernel(m, false)
			if !ok {
				t.Fatal("indexed native projection unavailable")
			}
			for _, size := range []int{3, 4, 5, 17, 98, 99, 129, 2051} {
				check(buf[:size:size])
			}
		}
	}
}
