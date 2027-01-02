//go:build minirehs_regions

package secvec_tests

import (
	"encoding/binary"
	"math"
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

// Use the production model loader, including validation of branches and
// float64 thresholds. Each change to the fixture requires a fresh compile.
func rankForestRecord(t testing.TB, magic string, width int, wide bool, bias float64, trees [][]secvec.RankNode) []byte {
	t.Helper()
	le := binary.LittleEndian
	data := le.AppendUint16([]byte(magic), uint16(width))
	data = le.AppendUint16(data, uint16(len(trees)))
	for _, x := range []float64{bias, 0, 0, 0} {
		data = le.AppendUint64(data, math.Float64bits(x))
	}
	for _, tree := range trees {
		if len(tree) > 255 {
			t.Fatal("too many nodes in fixture")
		}
		data = append(data, byte(len(tree)))
		for _, n := range tree {
			if wide {
				data = le.AppendUint16(data, n.Feature)
			} else {
				if n.Feature >= 255 && n.Feature != secvec.RankLeaf {
					t.Fatal("narrow split out of range")
				}
				data = append(data, byte(n.Feature))
			}
			data = le.AppendUint64(append(data, n.Left, n.Right), math.Float64bits(n.Value))
		}
	}
	return fieldSeal(data)
}

func loadRegionRanker(t testing.TB, bias float64, trees [][]secvec.RankNode) *secvec.HTTPRegionRanker {
	t.Helper()
	m, err := secvec.DecodeHTTPRegionRanker(rankForestRecord(t, "SVHRNK01", 88, false, bias, trees))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func rankRead(t testing.TB, m *secvec.HTTPRegionRanker, v []float32, pending bool) secvec.HTTPRankObservation {
	t.Helper()
	x, ok := m.InspectRank(v, pending)
	if !ok {
		t.Fatal("no rank observation")
	}
	return x
}

func rankBandRead(t testing.TB, m *secvec.HTTPRegionRanker, v []float32, pending bool) (float32, bool) {
	t.Helper()
	x := rankRead(t, m, v, pending)
	return x.BandScore, x.BandOK
}

func rankValue(t testing.TB, m *secvec.HTTPRegionRanker, v []float32, evidence float32) float32 {
	t.Helper()
	x, ok := m.RankPrefix(v, evidence, false)
	if !ok {
		t.Fatal("no field rank")
	}
	return x
}

func rankSigmoid(x float64) float64 {
	if x >= 0 {
		return 1 / (1 + math.Exp(-x))
	}
	a := math.Exp(x)
	return a / (1 + a)
}

func TestRankLayoutDetached(t *testing.T) {
	m, err := secvec.DefaultHTTPRegionRanker()
	if err != nil {
		t.Fatal(err)
	}
	before := m.Layout()
	other := m.Layout()
	other.Trees[0][0].Value++
	if len(other.Deferred) > 0 {
		other.Deferred[0].Upper++
	}
	for i := range other.Bands {
		b := &other.Bands[i]
		b.Score++
		if len(b.Guards) > 0 {
			b.Guards[0].Upper++
		}
		if b.Grid != nil {
			b.Grid[0][0]++
		}
	}
	if !reflect.DeepEqual(m.Layout(), before) {
		t.Fatal("snapshot aliases shared model")
	}
	var p [88]float32
	if _, ok := m.InspectRank(p[:87], false); ok {
		t.Fatal("short rank input")
	}
	if _, ok := m.RankPrefix(p[:87], 1, true); ok {
		t.Fatal("short full rank input")
	}
	for _, x := range []float32{0, 1, float32(math.NaN())} {
		p[secvec.DimSymbolDensity] = x
		a, ok := m.RankPrefix(p[:], .25, true)
		b, ok2 := m.RankPrefix(p[:], .25, false)
		if !ok || !ok2 || math.Float32bits(a) != math.Float32bits(b) {
			t.Fatal("full and optimized scores differ")
		}
	}
}
