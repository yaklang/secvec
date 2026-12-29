//go:build minirehs_regions

package secvec_tests

import (
	"crypto/sha256"
	"encoding/binary"
	"math"
	"testing"

	sv "github.com/yaklang/secvec"
)

// Supply caller-owned, deliberately dirty output slots. Every coordinate
// of a full lane and of a shorter tail must be overwritten. The digest is
// for comparing the two independent builds only, never a golden vector.
func TestCoverageBackendVectorReadouts(t *testing.T) {
	inputs := []string{"2048", "mint", "price(a)", "price(tax(a))", "茶", "15.75", "leaf_1", "mint", "2048"}
	var a [9]sv.PVec
	var b [9]sv.PVec2x
	for i := range a {
		for k := range a[i] {
			a[i][k] = float32(math.NaN())
		}
		for k := range b[i] {
			b[i][k] = float32(math.NaN())
		}
	}
	var ws sv.FlowWorkspace
	h := sha256.New()
	n := 0
	add := func(v []float32) {
		t.Helper()
		var bits [4]byte
		for i, value := range v {
			if math.IsInf(float64(value), 0) || math.IsNaN(float64(value)) {
				t.Fatalf("invalid coordinate %d of readout %d", i, n)
			}
			binary.LittleEndian.PutUint32(bits[:], math.Float32bits(value))
			h.Write(bits[:])
		}
		n++
	}
	for _, width := range []int{9, 1, 8, 7, 9} {
		batch := make([][]byte, width)
		for i := range batch {
			batch[i] = []byte(inputs[(i+width)%len(inputs)])
		}
		first := sv.EmbedPayloadBatch(batch, a[:width])
		second := sv.EmbedPayload2xBatch(batch, b[:width])
		if len(first) != width || len(second) != width {
			t.Fatalf("active vector counts=%d/%d, want %d", len(first), len(second), width)
		}
		for i, text := range batch {
			wide := sv.EmbedPayload4x(text)
			for j := range second[i] {
				want := math.Float32bits(wide[j])
				if math.Float32bits(second[i][j]) != want || j < len(first[i]) && math.Float32bits(first[i][j]) != want {
					t.Fatalf("reused batch width %d lane %d changed nested coordinate %d", width, i, j)
				}
			}
			for j := sv.Dim2xHasHTTPCtx; j < sv.Dim4xWideSketchStart; j++ {
				if wide[j] != 0 {
					t.Fatalf("payload acquired context coordinate %d", j)
				}
			}
			checkExplanation(t, wide[:])
			add(first[i][:])
			add(second[i][:])
			add(wide[:])
		}
	}
	for _, s := range inputs {
		body := "{\"label\":\"" + s + "\"}"
		wire := post("application/json", body)
		got := coverageDissect(t, &ws, wire, "")
		add(got.Flow[:])
		seen := 0
		for _, f := range got.Fields {
			if f.Location != sv.LocBody {
				continue
			}
			seen++
			if f.Value != s || f.Field[sv.Dim2xParamLocCode] != .6 || f.Field[sv.Dim2xHasHTTPCtx] != 1 {
				t.Fatal("JSON string failed to reach its own parameter slot")
			}
			payload := sv.EmbedPayload2xString(s)
			for j := 0; j < sv.Dim2xHasHTTPCtx; j++ {
				if math.Float32bits(f.Field[j]) != math.Float32bits(payload[j]) {
					t.Errorf("JSON and standalone payload differ in shared coordinate %d", j)
				}
			}
			add(f.Field[:])
			add(f.Slot[:])
		}
		if seen != 1 {
			t.Fatalf("expected one JSON string, got %d", seen)
		}
	}
	if n != 129 {
		t.Fatalf("unexpected readout count %d", n)
	}
	t.Logf("public readouts=%d float32-le SHA256=%x", n, h.Sum(nil))
}
