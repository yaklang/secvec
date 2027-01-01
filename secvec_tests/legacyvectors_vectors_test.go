// This suite tests the public embedding contract against frozen
// coordinates. Public embeddings and detached field facts share the same
// fixtures. Neither check links a second detector or uses live traffic.
package secvec_tests

import (
	"math"
	"testing"

	sv "github.com/yaklang/secvec"
)

// The expectations came from a separate 94ab1ff / 1436989 workspace with
// Go 1.26.1, minirehs_regions, no overlays and default profiles. Both CGO
// settings gave identical float32 bits on arm64. Sparse literals omit +0
// only. Every coordinate, including every implicit zero, is checked.
type payloadCase struct {
	name, text string
	want       sv.PVec2x
}

type fieldCase struct {
	loc         sv.ParamLocation
	name, value string
	slot        sv.PVec2x
	// HTTPParamVector shares the frozen slot prefix, but its suffix uses
	// another schema. Never take this prefix from a vector under test.
	paramTail sv.HTTPParamVector
}

func (f *fieldCase) param() sv.HTTPParamVector {
	v := f.paramTail
	copy(v[:88], f.slot[:88])
	return v
}

type flowCase struct {
	name, req, resp string
	latency         float64
	incomplete      bool
	want            sv.PVec2x
	fields          []fieldCase
}

func exact(t *testing.T, label string, got, want []float32) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s width %d, want %d", label, len(got), len(want))
	}
	for i, x := range want {
		a, b := math.Float32bits(got[i]), math.Float32bits(x)
		if a != b {
			t.Errorf("%s d[%d] = %g (%08x), want %g (%08x)", label, i, got[i], a, x, b)
		}
	}
}

func TestFrozenPayload(t *testing.T) {
	for _, tc := range payloads(t) {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte(tc.text)
			v64, v128 := sv.EmbedPayload(raw), sv.EmbedPayload2x(raw)
			exact(t, "payload64", v64[:], tc.want[:64])
			exact(t, "payload128", v128[:], tc.want[:])
			if wide, ok := wideSketches[tc.name]; ok {
				var want sv.PVec4x
				copy(want[:128], tc.want[:])
				copy(want[192:], wide[:])
				v := sv.EmbedPayload4x(raw)
				exact(t, "payload256", v[:], want[:])
			}
		})
	}
}
