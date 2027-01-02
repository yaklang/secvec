package projector_test

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Every standalone width has a payload prefix and context owned by the
// caller. Incomplete input must not partially replace a previous vector.
func TestTransferWidths(t *testing.T) {
	for _, n := range []int{0, 59, 60, 63, 64, 65, 88, 127, 128, 129, 255, 256, 257} {
		var data [257]float32
		for i := range data {
			data[i] = -37
		}
		f := vecplan.Payload([]byte("frame(size(width))"))
		r, ok := projector.Project(f, ragel.RawView)
		before := data
		written := r.Transfer(data[:n])
		if !ok || written != (n == 64 || n == 128 || n == 256) {
			t.Errorf("width=%d, written=%v", n, written)
			continue
		}
		want := sv.EmbedPayload2xString("frame(size(width))")
		if written {
			copy(before[:60], want[:60])
			if n >= 128 {
				copy(before[64:88], want[64:88])
			}
		}
		if data != before {
			t.Fatalf("wrong copy or damaged context at width=%d", n)
		}
		empty := projector.Projection{}
		if empty.Transfer(data[:n]) || data != before {
			t.Errorf("incomplete transfer width %d", n)
		}
	}
}

func TestComposeField(t *testing.T) {
	for _, tc := range []struct {
		wire, target string
		view         ragel.GrammarView
		layers       int
	}{
		{"price(sum(item))", "price(sum(item))", ragel.PercentView, 0},
		{"tally(unit)", "tally(unit)", ragel.RawView, 0},
		{"blue+green", "blue green", ragel.FormView, 0},
		{"blue%20green", "blue%20green", ragel.PercentView, 1},
		{"nice%20day", "nice%20day", ragel.FormView, 1},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			var r ragel.GrammarStream
			r.Reset(vecplan.View(tc.view), nil)
			if err := r.Begin(1, 43); err != nil {
				t.Fatal(err)
			}
			for i := range tc.wire {
				part := []byte{tc.wire[i]}
				if err := r.Feed(part); err != nil {
					t.Fatal(err)
				}
				clear(part)
			}
			f, err := r.End()
			var c projector.Field
			if err != nil || !projector.Compose(&f, &c) || c.Status != 0 || c.Start != 43 || c.End != 43+len(tc.wire) || c.Layers != tc.layers {
				t.Fatalf("field not committed at the declared view %v, %d", err, c.Status)
			}
			want := sv.EmbedPayload2xString(tc.target)
			// EmbedPayload exposes the existing model input. Check all 88
			// coordinates including the original clean-prose weighting.
			model := c.ModelPrefix()
			if tc.layers != 0 && (c.Prefix[projector.DimNestedEncodeDepth] != .45 || c.Prefix[projector.DimURLEncodeDensity] != float32(4.5/float64(len(tc.wire)))) {
				t.Error("lost measured encoding")
			}
			for i := range model {
				if model[i] != want[i] {
					t.Errorf("d[%d] %.8g want %.8g", i, model[i], want[i])
				}
			}
			if projector.Compose(nil, &c) || c != (projector.Field{}) {
				t.Fatal("stale output on missing input")
			}
		})
	}
}
