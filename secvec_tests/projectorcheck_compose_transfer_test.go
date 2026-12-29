package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
	"github.com/yaklang/secvec/vecplan"
)

// Leave room on both sides of the destination. Non-uniform sentinels
// expose shifted writes, skipped zeroes and writes beyond the requested view.
type transferBuffer [5 + 256 + 5]float32

func newTransferBuffer() (b transferBuffer) {
	for i := range b {
		b[i] = -float32(i+1) / 8
	}
	b[5+60] = math.Float32frombits(1 << 31) // preserve the sign of caller-owned zero
	return b
}

func transferChecked(t *testing.T, p *projector.Projection, buf *transferBuffer, width int, valid bool) {
	t.Helper()
	before := *p
	want := *buf
	if valid {
		for i := 0; i < width && i < 88; i++ {
			if i >= 60 && i < 64 {
				continue
			}
			if !p.Has(i) {
				t.Fatalf("transfer requested with unknown payload d[%d]", i)
			}
			want[i+5] = p.Vector[i]
		}
	}
	if ok := p.Transfer(buf[5 : 5+width]); ok != valid {
		t.Errorf("width %d: Transfer=%t, want %t", width, ok, valid)
	}
	for i, v := range want {
		if math.Float32bits(buf[i]) != math.Float32bits(v) {
			t.Fatalf("width %d: destination[%d]=%08x want %08x", width, i-5, math.Float32bits(buf[i]), math.Float32bits(v))
		}
	}
	if *p != before {
		t.Fatalf("Transfer changed its source at width %d", width)
	}
}

func TestComposeTransferReusedDestination(t *testing.T) {
	// Replacing a structured input with a number must overwrite even
	// coordinates which become zero. A narrower write preserves the tail.
	buf := newTransferBuffer()
	var p projector.Projection
	for _, text := range []string{"frame(size(width))", "1122"} {
		f := vecplan.Payload([]byte(text))
		if !projector.Into(&f, ragel.RawView, &p) || !p.Complete() {
			t.Fatalf("expected model-ready spelling %q", text)
		}
		wantDim(t, &p, entropy, spellingEntropy(text))
		for _, n := range []int{64, 128, 256} {
			fresh := newTransferBuffer()
			transferChecked(t, &p, &fresh, n, true)
			transferChecked(t, &p, &buf, n, true)
		}
	}
	if buf[5+numericPurity] != 1 || buf[5+bracketNesting] != 0 || buf[5+entropy] != .125 {
		t.Error("numeric replacement retained the previous payload")
	}
	for _, n := range []int{256, 128, 64} {
		transferChecked(t, &p, &buf, n, true)
	}
}

func TestComposeStructureOnlyIsNotModelInput(t *testing.T) {
	// A committed depth without a terminal distribution cannot supply
	// the other payload coordinates. Both depths are real measurements.
	var f ragel.FieldFacts
	f.Role, f.RawStart, f.RawEnd = 5, 79, 87
	f.Raw.Bytes, f.Raw.Surface.Committed = 8, true
	buf := newTransferBuffer()
	seed := vecplan.Payload([]byte("711"))
	p := project(t, seed, ragel.RawView, 1, 0, 3)
	transferChecked(t, &p, &buf, 256, true)
	var c projector.Field
	for _, depth := range []int{2, 0} {
		f.Raw.Surface.Depth = depth
		if !projector.Compose(&seed, &c) {
			t.Fatal("failed to seed composed field")
		}
		if projector.Compose(&f, &c) || c != (projector.Field{}) {
			t.Errorf("depth %d: incomplete composition published or retained a model input", depth)
		}
		reuseProjection(t, &p, f, ragel.RawView, true)
		wantDim(t, &p, bracketNesting, .14*float64(depth))
		if p.Complete() || p.Has(entropy) {
			t.Fatalf("depth %d: absent distribution reported as measured", depth)
		}
		for _, n := range []int{64, 128, 256} {
			transferChecked(t, &p, &buf, n, false)
		}
	}
}

func TestComposeRejectedInputsClearReusableResults(t *testing.T) {
	seed := vecplan.Payload([]byte("1122"))
	empty := vecplan.Payload(nil)
	for _, tc := range []struct {
		name string
		f    *ragel.FieldFacts
		view ragel.GrammarView
	}{
		{"nil", nil, ragel.RawView},
		{"empty", &empty, ragel.RawView},
		{"undeclared", &seed, ragel.FormView},
		{"unsupported", &seed, 255},
	} {
		t.Run(tc.name, func(t *testing.T) {
			buf := newTransferBuffer()
			var p projector.Projection
			var c projector.Field
			if !projector.Into(&seed, ragel.RawView, &p) || !projector.Compose(&seed, &c) {
				t.Fatal("expected a populated result")
			}
			transferChecked(t, &p, &buf, 256, true)
			var cold projector.Projection
			if tc.f != nil {
				var ok bool
				cold, ok = projector.Project(*tc.f, tc.view)
				if ok {
					t.Error("rejected input supplied a projection")
				}
			}
			if projector.Into(tc.f, tc.view, &p) || p != cold || p.Complete() {
				t.Error("failed Into retained the prior field or differed from a cold failure")
			}
			for i, value := range p.Vector {
				if p.Has(i) || value != 0 {
					t.Fatalf("failed Into retained d[%d]", i)
				}
			}
			for _, n := range []int{64, 128, 256} {
				transferChecked(t, &p, &buf, n, false)
			}
			if tc.f == &seed {
				// Only the view request was invalid. The same raw field
				// remains independently composable.
				want := c
				if !projector.Compose(tc.f, &c) || c != want {
					t.Error("rejected view poisoned subsequent composition")
				}
			} else if projector.Compose(tc.f, &c) || c != (projector.Field{}) {
				t.Error("failed composition retained earlier values")
			}
		})
	}
}
