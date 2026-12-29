package secvec

import (
	"bytes"
	"github.com/yaklang/secvec/vecplan"
	"reflect"
	"slices"
	"testing"
)

func chainTestHead(t *testing.T) *Model {
	t.Helper()
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	n := len(m.Classes)
	weights := make([]int8, n*vecplan.LexicalBuckets)
	for j := range weights {
		weights[j] = int8(j%19) - 9
	}
	p, err := CompileLexicalProjector(n, .005, weights)
	if err != nil {
		t.Fatal(err)
	}
	m, err = m.WithLexical(LexicalConfig{Projector: p})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestChainDetachedColumns(t *testing.T) {
	m := chainTestHead(t)
	small, err := DefaultPayloadModel64()
	if err != nil {
		t.Fatal(err)
	}
	c := NewChain(PolicyRunAll, &ModelStage{Model: small}, &ModelStage{Model: m}, &ModelStage{Model: m})
	for j, src := range [][]byte{nil, {'x'}, {0, 1}, []byte("AaA"), []byte("a B\tc%20dr"), []byte("MIXedCase=资料"), bytes.Repeat([]byte("aF.\rQ"), 13), bytes.Repeat([]byte("Ab09_-+.&"), 235), bytes.Repeat([]byte("z"), 8193)} {
		var keys vecplan.LexicalKeys
		keys.Collect(src)
		old := EmbedPayload2x(src)
		rich := c.runSlice(old[:], src)
		fast := c.runSliceFast(old[:], src)
		if !reflect.DeepEqual(m.PredictPayload2x(src), m.predictWithPayload(old[:], src, true, true)) ||
			!reflect.DeepEqual(m.PredictPayloadFast2x(src), m.predictWithPayload(old[:], src, false, true)) {
			t.Fatalf("case %d standalone prediction", j)
		}
		if v, p := c.RunPayloadFast(src); v != old.ToPVec() || !reflect.DeepEqual(fast, p) {
			t.Fatalf("case %d fast", j)
		}
		if v, p := c.RunPayload(src); v != old.ToPVec() || !reflect.DeepEqual(rich, p) {
			t.Fatalf("case %d prefix", j)
		}
		if v, p := c.RunPayload2x(src); v != old || !reflect.DeepEqual(rich, p) {
			t.Fatalf("case %d wide", j)
		}
		var signal lexicalSignal
		v, k, ext := c.payloadColumns(src, &signal)
		if ext != nil || (k == nil) != (len(src) == 0) || old != v {
			t.Fatalf("case %d column identity", j)
		}
		clear(src)
		c.RunPayload2x([]byte("next column"))
		if k != nil && !slices.Equal(keys.Index[:keys.Count], k.keys.Index[:k.keys.Count]) {
			t.Fatalf("case %d key order or count", j)
		}
		before := signal
		if !reflect.DeepEqual(fast, c.runAcquiredFast(v[:], k, nil)) || !reflect.DeepEqual(rich, c.runAcquired(v[:], k, nil)) || before != signal {
			t.Fatalf("case %d detached state", j)
		}
	}
}

type chainProbe struct{ calls int }

func (p *chainProbe) ProjectResidualLogits(raw []byte, out []float32) {
	p.calls++
	out[0] = float32(len(raw)) / 123
}
func TestChainApplicationResidual(t *testing.T) {
	m := chainTestHead(t)
	probe := new(chainProbe)
	ext, err := m.WithLexical(LexicalConfig{Projector: probe})
	if err != nil {
		t.Fatal(err)
	}
	c := NewChain(PolicyRunAll, &ModelStage{Model: m}, &ModelStage{Model: ext})
	var sig lexicalSignal
	v, k, src := c.payloadColumns([]byte("fragment 30"), &sig)
	if src == nil || k == nil || probe.calls != 0 {
		t.Fatal("early projector invocation")
	}
	c.runAcquiredFast(v[:], k, src)
	if probe.calls != 1 {
		t.Fatalf("calls=%d", probe.calls)
	}
	c.RunPayload(nil)
	if probe.calls != 1 {
		t.Fatal("empty spelling selected residual")
	}
}
