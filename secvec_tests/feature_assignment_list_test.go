//go:build minirehs_regions

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// An assignment is a second grammar over one scalar. A delimiter in a
// derived spelling never closes a neighbouring physical field.
func TestAssignmentListDetachedProjection(t *testing.T) {
	spec := plans.AssignmentList(256)
	p, err := ragel.CompileKVList(spec)
	if err != nil {
		t.Fatal(err)
	}
	b := ragel.NewBuilder()
	if err = b.ObserveKVList(p, ^uint64(0)); err != nil {
		t.Fatal(err)
	}
	pg, err := b.Compile()
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	type sample struct {
		input                                  string
		ok, framing, conflict, escaped, excess bool
	}
	examples := []sample{
		{input: "amount=10&amount=100", ok: true, conflict: true},
		{input: "amount=10&amount=99.99", ok: true},
		{input: "cost=100,10", ok: true, conflict: true},
		{input: "cost=100,10,7", ok: true},
		{input: "https://example.org/?price=100&price=1", ok: true},
		{input: "tag=blue%26tag%3Dgold", ok: true, conflict: true, escaped: true},
		{input: "tag=blue%26other%3Dgold", ok: true},
		{input: "content-length=12&content-length=13", ok: true, framing: true},
		{input: "Content-Length=12&content-length=12", ok: true},
		{input: "a=12&other=13", ok: true},
		{input: "col[]=red&col[label]=red", ok: true, conflict: true},
		{input: "col[]=red&col[]=blue", ok: true},
		{input: strings.Repeat("a=1&", 33), ok: true, excess: true},
		{input: strings.Repeat("a", 257)},
		{input: "a=1"},
	}
	for _, program := range []*ragel.Program{pg, pg.PureGoView()} {
		cur, err := program.NewRegionScanner()
		if err != nil {
			t.Fatal(err)
		}
		var got []ragel.KVListObservation
		for n, x := range examples {
			data := []byte(x.input)
			if err = cur.BeginOptionsOutputs(0, ragel.StreamOptions{}, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
				obs, yes := p.Capture(out.Facts(), ragel.ViewSpec{Kind: ragel.ViewRaw})
				if !yes || obs.Width != len(data) {
					t.Fatalf("missing submission at %d", n)
				}
				got = append(got, obs)
			}); err != nil {
				t.Fatal(err)
			}
			cur.SetNextFieldRole(ragel.FieldRole(n))
			if _, err = cur.Push(n, data); err != nil {
				t.Fatal(err)
			}
			if _, err = cur.Finish(); err != nil {
				t.Fatal(err)
			}
			clear(data)
		}
		cur.Close()
		if len(got) != len(examples) {
			t.Fatalf("delivered %d", len(got))
		}
		for i := len(got) - 1; i >= 0; i-- {
			v, ok := projector.AssignmentList(got[i])
			want := examples[i]
			if ok != want.ok || v.Framing != want.framing || v.Ambiguous != want.conflict || v.Escaped != want.escaped || v.Excess != want.excess {
				t.Errorf("field %d projection %+v known %v", i, v, ok)
			}
		}
	}
}
