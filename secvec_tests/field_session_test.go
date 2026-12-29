//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	sv "github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func TestFieldSessionSnapshots(t *testing.T) {
	var session sv.FieldSession
	var want []sv.FieldResult
	var stats sv.FieldCoverage
	const base = 37
	const input = "n=%34%32&n=42&empty=&bare"
	for cut := 0; cut <= len(input); cut++ {
		var got []sv.FieldResult
		if err := session.Reset(plans.FlowQuery, base, func(r sv.FieldResult) { got = append(got, r) }); err != nil {
			t.Fatal(err)
		}
		b := []byte(input)
		n, err := session.Feed(b[:cut], false)
		if err != nil || n != cut || session.Coverage().Done {
			t.Fatal("invalid partial input")
		}
		clear(b[:cut])
		n, err = session.Feed(b[cut:], true)
		clear(b)
		a := session.Coverage()
		if n != len(input)-cut || err != nil || !a.Done || a.Fields != 7 || a.WireBytes != len(input) || a.Status != 0 || len(got) != 7 || a.Fields != a.Projected+a.Unavailable {
			t.Fatal(cut, a, err)
		}
		if cut == 0 {
			want, stats = got, a
		} else if !reflect.DeepEqual(got, want) || stats != a {
			t.Fatal("dependent on cut", cut)
		}
	}
	d, r := want[1], want[3]
	if d.Identity.Part != plans.FlowQueryValue || d.Role != plans.QueryValue || d.Identity.Ordinal != 1 || d.Identity.Parent != 0 || r.Identity.Parent != 2 || d.Facts.RawStart != base+2 || d.Facts.RawEnd != base+8 || d.View != ragel.PercentView || r.View != ragel.RawView || d.Shared || !r.Shared {
		t.Fatal("spelling or identity lost")
	}
	v, ok := d.Vector()
	other, ready := r.Vector()
	if !ok || !ready || !d.Projection.Has(sv.DimNumericPurity) || v != other || v[sv.DimNumericPurity] != 1 {
		t.Fatal("incompatible scalar vectors")
	}
	if !want[6].Identity.Bare || want[5].Facts.Raw.Bytes != 0 || want[5].State != sv.FieldEmpty {
		t.Fatal("empty value became missing")
	}
	if _, ok := want[5].Vector(); ok {
		t.Fatal("claimed an empty vector")
	}
	if stats.Machine.MatcherSteps != stats.Machine.RawBytes+stats.Machine.DerivedBytes-stats.Machine.JoinedBytes || stats.Machine.Dropped != 0 {
		t.Fatal("duplicate work", stats.Machine)
	}
}

func TestFieldSessionRecovery(t *testing.T) {
	var session sv.FieldSession
	var got []sv.FieldResult
	emit := func(r sv.FieldResult) { got = append(got, r) }
	if session.Reset(plans.FlowRequest, 0, nil) == nil {
		t.Fatal("nil listener accepted")
	}
	for k, src := range []string{"x=%2&x=17", "x=8"} {
		got = got[:0]
		if err := session.Reset(plans.FlowQuery, 10, emit); err != nil {
			t.Fatal(err)
		}
		if _, err := session.Feed([]byte(src), true); err != nil {
			t.Fatal(err)
		}
		c := session.Coverage()
		if k == 0 {
			if len(got) != 4 || got[1].State != sv.FieldIncomplete || c.Status&ragel.Invalid == 0 || !c.Incomplete() {
				t.Fatal("invalid spelling appeared complete", c)
			}
			if _, ok := got[1].Vector(); ok {
				t.Fatal("accepted an interrupted value")
			}
		} else if len(got) != 2 || c.Status != 0 || c.Incomplete() {
			t.Fatal("contaminated next message", c)
		}
		if _, ok := got[len(got)-1].Vector(); !ok {
			t.Fatal("discarded next scalar")
		}
	}
}

func TestFieldSessionZeroAlloc(t *testing.T) {
	var session sv.FieldSession
	var count int
	sink := func(r sv.FieldResult) { count++ }
	data := []byte("tone=3; tone=4")
	if n := testing.AllocsPerRun(20, func() {
		if err := session.Reset(plans.FlowCookie, 0, sink); err != nil {
			t.Fatal(err)
		}
		if _, err := session.Feed(data, true); err != nil {
			t.Fatal(err)
		}
	}); n != 0 || count != 21*4 {
		t.Fatal(n, count)
	}
}
