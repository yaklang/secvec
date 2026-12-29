//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// Preserve the lexical role even if four different spelling paths yield
// the same numbers. These offsets refer to the body, without quote bytes.
func TestDirectNumericNeighbors(t *testing.T) {
	const body = "{\"id\":2.0,\"id\":\"2.0\",\"id\":\"\\u0031\",\"id\":1,\"id\":\"\",\"id\":11}"
	wire, head := directJSONPacket(body)
	var c ragel.MachineCursor
	first := readDirect(t, &c, plans.Request(), wire, "", messageBase, 0, nil)
	drip := readDirect(t, &c, plans.Request(), wire, "", messageBase, 1, nil)
	if !reflect.DeepEqual(first, drip) || first.status != 0 {
		t.Fatal("numeric children changed at byte cuts")
	}
	fields := first.children(t)
	if len(fields) != 12 {
		t.Fatalf("got %d fields for 6 repeated names", len(fields))
	}
	base := messageBase + head
	var p projector.Projection
	for i, row := range []struct {
		key, start   int
		role         ragel.Role
		raw, decoded string
		ref          slotRef
	}{
		{2, 6, plans.JSONLiteral, "2.0", "2.0", slotRef{"rpc", 0}},
		{11, 16, plans.JSONString, "2.0", "2.0", slotRef{"rpc", 0}},
		{22, 27, plans.JSONString, "\\u0031", "1", slotRef{"siblings", 0}},
		{36, 40, plans.JSONLiteral, "1", "1", slotRef{"siblings", 0}},
		{43, 48, plans.JSONString, "", "", slotRef{}},
		{51, 55, plans.JSONLiteral, "11", "11", slotRef{"siblings", 3}},
	} {
		k, v := fields[2*i], fields[2*i+1]
		if k.Role != plans.JSONName || k.RawStart != base+row.key || k.RawEnd != base+row.key+2 || k.Scope.ID == 0 || k.Scope != fields[0].Scope || v.Scope != k.Scope {
			t.Fatalf("member %d lost repeated name or scope", i)
		}
		if v.Role != row.role || v.RawStart != base+row.start || v.RawEnd != base+row.start+len(row.raw) || v.Status != 0 || v.Discontinuous {
			t.Fatalf("member %d role=%d span=[%d,%d)", i, v.Role, v.RawStart, v.RawEnd)
		}
		if row.raw == "" {
			// Reuse a populated destination. An empty spelling must not
			// inherit the previous number or manufacture known zeroes.
			populated := p
			for _, view := range []ragel.GrammarView{ragel.RawView, ragel.JSONView} {
				p = populated
				if projector.Into(&v.FieldFacts, view, &p) || p.Complete() {
					t.Errorf("empty string produced view %d", view)
				}
				for j, x := range p.Vector {
					if p.Has(j) || x != 0 {
						t.Fatalf("empty string retained d[%d]", j)
					}
				}
			}
			continue
		}
		slot := oldFlow(t, row.ref.flow).fields[row.ref.slot]
		if slot.value != row.decoded {
			t.Fatal("numeric oracle changed")
		}
		p = projectionOf(t, &v.FieldFacts, ragel.RawView, row.raw)
		directMask(t, p, len(row.raw))
		if row.raw == row.decoded {
			directValues(t, p, slot.slot, remainingRaw[row.ref])
		}
		if row.role == plans.JSONString {
			p = projectionOf(t, &v.FieldFacts, ragel.JSONView, row.decoded)
			directMask(t, p, len(row.decoded))
			directValues(t, p, slot.slot, remainingRaw[row.ref])
		} else if _, ok := projector.Project(v.FieldFacts, ragel.JSONView); ok {
			t.Error("literal acquired a string view")
		}
		if !p.Has(0) || p.Vector[0] != slot.slot[0] || !p.Has(1) || p.Vector[1] != 0 {
			t.Errorf("member %d lost numeric shape", i)
		}
		if slot.slot[0] == 1 && !p.Complete() {
			t.Errorf("member %d lost pure decimal projection", i)
		}
	}
}
