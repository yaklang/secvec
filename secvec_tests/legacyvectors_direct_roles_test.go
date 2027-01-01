//go:build minirehs_regions

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// The original snapshots store values, not names. Rotate three of those
// exact spellings through both roles to exercise full key vectors against
// an independent reference. The last key repeats the first after decoding.
func TestDirectMemberRoles(t *testing.T) {
	const body = "{\"note\":\"add\",\"add\":\"two\",\"two\":\"note\",\"n\\u006fte\":\"note\"}"
	wire, head := directJSONPacket(body)
	var c ragel.MachineCursor
	first := readDirect(t, &c, plans.Request(), wire, "", messageBase, 0, nil)
	drip := readDirect(t, &c, plans.Request(), wire, "", messageBase, 1, nil)
	if first.status != 0 || !reflect.DeepEqual(first, drip) {
		t.Fatal("escaped name changed across cuts")
	}
	fields := first.children(t)
	if len(fields) != 8 {
		t.Fatalf("got %d fields, want four pairs", len(fields))
	}
	note, add, two := slotRef{"rpc", 2}, slotRef{"rpc", 1}, slotRef{"siblings", 6}
	for i, row := range []struct {
		start int
		ref   slotRef
	}{
		{2, note}, {9, add}, {15, add}, {21, two}, {27, two}, {33, note}, {40, note}, {52, note},
	} {
		f := fields[i]
		role := plans.JSONName
		if i%2 != 0 {
			role = plans.JSONString
		}
		want := oldFlow(t, row.ref.flow).fields[row.ref.slot]
		text := want.value
		if i == 6 {
			text = "n\\u006fte"
		}
		start := messageBase + head + row.start
		if f.Role != role || f.Scope.ID == 0 || f.Scope != fields[0].Scope || f.RawStart != start || f.RawEnd != start+len(text) || f.Status != 0 {
			t.Fatalf("field %d lost role, scope or spelling", i)
		}
		raw := projectionOf(t, &f.FieldFacts, ragel.RawView, text)
		directMask(t, raw, len(text))
		if text == want.value {
			directValues(t, raw, want.slot, remainingRaw[row.ref])
		}
		decoded := projectionOf(t, &f.FieldFacts, ragel.JSONView, want.value)
		directMask(t, decoded, len(want.value))
		directValues(t, decoded, want.slot, remainingRaw[row.ref])
	}
}
