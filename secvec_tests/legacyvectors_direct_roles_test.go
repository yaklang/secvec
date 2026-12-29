//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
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

// The same nine bytes belong to a bare form key, JSON children or plain
// text depending on declared media. Cross message boundaries on one cursor.
func TestDirectMediaRouting(t *testing.T) {
	tc := oldFlow(t, "mislabeled")
	body := tc.req[65:]
	var c ragel.MachineCursor
	base := messageBase
	for _, media := range []string{"application/x-www-form-urlencoded", "application/json", "text/plain", "application/x-www-form-urlencoded"} {
		head := fmt.Sprintf("POST / HTTP/1.1\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", media, len(body))
		out := readDirect(t, &c, plans.Request(), head+body, "", base, 1, nil)
		if out.status != 0 {
			t.Fatalf("media %s status=%d", media, out.status)
		}
		start := base + len(head)
		base = start + len(body)
		if media == "application/json" {
			kids := out.children(t)
			nodes := []directNode{keyAt(67, "id", "root"), slotAt(0, plans.JSONLiteral, "root")}
			if out.flags&plans.JSON == 0 || len(kids) != len(nodes) {
				t.Fatalf("JSON children=%d", len(kids))
			}
			verifyGroups(t, nodes, kids)
			for i, node := range nodes {
				verifyDirectChild(t, tc.name, node, kids[i], directOffsets{base: start - 65})
			}
			continue
		}
		role := plans.Body
		if media == "application/x-www-form-urlencoded" {
			role = plans.FormName
		}
		hits := 0
		for _, f := range out.regular {
			if f.RawStart < start {
				continue
			}
			if f.Role != role || f.RawStart != start || f.RawEnd != base {
				t.Fatalf("media %s unexpected body field %d", media, f.Role)
			}
			hits++
			p := projectionOf(t, &f.FieldFacts, ragel.RawView, body)
			directMask(t, p, len(body))
		}
		if hits != 1 || out.flags&(plans.JSON|plans.Multipart) != 0 {
			t.Fatalf("media %s fields=%d flags=%x", media, hits, out.flags)
		}
	}
}
