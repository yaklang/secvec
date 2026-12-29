//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

type directCase struct {
	flow  string
	start int // offset of the entity in the original, unframed request
	nodes []directNode
}

type directNode struct {
	role  ragel.Role
	group string // equal paths share one physical scope, including duplicate keys
	at    int    // absolute fixture offset for keys, frozen slot index for values
	key   string
}

func keyAt(at int, key, group string) directNode {
	return directNode{plans.JSONName, group, at, key}
}

func slotAt(slot int, role ragel.Role, group string) directNode {
	return directNode{role, group, slot, ""}
}

// The field sequence is independent of the order chosen by the projector.
// Sibling objects in items share the array as their parent, not their ID.
var directCases = []directCase{
	{"mixed", 106, []directNode{
		keyAt(108, "label", "root"), slotAt(2, plans.JSONString, "root"),
	}},
	{"siblings", 48, []directNode{
		keyAt(50, "qty", "root"),
		slotAt(0, plans.JSONLiteral, "root.qty"), slotAt(1, plans.JSONLiteral, "root.qty"), slotAt(2, plans.JSONLiteral, "root.qty"),
		keyAt(64, "items", "root"),
		keyAt(74, "id", "root.items.first"), slotAt(3, plans.JSONLiteral, "root.items.first"),
		keyAt(84, "id", "root.items.second"), slotAt(4, plans.JSONLiteral, "root.items.second"),
		keyAt(94, "meta", "root"),
		keyAt(102, "id", "root.meta"), slotAt(5, plans.JSONLiteral, "root.meta"),
		keyAt(109, "id", "root.meta"), slotAt(6, plans.JSONString, "root.meta"),
	}},
	{"rpc", 53, []directNode{
		keyAt(55, "jsonrpc", "root"), slotAt(0, plans.JSONString, "root"),
		keyAt(71, "method", "root"), slotAt(1, plans.JSONString, "root"),
		keyAt(86, "params", "root"), slotAt(2, plans.JSONString, "root.params"),
	}},
	{"article", 84, []directNode{
		keyAt(86, "v", "root"), slotAt(1, plans.JSONString, "root"),
	}},
	{"parts", 99, []directNode{
		// Slot 1 is a filename parameter, never a part body.
		slotAt(0, plans.PartData, "note"), slotAt(2, plans.PartData, "file"),
	}},
}

func (tc directCase) packet(t *testing.T, response bool) (string, int) {
	t.Helper()
	req := oldFlow(t, tc.flow).req
	body := req[tc.start:]
	var head string
	if response {
		media := "application/json"
		if tc.flow == "parts" {
			media = "multipart/form-data; boundary=memo"
		}
		head = fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n", media, len(body))
	} else {
		// Supply framing without changing the fixture's original line endings,
		// request fields or any body bytes.
		eol := "\n"
		if strings.HasSuffix(req[:tc.start], "\r\n\r\n") {
			eol = "\r\n"
		}
		if !strings.HasSuffix(req[:tc.start], eol+eol) {
			t.Fatal("unexpected fixture framing")
		}
		head = req[:tc.start-len(eol)] + fmt.Sprintf("Content-Length: %d%s%s", len(body), eol, eol)
	}
	return head + body, len(head)
}

type directOutput struct {
	regular, envelopes []ragel.MachineField
	status             ragel.GrammarStatus
	flags              uint64
}

type envelopeHook func(*ragel.MachineCursor, func(ragel.MachineField)) error

// Give the cursor a single message and possibly bytes belonging to its
// neighbor. Every supplied buffer is destroyed before examining output.
// Neither projection nor scope checks receive any cursor-owned input.
func readDirect(t *testing.T, c *ragel.MachineCursor, plan *ragel.MachinePlan, wire, next string, base, step int, hook envelopeHook) *directOutput {
	t.Helper()
	out := new(directOutput)
	if err := c.Reset(plan, base, func(f ragel.MachineField) { out.regular = append(out.regular, f) }); err != nil {
		t.Fatal(err)
	}
	if hook != nil {
		if err := hook(c, func(f ragel.MachineField) { out.envelopes = append(out.envelopes, f) }); err != nil {
			t.Fatal(err)
		}
	}
	b := []byte(wire + next)
	if step == 0 {
		step = len(b)
	}
	for at := 0; at < len(wire); {
		end := min(at+step, len(b))
		n, err := c.Feed(b[at:end], end == len(b))
		clear(b[at:end])
		if err != nil || n != min(end, len(wire))-at {
			t.Fatalf("wire [%d,%d) consumed %d: %v", at, end, n, err)
		}
		at += n
	}
	if !c.Done() || c.Offset() != base+len(wire) || c.Stats().Consumed != len(wire) {
		t.Fatalf("wire end=%d consumed=%d done=%v, want end=%d", c.Offset(), c.Stats().Consumed, c.Done(), base+len(wire))
	}
	if c.Stats().Dropped != 0 {
		t.Fatalf("dropped %d fields", c.Stats().Dropped)
	}
	out.status, out.flags = c.Status(), c.Flags()
	return out
}

func (out *directOutput) children(t *testing.T) []ragel.MachineField {
	t.Helper()
	var kids []ragel.MachineField
	for _, f := range out.regular {
		switch f.Role {
		case plans.JSONName, plans.JSONString, plans.JSONLiteral, plans.PartData:
			kids = append(kids, f)
		case plans.Body, plans.FormName, plans.FormValue:
			t.Errorf("unexpected regular role %d at [%d,%d)", f.Role, f.RawStart, f.RawEnd)
		}
	}
	return kids
}

func verifyGroups(t *testing.T, nodes []directNode, fields []ragel.MachineField) {
	t.Helper()
	ids := make(map[string]int)
	bind := func(group string, id int) {
		if id == 0 {
			t.Fatalf("missing scope %s", group)
		}
		for other, got := range ids {
			if (group == other) != (id == got) {
				t.Fatalf("scope %s=%d conflicts with %s=%d", group, id, other, got)
			}
		}
		ids[group] = id
	}
	for i, node := range nodes {
		field := fields[i]
		if field.Role != node.role {
			t.Fatalf("field %d role %d, want %d", i, field.Role, node.role)
		}
		s := field.Scope
		bind(node.group, int(s.ID))
		if node.role == plans.PartData {
			continue
		}
		if int(s.Depth) != 1+strings.Count(node.group, ".") {
			t.Fatalf("field %d depth %d in %s", i, s.Depth, node.group)
		}
		if j := strings.LastIndexByte(node.group, '.'); j >= 0 {
			bind(node.group[:j], int(s.Parent))
		} else if s.Parent != 0 {
			t.Fatalf("unexpected parent %d for root", s.Parent)
		}
	}
}

func TestDirectFrozenChildren(t *testing.T) {
	for _, tc := range directCases {
		for _, response := range []bool{false, true} {
			dir, plan := "request", plans.Request()
			if response {
				dir, plan = "response", plans.Response()
			}
			t.Run(tc.flow+"/"+dir, func(t *testing.T) {
				wire, head := tc.packet(t, response)
				var cursor ragel.MachineCursor
				out := readDirect(t, &cursor, plan, wire, "", messageBase, 0, nil)
				want := uint64(plans.JSON)
				if tc.flow == "parts" {
					want = plans.Multipart
				}
				if out.flags&(plans.JSON|plans.Multipart|plans.Form) != want || out.status != 0 || out.flags&plans.HasLength == 0 {
					t.Fatalf("unexpected status=%d flags=%x", out.status, out.flags)
				}
				for _, step := range []int{1, 7} {
					if got := readDirect(t, &cursor, plan, wire, "", messageBase, step, nil); !reflect.DeepEqual(got, out) {
						t.Fatalf("committed fields changed for step %d", step)
					}
				}
				kids := out.children(t)
				if len(kids) != len(tc.nodes) {
					t.Fatalf("got %d children, want %d", len(kids), len(tc.nodes))
				}
				verifyGroups(t, tc.nodes, kids)
				for i, node := range tc.nodes {
					t.Run(fmt.Sprintf("child_%02d", i), func(t *testing.T) {
						verifyDirectChild(t, tc.flow, node, kids[i], directOffsets{base: messageBase + head - tc.start})
					})
				}
			})
		}
	}
}

// The saved requests lack a body length. Supply the entire original
// wire in one Feed: its unframed suffix belongs to the caller. The
// framed variants above must never depend on implicit suffix parsing.
func TestDirectUnframedRequests(t *testing.T) {
	for _, tc := range directCases {
		t.Run(tc.flow, func(t *testing.T) {
			wire := oldFlow(t, tc.flow).req
			var cursor ragel.MachineCursor
			out := readDirect(t, &cursor, plans.Request(), wire[:tc.start], wire[tc.start:], messageBase, 0, nil)
			if out.flags&(plans.HasLength|plans.HasTransfer) != 0 || len(out.children(t)) != 0 {
				t.Error("unframed suffix emitted body children")
			}
			for _, f := range out.regular {
				if f.RawEnd > messageBase+tc.start {
					t.Fatalf("role %d read an unframed suffix", f.Role)
				}
			}
		})
	}
}
