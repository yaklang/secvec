//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"reflect"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// Transport boundaries are independent of Feed cuts. Neither size lines
// nor CRLF bytes may enter the child histograms or the derived spelling.
func TestDirectTransferChunks(t *testing.T) { directChunks(t, nil) }
func TestDirectEnvelopeChunks(t *testing.T) { directChunks(t, observeBody) }

func directChunks(t *testing.T, hook envelopeHook) {
	for _, tc := range directCases {
		var cut int
		media := "application/json"
		switch tc.flow {
		case "mixed":
			cut = 125 // inside the Unicode escape
		case "siblings":
			cut = 79 // between the digits of the first nested id
		case "rpc":
			cut = 58 // inside the first member name
		case "article":
			cut = 102 // inside the string
		case "parts":
			cut = 156
			media = "multipart/form-data; boundary=memo"
		default:
			t.Fatalf("missing cut for %s", tc.flow)
		}
		req := oldFlow(t, tc.flow).req
		a, b := req[tc.start:cut], req[cut:]
		for _, response := range []bool{false, true} {
			dir, line, plan := "request", "POST /notes HTTP/1.1", plans.Request()
			if response {
				dir, line, plan = "response", "HTTP/1.1 200 OK", plans.Response()
			}
			t.Run(tc.flow+"/"+dir, func(t *testing.T) {
				head := fmt.Sprintf("%s\r\nContent-Type: %s\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n", line, media, len(a))
				gap := fmt.Sprintf("\r\n%x\r\n", len(b))
				wire := head + a + gap + b + "\r\n0\r\n\r\n"
				var c ragel.MachineCursor
				out := readDirect(t, &c, plan, wire, "", messageBase, 1, hook)
				whole := readDirect(t, &c, plan, wire, "", messageBase, 0, nil)
				stable := reflect.DeepEqual(out.regular, whole.regular) && out.flags == whole.flags && out.status == whole.status
				if !stable || out.status != 0 || out.flags&plans.HasTransfer == 0 {
					t.Fatalf("chunked status=%d flags=%x stable=%t", out.status, out.flags, stable)
				}
				if hook != nil {
					// The envelope spans framing bytes without measuring them.
					start := messageBase + len(head)
					checkEnvelope(t, out, req[tc.start:], start, start+len(a)+len(gap)+len(b))
					return
				}
				fields := out.children(t)
				if len(fields) != len(tc.nodes) {
					t.Fatalf("chunked field count %d want %d", len(fields), len(tc.nodes))
				}
				verifyGroups(t, tc.nodes, fields)
				offsets := directOffsets{messageBase + len(head) - tc.start, cut, len(gap)}
				for i, node := range tc.nodes {
					verifyDirectChild(t, tc.flow, node, fields[i], offsets)
				}
			})
		}
	}
}

func directJSONPacket(body string) (string, int) {
	head := fmt.Sprintf("POST /notes HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", len(body))
	return head + body, len(head)
}

func TestDirectAdjacentJSON(t *testing.T) {
	tc := oldFlow(t, "broken_json")
	body := tc.req[48:]
	bad, head := directJSONPacket(body)
	good, head2 := directJSONPacket(body + "\"}")
	var c ragel.MachineCursor
	first := readDirect(t, &c, plans.Request(), bad, good, messageBase, 0, nil)
	if first.status&(ragel.Partial|ragel.Invalid) == 0 {
		t.Error("truncated entity appeared valid")
	}
	children := first.children(t)
	if len(children) < 1 || len(children) > 2 || children[0].Role != plans.JSONName || children[0].RawStart != messageBase+head+2 {
		t.Fatalf("lost committed name at EOF, children=%d", len(children))
	}
	if len(children) == 2 {
		f := children[1]
		if f.Role != plans.JSONString || f.RawStart != messageBase+head+9 || f.RawEnd != messageBase+len(bad) || f.Status&(ragel.Partial|ragel.Invalid) == 0 {
			t.Errorf("truncated child [%d,%d) status=%d", f.RawStart, f.RawEnd, f.Status)
		}
		if p, ok := projector.Project(f.FieldFacts, ragel.JSONView); ok && p.Complete() {
			t.Errorf("unclosed string published complete decoded evidence: message=%d field=%d view=%d transform=%d projection=%d", first.status, f.Status, f.Derived.Status, f.Derived.Transform, p.Status)
		}
	}
	base := messageBase + len(bad)
	second := readDirect(t, &c, plans.Request(), good, "", base, 1, nil)
	fields := second.children(t)
	if second.status != 0 || len(fields) != 2 {
		t.Fatalf("following entity status=%d children=%d", second.status, len(fields))
	}
	nodes := []directNode{keyAt(50, "name", "root"), slotAt(0, plans.JSONString, "root")}
	verifyGroups(t, nodes, fields)
	for i, node := range nodes {
		verifyDirectChild(t, tc.name, node, fields[i], directOffsets{base: base + head2 - 48})
	}
}
