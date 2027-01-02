//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"testing"
)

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
