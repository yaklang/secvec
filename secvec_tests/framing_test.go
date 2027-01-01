package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestFeatureTruncationKeepsPrefix(t *testing.T) {
	const start = "POST /cart?cost=2*3 HTTP/1.1\r\nCookie: name=green\r\n"
	for _, tc := range []struct{ name, tail string }{
		{"length", "Content-Length: 8\r\n\r\nblue"},
		{"chunk", "Transfer-Encoding: chunked\r\n\r\n8\r\nblue"},
		{"header", "Content-Type: text/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := start + tc.tail
			m := checkFrame(t, plans.Request(), wire)
			v := m.only(plans.QueryValue)
			k := m.only(plans.CookieValue)
			if m.status&ragel.Partial == 0 || m.stats.Consumed != len(wire) || len(k) != 1 || len(v) != 1 || k[0].Status != 0 || v[0].Status != 0 ||
				v[0].Derived.Expr.Last.Numerator != 6 || wire[k[0].RawStart-base:k[0].RawEnd-base] != "green" {
				t.Fatalf("prefix lost: status=%d query=%d cookie=%d consumed=%d", m.status, len(v), len(k), m.stats.Consumed)
			}
		})
	}
}

// Feed alternating directions to a single reusable header workspace.
// Body activation is derived from the committed header, never the content.
func TestFeatureHeaderBodyReferences(t *testing.T) {
	var h plans.Head
	type row struct {
		name       string
		p          *plans.Direction
		wire, tail string
		frame      plans.Framing
		active     ragel.FactID
	}
	for _, tc := range []row{
		{"form", plans.RequestHead(), post(formType, "id=7"), "id=7", plans.Fixed, plans.EntityForm},
		{"json", plans.RequestHead(), post("application/json; charset=utf-8", "{}"), "{}", plans.Fixed, plans.EntityJSON},
		{"multipart", plans.RequestHead(), post("multipart/form-data; boundary=paper", "--paper--\r\n"), "--paper--\r\n", plans.Fixed, plans.EntityMultipart},
		{"text", plans.RequestHead(), post("text/plain", "id=7"), "id=7", plans.Fixed, 0},
		{"empty", plans.ResponseHead(), "HTTP/1.1 304 Not Modified\r\n\r\n", "", plans.NoEntity, 0},
		{"close", plans.ResponseHead(), "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{}", "{}", plans.CloseDelimited, plans.EntityJSON},
		{"chunk", plans.RequestHead(), "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "0\r\n\r\n", plans.ChunkFrames, 0},
		{"reset", plans.RequestHead(), "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n", "", plans.NoEntity, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var start plans.StartLine
			_, rest := h.SplitStart(tc.p, []byte(tc.wire), &start)
			var f ragel.PropertyLine
			var c plans.Control
			for len(rest) > 0 {
				line, next, _ := h.SplitHeader(rest, nil, false, &f, &c)
				if len(next) >= len(rest) {
					t.Fatal("header stalled")
				}
				rest = next
				if len(line) == 0 {
					break
				}
			}
			if h.Framing != tc.frame || h.Status != 0 || string(rest) != tc.tail || h.Next != strings.Index(tc.wire, "\r\n\r\n")+4 || !h.CRLF || h.BareLF {
				t.Fatalf("framing=%d status=%d consumed=%d tail=%d", h.Framing, h.Status, h.Next, len(rest))
			}
			if h.Framing == plans.Fixed && h.Declared != len(tc.tail) {
				t.Fatalf("declared=%d", h.Declared)
			}
			for _, id := range []ragel.FactID{plans.EntityJSON, plans.EntityMultipart, plans.EntityForm} {
				enabled, known := h.Body.Get(id)
				if enabled != (tc.active == id) || !known && (tc.p == plans.RequestHead() || tc.active == id) {
					t.Errorf("reference %d enabled=%t known=%t want active=%d", id, enabled, known, tc.active)
				}
			}
		})
	}
}
