package secvec_tests

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

func TestMediaViewOwnership(t *testing.T) {
	for _, spelling := range []string{
		"application/x-www-form-urlencoded\v; a=b",
		"application/x-www-form-urlencoded;a=\v",
		"APPLICATION/JSON\u2003; name=a",
		"application/\u2003grpc+json\u2003; u=µ",
		"application/GRPC; note=" + strings.Repeat("N", 72),
		"text/plain; note=" + strings.Repeat("n", 72),
		"application/vnd.example+json",
		"text/markdown; name=" + strings.Repeat("测试", 28),
	} {
		var ctl plans.Control
		var h plans.Head
		var start plans.StartLine
		var key [64]byte
		var field ragel.PropertyLine
		data := []byte("GET / HTTP/1.1\r\nContent-Type: " + spelling + "\r\n\r\n")
		_, rest := h.SplitStart(plans.RequestHead(), data, &start)
		ln, _, _ := h.SplitHeader(rest, key[:], false, &field, &ctl)
		raw := field.Value(ln)
		if field.Role != plans.HeaderContentType || len(raw) == 0 {
			t.Fatal("uncommitted source")
		}
		ref := bytes.Clone(raw)
		want := plans.ReadMedia(raw, nil)
		if want.Borrowed != nil {
			t.Fatal("owned view borrowed bytes")
		}
		expected := strings.ToLower(string(raw))
		if want.Name != expected || want.Classes.RPC() != referenceRPCMedia(expected) {
			t.Fatalf("folded media or RPC mismatch %q", spelling)
		}
		main, _, _ := strings.Cut(expected, ";")
		if want.Classes.Has(plans.CTForm) != (strings.Trim(main, " \t") == "application/x-www-form-urlencoded") {
			t.Fatalf("form scope %q", spelling)
		}
		space := ctl.MediaSpace(len(raw))
		dst := make([]byte, space)
		view := ctl.ProjectMedia(raw, dst)
		name, cls, delim := view.Values()
		if name != want.Name || cls != want.Classes || delim != want.Special || view.Status != ctl.Media.Status {
			t.Fatalf("projection differs %q", spelling)
		}
		if view.Borrowed != nil && cap(view.Borrowed) != len(view.Borrowed) {
			t.Fatal("borrowed writable tail")
		}
		if space != 0 {
			if len(view.Borrowed) != space {
				t.Fatal("reserved spelling not used")
			}
			small := ctl.ProjectMedia(raw, dst[:space-1])
			if small.Borrowed != nil || small.Name != expected || small.Classes != cls {
				t.Fatal("small buffer ownership")
			}
		}
		bad := ctl.ProjectMedia(raw[:len(raw)-1], nil)
		if bad.Status&ragel.Invalid == 0 || bad.Classes != 0 || bad.Name != "" {
			t.Fatal("accepted a mismatched occurrence")
		}
		clear(dst)
		clear(ctl.Folded[:])
		if name != expected || !bytes.Equal(raw, ref) {
			t.Fatal("detached spelling or input changed")
		}
	}
}

func TestMediaSelectionDirection(t *testing.T) {
	var h plans.Head
	var start plans.StartLine
	var field ragel.PropertyLine
	var key [64]byte
	var ctl plans.Control
	_, rest := h.SplitStart(plans.RequestHead(), []byte("POST / HTTP/1.1\r\nContent-Type: text/html\r\nContent-Length: 1\r\n\r\nx"), &start)
	for len(rest) > 0 {
		var line []byte
		line, rest, _ = h.SplitHeader(rest, key[:], false, &field, &ctl)
		if len(line) == 0 {
			break
		}
	}
	if h.Framing == plans.Undecided || !h.Media.Present {
		t.Fatal("request not committed")
	}
	m := plans.MediaType(h.Media.Classes)
	if r := plans.ProjectEntity(plans.ResponseHead(), &h, m); !r.Active(plans.EntityHTML) || r.Selected != plans.ResponseHead().ProjectBody(h.Media.Classes) {
		t.Fatal("response inherited request selection")
	}
	if v := plans.ProjectEntity(nil, &h, m); v.Active(plans.EntityHTML) {
		t.Fatal("missing direction")
	}
}
