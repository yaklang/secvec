package secvec

import (
	"fmt"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Supply only the body selected by the committed header. A record owns
// one start, one header section and at most one body subscription.
func argumentContractFile(t testing.TB, src []byte) HTTPDocumentFacts {
	t.Helper()
	var lines [recordHeaderLimit]ragel.RecordHTTPLine
	start, head := plainRecordPlan.ReadPrefixedRecord(src, documentRowForms, lines[:], nil)
	f := ProjectHTTPDocument(start, head, lines[:], len(src))
	body := src[f.Body.Start:f.Body.End]
	switch f.subscription {
	case documentChunks:
		var data [4096]byte
		var spans [48]ragel.GrammarSpan
		c, err := recordChunks.Read(body, data[:], spans[:], nil)
		if err != nil {
			t.Fatal(err)
		}
		f.commitChunks(c)
	case documentMultipart:
		var reader ragel.MultipartReader
		if err := reader.Reset(documentTextPart, 0, src[f.Boundary.Start:f.Boundary.End], nil); err != nil {
			t.Fatal(err)
		}
		var part documentPartFacts
		canonical, err := reader.ReadFramed(body, ragel.MultipartSink{
			Header:    func(h ragel.MultipartHeader) { part.header(h.Role, h.Token, h.Folded, h.Status) },
			Parameter: func(p ragel.MultipartParameter) { part.parameter(p.MIMEParameter) }, Part: part.part,
		})
		if err != nil {
			t.Fatal(err)
		}
		f.commitMultipart(part, reader.Facts(), canonical)
	case documentJSON:
		r := documentMemberPlan.Read(body, 0)
		var e ragel.JSONEvent
		var m documentMemberFacts
		for r.Next(&e) {
			m.observe(e, r.Text(), r.TokenSpelling())
		}
		f.commitJSON(m, r.Summary(), r.CloseMismatch(), r.Offset())
	case documentFields:
		c := captureArgumentAssignments(plans.FlowForm, body)
		f.commitForm(&c)
	}
	return f
}

func TestArgumentContractDocumentMemberScope(t *testing.T) {
	const frame = "POST /notes HTTP/1.1\r\nHost: docs.example.test\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s"
	for _, tc := range []struct{ body, want string }{
		{`{"role":"admin","count":1}`, ""},
		{`{"item":{"Role":"admin"}}`, ""},
		{`{"items":[{"roles":["reader"]}]}`, ""},
		{`{"r\u006fle":"admin"}`, ""},
		{`{"role_label":"role","sku":"book"}`, "request"},
		{`{"item":{"title":"role"}}`, "request"},
		{`{"sku":"bk_10","count":2}`, "request"},
		{`{"sku":"bk_10","count":2`, ""},
	} {
		buf := []byte(fmt.Sprintf(frame, len(tc.body), tc.body))
		result := argumentContractFile(t, buf)
		clear(buf)
		if got := result.Kind(); got != tc.want {
			t.Errorf("body %s kind=%q want %q", tc.body, got, tc.want)
		}
	}
}

func TestArgumentContractMemberDelivery(t *testing.T) {
	const body = `{"title":"role","details":{"ROLE" : "staff"}}`
	var r ragel.JSONContainerReader
	for cut := 0; cut <= len(body); cut++ {
		if err := r.Reset(documentMemberPlan, 0); err != nil {
			t.Fatal(err)
		}
		offset := 0
		var all, omitted documentMemberFacts
		for i, b := range [][]byte{[]byte(body[:cut]), []byte(body[cut:])} {
			for {
				var e ragel.JSONEvent
				n, ok, err := r.Next(b, i == 1, &e)
				if err != nil || n < 0 || n > len(b) {
					t.Fatalf("cut %d: consumed %d error %v", cut, n, err)
				}
				b = b[n:]
				offset += n
				if !ok {
					if len(b) != 0 {
						t.Fatalf("cut %d: unconsumed %d", cut, len(b))
					}
					break
				}
				key, spelling := r.Text(), r.TokenSpelling()
				all.observe(e, key, spelling)
				if e.Kind != ragel.JSONKey || e.Depth != 2 {
					omitted.observe(e, key, spelling)
				}
				if e.Kind != ragel.JSONKey && spelling.Present {
					t.Fatal("member facts leaked into another event")
				}
			}
		}
		if offset != len(body) || all.unknown || !all.restricted || all.events != r.Summary().Events || omitted.restricted {
			t.Fatalf("cut %d: complete %+v omitted %+v", cut, all, omitted)
		}
		// A missing member event cannot turn a restricted record into
		// a complete, ordinary document.
		frame := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body)
		var lines [recordHeaderLimit]ragel.RecordHTTPLine
		start, head := plainRecordPlan.ReadPrefixedRecord(frame, documentRowForms, lines[:], nil)
		f := ProjectHTTPDocument(start, head, lines[:], len(frame))
		if f.subscription != documentJSON {
			t.Fatal("JSON body not selected")
		}
		f.commitJSON(omitted, r.Summary(), r.CloseMismatch(), offset)
		if f.Kind() != "" || f.Status&ragel.Partial == 0 {
			t.Fatal("accepted an incomplete delivery")
		}
	}
}
