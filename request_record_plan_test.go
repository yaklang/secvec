package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestRequestExcerptFrames(t *testing.T) {
	const host = "Host: docs.example.test\r\n"
	for _, tc := range []struct {
		raw, target, body string
		kind              ragel.Class
		baseline          string
	}{
		{"GET /notes?day=May HTTP/1.1\r\n" + host + "\r\n", "/notes?day=May", "", 0, ""},
		{"GET /notes?q=green tea  \nHost: docs.example.test\n\n", "/notes?q=green tea", "", 0, ""},
		{"PROPFIND /notes HTTP/1.1\r\n" + host + "Depth: 1\r\n\r\n", "/notes", "", 0, ""},
		{"POST /notes HTTP/2.0\r\n" + host + "Content-Type: Application/X-WWW-Form-Urlencoded ; charset=UTF-8\r\n\r\nday=June", "/notes", "day=June", recordForm, "protocol_version_differential"},
		{":method: POST\n:path: /notes?q=green tea \n:authority: docs.example.test\ncontent-type: APPLICATION/JSON; charset=UTF-8\n\n {\"day\":\"June\"}", "/notes?q=green tea", " {\"day\":\"June\"}", recordJSON, "h2_pseudo_in_http1"},
		{":method: GET\r\n:path: /calendar?day=May\r\n:path: /notes  \r\n:authority: docs.example.test\r\n\r\n", "/notes", "", 0, "h2_pseudo_in_http1"},
		{"POST /notes HTTP/1.1\r\n" + host + "Content-Type: application/json-patch+json\r\n\r\n[]", "/notes", "[]", recordJSON, ""},
	} {
		b := []byte(tc.raw)
		mode, _, active := requestRecordMode(b)
		f := requestRecordFrame{mode: mode}
		r, ok := f.read(b)
		if !active || !ok || string(r.target) != tc.target || string(r.body) != tc.body || f.kind != tc.kind {
			t.Fatalf("unexpected frame for %q: %+v, %+v", tc.raw, r, f.facts)
		}
		v := &f.facts
		if string(b[v.TargetStart:v.TargetEnd]) != tc.target || string(b[v.BodyStart:]) != tc.body {
			t.Fatal(tc.raw, v)
		}
		path, query, has := strings.Cut(tc.target, "?")
		if v.Path.Bytes != len(path) || has != (v.Query >= 0) || has && string(b[v.Query+1:v.TargetEnd]) != query {
			t.Fatal(tc.raw, v)
		}
		if mode == ragel.RequestPseudo {
			for _, h := range f.headers() {
				if requestExcerptPlan.PseudoName(h.PseudoID) == "path" && h.PseudoStart == v.TargetStart && r.targetAt != h.Next-len(tc.target) {
					t.Fatal("legacy offset", r.targetAt, h)
				}
			}
		}
		// A capture can have a usable target and still retain the
		// original protocol policy's interpretation of the log syntax.
		if m := requestRecordProof(b); m.chain != tc.baseline || (m.family != "") != (tc.baseline != "") {
			t.Fatalf("frame %q: %+v, want %q", tc.raw, m, tc.baseline)
		}
	}
}

func TestRequestExcerptLimits(t *testing.T) {
	const start = "GET /agenda HTTP/1.1\nHost: docs.example.test\n"
	for _, tc := range []struct {
		raw   string
		valid bool
	}{
		{start + strings.Repeat("Note: May\n", 22) + "\n", true},
		{start + strings.Repeat("Note: May\n", 23) + "\n", false},
		{start + strings.Repeat("Note: May\n", 23), true},
		{start + "Note: Month\n June\n\n", false},
		{start + "Content-Type: text/plain\n\n" + strings.Repeat("a", maxProofBytes), false},
		{start + "Content-Type: multipart/form-data; boundary=memo\n\n" + strings.Repeat("a", maxProofBytes), true},
		{start + "Content-Type: text/plain\n\nmultipart/form-data\n" + strings.Repeat("a", maxProofBytes), true},
	} {
		raw := []byte(tc.raw)
		mode, _, active := requestRecordMode(raw)
		f := requestRecordFrame{mode: mode}
		_, ok := f.read(raw)
		if !active || ok != tc.valid {
			t.Fatalf("size=%d got %v want %v", len(raw), ok, tc.valid)
		}
		if len(raw) < maxProofBytes && requestRecordProtocolProof(raw, &f, &scalarProof{}).family != "" {
			t.Fatal("ordinary header")
		}
	}
	raw := []byte(start + "note: May\n\tJune\n\n")
	mode, _, _ := requestRecordMode(raw)
	f := requestRecordFrame{mode: mode}
	f.read(raw)
	headers := f.headers()
	if len(headers) < 3 || !headers[2].Continuation || !headers[2].FoldContent {
		t.Fatalf("missing folded field facts: %+v", headers)
	}
	if criticalRequestFold(headers[1].PropertyIdentity, &headers[2]) {
		t.Fatal("ordinary continuation")
	}
}

func TestRequestExcerptFieldViews(t *testing.T) {
	for _, s := range []string{"day=green+tea&month=%E6%9C%88", "title=May&amp;June&date=Friday", "title=June%2520notes&book=May", "name=red%20kite&key=value%&month=July", "title=note%253DJune&day=May", "note=day%5Cu0041BC&month=June"} {
		if m := recordPairs([]byte(s), 37); m.family != "" {
			t.Fatal(s, m)
		}
	}
	for _, s := range []string{"Monday", "May\\u0020notes", "green\\ttea", "next+week", "café", "旅行日记"} {
		if m := recordJSONValue([]byte(s), 11); m.family != "" {
			t.Fatal(s, m)
		}
	}
	var buf [maxNumericView]byte
	for _, s := range []string{"a\\u0041bc", "a\\x42cdef", "a\\u6708", "May%20Tea", "/notes/June"} {
		raw := []byte(s)
		var mask [4]uint64
		b, _, ok := requestHexPlan.Decode(buf[:0], raw, &mask)
		var want [maxNumericView]byte
		n := foldUnicodeHexEscapes(raw, want[:])
		if !ok || string(b) != string(want[:n]) || requestScalarMask(mask) != computeBytePresenceMask(b) {
			t.Fatal(s, string(b), string(want[:n]))
		}
	}
}

func TestRequestExcerptParts(t *testing.T) {
	for _, lf := range []string{"\n", "\r\n"} {
		body := "--memo" + lf + "Content-Disposition: form-data; name=\"note\"" + lf + lf + "June" + lf +
			"--memo" + lf + "Content-Disposition: form-data; name=\"file\"; filename=\"June.txt\"" + lf +
			"Content-Type: text/plain" + lf + lf + "calendar" + lf + "--memo--" + lf
		raw := []byte("POST /notes HTTP/1.1" + lf + "Host: docs.example.test" + lf + "Content-Type: multipart/form-data; boundary=memo" + lf + lf + body)
		f := requestRecordFrame{mode: ragel.RequestLine}
		r, ok := f.read(raw)
		if !ok || f.kind != recordFormData || string(r.body) != body {
			t.Fatal(f.facts)
		}
		var parts [16]ragel.RequestPart
		var reader ragel.RequestPartReader
		if reader.Reset(uploadPartExcerptSet.LiteralMask, f.facts.BodyStart, parts[:]) != nil || reader.Feed(r.body, true) != nil {
			t.Fatal("part projection")
		}
		if reader.Facts().Count != 3 {
			t.Fatal(reader.Facts())
		}
		for _, part := range parts[:3] {
			if part.Lo != uploadPartExcerptSet.matches(raw[part.Start:part.End]) {
				t.Fatal(part)
			}
		}
		if p := multipartFieldScriptProof(r.body); p.family != "" {
			t.Fatal(p)
		}
		if m := requestRecordProof(raw); m.family != "" {
			t.Fatal(m)
		}
	}
}
