//go:build minirehs_regions

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func framed(id uint32, y byte, b string) []byte {
	r := binary.BigEndian.AppendUint32(nil, id)
	r = binary.BigEndian.AppendUint32(append(r, y), uint32(len(b)))
	return append(r, b...)
}

func TestSyntaxRequestScopes(t *testing.T) {
	line := "POST /?p=new&note=first%20item HTTP/1.1\r\n"
	head := line + "X-Label: internal-name\r\nX-Label: next\r\n\r\n"
	raw := head + "{\"result\":[1,2,3]}"
	o, err := parse([]string{"-mode", "payload", "-structure", "all"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err = run(o, bytes.NewReader(framed(1, 0, raw)), &b); err != nil || bytes.Contains(b.Bytes(), []byte("internal-name")) {
		t.Fatal("request replay", err)
	}
	var row payloadRow
	if err = json.Unmarshal(b.Bytes(), &row); err != nil || len(row.Spans) != 1 || row.Incomplete {
		t.Fatal("span", err)
	}
	seen := false
	for _, r := range row.Spans[0].Requests {
		if r.HeadTokens == 0 || r.Fields != 2 || r.Body.Languages&uint8(ragel.SyntaxJSON) == 0 {
			t.Fatalf("scopes: %+v", r)
		}
		if r.Track == secvec.StructureRaw {
			seen = true
			if int(r.LineEnd) != len(line) || int(r.HeadEnd) != len(head) {
				t.Fatalf("raw coordinates: %+v", r)
			}
		}
	}
	if !seen {
		t.Fatal("missing raw head")
	}
}

func TestReplayOutputAndPrivacy(t *testing.T) {
	raw := "GET /?private_name=private_value&private_name=check.oastify.com HTTP/1.1\r\n\r\n"
	f := framed(98, 0, raw)
	o, err := parse([]string{"-max-k", "1", "-all-fields", "-input-sha256"}, io.Discard)
	if err != nil || o.cfg.Selection.MinK != 1 {
		t.Fatal(err)
	}
	var a, b bytes.Buffer
	for _, dest := range []*bytes.Buffer{&a, &b} {
		if err := run(o, bytes.NewReader(f), dest); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(a.Bytes(), b.Bytes()) || bytes.Contains(a.Bytes(), []byte("private_")) || bytes.Contains(a.Bytes(), []byte("oastify")) {
		t.Fatal("output leaked data or was not deterministic")
	}
	var x httpRow
	if err := json.Unmarshal(a.Bytes(), &x); err != nil || x.ID != 98 || x.Y != 0 || !x.Alert || x.Review || len(x.InputSHA256) != 64 || x.Evidence.Index != 1 || x.K != 1 || x.Candidates == nil || len(*x.Candidates) != 2 || (*x.Candidates)[1].Occurrence != 1 {
		t.Fatal(err, x)
	}
	o.names = true
	b.Reset()
	if err := run(o, bytes.NewReader(f), &b); err != nil || !bytes.Contains(b.Bytes(), []byte("private_name")) || bytes.Contains(b.Bytes(), []byte("private_value")) {
		t.Fatal(err)
	}
}

func TestReplayStructureIntervals(t *testing.T) {
	for _, args := range [][]string{{"-structure-bytes", "1"}, {"-structure", "all", "-structure-depth", "33"}, {"-mode", "payload", "-structure", "all", "-structure-tokens", "-1"}} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Fatal("accepted invalid options", args)
		}
	}
	for _, mode := range []string{"adaptive", "selected", "container", "bad"} {
		if _, err := parse([]string{"-mode", "payload", "-structure", mode}, io.Discard); err == nil {
			t.Fatal("accepted HTTP-only mode", mode)
		}
	}
	o, err := parse([]string{"-mode", "payload", "-structure", "all", "-structure-bytes", "64"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(bytes.Repeat([]byte("select name from private_catalog\n"), 1500))
	var buf bytes.Buffer
	if err = run(o, bytes.NewReader(framed(1, 0, raw)), &buf); err != nil || bytes.Contains(buf.Bytes(), []byte("private_catalog")) {
		t.Fatal("payload privacy", err)
	}
	var p payloadRow
	if err = json.Unmarshal(buf.Bytes(), &p); err != nil || len(p.Spans) < 2 || len(p.Spans) != p.Segments {
		t.Fatal("segment count", err)
	}
	end := 0
	for _, s := range p.Spans {
		if s.Span[0] != end || s.Span[1] <= end || s.Processed[0] == 0 || int(s.Processed[0]) > s.Span[1]-end || s.Processed[0] > 64 || s.Span[1]-end > 64 && !s.Limited {
			t.Fatal("segment range", s)
		}
		end = s.Span[1]
	}
	if end != len(raw) {
		t.Fatal("document gap")
	}
	o, err = parse([]string{"-structure", "container", "-field-spans", "-all-fields"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	buf.Reset()
	raw = "POST / HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<title>private_caption</title>"
	if err = run(o, bytes.NewReader(framed(1, 0, raw)), &buf); err != nil || bytes.Contains(buf.Bytes(), []byte("private_caption")) {
		t.Fatal("field privacy", err)
	}
	var q httpRow
	if err = json.Unmarshal(buf.Bytes(), &q); err != nil || q.Structure == nil || q.Structure.Observed != 1 || q.Candidates == nil {
		t.Fatal("field coverage", err)
	}
	for _, v := range *q.Candidates {
		if v.Syntax == nil {
			continue
		}
		if v.Span == nil || len(v.Syntax.Leaves) != 1 || int(v.Syntax.Processed[0]) != v.Bytes {
			t.Fatal("missing leaf")
		}
		leaf := v.Syntax.Leaves[0]
		if raw[v.Span[0]+int(leaf[0]):v.Span[0]+int(leaf[1])] != "private_caption" {
			t.Fatal("incorrect interval")
		}
		return
	}
	t.Fatal("missing field")
}

func TestReplayStructureEvidence(t *testing.T) {
	if _, err := parse([]string{"-structure-evidence"}, io.Discard); err == nil {
		t.Fatal("missing structure observer")
	}
	const q = "select%20label%20from%20private_catalog"
	for _, mode := range []string{"http", "payload"} {
		args := []string{"-mode", mode, "-structure", "all", "-structure-evidence"}
		raw := q
		if mode == "http" {
			args = append(args, "-all-fields", "-source-map")
			raw = "GET /?q=" + q + " HTTP/1.1\r\nHost: example.test\r\n\r\n"
		}
		o, err := parse(args, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err = run(o, bytes.NewReader(framed(7, 0, raw)), &buf); err != nil || bytes.Contains(buf.Bytes(), []byte("private_catalog")) {
			t.Fatal("output exposed source bytes", err)
		}
		var ev *syntaxOrigins
		if mode == "http" {
			var row httpRow
			if err = json.Unmarshal(buf.Bytes(), &row); err != nil || row.Candidates == nil {
				t.Fatal(err)
			}
			for _, item := range *row.Candidates {
				if item.Location == secvec.LocQuery && item.Syntax != nil && item.Span != nil {
					if item.Span[0] != len("GET /?q=") {
						t.Fatal("unexpected field position")
					}
					ev = item.Syntax.Origins
				}
			}
		} else {
			var row payloadRow
			if err = json.Unmarshal(buf.Bytes(), &row); err != nil || len(row.Spans) != 1 {
				t.Fatal(err)
			}
			ev = row.Spans[0].Origins
		}
		if ev == nil || len(ev.Anchors) == 0 || len(ev.Anchors) > 4*ragel.MaxSyntaxEvidence {
			t.Fatal(mode, "missing or excessive evidence")
		}
		hit := false
		for _, a := range ev.Anchors {
			if a.Raw == nil || a.Raw[1] <= a.Raw[0] || int(a.Raw[1]) > len(q) {
				t.Fatal(mode, a)
			}
			if a.Track != secvec.StructureRaw && a.Raw[0] > a.Span[0] {
				hit = true
			}
		}
		if !hit {
			t.Fatal(mode, "no projection across escape")
		}
	}
}

func TestReplaySourceMap(t *testing.T) {
	if _, err := parse([]string{"-mode", "payload", "-source-map"}, io.Discard); err == nil {
		t.Fatal("HTTP coordinates accepted for a standalone payload")
	}
	o, err := parse([]string{"-all-fields", "-source-map", "-field-spans"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	const head = "POST /?q=blue HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n"
	var out bytes.Buffer
	if err := run(o, bytes.NewReader(framed(9, 0, head+"2\r\nbl\r\n2\r\nue\r\n0\r\n\r\n")), &out); err != nil {
		t.Fatal(err)
	}
	var row httpRow
	if err := json.Unmarshal(out.Bytes(), &row); err != nil || row.Incomplete || row.Source == nil ||
		row.Candidates == nil || len(*row.Candidates) != 2 || bytes.Contains(out.Bytes(), []byte("blue")) {
		t.Fatal("invalid or sensitive output", err)
	}
	m, fields := row.Source, *row.Candidates
	if !m.Dechunked || m.EntityBytes != 4 || m.BodyStart != len(head) || len(m.Chunks) != 2 ||
		m.Chunks[0] != [3]int{len(head) + 3, 0, 2} || m.Chunks[1] != [3]int{len(head) + 10, 2, 2} ||
		fields[0].Span == nil || fields[0].EntitySpan != nil || fields[1].Span != nil ||
		fields[1].EntitySpan == nil || *fields[1].EntitySpan != [2]int{0, 4} {
		t.Fatal("mixed coordinate spaces", *m)
	}
}

func TestReplayBodyReserve(t *testing.T) {
	for _, args := range [][]string{{"-standard-bytes", "-1"}, {"-record-reserve"}, {"-mode", "payload", "-standard-bytes", "1"}, {"-mode", "payload", "-record-reserve"}} {
		if _, err := parse(args, io.Discard); err == nil {
			t.Fatal("invalid reserve", args)
		}
	}
	o, err := parse([]string{"-standard-bytes", "32", "-max-payload-bytes", "128", "-max-decode-bytes", "128", "-record-reserve"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	value := string(bytes.Repeat([]byte("a"), 64))
	const text = "POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n"
	const record = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
	for i, tc := range []struct {
		req        string
		incomplete bool
	}{
		{text + value, false},
		{"GET /?data=" + value + " HTTP/1.1\r\n\r\n", true},
		{text + value + value + value, true},
		{record + `{"large":"` + value + `"}`, true},
		{record + `{"one":"` + value[:24] + `","two":"` + value[:24] + `"}`, false},
	} {
		var out bytes.Buffer
		if err := run(o, bytes.NewReader(framed(1, 0, tc.req)), &out); err != nil {
			t.Fatal(err)
		}
		var r httpRow
		if err := json.Unmarshal(out.Bytes(), &r); err != nil || r.Incomplete != tc.incomplete {
			t.Fatal(i, err, r.Incomplete)
		}
	}
}

func TestReplayErrorsAndPayload(t *testing.T) {
	for _, args := range [][]string{{"-mode", "ftp"}, {"-mode", "payload", "-closed"}, {"-mode", "payload", "-dim", "32"}, {"-mode", "payload", "-max-fields", "1"}, {"-closed"}, {"-min-k", "3", "-max-k", "2"}, {"-format", "jsonl"}} {
		if _, e := parse(args, io.Discard); e == nil {
			t.Fatal(args)
		}
	}
	for _, dim := range []string{"64", "128"} {
		o, e := parse([]string{"-mode", "payload", "-dim", dim}, io.Discard)
		if e != nil {
			t.Fatal(e)
		}
		f := framed(1, 0, "example\x00\xfe")
		var b bytes.Buffer
		if e := run(o, bytes.NewReader(append(f, framed(2, 0, "")...)), &b); e != nil {
			t.Fatal(e)
		}
		var first, empty payloadRow
		dec := json.NewDecoder(&b)
		if dec.Decode(&first) != nil || dec.Decode(&empty) != nil || first.PayloadBytes != 9 || first.ID != 1 || first.Mode != "payload" || !empty.Incomplete || !empty.Review || empty.Alert {
			t.Fatal(first, empty)
		}
		for _, bad := range [][]byte{nil, f[:1], f[:9], f[:len(f)-1], append(f, 0), framed(2, 2, "a")} {
			if run(o, bytes.NewReader(bad), io.Discard) == nil {
				t.Fatal("bad frame accepted")
			}
		}
	}
	file := filepath.Join(t.TempDir(), "profile.bin")
	if err := os.WriteFile(file, framed(0, 1, "example"), 0600); err != nil {
		t.Fatal(err)
	}
	o, e := parse([]string{"-closed", "-profile", file}, io.Discard)
	if e != nil {
		t.Fatal(e)
	}
	if _, e := buildProfile(o); e == nil {
		t.Fatal("profile included attack label")
	}
}

func TestMissingRequestKeepsRow(t *testing.T) {
	o, e := parse([]string{"-all-fields", "-input-sha256"}, io.Discard)
	if e != nil {
		t.Fatal(e)
	}
	p := framed(7, 1, "GET /?to=check.oastify.com HTTP/1.1\r\n\r\n")
	p = append(p, framed(8, 0, "")...)
	p = append(p, framed(9, 1, "GET / HTTP/1.1\r\n\r\n")...)
	var buf bytes.Buffer
	if err := run(o, bytes.NewReader(p), &buf); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&buf)
	var first, missing, last httpRow
	for _, v := range []*httpRow{&first, &missing, &last} {
		if err := dec.Decode(v); err != nil {
			t.Fatal(err)
		}
	}
	if !first.Alert || last.ID != 9 || last.Alert || last.Incomplete || missing.ID != 8 ||
		missing.Alert || !missing.Review || !missing.Incomplete || missing.Issues != uint32(secvec.HTTPInputMissing) ||
		missing.Fields != 0 || missing.K != 0 || missing.Candidates == nil || len(*missing.Candidates) != 0 || len(missing.InputSHA256) != 64 {
		t.Fatal(first, missing, last)
	}
}

func TestProtocolSignalIsIndependentOfCoverage(t *testing.T) {
	o, err := parse([]string{"-max-fields", "1", "-max-k", "1"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		raw      string
		issue    secvec.HTTPScanIssue
		protocol bool
	}{
		{"", secvec.HTTPInputMissing, false},
		{"GET / HTTP/1.1\r\nHost: x\r\nHost: x\r\n\r\n", secvec.HTTPFramingConflict, true},
		{"POST / HTTP/1.1\r\nContent-Length: 3\r\n\r\nx", secvec.HTTPBodyLengthMismatch, true},
		{"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{", secvec.HTTPJSONFraming, false},
		{"GET /?a=one&b=two HTTP/1.1\r\n\r\n", secvec.HTTPFieldLimit, false},
	}
	var raw, out bytes.Buffer
	for i, tc := range tests {
		raw.Write(framed(uint32(i), 0, tc.raw))
	}
	if err := run(o, &raw, &out); err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(&out)
	for i, tc := range tests {
		var row httpRow
		if err := dec.Decode(&row); err != nil || int(row.ID) != i || !row.Incomplete || row.Protocol != tc.protocol || row.Issues&uint32(tc.issue) == 0 {
			t.Fatalf("row %d: %+v %v", i, row, err)
		}
	}
}
