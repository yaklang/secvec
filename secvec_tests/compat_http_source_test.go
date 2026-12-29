//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func sourceCheck(t *testing.T, cfg secvec.HTTPMultiConfig, w *secvec.HTTPRegionWorkspace, raw []byte, m *secvec.HTTPSourceMap) (secvec.HTTPDetection, []secvec.HTTPFieldTrace) {
	t.Helper()
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var plain secvec.HTTPRegionWorkspace
	defer plain.Close()
	want, fields, spans, err := d.DetectSpanTraceInto(raw, cfg, nil, &plain, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, mapped, err := d.DetectSourceTraceInto(raw, cfg, nil, w, nil, m)
	// An empty request may reuse a previous field slice on one worker.
	if len(got.Regions.Fields) == 0 && len(want.Regions.Fields) == 0 {
		want.Regions.Fields = got.Regions.Fields
	}
	if err != nil || !reflect.DeepEqual(want, got) || !slices.Equal(mapped, fields) ||
		len(m.Fields) != len(spans) || w.TraceState().Source || w.TraceState().Wire {
		t.Fatal("source observation changed detection or retained data", err)
	}
	for i, f := range m.Fields {
		if f.Wire != spans[i] || f.Entity.End > m.EntityBytes || f.Entity.End > f.Entity.Start && f.Entity.End-f.Entity.Start != fields[i].Bytes {
			t.Fatal("source coordinates", i, f, fields[i].Bytes)
		}
	}
	decision, selected := got.SelectionInto(nil, m)
	expected := secvec.HTTPDecision{Alert: want.Alert, Review: want.Review, Incomplete: want.Incomplete, Reasons: want.ReviewReasons(),
		Issues: want.Regions.CoverageIssues(), Outcome: want.Outcome, Evidence: want.Evidence, Attribution: want.Attribution,
		Resolution: want.Resolution, Deselected: want.Regions.Deselected, SelectionCapped: want.Regions.SelectionCapped}
	if !reflect.DeepEqual(decision, expected) || len(selected) != len(want.Regions.Fields) {
		t.Fatal("detached decision changed or lost a rank")
	}
	for i, v := range selected {
		f := want.Regions.Fields[i]
		if v.Index != f.Index || v.Position != i+1 || v.Location != f.Location || v.Identifier != f.Identifier ||
			v.Score != f.Rank || !reflect.DeepEqual(v.Vector, f.Vector) || !reflect.DeepEqual(v.Prediction, f.Prediction) {
			t.Fatalf("selection changed at position %d", i+1)
		}
		if uint(v.Index) >= uint(len(m.Fields)) || v.Source != m.Fields[v.Index] {
			t.Fatal("selection lost source", i, v.Index)
		}
	}
	return got, mapped
}

func TestHTTPPositionRoles(t *testing.T) {
	_, cfg, w := screenWorker(t)
	var m secvec.HTTPSourceMap
	const head = "POST /v1 HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
	for _, q := range []struct {
		body string
		want int
	}{
		{`{"params":{"color":"navy","n":123,"nested":{"text":"note"}},"method":"save","id":3,"jsonrpc":"2.0"}`, 2},
		{`{"jsonrpc":"2.0","method":"add","params":[15,"book",{"title":"red"}]}`, 2},
		{`{"method":"save","params":{"color":"navy"}}`, 0},
		{`{"jsonrpc":"1.0","method":"add","params":[1]}`, 0},
		{`{"jsonrpc":"2.0","method":"add","params":["abc"],"id":true}`, 0},
		{`{"jsonrpc":"2.0","method":"add","params":["abc"],"extension":{"k":9}}`, 0},
		{`{"jsonrpc":"2.0","method":"add","params":[1],"params":[2]}`, 0},
		{`{"jsonrpc":"2.0","method":"add","params":[1],"method":"diff"}`, 0},
		{`{"jsonrpc":"2.0","method":"add","params":[1]`, 0},
		{`{"jsonrpc":"2.0","method":"add","params":[1]}{}`, 0},
		{`[{"jsonrpc":"2.0","method":"add","params":[1]}]`, 0},
		{`{"jsonrpc":"2.0","method":"add","params":["note"]}`, 1},
	} {
		raw := []byte(head + q.body)
		_, fields := sourceCheck(t, cfg, w, raw, &m)
		n := 0
		for i, x := range fields {
			if x.PositionRole == "" {
				continue
			}
			pos := m.Fields[i].Wire
			if x.PositionRole != "rpc_field" || x.Container != "json" || x.Component != "value" || pos.Start < len(head) || pos.End <= pos.Start {
				t.Fatalf("bad logical role: %+v", x)
			}
			n++
		}
		if n != q.want {
			t.Fatalf("%q got %d, want %d", q.body, n, q.want)
		}
	}
	const file = "POST /upload HTTP/1.1\r\nContent-Type: multipart/form-data; boundary=t\r\n\r\n" +
		"--t\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"index.txt\"\r\n\r\nfile sample\r\n" +
		"--t\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nordinary\r\n--t--\r\n"
	_, fields := sourceCheck(t, cfg, w, []byte(file), &m)
	want := map[string]string{"index.txt": "filename", "file sample": "file_content", "ordinary": ""}
	for i, x := range fields {
		if x.Container != "multipart" {
			continue
		}
		p := m.Fields[i].Wire
		value := file[p.Start:p.End]
		if role, ok := want[value]; !ok || x.PositionRole != role {
			t.Fatalf("mixed fields %+v", x)
		}
		delete(want, value)
	}
	if len(want) != 0 {
		t.Fatalf("missing parts: %v", want)
	}
}

func TestHTTPAttributeWireCoordinates(t *testing.T) {
	_, cfg, w := screenWorker(t)
	var m secvec.HTTPSourceMap
	var got secvec.HTMLAttributeProjection
	id := -1
	o := secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{HTMLAttributes: true}, Visit: func(i int, p secvec.StructureProjection) {
		if p.HTMLAttributes.Retained != 0 {
			id, got = i, p.HTMLAttributes
		}
	}}
	if err := w.SetStructureOptions(o); err != nil {
		t.Fatal(err)
	}
	const note = `{"note":"<button onclick=\"return ui.show\u0028\u0029\">more</button>"}`
	const head = "POST / HTTP/1.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n"
	split := strings.Index(note, "show") + 2
	raw := head + fmt.Sprintf("%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n", split, note[:split], len(note)-split, note[split:])
	sourceCheck(t, cfg, w, []byte(raw), &m)
	if id < 0 || got.View != secvec.StructureField || got.Retained != 1 || got.Unfinished != 0 || got.Omitted != 0 {
		t.Fatal("field view", got)
	}
	x := got.Evidence[0]
	for _, tc := range []struct {
		pair  [2]uint32
		want  string
		parts int
	}{
		{x.RawName, "onclick", 1}, {x.RawCall, `ui.show\u0028\u0029`, 2}, {x.RawValue, `return ui.show\u0028\u0029`, 2},
	} {
		parts, ok := m.WireRangesInto(id, secvec.HTTPFieldSpan{int(tc.pair[0]), int(tc.pair[1])}, nil)
		var joined string
		for _, a := range parts {
			joined += raw[a.Start:a.End]
		}
		if !ok || len(parts) != tc.parts || joined != tc.want {
			t.Fatalf("raw projection %v %v %q, want %q", ok, parts, joined, tc.want)
		}
	}
	id = -1
	sourceCheck(t, cfg, w, []byte("POST / HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n<doc title=\"hello\"/>"), &m)
	if id != -1 {
		t.Fatal("HTML role in explicit XML")
	}
}

func TestHTTPNamedXMLContent(t *testing.T) {
	_, cfg, w := screenWorker(t)
	var m secvec.HTTPSourceMap
	const head = "POST /v HTTP/1.1\r\nContent-Type: application/note+xml\r\n\r\n"
	const body = "<note><a>blue &amp; red</a><b><![CDATA[example]]></b><c>mixed<y/>text</c></note>"
	raw := head + body
	var got ragel.XMLContentSet
	id := -1
	o := secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureContainer, Track: ragel.SyntaxOptions{XMLContent: true, SQLRelations: true}, Visit: func(i int, p secvec.StructureProjection) {
		if p.XMLContent.Count > 0 {
			id, got = i, p.XMLContent
		}
	}}
	if err := w.SetStructureOptions(o); err != nil {
		t.Fatal(err)
	}
	_, fields := sourceCheck(t, cfg, w, []byte(raw), &m)
	if got.Count != 2 || id < 0 || fields[id].Container != "opaque" {
		t.Fatal("missed body", id, got)
	}
	for i, want := range []string{"blue &amp; red", "example"} {
		a := got.Spans[i]
		wire, ok := m.WireRangesInto(id, secvec.HTTPFieldSpan{int(a.From), int(a.To)}, nil)
		if !ok || len(wire) != 1 || raw[wire[0].Start:wire[0].End] != want || i == 1 && a.Kind != ragel.InnerCDATA {
			t.Errorf("bad projection %d %+v", i, a)
		}
	}
	id = -1
	sourceCheck(t, cfg, w, []byte(strings.Replace(raw, "application/note+xml", "text/plain", 1)), &m)
	if id != -1 {
		t.Fatal("inferred a field role from markup in plain text")
	}
}

func TestHTTPSourceCoordinates(t *testing.T) {
	_, cfg, w := screenWorker(t)
	var m secvec.HTTPSourceMap
	const head = "POST /?x=a+b HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
	const tc = head + "Transfer-Encoding: chunked\r\n\r\n"
	const chunks = "3;msg=ok\r\nx=a\r\n4\r\n+b&x\r\n4\r\n=a+b\r\n0\r\n\r\n"
	raw := []byte(tc + chunks)
	r, fields := sourceCheck(t, cfg, w, raw, &m)
	if r.Incomplete || len(fields) != 3 || m.BodyStart != len(tc) || !m.Dechunked || m.Inflated || m.Transcoded || m.TrustedContent ||
		m.EntityBytes != 11 || len(m.Chunks) != 3 || m.ChunkMapLimited || m.Fields[0].Entity != (secvec.HTTPFieldSpan{}) ||
		m.Fields[1].Entity != (secvec.HTTPFieldSpan{2, 5}) || m.Fields[2].Entity != (secvec.HTTPFieldSpan{8, 11}) {
		t.Fatal("chunk offsets", r.Regions.CoverageIssues(), m)
	}
	for i, want := range []int{1, 2, 1} {
		for start := 0; start < 3; start++ {
			for end := start + 1; end <= 3; end++ {
				z, ok := m.WireRangesInto(i, secvec.HTTPFieldSpan{start, end}, nil)
				if !ok || start == 0 && end == 3 && len(z) != want {
					t.Fatal("fragment count", i, z)
				}
				var b []byte
				for _, a := range z {
					b = append(b, raw[a.Start:a.End]...)
				}
				if string(b) != "a+b"[start:end] {
					t.Fatal("projection", i, start, end)
				}
			}
		}
	}
	for _, bad := range []secvec.HTTPFieldSpan{{-1, 2}, {1, 1}, {2, 1}, {0, 4}, {0, int(^uint(0) >> 1)}} {
		if _, ok := m.WireRangesInto(1, bad, nil); ok {
			t.Fatal("accepted invalid field range", bad)
		}
	}
	// A decoded field cannot use an identical query as a proxy for a
	// location within compressed data. Entity spans include outer padding.
	const json = " \t{\"a\":\"blue\"}\n"
	const gz = "POST /?a=blue HTTP/1.1\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\n\r\n"
	raw = append([]byte(gz), gzipBytesHelper(t, []byte(json))...)
	r, fields = sourceCheck(t, cfg, w, raw, &m)
	if r.Incomplete || len(fields) != 2 || m.BodyStart != len(gz) || !m.Inflated || m.Dechunked || len(m.Chunks) != 0 ||
		m.EntityBytes != len(json) || m.Fields[1].Wire != (secvec.HTTPFieldSpan{}) || m.Fields[1].Entity != (secvec.HTTPFieldSpan{8, 12}) {
		t.Fatal("gzip offsets", m)
	}
	if _, ok := m.WireRangesInto(1, secvec.HTTPFieldSpan{0, 4}, nil); ok {
		t.Fatal("invented gzip inverse")
	}
	cfg.ContentDecoded = true
	r, _ = sourceCheck(t, cfg, w, []byte(gz+json), &m)
	if r.Incomplete || !m.TrustedContent || m.Inflated || m.Transcoded || m.Fields[1].Wire.Start != len(gz)+8 {
		t.Fatal("upstream coordinates", m)
	}
	cfg.ContentDecoded = false
	const charset = "POST / HTTP/1.1\r\nContent-Type: text/plain; charset=utf-16le\r\n\r\n"
	raw = append([]byte(charset), 'b', 0, 'l', 0, 'u', 0, 'e', 0)
	r, _ = sourceCheck(t, cfg, w, raw, &m)
	if r.Incomplete || !m.Transcoded || m.Inflated || m.TrustedContent || len(m.Fields) != 1 || m.Fields[0].Entity != (secvec.HTTPFieldSpan{0, 4}) || m.Fields[0].Wire != (secvec.HTTPFieldSpan{}) {
		t.Fatal("charset coordinates", m)
	}
	sourceCheck(t, cfg, w, []byte("GET / HTTP/1.1\r\n\r\n"), &m)
	if m.EntityBytes != 0 || len(m.Fields) != 0 || m.Transcoded || m.Inflated || m.Dechunked || len(m.Chunks) != 0 {
		t.Fatal("stale state", m)
	}
}

func TestHTTPSourceFormEdges(t *testing.T) {
	_, cfg, w := screenWorker(t)
	var m secvec.HTTPSourceMap
	const headers = "POST / HTTP/1.1\r\nContent-Type: Application/X-Www-Form-Urlencoded ; charset=UTF-8\r\n"
	for _, body := range []string{"v=blue ", "v=blue\r\n", "v=a+b\t", "v= \n", "v=\t", "v=%20  "} {
		plain := fmt.Sprintf("%sContent-Length: %d\r\n\r\n", headers, len(body))
		split := fmt.Sprintf("%sTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n1\r\n%s\r\n0\r\n\r\n", headers, len(body)-1, body[:len(body)-1], body[len(body)-1:])
		gzip := append([]byte(headers+"Content-Encoding: gzip\r\n\r\n"), gzipBytesHelper(t, []byte(body))...)
		for i, raw := range [][]byte{[]byte(plain + body), []byte(split), gzip} {
			r, f := sourceCheck(t, cfg, w, raw, &m)
			if r.Incomplete || len(f) != 1 || f[0].Container != "form" || f[0].Bytes != len(body)-2 ||
				r.Regions.Stats.PayloadBytes != len(body)-2 || m.Fields[0].Entity != (secvec.HTTPFieldSpan{2, len(body)}) {
				t.Fatalf("encoding %d, body %q: fields=%+v offsets=%+v stats=%+v", i, body, f, m.Fields, r.Regions.Stats)
			}
			spans, ok := m.WireRangesInto(0, secvec.HTTPFieldSpan{0, len(body) - 2}, nil)
			if ok != (i != 2) {
				t.Fatalf("inverse %d: %+v", i, spans)
			}
			if ok {
				var joined []byte
				for _, p := range spans {
					joined = append(joined, raw[p.Start:p.End]...)
				}
				if string(joined) != body[2:] {
					t.Fatalf("inverse %q", joined)
				}
			}
		}
	}
	r, f := sourceCheck(t, cfg, w, []byte(headers+"\r\n q=blue&v=red \n"), &m)
	if r.Incomplete || len(f) != 2 || f[0].Name != " q" || f[1].Bytes != 5 {
		t.Fatal("key or final value trimmed", f)
	}
	r, f = sourceCheck(t, cfg, w, []byte(headers+"\r\n  {\"a\":\"blue\"}\t"), &m)
	if len(f) != 1 || f[0].Container != "json" || f[0].Bytes != 4 {
		t.Fatal("lost conflicting structured content", f, r.Regions.Stats)
	}
	cfg.Limits.MaxBytes = 4
	r, _ = sourceCheck(t, cfg, w, []byte(headers+"\r\nv=blue\n"), &m)
	if !r.Incomplete || r.Regions.CoverageIssues()&secvec.HTTPPayloadLimit == 0 {
		t.Fatal("ignored final byte", r.Regions.Stats)
	}
}

func TestHTTPSourceChunkBounds(t *testing.T) {
	_, cfg, w := screenWorker(t)
	var m secvec.HTTPSourceMap
	const head = "POST / HTTP/1.1\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
	raw := []byte(head + strings.Repeat("1\r\na\r\n", secvec.MaxHTTPChunkSpans+2) + "0\r\n\r\n")
	r, _ := sourceCheck(t, cfg, w, raw, &m)
	if r.Incomplete || !m.ChunkMapLimited || len(m.Chunks) != secvec.MaxHTTPChunkSpans || m.EntityBytes != secvec.MaxHTTPChunkSpans+2 || len(m.Fields) != 1 {
		t.Fatal("bounded map must not truncate detection", r.Regions.CoverageIssues(), m.EntityBytes)
	}
	dst := []secvec.HTTPFieldSpan{{1, 2}}
	if a, ok := m.WireRangesInto(0, secvec.HTTPFieldSpan{0, secvec.MaxHTTPChunkSpans + 1}, dst); ok || !reflect.DeepEqual(dst, a) {
		t.Fatal("partial projection")
	}
	if z, ok := m.WireRangesInto(0, secvec.HTTPFieldSpan{3, 6}, dst); !ok || len(z) != 4 || z[0] != dst[0] {
		t.Fatal("lost mapped prefix")
	}
	// Coverage gaps remain explicit, even when earlier offsets are exact.
	cfg.MaxDecodeBytes = 5
	r, _ = sourceCheck(t, cfg, w, []byte(head+"9\r\nabcdefghi\r\n0\r\n\r\n"), &m)
	if !r.Incomplete || r.Regions.CoverageIssues()&secvec.HTTPBodyDecodeLimit == 0 || len(m.Chunks) != 1 || m.Chunks[0].Bytes != 5 || m.EntityBytes != 5 || m.ChunkMapLimited {
		t.Fatal("partial chunk", m)
	}
}

func FuzzHTTPSourceChunks(f *testing.F) {
	f.Add("hello", uint8(1), uint16(7))
	f.Add("hello world", uint8(2), uint16(1))
	f.Add(strings.Repeat("x", 300), uint8(0), uint16(260))
	const head = "POST / HTTP/1.1\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		f.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		f.Fatal(err)
	}
	var w secvec.HTTPRegionWorkspace
	f.Cleanup(func() { w.Close() })
	var m secvec.HTTPSourceMap
	f.Fuzz(func(t *testing.T, s string, step uint8, pos uint16) {
		if len(s) == 0 || len(s) > 1024 {
			return
		}
		entity := []byte(s)
		for i, x := range entity {
			entity[i] = 'a' + x%26
		}
		var raw bytes.Buffer
		raw.WriteString(head)
		for i := 0; i < len(entity); {
			n := min(int(step)+1, len(entity)-i)
			fmt.Fprintf(&raw, "%x\r\n", n)
			raw.Write(entity[i : i+n])
			raw.WriteString("\r\n")
			i += n
		}
		raw.WriteString("0\r\n\r\n")
		r, fields, err := d.DetectSourceTraceInto(raw.Bytes(), cfg, nil, &w, nil, &m)
		if err != nil || r.Incomplete || len(fields) != 1 || !m.Dechunked || m.EntityBytes != len(entity) || len(m.Chunks) > secvec.MaxHTTPChunkSpans || len(m.Chunks) == 0 {
			t.Fatal("field admission", err)
		}
		start := int(pos) % len(entity)
		end := min(len(entity), start+1+int(step))
		z, ok := m.WireRangesInto(0, secvec.HTTPFieldSpan{start, end}, nil)
		if ok != (end <= secvec.MaxHTTPChunkSpans*(1+int(step))) {
			t.Fatal("projection limit")
		}
		if ok {
			var got []byte
			for _, a := range z {
				got = append(got, raw.Bytes()[a.Start:a.End]...)
			}
			if !bytes.Equal(got, entity[start:end]) {
				t.Fatal("projection mismatch")
			}
		}
	})
}

func TestRPCPositionUsesObservedJSON(t *testing.T) {
	_, cfg, w := screenWorker(t)
	detector, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const rpc = `{"params":{"note":"blue"},"jsonrpc":"2.0","method":"save"}`
	const json = "application/json"
	const stream = "application/x-ndjson"
	const head = "POST /call HTTP/1.1\r\nContent-Type: "
	var m secvec.HTTPSourceMap
	var reference []secvec.HTTPFieldTrace
	for _, q := range []struct {
		media, body string
		roles       int
		extended    bool
	}{
		{json, rpc, 1, false},
		{json, rpc + `{}`, 0, true},
		{json, `{"jsonrpc":"2.0","method":"save"}{"params":{"note":"blue"}}`, 0, true},
		{json, `{"params":{"note":'blue'},"jsonrpc":"2.0","method":"save"}`, 0, true},
		{json, `{"jsonrpc":"2.0","method":"save","params":{note:"blue"}}`, 0, true},
		{json, "[" + rpc + "]", 0, false},
		{json, `{"jsonrpc":"2.0","method":"save","params":{"note":"blue"},"other":1}`, 0, false},
		{stream, rpc, 0, false},
		{"application/example+json", rpc, 0, false},
		{json, rpc, 1, false},
	} {
		w.SetFramingOptions(secvec.HTTPFramingOptions{JSONContainers: true, JSONSingleQuotes: true, JSONBareKeys: true})
		raw := []byte(head + q.media + "\r\n\r\n" + q.body)
		r, v, err := detector.DetectSourceTraceInto(raw, cfg, nil, w, nil, &m)
		if err != nil || r.Regions.Stats.Issues != 0 || r.Regions.Stats.ProtocolAnomaly() != q.extended {
			t.Fatalf("framing %q: %v %+v", q.body, err, r.Regions.Stats)
		}
		n := 0
		for i, x := range v {
			if x.PositionRole != "rpc_field" {
				continue
			}
			p := m.Fields[i].Wire
			if p.End <= p.Start || string(raw[p.Start:p.End]) != "blue" {
				t.Fatal("misbound RPC value", x, p)
			}
			n++
		}
		if n != q.roles {
			t.Fatalf("RPC fields in %s %s: got %d, want %d", q.media, q.body, n, q.roles)
		}
		if q.roles != 0 {
			if reference == nil {
				var plain secvec.HTTPRegionWorkspace
				defer plain.Close()
				_, reference = sourceCheck(t, cfg, &plain, raw, &secvec.HTTPSourceMap{})
			}
			if !slices.Equal(reference, v) {
				t.Fatal("enabled formats changed strict JSON fields")
			}
		}
	}
}
