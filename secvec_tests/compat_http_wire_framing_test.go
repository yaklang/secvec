//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"strings"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
)

func TestJSONContainerFraming(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const hdr = "Content-Type: Application/JSON; charset=utf-8\r\n"
	stream := []byte("{\"name\":\"first\"} \r\n[\"middle\"]{\"city\":\"last\"}")
	screenBody(t, cfg, w, hdr, stream, secvec.HTTPJSONFraming)
	w.SetFramingOptions(secvec.HTTPFramingOptions{JSONContainers: true})
	out := screenBody(t, cfg, w, hdr, stream, 0)
	if st := out.Regions.Stats; st.JSONRecordBreaks != 2 || !st.ProtocolAnomaly() || st.InputFields < 3 {
		t.Fatal("incomplete observation", st)
	}
	for _, bad := range []string{`{} 0`, `true{}`, `{}x[]`, `{},{}`, `{]{}`, `[1,]{}`, `[] {`, `[]""{}`, `{"a":1}{"b":}[]`} {
		screenBody(t, cfg, w, hdr, []byte(bad), secvec.HTTPJSONFraming)
	}
	for _, media := range []string{"application/csp-report", "application/problem+json", "application/x-ndjson"} {
		screenBody(t, cfg, w, "Content-Type: "+media+"\r\n", []byte("{}[]"), secvec.HTTPJSONFraming)
	}
	for _, good := range []string{`{"a":"}{"}`, `[]`, `true`, `"text"`} {
		if r := screenBody(t, cfg, w, hdr, []byte(good), 0); r.Regions.Stats.ProtocolAnomaly() {
			t.Fatal("record state crossed request")
		}
	}
	cfg.Limits.MaxRegions = 1
	screenBody(t, cfg, w, hdr, stream, secvec.HTTPFieldLimit)
	w.SetFramingOptions(secvec.HTTPFramingOptions{})
	screenBody(t, cfg, w, hdr, []byte("{}[]"), secvec.HTTPJSONFraming)
}

func TestJSONContainerFramingOffsets(t *testing.T) {
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(secvec.HTTPFramingOptions{JSONContainers: true})
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("POST /batch HTTP/1.1\r\nContent-Type: text/json\r\n\r\n" + `{"name":"first"}["middle"]{"city":"last"}`)
	var mapping secvec.HTTPSourceMap
	r, fields, err := d.DetectSourceTraceInto(raw, cfg, nil, w, nil, &mapping)
	if err != nil || r.Incomplete || r.Regions.Stats.JSONRecordBreaks != 2 {
		t.Fatal(err, r.Regions.Stats)
	}
	names := map[string]string{}
	for i, f := range fields {
		if f.Location != secvec.LocBody || f.Component != "value" {
			continue
		}
		span := mapping.Fields[i].Wire
		if span.Start < 0 || span.End > len(raw) || span.Start >= span.End {
			t.Fatal("missing offset", span)
		}
		names[string(raw[span.Start:span.End])] = f.Name
	}
	if names["first"] != "name" || names["middle"] == "name" || names["middle"] == "" || names["last"] != "city" {
		t.Fatal(names)
	}
}

func TestWireMessageFraming(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const header = "Content-Type: application/json\r\n"
	raw := []byte(`{"color":"red"}`)
	orig := screenBody(t, cfg, w, header, raw, 0)
	w.SetFramingOptions(secvec.HTTPFramingOptions{WireMessage: true})
	out := screenBody(t, cfg, w, header, raw, secvec.HTTPBodyLengthMismatch)
	if out.Regions.Stats.PayloadBytes == 0 || out.Regions.Stats.PayloadBytes != orig.Regions.Stats.PayloadBytes || out.ReviewReasons()&secvec.ReviewProtocolAmbiguous == 0 {
		t.Fatal("lost evidence or reason")
	}
	screenBody(t, cfg, w, header+"Content-Length: 15\r\n", raw, 0)
	screenBody(t, cfg, w, "", nil, 0)
	screenBody(t, cfg, w, "", []byte("\r\n"), secvec.HTTPBodyLengthMismatch)
	w.SetFramingOptions(secvec.HTTPFramingOptions{})
	screenBody(t, cfg, w, header, raw, 0)
}

func TestChunkExtensionSyntax(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const h = "Transfer-Encoding: chunked\r\nContent-Type: text/plain\r\n"
	for _, tc := range []struct {
		ext string
		ok  bool
	}{
		{"a", true}, {"k=ok; \tflag", true}, {`a=""; b=c`, true},
		{`msg="x;y\"z\\w" ; next = "after"`, true}, {" \ta\t=\t\"é\"\t;z", true},
		{"", false}, {"a;", false}, {"  ", false}, {"=bad", false}, {"a=", false}, {"a=val val", false},
		{`name="x`, false}, {`a="x""`, false}, {`a="x"t`, false}, {"a=\"\\", false},
		{"a=\"\x01\"", false}, {"a=\"\\\x7f\"", false}, {"test ; a=b ", false}, {"\xff=5", false},
	} {
		if plans.RequestChunks().AcceptSuffix([]byte(tc.ext)) != tc.ok {
			t.Errorf("extension %q", tc.ext)
		}
		var issue secvec.HTTPScanIssue
		if !tc.ok {
			issue = secvec.HTTPChunkFraming
		}
		for _, record := range []string{"4;" + tc.ext + "\r\ndata\r\n0\r\n\r\n", "4\r\ndata\r\n0;" + tc.ext + "\r\n\r\n"} {
			out := screenBody(t, cfg, w, h, []byte(record), issue)
			if out.Regions.Stats.PayloadBytes != 4 {
				t.Fatal("body dropped", tc.ext)
			}
		}
	}
}

func TestFoldedHeaderTrace(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const val = "alpha\r\n\tbeta\r\n  gamma"
	const h = "X-Notes: " + val + "\r\n"
	screenBody(t, cfg, w, h, nil, secvec.HTTPMalformedHeader)
	w.SetFramingOptions(secvec.HTTPFramingOptions{WireMessage: true, UnfoldHeaders: true})
	raw := []byte("GET / HTTP/1.1\r\n" + h + "X-Notes: delta; note=2\r\n\r\n")
	saved := bytes.Clone(raw)
	var m secvec.HTTPSourceMap
	r, fields, err := d.DetectSourceTraceInto(raw, cfg, nil, w, nil, &m)
	st := r.Regions.Stats
	if err != nil || r.Incomplete || st.UnfoldedHeaders != 1 || st.UnfoldedBytes != len(val)+1 || st.DecodedBytes != len(val)+1 || !bytes.Equal(raw, saved) {
		t.Fatal(err, st)
	}
	found := 0
	for i, f := range fields {
		if !f.Unfolded {
			continue
		}
		found++
		if f.Location != secvec.LocHeader || f.Bytes != len(val) || f.FormPlus || f.Name != "x-notes" {
			t.Fatal("invalid field", f)
		}
		span := m.Fields[i].Wire
		if span.End-span.Start != len(val) || string(raw[span.Start:span.End]) != val {
			t.Fatal("wire source", span)
		}
		start := strings.Index(val, "beta")
		ranges, ok := m.WireRangesInto(i, secvec.HTTPFieldSpan{start, start + 4}, nil)
		if !ok || len(ranges) != 1 || string(raw[ranges[0].Start:ranges[0].End]) != "beta" {
			t.Fatal("wire ranges", ranges)
		}
	}
	if found != 1 {
		t.Fatal("folded fields", found)
	}
	out := screenBody(t, cfg, w, "X-Notes: alpha   beta    gamma\r\n", nil, 0)
	if out.Regions.Stats.UnfoldedHeaders != 0 {
		t.Fatal("stale folding")
	}
	w.SetFramingOptions(secvec.HTTPFramingOptions{})
	screenBody(t, cfg, w, h, nil, secvec.HTTPMalformedHeader)
}

func TestFoldedHeadersBounded(t *testing.T) {
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(secvec.HTTPFramingOptions{UnfoldHeaders: true})
	for _, tc := range []struct {
		continuation string
		extra        secvec.HTTPScanIssue
	}{
		{" Content-Length: 0", 0},
		{"\tX-Note \t: more", 0},
		{" continued\r\n  Transfer-Encoding: identity", secvec.HTTPTransferCoding | secvec.HTTPUnsupportedCoding},
	} {
		out := screenBody(t, cfg, w, "X-Text: first\r\n"+tc.continuation+"\r\n", nil, secvec.HTTPMalformedHeader|tc.extra)
		if out.Regions.Stats.UnfoldedHeaders != 0 {
			t.Fatal("ambiguous header recovered")
		}
	}
	for _, h := range []string{"Host: example.test\r\n extra\r\n", "X-Name: ok\n extra\r\n", "X-Name: ok\r\n extra\n", "X-Name: ok\r\n\tte\x00xt\r\n", "Connection: close\r\n word\r\n", "X-Name: a\r\n " + strings.Repeat("b", expectedUnfoldLimit) + "\r\n"} {
		r := screenBody(t, cfg, w, h, nil, secvec.HTTPMalformedHeader)
		if r.Regions.Stats.UnfoldedHeaders != 0 {
			t.Fatal("unexpected fold")
		}
	}
	cfg.MaxDecodeBytes = 11
	r := screenBody(t, cfg, w, "X-Text:abc\r\n def\r\nX-Text:abc\r\n def\r\n", nil, secvec.HTTPMalformedHeader)
	if r.Regions.Stats.UnfoldedHeaders != 1 || r.Regions.Stats.UnfoldedBytes != 9 {
		t.Fatal("aggregate limit", r.Regions.Stats)
	}
}
