//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/yaklang/secvec"
)

func TestBase64JSONContract(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const hdr = "Content-Type: application/json; charset=utf-8\r\n"
	encode := func(s string) []byte { return []byte(base64.StdEncoding.EncodeToString([]byte(s))) }
	const text = `{"color":"blue","size":7}`
	body := encode(text)
	screenBody(t, cfg, w, hdr, body, secvec.HTTPJSONFraming)
	w.SetFramingOptions(secvec.HTTPFramingOptions{Base64JSON: true})
	r := screenBody(t, cfg, w, hdr, body, 0)
	if s := r.Regions.Stats; s.Base64JSONBytes != len(body) || s.DecodedBytes != len(text) || s.InputFields != 2 || !s.ProtocolAnomaly() {
		t.Fatal(s)
	}
	for _, other := range []string{"application/x-ndjson", "application/csp-report", "application/problem+json"} {
		screenBody(t, cfg, w, "Content-Type: "+other+"\r\n", body, secvec.HTTPJSONFraming)
	}
	for _, bad := range [][]byte{[]byte("e31="), []byte("e30=\r\n\r\n"), []byte("e30"), encode("42"), encode("{}[]"), encode("[1,"), encode("[}"), encode(string(body))} {
		screenBody(t, cfg, w, hdr, bad, secvec.HTTPJSONFraming)
	}
	for _, p := range []string{text, "true", "[]", `"e30="`} {
		s := screenBody(t, cfg, w, hdr, []byte(p), 0).Regions.Stats
		if s.Base64JSONBytes != 0 || s.ProtocolAnomaly() {
			t.Fatal("stale envelope", s)
		}
	}
	cfg.MaxDecodeBytes = len(text)
	screenBody(t, cfg, w, hdr, body, 0)
	cfg.MaxDecodeBytes--
	// The over-budget envelope is preserved as a raw fragment.
	// Its independent payload decoder reports the same limit.
	screenBody(t, cfg, w, hdr, body, secvec.HTTPJSONFraming|secvec.HTTPBodyDecodeLimit|secvec.HTTPFieldDecodeLimit)
	cfg.MaxDecodeBytes = len(text)
	cfg.Limits.MaxRegions = 1
	screenBody(t, cfg, w, hdr, body, secvec.HTTPFieldLimit)
}

func TestBase64JSONCoordinates(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	w.SetFramingOptions(secvec.HTTPFramingOptions{Base64JSON: true})
	const head = "POST / HTTP/1.1\r\nContent-Type: text/json\r\n"
	const doc = `{"a":"blueberry","b":"café"}`
	body := base64.StdEncoding.EncodeToString([]byte(doc))
	var m secvec.HTTPSourceMap
	for mode := 0; mode < 3; mode++ {
		var raw []byte
		switch mode {
		case 0:
			raw = []byte(head + "\r\n" + body)
		case 1:
			raw = []byte(head + "Transfer-Encoding: chunked\r\n\r\n")
			for j := 0; j < len(body); j += 3 {
				part := body[j:min(j+3, len(body))]
				raw = fmt.Appendf(raw, "%x\r\n%s\r\n", len(part), part)
			}
			raw = append(raw, "0\r\n\r\n"...)
		case 2:
			raw = append([]byte(head+"Content-Encoding: gzip\r\n\r\n"), gzipBytesHelper(t, []byte(body))...)
		}
		r, tr, e := d.DetectSourceTraceInto(raw, cfg, nil, w, nil, &m)
		if e != nil || r.Incomplete || len(tr) != 2 || m.Base64JSONBytes != len(body) || m.EntityBytes != len(doc) || m.Inflated != (mode == 2) || m.Dechunked != (mode == 1) {
			t.Fatal("representation", e, r.Regions.Stats, m)
		}
		derived := len(doc)
		if mode != 0 {
			derived += len(body)
		}
		if r.Regions.Stats.DecodedBytes != derived {
			t.Fatal("decoded accounting", r.Regions.Stats)
		}
		for i, x := range m.Fields {
			if x.Wire != (secvec.HTTPFieldSpan{}) || x.Entity.End-x.Entity.Start != tr[i].Bytes {
				t.Fatal("unexpected contiguous mapping", i, x)
			}
			for a := 0; a < tr[i].Bytes; a++ {
				for b := a + 1; b <= tr[i].Bytes; b++ {
					spans, ok := m.WireRangesInto(i, secvec.HTTPFieldSpan{a, b}, nil)
					if mode == 2 {
						if ok || len(spans) > 0 {
							t.Fatal("invented compressed source", spans)
						}
						continue
					}
					var got []byte
					for _, s := range spans {
						got = append(got, raw[s.Start:s.End]...)
					}
					want := body[(x.Entity.Start+a)*8/6 : ((x.Entity.Start+b)*8+5)/6]
					if !ok || string(got) != want {
						t.Fatal("sextet mapping", mode, i, a, b, spans)
					}
				}
			}
		}
	}
	_, _, err = d.DetectSourceTraceInto([]byte(head+"\r\n"+doc), cfg, nil, w, nil, &m)
	if err != nil || m.Base64JSONBytes != 0 || m.Inflated || m.Dechunked {
		t.Fatal("stale mapping", err, m)
	}
}
