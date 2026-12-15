//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"testing"
)

func TestBase64JSONContract(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const hdr = "Content-Type: application/json; charset=utf-8\r\n"
	encode := func(s string) []byte { return []byte(base64.StdEncoding.EncodeToString([]byte(s))) }
	const text = `{"color":"blue","size":7}`
	body := encode(text)
	screenBody(t, cfg, w, hdr, body, HTTPJSONFraming)
	w.SetFramingOptions(HTTPFramingOptions{Base64JSON: true})
	r := screenBody(t, cfg, w, hdr, body, 0)
	if s := r.Regions.Stats; s.Base64JSONBytes != len(body) || s.DecodedBytes != len(text) || s.InputFields != 2 || !s.ProtocolAnomaly() {
		t.Fatal(s)
	}
	for _, other := range []string{"application/x-ndjson", "application/csp-report", "application/problem+json"} {
		screenBody(t, cfg, w, "Content-Type: "+other+"\r\n", body, HTTPJSONFraming)
	}
	for _, bad := range [][]byte{[]byte("e31="), []byte("e30=\r\n\r\n"), []byte("e30"), encode("42"), encode("{}[]"), encode("[1,"), encode("[}"), encode(string(body))} {
		screenBody(t, cfg, w, hdr, bad, HTTPJSONFraming)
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
	screenBody(t, cfg, w, hdr, body, HTTPJSONFraming|HTTPBodyDecodeLimit|HTTPFieldDecodeLimit)
	cfg.MaxDecodeBytes = len(text)
	cfg.Limits.MaxRegions = 1
	screenBody(t, cfg, w, hdr, body, HTTPFieldLimit)
}

func TestBase64JSONCoordinates(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	w.SetFramingOptions(HTTPFramingOptions{Base64JSON: true})
	const head = "POST / HTTP/1.1\r\nContent-Type: text/json\r\n"
	const doc = `{"a":"blueberry","b":"café"}`
	body := base64.StdEncoding.EncodeToString([]byte(doc))
	var m HTTPSourceMap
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
			if x.Wire != (HTTPFieldSpan{}) || x.Entity.End-x.Entity.Start != tr[i].Bytes {
				t.Fatal("unexpected contiguous mapping", i, x)
			}
			for a := 0; a < tr[i].Bytes; a++ {
				for b := a + 1; b <= tr[i].Bytes; b++ {
					spans, ok := m.WireRangesInto(i, HTTPFieldSpan{a, b}, nil)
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

func FuzzBase64JSON(f *testing.F) {
	for _, s := range []string{"e30=", "e31=", "W10=", "Ww==", "e31bXQ==", "e30=\n\r\n\r", "e30A", "e30=e30=", "eA==", "W\r\n=WQ=="} {
		f.Add([]byte(s), uint16(128))
	}
	f.Fuzz(func(t *testing.T, raw []byte, budget uint16) {
		if len(raw) > 1<<17 {
			return
		}
		limit := int(budget) + 1
		b := httpParamBatch{regions: &httpRegionBudget{decodeBytes: limit}}
		dst := b.decodeBase64JSON(raw, "application/json")
		x, err := base64.StdEncoding.Strict().DecodeString(string(raw))
		valid := err == nil && len(x) > 0 && (x[0] == '{' || x[0] == '[') && len(x) <= limit && base64.StdEncoding.EncodeToString(x) == string(raw)
		if valid != (dst != nil) || valid && (!bytes.Equal(dst, x) || b.stats.Base64JSONBytes != len(raw)) || !valid && b.stats.Base64JSONBytes != 0 {
			t.Fatalf("mismatch %d/%d => %d valid=%t", len(raw), limit, len(dst), valid)
		}
	})
}
