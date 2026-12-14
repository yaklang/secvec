//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

func sourceCheck(t *testing.T, cfg HTTPMultiConfig, w *HTTPRegionWorkspace, raw []byte, m *HTTPSourceMap) (HTTPDetection, []HTTPFieldTrace) {
	t.Helper()
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var plain HTTPRegionWorkspace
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
		len(m.Fields) != len(spans) || w.budget.source != nil || w.wireTrace != nil {
		t.Fatal("source observation changed detection or retained data", err)
	}
	for i, f := range m.Fields {
		if f.Wire != spans[i] || f.Entity.End > m.EntityBytes || f.Entity.End > f.Entity.Start && f.Entity.End-f.Entity.Start != fields[i].Bytes {
			t.Fatal("source coordinates", i, f, fields[i].Bytes)
		}
	}
	return got, mapped
}

func TestHTTPSourceCoordinates(t *testing.T) {
	_, cfg, w := screenWorker(t)
	var m HTTPSourceMap
	const head = "POST /?x=a+b HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n"
	const tc = head + "Transfer-Encoding: chunked\r\n\r\n"
	const chunks = "3;msg=ok\r\nx=a\r\n4\r\n+b&x\r\n4\r\n=a+b\r\n0\r\n\r\n"
	raw := []byte(tc + chunks)
	r, fields := sourceCheck(t, cfg, w, raw, &m)
	if r.Incomplete || len(fields) != 3 || m.BodyStart != len(tc) || !m.Dechunked || m.Inflated || m.Transcoded || m.TrustedContent ||
		m.EntityBytes != 11 || len(m.Chunks) != 3 || m.ChunkMapLimited || m.Fields[0].Entity != (HTTPFieldSpan{}) ||
		m.Fields[1].Entity != (HTTPFieldSpan{2, 5}) || m.Fields[2].Entity != (HTTPFieldSpan{8, 11}) {
		t.Fatal("chunk offsets", r.Regions.CoverageIssues(), m)
	}
	for i, want := range []int{1, 2, 1} {
		for start := 0; start < 3; start++ {
			for end := start + 1; end <= 3; end++ {
				z, ok := m.WireRangesInto(i, HTTPFieldSpan{start, end}, nil)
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
	for _, bad := range []HTTPFieldSpan{{-1, 2}, {1, 1}, {2, 1}, {0, 4}, {0, int(^uint(0) >> 1)}} {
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
		m.EntityBytes != len(json) || m.Fields[1].Wire != (HTTPFieldSpan{}) || m.Fields[1].Entity != (HTTPFieldSpan{8, 12}) {
		t.Fatal("gzip offsets", m)
	}
	if _, ok := m.WireRangesInto(1, HTTPFieldSpan{0, 4}, nil); ok {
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
	if r.Incomplete || !m.Transcoded || m.Inflated || m.TrustedContent || len(m.Fields) != 1 || m.Fields[0].Entity != (HTTPFieldSpan{0, 4}) || m.Fields[0].Wire != (HTTPFieldSpan{}) {
		t.Fatal("charset coordinates", m)
	}
	sourceCheck(t, cfg, w, []byte("GET / HTTP/1.1\r\n\r\n"), &m)
	if m.EntityBytes != 0 || len(m.Fields) != 0 || m.Transcoded || m.Inflated || m.Dechunked || len(m.Chunks) != 0 {
		t.Fatal("stale state", m)
	}
}

func TestHTTPSourceChunkBounds(t *testing.T) {
	_, cfg, w := screenWorker(t)
	var m HTTPSourceMap
	const head = "POST / HTTP/1.1\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
	raw := []byte(head + strings.Repeat("1\r\na\r\n", maxHTTPChunkSpans+2) + "0\r\n\r\n")
	r, _ := sourceCheck(t, cfg, w, raw, &m)
	if r.Incomplete || !m.ChunkMapLimited || len(m.Chunks) != maxHTTPChunkSpans || m.EntityBytes != maxHTTPChunkSpans+2 || len(m.Fields) != 1 {
		t.Fatal("bounded map must not truncate detection", r.Regions.CoverageIssues(), m.EntityBytes)
	}
	dst := []HTTPFieldSpan{{1, 2}}
	if a, ok := m.WireRangesInto(0, HTTPFieldSpan{0, maxHTTPChunkSpans + 1}, dst); ok || !reflect.DeepEqual(dst, a) {
		t.Fatal("partial projection")
	}
	if z, ok := m.WireRangesInto(0, HTTPFieldSpan{3, 6}, dst); !ok || len(z) != 4 || z[0] != dst[0] {
		t.Fatal("lost mapped prefix")
	}
	// Coverage gaps remain explicit, even when earlier offsets are exact.
	cfg.MaxDecodeBytes = 5
	r, _ = sourceCheck(t, cfg, w, []byte(head+"9\r\nabcdefghi\r\n0\r\n\r\n"), &m)
	if !r.Incomplete || r.Regions.CoverageIssues()&HTTPBodyDecodeLimit == 0 || len(m.Chunks) != 1 || m.Chunks[0].Bytes != 5 || m.EntityBytes != 5 || m.ChunkMapLimited {
		t.Fatal("partial chunk", m)
	}
}

func FuzzHTTPSourceChunks(f *testing.F) {
	f.Add("hello", uint8(1), uint16(7))
	f.Add("hello world", uint8(2), uint16(1))
	f.Add(strings.Repeat("x", 300), uint8(0), uint16(260))
	const head = "POST / HTTP/1.1\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n"
	d, err := DefaultHTTPDetector()
	if err != nil {
		f.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		f.Fatal(err)
	}
	var w HTTPRegionWorkspace
	f.Cleanup(func() { w.Close() })
	var m HTTPSourceMap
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
		if err != nil || r.Incomplete || len(fields) != 1 || !m.Dechunked || m.EntityBytes != len(entity) || len(m.Chunks) > maxHTTPChunkSpans || len(m.Chunks) == 0 {
			t.Fatal("field admission", err)
		}
		start := int(pos) % len(entity)
		end := min(len(entity), start+1+int(step))
		z, ok := m.WireRangesInto(0, HTTPFieldSpan{start, end}, nil)
		if ok != (end <= maxHTTPChunkSpans*(1+int(step))) {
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
