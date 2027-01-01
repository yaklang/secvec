//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"fmt"
	"github.com/yaklang/secvec"
	"strings"
	"testing"
)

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
		z, ok := m.WireRangesInto(0, secvec.HTTPFieldSpan{Start: start, End: end}, nil)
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
