//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"fmt"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestHTTPStructureCookieView(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.DisableSparseActive = true
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		value   string
		view    secvec.StructureTrack
		size    int
		invalid bool
	}{
		{"abc+def", secvec.StructureRaw, 7, false},
		{"abc%20def+ghi", secvec.StructureField, 11, false},
		{"abc%2520def", secvec.StructureField, 9, false},
		{"abc%20def%2", secvec.StructureRaw, 11, true},
		{"alpha%20beta%3Fv%3D1", secvec.StructureField, 14, false},
	} {
		raw := []byte("GET / HTTP/1.1\r\nCookie: prefs=" + tc.value + "\r\n\r\n")
		var ref secvec.HTTPDetection
		var first secvec.StructureProjection
		for j, enabled := range []bool{false, true, false} {
			if err := w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureAll, CookiePercent: enabled}); err != nil {
				t.Fatal(err)
			}
			r, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil {
				t.Fatal(err)
			}
			if j == 0 {
				ref = r
			} else if !reflect.DeepEqual(r, ref) {
				t.Fatal("changed request")
			}
			found := false
			for i, f := range r.Regions.Fields {
				if f.Location != secvec.LocCookie || f.Identifier {
					continue
				}
				p, ok := w.RegionStructure(i)
				if !ok {
					t.Fatal("missing cookie")
				}
				found = true
				if j == 0 {
					first = p
				} else if p.Primary != first.Primary || p.Vector != first.Vector || p.Tracks[secvec.StructureRaw] != first.Tracks[secvec.StructureRaw] {
					t.Fatal("changed primary")
				}
				if !enabled {
					if p != first {
						t.Fatal("leaked view")
					}
					continue
				}
				h := p.FieldView()
				if h != tc.view || p.Tracks[h].Bytes != uint64(tc.size) || p.FieldEncoding != ragel.FieldPercent || (p.FieldErrorAt >= 0) != tc.invalid {
					t.Fatalf("%q: view %d bytes %d decoder %d at %d", tc.value, h, p.Tracks[h].Bytes, p.FieldEncoding, p.FieldErrorAt)
				}
				if h == secvec.StructureField && p.Tracks[h].Status.Incomplete() {
					t.Fatal("limited view")
				}
			}
			if !found {
				t.Fatal("cookie not ranked")
			}
		}
	}
}

func TestHTTPStructureInnerXML(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const text = " SELECT price FROM items WHERE active&lt;2 "
	body := "<doc><value>" + text + "</value></doc>"
	for _, mode := range []secvec.HTTPStructureMode{secvec.HTTPStructureContainer, secvec.HTTPStructureAdaptive, secvec.HTTPStructureAll} {
		o := secvec.HTTPStructureOptions{Mode: mode, Track: ragel.SyntaxOptions{InnerLanguages: ragel.SyntaxAll}}
		if err := w.SetStructureOptions(o); err != nil {
			t.Fatal(err)
		}
		r := screenBody(t, cfg, w, "Content-Type: application/data+xml\r\n", []byte(body), 0)
		seen := false
		for i, f := range r.Regions.Fields {
			if f.Location != secvec.LocBody {
				continue
			}
			p, ok := w.RegionStructure(i)
			a := p.Inner.Evidence[0]
			if !ok || p.Inner.Retained != 1 || p.Inner.Vector[9] != 1 || p.Inner.Vector[0] != 1 || a.Span.Kind != ragel.InnerXMLText ||
				body[a.RawFrom:a.RawTo] != text || p.LeafBody[0] != [2]uint32{a.RawFrom, a.RawTo} {
				t.Fatalf("XML %+v", a)
			}
			seen = true
		}
		if !seen {
			t.Fatal("missing body")
		}
	}
}

func TestHTTPStructureXMLAttributeSources(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const head = "POST / HTTP/1.1\r\nContent-Type: application/report+xml\r\n"
	const query = "SELECT amount FROM sales WHERE cost&lt;12"
	const body = `<report><row name="units" calc="` + query + `">` + query + `</row></report>`
	const split = 45
	chunks := fmt.Sprintf("%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n", split, body[:split], len(body)-split, body[split:])
	zip := compressedFixture(t, []byte(body), true)
	var mapping secvec.HTTPSourceMap
	for _, tc := range []struct {
		encoding, body string
		ranges         int
	}{
		{"", body, 1},
		{"Transfer-Encoding: chunked\r\n", chunks, 2},
		{"Content-Encoding: deflate\r\n", string(zip), 0},
	} {
		raw := []byte(head + tc.encoding + "\r\n" + tc.body)
		for _, enabled := range []bool{false, true, false} {
			opts := secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureContainer, Track: ragel.SyntaxOptions{InnerLanguages: ragel.SyntaxAll, XMLAttributes: enabled}}
			if err := w.SetStructureOptions(opts); err != nil {
				t.Fatal(err)
			}
			got, _ := sourceCheck(t, cfg, w, raw, &mapping)
			if got.Incomplete || len(got.Regions.Fields) != 1 {
				t.Fatal("body coverage", tc.encoding, got.Regions.CoverageIssues())
			}
			p, ok := w.RegionStructure(0)
			attr := p.Inner.RawXMLAttributes
			if !ok || p.LeafCount != 1 || body[p.LeafBody[0][0]:p.LeafBody[0][1]] != query {
				t.Fatal("lost element text")
			}
			if !enabled {
				if attr.Count != 0 || p.Inner.Retained != 1 {
					t.Fatal("unexpected XML attribute")
				}
				continue
			}
			a := attr.Spans[1]
			e := p.Inner.Evidence[0]
			if attr.Count != 2 || a.Depth != 2 || body[a.NameFrom:a.NameTo] != "calc" || body[a.From:a.To] != query ||
				p.Inner.Retained != 2 || e.Span.Kind != ragel.InnerXMLAttribute || e.Span.Languages&ragel.SyntaxSQL == 0 ||
				e.RawFrom != a.From || e.RawTo != a.To || p.Inner.Tracks[secvec.StructureRaw].Carriers&(1<<ragel.InnerXMLAttribute) == 0 {
				t.Fatalf("attribute or grammar mismatch %+v %+v", a, e)
			}
			i := got.Regions.Fields[0].Index
			f := mapping.Fields[i]
			if body[f.Entity.Start+int(a.From):f.Entity.Start+int(a.To)] != query {
				t.Fatal("entity mismatch")
			}
			ranges, ok := mapping.WireRangesInto(i, secvec.HTTPFieldSpan{int(a.From), int(a.To)}, nil)
			if len(ranges) != tc.ranges || ok != (tc.ranges != 0) {
				t.Fatal("wire ranges", tc.encoding, ranges)
			}
			if ok {
				var text strings.Builder
				for _, r := range ranges {
					text.Write(raw[r.Start:r.End])
				}
				if text.String() != query {
					t.Fatal("wire mismatch")
				}
			}
		}
	}
}

func TestHTTPStructureInnerSlots(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var ref secvec.HTTPRegionWorkspace
	defer ref.Close()
	cfg.Selection = ragel.RegionSelection{MinK: 1, MaxK: 1}
	const item = `{"v":"SELECT unit FROM store"}`
	const query = "SELECT unit FROM store"
	value := url.PathEscape(item)
	raw := []byte("GET /?" + strings.Repeat("item="+value+"&", 11) + "item=" + value + " HTTP/1.1\r\n\r\n")
	const short = "GET /?z=42 HTTP/1.1\r\n\r\n"
	var visits map[int]secvec.StructureProjection
	for _, enabled := range []bool{true, false, true} {
		var track ragel.SyntaxOptions
		if enabled {
			track.InnerLanguages = ragel.SyntaxAll
		}
		o := secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureAll, Track: track, Visit: func(i int, p secvec.StructureProjection) { visits[i] = p }}
		if err := w.SetStructureOptions(o); err != nil {
			t.Fatal(err)
		}
		for _, b := range [][]byte{raw, []byte(short), raw} {
			visits = map[int]secvec.StructureProjection{}
			want, e1 := d.DetectInto(b, cfg, nil, &ref)
			got, e2 := d.DetectInto(b, cfg, nil, w)
			if e1 != nil || e2 != nil || !reflect.DeepEqual(got, want) {
				t.Fatal("changed request decision", e1, e2)
			}
			v, a := w.InnerSummary()
			if !enabled {
				if a != (secvec.HTTPInnerStats{}) || v != (secvec.InnerVector{}) {
					t.Fatal("stale inner summary")
				}
				for _, p := range visits {
					if p.Inner != (secvec.InnerProjection{}) {
						t.Fatal("leak")
					}
				}
				continue
			}
			if a.Observed != len(visits) {
				t.Fatal("visit accounting")
			}
			if len(b) == len(short) {
				if a.Matched != 0 || v[0] != 0 {
					t.Fatal("stale query")
				}
				continue
			}
			if a.Matched != 12 || a.Retained != 1 || v[0] != 1 || v[28] != 1 {
				t.Fatal(a, v)
			}
			n := 0
			for i, f := range got.Regions.Fields {
				p, ok := w.RegionStructure(i)
				if !ok || p.Inner.Retained == 0 {
					continue
				}
				checkInnerProjection(t, &p)
				if visits[f.Index] != p {
					t.Fatal("wrong ranked field")
				}
				e := p.Inner.Evidence[0]
				if p.Inner.Primary != secvec.StructureField || int(e.RawTo) > len(value) || value[e.RawFrom:e.RawTo] != url.PathEscape(query) {
					t.Fatal("field coordinates", e)
				}
				n++
			}
			if n != 1 {
				t.Fatal(n)
			}
		}
	}
}
