//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestJSONASCIIWordBoundary(t *testing.T) {
	// The next byte can absorb a borrow from any of the three
	// subtractions. Only the first exceptional byte ends the prefix.
	for pos := 0; pos < 24; pos++ {
		for v := 0; v <= 255; v++ {
			b := []byte("01234567890123456789012345678901")
			b[pos], b[pos+1], b[pos+2], b[pos+3] = byte(v), ' ', '#', ']'
			want := len(b)
			if v < ' ' || v >= 128 || v == '"' || v == '\\' {
				want = pos
			}
			if got := jsonASCIIEnd(b, 0); got != want {
				t.Fatalf("byte %02x at %d stopped at %d, want %d", v, pos, got, want)
			}
		}
	}
}

func TestJSONBoundaryPlanPreservesGrammar(t *testing.T) {
	for n := 0; n < 32; n++ {
		for _, tail := range []string{
			"\"", "\" : \"another string\"", "..\\\"line\\n\"", "\\\\\"",
			"\\u00f4\\u4E00\"", "🌏\"", "a\x00z\"", "\xff\"", "\\u25", "\\",
			"\\k\\t\"", "unterminated", "{\"nested\":1}", "[1,2]",
		} {
			wire := []byte("xx\"" + strings.Repeat("a", n) + tail)
			var a, b jsonGrammar
			view, end := a.readStringPlan(wire, 2, nil, false, true)
			want, stop := b.readString(wire, 2, nil, false)
			if a.observed&segmentInspected != 0 && a.observed != b.observed {
				t.Fatalf("partial alphabet marked complete for %q", wire)
			}
			a.observed, b.observed = 0, 0
			if end != stop || !bytes.Equal(view, want) || a != b {
				t.Fatalf("changed grammar on %q at %d / %d, %+v vs %+v", wire, end, stop, a, b)
			}
		}
	}
}

func TestScreenImplicitCharset(t *testing.T) {
	_, cfg, w := screenWorker(t)
	for _, x := range []string{"+ADwYXNhbXBsZQ==", "alpha+AFw-item", "prefix+ADw" + strings.Repeat("Q", 100) + "-suffix"} {
		d := screenBody(t, cfg, w, "Content-Type: application/json\r\n", []byte("{\"token\":\""+x+"\"}"), 0)
		if d.Regions.Stats.DecodedBytes != 0 {
			t.Fatal("unrelated string converted")
		}
	}
	raw := []byte("token+AFw-item +ADw-tag+AD4-")
	b, changed, issue := normalizeHTTPCharset(raw, "text/plain", 128, true)
	if !changed || issue != 0 || !bytes.Equal(b, []byte("token+AFw-item <tag>")) {
		t.Fatalf("mixed shift %q %v %v", b, changed, issue)
	}
}

func FuzzScreenJSONFraming(f *testing.F) {
	f.Add([]byte(`{"entries":[{"url":"https://example.org/?a=s%7Cb"}]}`))
	f.Add([]byte(`{"csp-report":{"original-policy":"default-src 'self'; connect-src 'self'"}}`))
	f.Add([]byte(`{"title":"Le caf\u00e9 pr\u00e9f\u00e9r\u00e9 de Ren\u00e9"}`))
	f.Add([]byte(strings.Repeat("[", 128) + "0" + strings.Repeat("]", 128)))
	f.Add([]byte(strings.Repeat("[", 129) + "0" + strings.Repeat("]", 129)))
	for _, s := range []string{"[1,2]", "[1,e]", "{}x", "true", "[null]", "{\"\":2.5e-4,\"x\":[{\"y\":\"\\u0020\"}]}", "\"\\n\"", "{}{}", "{\"x\":[1,]}", "00"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 4096 {
			t.Skip()
		}
		var v httpParamViews
		pb := httpParamBatch{regions: &httpRegionBudget{screen: true, decodeBytes: 8192}, views: &v}
		pb.init()
		_, depth := scanJSONLeaves2x(b, nil, "", &pb, new(httpTokenSketch), math.MaxInt, jsonSingle)
		want := json.Valid(b) && utf8.Valid(b) && depth <= screenJSONDepth
		if got := pb.stats.Issues&HTTPJSONFraming == 0; got != want {
			t.Fatalf("complete %t expected %t depth %d bytes %d", got, want, depth, len(b))
		}
		if pb.regions.used > 32*len(b) {
			t.Fatal("excess field expansion")
		}
	})
}
