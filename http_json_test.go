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

func TestScreenJSONGrammar(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const header = "Content-Type: application/json\r\n"
	for _, text := range []string{
		"{}", "[]", "true", "null", "0", "-2.1e+3", "false", "\"a\\n\\u4e2d\"",
		"[true,null,0,[],{\"π\":\"☂\"}]", "{\"a\":true,\"a\":false,\"\":1}",
		" \n  ", "{}x", "{}{}", "true false", "{\"a\":1}\n{\"b\":2}", "\"x\":true",
		"{\"a\":}", "{\"a\":{,}}", "{\"a\":1,}", "[1,]", "{x:2}", "{:1}",
		"[{} {}]", "[,]", "[1:2]", "[truu]", "{\"name\":\"\\k\"}", "\"\\u25\"",
		"\"a\nb\"", "\"broken\\", "00", "1.e2", "2e-", "-.25", "+4", "0x12", "NaN",
		string([]byte{'"', 0xff, '"'}), "\"ends\"\x01", "[1,\"x\"}",
	} {
		var issue HTTPScanIssue
		if !json.Valid([]byte(text)) || !utf8.ValidString(text) {
			issue = HTTPJSONFraming
		}
		screenBody(t, cfg, w, header, []byte(text), issue)
	}
	for _, ct := range []string{"text/plain", "application/x-ndjson", "application/ndjson", "application/x-json-stream"} {
		screenBody(t, cfg, w, "Content-Type: "+ct+"\r\n", []byte("{\"v\":\"ok\"}\r\n{\"v\":3}\n"), 0)
		want := HTTPJSONFraming
		if ct == "text/plain" {
			want = 0
		}
		screenBody(t, cfg, w, "Content-Type: "+ct+"\r\n", []byte("{\"v\":\"ok\"}\r\n{\"v\":3}\ntrash"), want)
	}
	cfg.Selection.MinK = 8
	r := screenBody(t, cfg, w, header, []byte("{\"outer\":[{\"nested\":\"one\"},42,[3],\"five\"]}"), 0)
	n := 0
	for _, f := range r.Regions.Fields {
		if f.Name == "outer" {
			n++
		}
	}
	if n != 3 {
		t.Errorf("nested key leaked across an array boundary: got %d outer slots", n)
	}
	for _, v := range []string{"[section]\nflag=true", "{{ .Title }}"} {
		screenBody(t, cfg, w, "Content-Type: text/plain\r\n", []byte(v), 0)
	}
	r = screenBody(t, cfg, w, header, []byte("{\"a\":\"check.oastify.com\"} extra"), HTTPJSONFraming)
	if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback {
		t.Fatal("lost earlier evidence")
	}
	r = screenBody(t, cfg, w, header, []byte("{\"a\":1} check.oastify.com"), HTTPJSONFraming)
	if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback {
		t.Fatal("lost trailing fragment")
	}
}

func TestScreenJSONMixedRecords(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Selection.MinK = 8
	log := []byte("{}\ninfo: {\"v\":\"ok\"}\njust text\ncheck.oastify.com\n")
	d := screenBody(t, cfg, w, "Content-Type: text/plain\r\n", log, 0)
	if len(d.Regions.Fields) != 4 || !d.Alert || d.Evidence.Kind != HTTPBehaviorCallback {
		t.Fatalf("mixed log dropped data, got %d fields, alert=%v", len(d.Regions.Fields), d.Alert)
	}
	raw := []byte{2, 0, 3, ',', '[', '"', '}', ']', '"', '{', '}', 4}
	d = screenBody(t, cfg, w, "Content-Type: application/json\r\nContent-Encoding: gzip\r\n", raw, HTTPContentCoding|HTTPJSONFraming)
	if len(d.Regions.Fields) != 1 || d.Regions.Fields[0].Name != "_body" || d.Regions.Stats.PayloadBytes != len(raw) {
		t.Fatalf("opaque body not retained, got %d fields", len(d.Regions.Fields))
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

func TestScreenJSONStackBound(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.DisableSparseActive = true
	const h = "Content-Type: application/json\r\n"
	for _, depth := range []int{32, 33, 64, 128, 129, 512, 4} {
		data := []byte(`{"cart":` + strings.Repeat("[", depth-1) + `"blue"` + strings.Repeat("]", depth-1) + `,"size":2}`)
		var issues HTTPScanIssue
		if depth > screenJSONDepth {
			issues = HTTPJSONFraming | HTTPJSONDepthLimit
		}
		r := screenBody(t, cfg, w, h, data, issues)
		if r.Regions.Stats.OmittedFields != 0 || r.Regions.Stats.InputFields < 2 {
			t.Fatalf("lost siblings at depth %d", depth)
		}
		if issues != 0 {
			if !r.Review || r.ReviewReasons()&ReviewBudgetExceeded == 0 {
				t.Fatalf("missing depth diagnosis at %d", depth)
			}
			continue
		}
		for _, key := range []string{"cart", "size"} {
			found := false
			for _, field := range r.Regions.Fields {
				if field.Name == key && !field.Identifier {
					found = true
				}
			}
			if !found {
				t.Fatalf("missing %q at depth %d", key, depth)
			}
		}
	}
	deep := strings.Repeat("[", 65) + "0" + strings.Repeat("]", 64) + "}"
	screenBody(t, cfg, w, h, []byte(deep), HTTPJSONFraming)
}

func TestJSONLetterProjection(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const text = `Le caf\u00e9 pr\u00e9f\u00e9r\u00e9 de Ren\u00e9`
	const hdr = "Host: library.example\r\nAccept: application/json\r\nUser-Agent: Browser\r\nContent-Type: application/json\r\n"
	check := func(body string) HTTPDetection {
		return screenBody(t, cfg, w, hdr, []byte(body), 0)
	}
	good := `{"title":"` + text + `"}`
	r := check(good)
	if r.Alert || r.Review || r.Resolution != HTTPResolvedMetadata {
		t.Fatalf("not resolved: alert=%t review=%t res=%d", r.Alert, r.Review, r.Resolution)
	}
	if len(r.Regions.Fields) == 0 || r.Regions.Fields[0].Name != "title" || r.Regions.Fields[0].Vector[Dim2xEvasionPackerObfusc] != .92 {
		t.Fatal("raw escape evidence lost")
	}
	for _, suffix := range []string{`\u003c`, `\u0022`, `\u010d`, `\n`, `\\`, `\u0000`, `<x>`, `" ,"x":"\u00e9`} {
		r := check(`{"title":"` + text + suffix + `"}`)
		if r.Resolution != 0 {
			t.Errorf("resolved mixed escape %q", suffix)
		}
	}
	for _, body := range []string{
		`{"title":"` + text + `","title":"a.oastify.com"}`,
		`{"title":"a.oastify.com","title":"` + text + `"}`,
	} {
		r := check(body)
		if !r.Alert || r.Evidence.Kind != HTTPBehaviorCallback || r.Resolution != 0 {
			t.Fatal("lost independent evidence", r.Evidence)
		}
	}
	if r := check(`{"token":"` + text + `"}`); r.Resolution != 0 {
		t.Fatal("unrelated role")
	}
	if r := check(good); r.Resolution != HTTPResolvedMetadata {
		t.Fatal("leaked anomaly into next request")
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
