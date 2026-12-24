//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestScalarArrayEvidence(t *testing.T) {
	e := getRulesEngine()
	const nested = `a:2:{i:4294967296;a:2:{s:5:"theme";s:4:"blue";s:4:"sort";i:2;}s:7:"enabled";b:1;}`
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(x string, want bool) {
			t.Helper()
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				s := x
				if tr == ragel.TrackDecoded {
					s = strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
				}
				if _, err := p.ScanStream([]byte(s), 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
					t.Fatal(err)
				}
				if sc.TrackHasFlag(tr, e.flags.scalarArray) != want {
					t.Fatalf("invalid recognition on %d for %q; want %v", tr, x, want)
				}
			}
		}
		check(nested, true)
		check(`a:0:{}`, true)
		check(`a:1:{i:0;s:5:"en_US";}`, true)
		for _, s := range []string{
			nested + ";", nested[:len(nested)-1], "prefix" + nested,
			strings.Replace(nested, "a:2", "a:1", 1), strings.Replace(nested, "s:5", "s:6", 1),
			strings.Replace(nested, "enabled", "<value>", 1),
			`a:1:{i:0;R:1;}`, `a:1:{i:0;O:3:"Foo":0:{}}`, `a:1:{b:1;i:1;}`, `a:1:{i:01;b:2;}`,
			`a:1:{i:0;i:1234567891234567890;}`, `a:1:{i:0;s:6:"a.b.cd";}`,
			strings.Repeat("a:1:{i:0;", 4) + "a:0:{}" + "}}}}", "a:129:{}",
		} {
			check(s, false)
		}
		check(nested, true)
	}
}

func TestEmbeddedFileWord(t *testing.T) {
	f, cfg, w := screenWorker(t)
	run := func(body string) HTTPFilterResult {
		r, err := f.ScreenInto([]byte("POST /catalog HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"+body), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	const path = "/docs/assets/manual_web.configuration"
	for _, body := range []string{
		`{"page":"` + path + `"}`,
		`{"items":[{"src":"` + path + `"},{"src":"` + path + `"}]}`,
	} {
		r := run(body)
		if !r.BaseAlert || r.Alert || r.Review || r.Incomplete || r.Resolution != HTTPResolvedMetadata {
			t.Fatalf("embedded word: base=%t alert=%t review=%t resolution=%d", r.BaseAlert, r.Alert, r.Review, r.Resolution)
		}
	}
	for _, body := range []string{
		`{"page":"/docs/assets/web.config"}`,
		`{"page":"/docs/assets/web.config.bak"}`,
		`{"page":"/docs/assets/manual_web.config"}`,
		`{"page":"/docs/assets/web.configuration"}`,
		`{"page":"/docs/assets/manual_web.config-archive"}`,
		`{"page":"/docs/assets/manual_web.config.old"}`,
		`{"page":"/docs/assets/manual_web.configured/web.config"}`,
		`{"page":"/docs/assets/manual_web%2econfiguration"}`,
		`{"page":"` + path + `","other":"/web.config"}`,
		`{"page":"` + path + `","page":"plain"}`,
		`{"page":"` + path + `"`,
	} {
		if r := run(body); r.Resolution != 0 {
			t.Fatalf("ambiguous path resolved: %q", body)
		}
	}
	if r, err := f.ScreenInto([]byte("GET "+path+" HTTP/1.1\r\nHost: example.test\r\n\r\n"), cfg, nil, w); err != nil || r.Alert || r.Review || r.Resolution != HTTPResolvedMetadata {
		t.Fatalf("path resolution=%d alert=%t review=%t err=%v", r.Resolution, r.Alert, r.Review, err)
	}
}

func TestScreenMetadataProof(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const document = "POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
	const cookie = "GET / HTTP/1.1\r\nCookie: settings="
	run := func(wire string) HTTPFilterResult {
		r, e := f.ScreenInto([]byte(wire), cfg, nil, w)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	const pref = `a:2:{i:0;s:3:"yes";i:1;i:37;}`
	for _, x := range []struct {
		input  string
		reason HTTPResolution
	}{
		{document + `{"@type":"Product"}`, HTTPResolvedMetadata},
		{document + `{"sdkVersion":"javascript:3.1.5"}`, HTTPResolvedMetadata},
		{document + `{"lib_version":"web_javascript:11.12.13"}`, HTTPResolvedMetadata},
		{cookie + url.QueryEscape(pref) + "\r\n\r\n", HTTPResolvedPreference},
	} {
		r := run(x.input)
		if r.Alert || r.Review || !r.BaseAlert || r.Incomplete || r.Resolution != x.reason || r.Attribution != (HTTPAttribution{}) {
			t.Fatal("unresolved scalar", r.Resolution, x.reason, r.BaseAlert, r.Signals)
		}
	}
	for _, body := range []string{
		`{"@type":"org.example.Name"}`, `{"@type":"User","url":"check.oastify.com"}`,
		`{"@type":"User","x":"\u0000"}`, `{"sdkVersion":"javascript:alert(1)"}`, `{"sdkVersion":"javascript:2.11.0;"}`,
		`{"sdkVersion":"javascript:2.11.0","link":"javascript:alert(1)"}`, `{"conversion":"javascript:2.11.0"}`,
		`{"sdkVersion":"javascript:3.1.5"`,
	} {
		r := run(document + body)
		if r.Resolution != 0 || (!r.Alert && !r.Review) {
			t.Fatal("lost independent evidence", body, r.Resolution, r.Signals)
		}
	}
	for _, suffix := range []string{"%3B", "%00", "; x=check.oastify.com"} {
		r := run(cookie + url.QueryEscape(pref) + suffix + "\r\n\r\n")
		if r.Resolution != 0 || (!r.Alert && !r.Review) {
			t.Fatal("cookie suffix ignored", suffix, r.Resolution)
		}
	}
	cfg.Limits.MaxRegions = 1
	if r := run(document + `{"@type":"Product"}`); r.Resolution != 0 || !r.Incomplete || (!r.Alert && !r.Review) {
		t.Fatal("incomplete key resolved")
	}
}

func TestScreenJSONTypeScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, _ := DefaultHTTPDetector()
	cfg.Selection = ragel.RegionSelection{MaxK: 16}
	const schema = `"@context":"https://schema.example/"`
	const leaf = `"@type":"Product"`
	for _, tc := range []struct {
		body string
		n    int
	}{
		{`{` + schema + `,` + leaf + `}`, 1},
		{`{"rows":[{` + leaf + `},{"items":[{` + leaf + `}]}],` + schema + `}`, 2},
		{`[{"rows":[{` + leaf + `}]},{` + schema + `}]`, 0},
		{`{"x":{` + leaf + `},"y":{` + schema + `}}`, 0},
		{`{` + schema + `,"x":{"@context":null,` + leaf + `}}`, 0},
		{`{` + schema + `,"x":{"@context":"ftp://schema.example",` + leaf + `}}`, 0},
		{`{` + schema + `,"@type":"com.example.Product"}`, 0},
		{`{` + schema + `,` + schema + `,` + leaf + `}`, 0},
		{`{` + schema + `,` + leaf + `,` + leaf + `}`, 0},
		{`{` + leaf + `}`, 0},
	} {
		r, err := d.DetectInto([]byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"+tc.body), cfg, nil, w)
		if err != nil || r.Incomplete {
			t.Fatal(err, r.Regions.Stats)
		}
		names, types := 0, 0
		for _, f := range r.Regions.Fields {
			if f.Name == "@type" {
				types++
				if f.Identifier {
					names++
				}
			}
		}
		if names != tc.n || types != 2*strings.Count(tc.body, `"@type"`) {
			t.Fatal(tc.body, "identifiers", names, "total type fields", types)
		}
	}
	for _, ctx := range []string{"https://a", "https://127.0.0.1", "https://.a.b/", "http://a..example", "http://a-.example", "https://usr@a.example", "https://a.example/path", "https://a.example/#", "http://" + strings.Repeat("a", 64) + ".example"} {
		if simpleJSONContext([]byte(ctx)) {
			t.Fatal("invalid context", ctx)
		}
	}
}

func TestGraphVariableContext(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const wire = "POST /api HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"
	const value = `query Catalog($where: Filter!) {\n items {\n entries(filter: $where) { id title }\n }\n}\n`
	run := func(k, v, tail string) HTTPFilterResult {
		t.Helper()
		r, err := f.ScreenInto([]byte(wire+`{"`+k+`":"`+v+`"`+tail+"}"), cfg, nil, w)
		if err != nil || r.Incomplete {
			t.Fatal("scan", err, r.Signals, v)
		}
		return r
	}
	r := run("query", value, "")
	if r.Alert || r.Review || !r.BaseAlert || r.Resolution != HTTPResolvedMetadata {
		t.Fatalf("declaration not explained: resolution=%v base=%v alert=%v review=%v", r.Resolution, r.BaseAlert, r.Alert, r.Review)
	}
	for _, raw := range []string{
		value + "extra", value[:len(value)-3], value + value,
		strings.Replace(value, "$where)", "$other)", 1),
		strings.Replace(value, "Filter!", "", 1),
		strings.Replace(value, "Filter!", "Filter = 1", 1),
		strings.Replace(value, "entries", "__type", 1),
		strings.Replace(value, "title", "title(other: $gt)", 1),
		strings.Replace(value, "id title", "", 1),
		strings.Replace(value, "id title }", "id title } { extra }", 1),
		strings.Replace(value, `\n`, `\u0020`, 1),
		strings.Replace(value, "Catalog", strings.Repeat("X", 65), 1),
	} {
		if a := run("query", raw, ""); a.Resolution != 0 {
			t.Fatalf("invalid document resolved: %q", raw)
		}
	}
	if a := run("memo", value, ""); a.Resolution != 0 {
		t.Fatal("used a field from another schema")
	}
	if a := run("query", value, `,"variables":{"item":"check.oastify.com"}`); a.Resolution != 0 || !a.Alert {
		t.Fatal("sibling evidence lost")
	}
}

func TestGraphQueryGrammar(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		const sample = `query Catalog($where: Filter!) {\n items {\n entries(filter: $where) { id title }\n }\n}\n`
		if _, err = p.ScanStream([]byte(sample), 0, ragel.StreamOptions{EnableInlineDecode: true, CollectMorphology: true}, sc); err != nil {
			t.Fatal(err)
		}
		a, z := sc.TrackUnfencedSpan(ragel.TrackRaw, e.ids.nosqlOp)
		pos := sc.TrackReg(ragel.TrackRaw, e.regs.graphVariable)
		if pos != int32(strings.Index(sample, "$where")+1) || a+1 != pos {
			t.Fatal(pos, a, z, sc.Stats.HasDecoded, sc.TrackChainHits(ragel.TrackRaw, e.ids.nosqlOp))
		}
	}
}

func TestScreenScalarMemberOwnership(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection = ragel.RegionSelection{MaxK: 16}
	for _, v := range []struct {
		s      string
		n      int
		attack bool
	}{
		{`{"item":{"constructor":"Model","prototype":"rev3","label":"sample"}}`, 2, false},
		{`{"profile":{"prototype":"rev3","label":"sample"}}`, 1, false},
		{`{"item":{"constructor":{"prototype":{"elevated":true}}}}`, 0, true},
		{`{"item":{"__proto__":{"elevated":true},"prototype":"rev3"}}`, 0, true},
		{`{"prototype":"rev3","prototype":{"enabled":true}}`, 0, true},
		{`{"prototype":{"flag":true},"prototype":"rev3"}`, 0, true},
		{`{"prototype":"rev3","constructor":[{"prototype":"rev4"}]}`, 0, true},
		{`{"constructor":{},"prototype":"rev4"}`, 0, true},
		{`{"constructor":"factory","prototype":"v4","q":"<script>confirm(1)</script>"}`, 2, true},
	} {
		r, e := d.DetectInto([]byte("POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n"+v.s), cfg, nil, w)
		names := 0
		for _, f := range r.Regions.Fields {
			if (f.Name == "constructor" || f.Name == "prototype") && f.Identifier {
				names++
			}
		}
		if e != nil || r.Incomplete || r.Alert != v.attack || names != v.n {
			t.Errorf("body=%s names=%d want=%d alert=%t want=%t source=%s err=%v", v.s, names, v.n, r.Alert, v.attack, r.Attribution.Source, e)
		}
	}
}
