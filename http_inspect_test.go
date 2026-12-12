//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPInspectDecoder(t *testing.T) {
	m, cfg := multiDefaults(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, tt := range []struct {
		raw  string
		flag HTTPContextFlags
	}{
		{"GET /catalog?name=Espa%F1a", 0},
		{"GET /catalog?name=J%C3%BCrgen", 0},
		{"GET /catalog?name=hello%20world", 0},
		{"GET /catalog?name=alpha%00beta", HTTPEncodedNUL},
		{"GET /catalog?name=notes", 0},
	} {
		req := []byte(tt.raw + " HTTP/1.1\r\nHost: test.example\r\n\r\n")
		base, e := m.AnalyzeInto(req, cfg, &w)
		if e != nil {
			t.Fatal(e)
		}
		got, e := m.InspectInto(req, cfg, nil, &w)
		if e != nil || got.Signals != tt.flag || got.Prediction != base.Prediction || got.Vector != base.Vector || got.Regions.Stats != base.Regions.Stats || got.Regions.Refocused != 0 || got.Review || got.Alert != (base.Prediction.IsAttack || tt.flag != 0) {
			t.Fatalf("unexpected result %s %v %#x %v %v", tt.raw, e, got.Signals, got.Alert, got.Review)
		}
	}
	// Mixed, non-UTF8 prose and opaque binary forms are not path evidence.
	st := ragel.StreamStats{HasDecoded: true, NormValidUTF8: false, NormHighBytes: 5, URLEncBytes: 15, NormSpaces: 1}
	st.NormByteMask[0] = 1 << '.'
	var c httpContextState
	c.field(httpParamRef{loc: LocQuery}, &httpFieldMeta{}, &PVec2x{}, 0, &st)
	if c.flags != HTTPUnusualEncoding {
		t.Fatal(c.flags)
	}
	c.reset()
	st.NormByteMask[0] |= 1 << '/'
	c.field(httpParamRef{loc: LocBody}, &httpFieldMeta{container: httpForm}, &PVec2x{}, 0, &st)
	if c.flags != 0 {
		t.Fatal("inferred form gained text policy")
	}
	c.field(httpParamRef{loc: LocQuery}, &httpFieldMeta{}, &PVec2x{}, 0, &st)
	if c.flags != HTTPEncodedPath {
		t.Fatal(c.flags)
	}
}

func TestHTTPInspectProxy(t *testing.T) {
	m, cfg := multiDefaults(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	const header = "POST /reports HTTP/1.1\r\nHost: collector.example.org\r\nContent-Type: application/json; charset=utf-8\r\n\r\n"
	const entry = `{"http_response_code":200,"network_changed":false,"protocol":"HTTP","request_age_ms":840,"request_elapsed_ms":204,"sample_rate":0.1,"server_ip":"127.0.0.1:8080","status":"ok","url":"https://shop.example.org/","was_proxied":true}`
	const report = `{"entries":[` + entry + `],"reporter":"chrome"}`
	for _, body := range []string{report, `{"entries":[` + entry + "," + entry + `],"reporter":"chrome"}`} {
		out, e := m.InspectInto([]byte(header+body), cfg, nil, &w)
		if e != nil || !out.Prediction.IsAttack || out.Alert || !out.Review || out.Signals != HTTPProxyReport {
			t.Fatalf("expected review, model=%v alert=%v flags=%d err=%v", out.Prediction, out.Alert, out.Signals, e)
		}
	}
	for _, body := range []string{
		`{"server_ip":"127.0.0.1:8080"}`,
		strings.Replace(report, `"was_proxied":true`, `"was_proxied":false`, 1),
		strings.Replace(report, `"server_ip":`, `"server_ip":"127.0.0.1:8080","server_ip":`, 1),
		strings.Replace(report, `"request_age_ms":840,`, "", 1),
		strings.Replace(report, `"reporter":`, `"other":"extra","reporter":`, 1),
		strings.Replace(report, "https://shop.example.org/", "https://127.0.0.1/", 1),
		strings.TrimSuffix(report, "}"),
		`{"entries":[` + entry + "," + strings.Replace(entry, ":8080", ":8181", 1) + `],"reporter":"chrome"}`,
	} {
		got, e := m.InspectInto([]byte(header+body), cfg, nil, &w)
		if e != nil || got.Signals&HTTPProxyReport != 0 || got.Alert != got.Prediction.IsAttack {
			t.Fatalf("unverified metadata changed verdict flags=%d err=%v", got.Signals, e)
		}
	}
	cfg.Limits.MaxRegions = 3
	got, e := m.InspectInto([]byte(header+report), cfg, nil, &w)
	if e != nil || !got.Incomplete || got.Signals&HTTPProxyReport != 0 || (!got.Alert && !got.Review) {
		t.Fatal("omitted evidence", got.Signals, e)
	}
}

func TestHTTPProfileBoundaries(t *testing.T) {
	m, cfg := multiDefaults(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	if _, e := NewHTTPProfileBuilder(0, 1, 1); e == nil {
		t.Fatal("accepted unbounded routes")
	}
	b, e := NewHTTPProfileBuilder(1, 2, 2)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = b.Freeze(); e == nil {
		t.Fatal("empty profile")
	}
	req := func(query string) []byte { return []byte("GET " + query + " HTTP/1.1\r\nHost: test.example\r\n\r\n") }
	sample := req("/cart?id=25&lang=en")
	if e = b.ObserveTrusted(sample, cfg, &w); e != nil {
		t.Fatal(e)
	}
	clear(sample)
	if e = b.ObserveTrusted(req("/cart?lang=fr&id=44"), cfg, &w); e != nil {
		t.Fatal(e)
	}
	if e = b.ObserveTrusted(req("/new?id=2"), cfg, &w); e == nil {
		t.Fatal("route budget")
	}
	if e = b.ObserveTrusted(req("/cart?id=blue&x=2"), cfg, &w); e == nil {
		t.Fatal("field budget")
	}
	sub := cfg
	sub.Limits.MaxRegions = 1
	if e = b.ObserveTrusted(req("/cart?id=purple&lang=de"), sub, &w); e == nil {
		t.Fatal("incomplete input")
	}
	p, e := b.Freeze()
	if e != nil {
		t.Fatal(e)
	}
	if e = b.ObserveTrusted(sample, cfg, &w); e == nil {
		t.Fatal("mutated frozen profile")
	}
	for _, tt := range []struct {
		path  string
		flags HTTPContextFlags
	}{
		{"/cart?id=16&lang=de", 0},
		{"/other?id=12", HTTPUnknownRoute},
		{"/cart?id=17&x=aa", HTTPUnknownField},
		{"/cart?id=ab", HTTPUnexpectedType},
		{"/cart?id=12345678", HTTPUnexpectedLength},
		{"/cart?lang=a%3A", HTTPUnexpectedSymbols | HTTPUnexpectedType},
	} {
		raw := req(tt.path)
		r, err := m.InspectInto(raw, cfg, p, &w)
		if err != nil || r.Signals != tt.flags || r.Review != (tt.flags != 0) || r.Alert {
			t.Errorf("%s flags=%d alert=%v review=%v err=%v", tt.path, r.Signals, r.Alert, r.Review, err)
		}
		a, err := m.InspectInto(raw, cfg, nil, &w)
		if err != nil || a.Signals != 0 || a.Vector != r.Vector || a.Prediction != r.Prediction {
			t.Fatal("profile leakage", err)
		}
	}
	raw := req("/cart?id=16&lang=de")
	if n := testing.AllocsPerRun(50, func() {
		if _, e := m.InspectInto(raw, cfg, p, &w); e != nil {
			t.Fatal(e)
		}
	}); n != 0 {
		t.Fatalf("warm inspection allocated %v times", n)
	}
	if _, e = m.InspectInto(nil, cfg, p, &w); e == nil || w.context.active {
		t.Fatal("invalid request retained profile")
	}
	if _, e = m.InspectInto(raw, cfg, p, nil); e == nil {
		t.Fatal("nil workspace")
	}
	for i := 0; i < 3; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var local HTTPRegionWorkspace
			defer local.Close()
			for i := 0; i < 32; i++ {
				r, e := m.InspectInto(raw, cfg, p, &local)
				if e != nil || r.Signals != 0 {
					t.Fatal(r.Signals, e)
				}
			}
		})
	}
}

func TestHTTPProfileBeyondTopK(t *testing.T) {
	m, cfg := multiDefaults(t)
	var w HTTPRegionWorkspace
	defer w.Close()
	cfg.Selection = ragel.RegionSelection{MaxK: 1}
	b, _ := NewHTTPProfileBuilder(4, 12, 1)
	raw := []byte("GET /browse?a=blue&b=red&c=123 HTTP/1.1\r\n\r\n")
	if e := b.ObserveTrusted(raw, cfg, &w); e != nil {
		t.Fatal(e)
	}
	p, _ := b.Freeze()
	r, e := m.InspectInto(bytes.Replace(raw, []byte("c=123"), []byte("d=123"), 1), cfg, p, &w)
	if e != nil || r.Signals != HTTPUnknownField || len(r.Regions.Fields) != 1 || r.Regions.Fields[0].Name == "d" || !r.Incomplete {
		t.Fatal("profile missed a field outside K", e, r.Signals)
	}
}
