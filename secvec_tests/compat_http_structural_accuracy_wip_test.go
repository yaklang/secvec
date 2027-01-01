//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"math"
	"reflect"
	"strings"
	"testing"
)

func TestMetricMatcherIsNotAPath(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const ct = "Content-Type: application/json\r\n"
	const expr = `max by (region) (rate(request_total{status=~\"4..\",zone=\"west\"}[15m]))`
	const body = `{"expression":"` + expr + `"}`
	for _, o := range []secvec.HTTPStructureOptions{
		{}, {Mode: secvec.HTTPStructureAdaptive}, {Mode: secvec.HTTPStructureSelected}, {Mode: secvec.HTTPStructureAll},
		{Mode: secvec.HTTPStructureAll, MaxBytes: 2}, {Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}},
		{Mode: secvec.HTTPStructureSelected, Track: ragel.SyntaxOptions{MaxTokens: 4}},
		{},
	} {
		if err := w.SetStructureOptions(o); err != nil {
			t.Fatal(err)
		}
		r := screenBody(t, cfg, w, ct, []byte(body), 0)
		if r.Alert || r.Review || !r.BaseAlert || r.Resolution != secvec.HTTPResolvedReportQuery {
			t.Fatalf("mode %d base=%v alert=%v review=%v resolution=%v evidence=%+v", o.Mode, r.BaseAlert, r.Alert, r.Review, r.Resolution, r.Attribution)
		}
		for _, s := range []string{
			`{"expression":"` + expr + ` other"}`,
			`{"expression":"` + expr + `","expression":"other"}`,
			`{"expression":"` + expr + `","file":"../../records/entries"}`,
			strings.Replace(body, `4..`, `4../file`, 1),
			strings.Replace(body, `4..`, `4..\\file`, 1),
			strings.Replace(body, `4..`, `4..\u002ffile`, 1),
			strings.Replace(body, `zone`, `zo\u006ee`, 1),
			strings.Replace(body, `[15m]`, `[hidden]`, 1),
			strings.Replace(body, `15m]))`, `15m])`, 1),
		} {
			r = screenBody(t, cfg, w, ct, []byte(s), 0)
			if r.Resolution == secvec.HTTPResolvedReportQuery {
				t.Fatalf("unexpected resolution for %s", s)
			}
			if strings.Contains(s, "../../records/") && !r.Alert {
				t.Fatal("unrelated evidence lost")
			}
		}
	}
}

func TestHTTPStructureSlots(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.Selection = ragel.RegionSelection{MinK: 3, MaxK: 3}
	var plain, w secvec.HTTPRegionWorkspace
	defer plain.Close()
	defer w.Close()
	if err = w.SetHeaderCache(8); err != nil {
		t.Fatal(err)
	}
	raw := []byte("POST /apply?" + strings.Repeat("key=alpha%20beta&", 23) + "final=x%3Dy HTTP/1.1\r\nAccept: application/json\r\nCookie: color=dark; next=foo%20bar\r\nContent-Type: application/json\r\n\r\n" + `{"v":"select code from catalog","alt":"a\u0020b","a":[3,4]}`)
	visits := map[int]secvec.StructureProjection{}
	for _, o := range []secvec.HTTPStructureOptions{
		{Mode: secvec.HTTPStructureAll}, {Mode: secvec.HTTPStructureSelected}, {Mode: secvec.HTTPStructureAll, MaxBytes: 1},
		{Mode: secvec.HTTPStructureAll, MaxFields: 2}, {Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{MaxBytes: 5}},
		{Mode: secvec.HTTPStructureSelected}, {},
	} {
		o.Visit = func(i int, p secvec.StructureProjection) {
			if _, ok := visits[i]; ok {
				t.Fatal("second visit")
			}
			visits[i] = p
		}
		if err := w.SetStructureOptions(o); err != nil {
			t.Fatal(err)
		}
		for _, input := range [][]byte{raw, []byte("GET /?n=2 HTTP/1.1\r\n\r\n"), raw} {
			clear(visits)
			want, err := d.DetectInto(input, cfg, nil, &plain)
			if err != nil {
				t.Fatal(err)
			}
			got, err := d.DetectInto(input, cfg, nil, &w)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(want, got) {
				t.Fatalf("projection changed decision or field vectors in mode %d", o.Mode)
			}
			global, stats := w.StructureSummary()
			if stats != w.StructureStats() || stats.Observed != len(visits) || stats.Admitted != stats.Scalar+stats.Observed+stats.Deferred+stats.BudgetSkipped {
				t.Fatalf("coverage %+v", stats)
			}
			if o.MaxFields > 0 && stats.Observed > o.MaxFields || o.MaxBytes == 1 && stats.Observed != 0 {
				t.Fatal("request budget")
			}
			if o.Mode != secvec.HTTPStructureOff && len(input) == len(raw) && o.MaxFields == 0 && o.MaxBytes == 0 && stats.Observed < 5 {
				t.Fatal("missing multiple batches")
			}
			if o.Track.MaxBytes == 5 && len(input) == len(raw) && stats.Limited == 0 {
				t.Fatal("missing truncation")
			}
			var expected secvec.StructuralVector
			for _, p := range visits {
				for j, x := range p.Vector {
					if math.IsNaN(float64(x)) || x < 0 || x > 1 {
						t.Fatal("bounds", j, x)
					}
					expected[j] = max(expected[j], x)
				}
			}
			if global != expected {
				t.Fatal("pooled projection did not include evictions")
			}
			count := 0
			for i, f := range got.Regions.Fields {
				v, present := visits[f.Index]
				p, ok := w.RegionStructure(i)
				if ok != present || p != v {
					t.Fatalf("wrong projection after slot reuse: %d / %d", i, f.Index)
				}
				if ok {
					count++
				}
			}
			if count != stats.Retained {
				t.Fatal("wrong retained count")
			}
			for _, n := range []int{-1, len(got.Regions.Fields)} {
				if _, ok := w.RegionStructure(n); ok {
					t.Fatal("invalid rank")
				}
			}
		}
	}
}

func TestHTTPFieldProjectionRoles(t *testing.T) {
	d, cfg, w := screenWorker(t)
	cfg.Selection = ragel.RegionSelection{MinK: 4, MaxK: 4}
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	// Query and JSON each have one declared encoding layer. A Cookie
	// has no mandatory decoding, and '+' is literal in either cookie view.
	const cookie = "color%20blue+green"
	raw := []byte("POST /?q=color%20blue%2Bgreen HTTP/1.1\r\nCookie: tag=" + cookie + "\r\nContent-Type: application/json\r\n\r\n" + `{"label":"color\u0020blue+green"}`)
	o := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Sequence: true, FieldProfile: true}
	plain := func(b string) secvec.FieldVector {
		var v secvec.FieldVector
		if _, err := m.DetectPayloadWithStructure([]byte(b), o, func(p secvec.PayloadStructure) { v = p.Structure.Field }); err != nil || !v.Complete() {
			t.Fatal("missing reference", err)
		}
		return v
	}
	value, wire := plain("color blue+green"), plain(cookie)
	if value == wire {
		t.Fatal("bad reference")
	}
	for _, use := range []bool{false, true, false} {
		if err := w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureAll, CookiePercent: use, Track: o}); err != nil {
			t.Fatal(err)
		}
		r, err := d.ScreenInto(raw, cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		for i, f := range r.Regions.Fields {
			if f.Identifier {
				continue
			}
			expect, bit := value, 0
			switch f.Location {
			case secvec.LocQuery:
				bit = 1
			case secvec.LocBody:
				bit = 2
			case secvec.LocCookie:
				bit = 4
				if !use {
					expect = wire
				}
			default:
				continue
			}
			p, ok := w.RegionStructure(i)
			if !ok || p.Field != expect || p.FieldIsHypothesis() != (use && f.Location == secvec.LocCookie) {
				t.Fatalf("location %v percent=%v observed=%v", f.Location, use, ok)
			}
			seen |= bit
		}
		if seen != 7 {
			t.Fatal("missing positions", seen)
		}
	}
	// A private syntax plan can also request a percent interpretation.
	// The observer must disclose this without needing CookiePercent.
	if err := w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureAll, Track: o}); err != nil {
		t.Fatal(err)
	}
	r, err := d.ScreenInto([]byte("GET / HTTP/1.1\r\nCookie: note=%3Cb%3Eblue%3C%2Fb%3E\r\n\r\n"), cfg, nil, w)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range r.Regions.Fields {
		if f.Location == secvec.LocCookie && !f.Identifier {
			p, ok := w.RegionStructure(i)
			if !ok || !p.FieldIsHypothesis() || p.Field != plain("<b>blue</b>") {
				t.Fatal("missing cookie hypothesis")
			}
			return
		}
	}
	t.Fatal("missing cookie")
}

func TestHTTPInterpretations(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	var plain secvec.HTTPRegionWorkspace
	defer plain.Close()
	raw := []byte("POST /?q=color%20blue%2Bgreen HTTP/1.1\r\nCookie: tag=color%20blue+green\r\nContent-Type: application/json\r\n\r\n" + `{"label":"color\u0020blue+green"}`)
	expected, err := d.DetectInto(raw, cfg, nil, &plain)
	if err != nil {
		t.Fatal(err)
	}
	decoded := referenceInterpretation(t, "color blue+green").Vector
	form := referenceInterpretation(t, "color blue green").Vector
	for _, mask := range []ragel.FieldSet{0, ragel.AllFieldEncodings, 1 << ragel.FieldForm, 0} {
		observed := map[int]secvec.StructureProjection{}
		views := map[int][]secvec.Interpretation{}
		o := interpretationTestOptions()
		o.FieldAlternatives = mask
		err := w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureAll, CookiePercent: true, Track: o,
			Visit:               func(i int, p secvec.StructureProjection) { observed[i] = p },
			VisitInterpretation: func(i int, v secvec.Interpretation) { views[i] = append(views[i], v) },
		})
		if err != nil {
			t.Fatal(err)
		}
		got, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || !reflect.DeepEqual(expected, got) {
			t.Fatal("changed request decision", err)
		}
		if len(observed) != len(views) || len(views) != w.StructureStats().Observed {
			t.Fatal("observer counts")
		}
		seen := 0
		for i, p := range observed {
			all := views[i]
			if len(all) == 0 || all[0].Encoding != ragel.FieldIdentity || all[0].Hypothesis || all[0].Track != p.Tracks[secvec.StructureRaw] {
				t.Fatal("missing raw interpretation")
			}
			var modes ragel.FieldSet
			for j, v := range all {
				if j != 0 {
					if all[j-1].Encoding >= v.Encoding {
						t.Fatal("duplicate or unordered interpretation")
					}
					modes |= 1 << v.Encoding
				}
				if v.Encoding != p.FieldEncoding {
					if j != 0 && !v.Hypothesis {
						t.Fatal("alternative missing hypothesis flag")
					}
					if v.Encoding == ragel.FieldForm && p.Vector[116] != 0 && v.Vector != form {
						t.Fatal("cookie plus")
					}
					continue
				}
				if v.Hypothesis != p.FieldIsHypothesis() || *(*secvec.FieldVector)(v.Vector[:96]) != p.Field {
					t.Fatal("wrong primary")
				}
				if v.Vector != decoded || !v.Complete() {
					continue
				}
				switch {
				case p.Vector[113] != 0:
					seen |= 1
				case p.Vector[114] != 0:
					seen |= 2
				case p.Vector[116] != 0:
					seen |= 4
				}
			}
			if modes != (mask|1<<p.FieldEncoding)&^1 {
				t.Fatal("requested encodings", mask, modes, p.FieldEncoding)
			}
		}
		if seen != 7 {
			t.Fatal("missing field locations", seen)
		}
	}
}

func TestStructureConfiguration(t *testing.T) {
	var w *secvec.HTTPRegionWorkspace
	if w.SetStructureOptions(secvec.HTTPStructureOptions{}) == nil {
		t.Fatal("nil worker")
	}
	w = &secvec.HTTPRegionWorkspace{}
	defer w.Close()
	for _, o := range []secvec.HTTPStructureOptions{{Mode: 200}, {MaxBytes: -1}, {MaxFields: -1}, {Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{Field: ragel.FieldForm}}, {Mode: secvec.HTTPStructureAll, Track: ragel.SyntaxOptions{MaxTokens: 65536}}} {
		if w.SetStructureOptions(o) == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
	_, cfg, _ := screenWorker(t)
	for _, mode := range []secvec.HTTPStructureMode{secvec.HTTPStructureContainer, secvec.HTTPStructureAdaptive, secvec.HTTPStructureSelected, secvec.HTTPStructureAll} {
		if err := w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: mode}); err != nil {
			t.Fatal(err)
		}
		c := `<packet><title>café</title><lang>zh</lang></packet>`
		r := screenBody(t, cfg, w, "Content-Type: application/xml\r\n", []byte(c), 0)
		var seen bool
		for i, f := range r.Regions.Fields {
			if f.Location != secvec.LocBody {
				continue
			}
			p, ok := w.RegionStructure(i)
			if !ok || p.LeafCount != 2 || p.Tracks[0].Languages != ragel.SyntaxXML || c[p.LeafBody[0][0]:p.LeafBody[0][1]] != "café" {
				t.Fatalf("XML range: %v %v", ok, p.LeafBody)
			}
			seen = true
		}
		if !seen {
			t.Fatal("missing XML field")
		}
	}
}

func TestContainerObservationScope(t *testing.T) {
	d, cfg, w := screenWorker(t)
	raw := []byte("POST /?a=select%20name%20from%20catalog HTTP/1.1\r\nContent-Type: application/json\r\n\r\n" + `{"v":"select name from catalog"}`)
	for _, tc := range []struct {
		mode     string
		observed int
	}{{"off", 0}, {"container", 1}, {"adaptive", 2}, {"selected", 1}, {"all", 2}} {
		mode, err := secvec.ParseHTTPStructureMode(tc.mode)
		if err != nil {
			t.Fatal(err)
		}
		if err = w.SetStructureOptions(secvec.HTTPStructureOptions{Mode: mode}); err != nil {
			t.Fatal(err)
		}
		r, err := d.ScreenInto(raw, cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		stats := w.StructureStats()
		if stats.Observed != tc.observed {
			t.Fatalf("%s observed %d, want %d", tc.mode, stats.Observed, tc.observed)
		}
		for j, f := range r.Regions.Fields {
			p, ok := w.RegionStructure(j)
			if ok && (p.Vector[0] != 1 || mode == secvec.HTTPStructureContainer && f.Location != secvec.LocBody) {
				t.Fatal("container mismatch", tc.mode, j)
			}
		}
	}
}
