//go:build minirehs_regions

package secvec

import (
	"fmt"
	"slices"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestHTTPFilterDecisions(t *testing.T) {
	m, cfg := multiDefaults(t)
	f, e := DefaultHTTPFilter()
	if e != nil {
		t.Fatal(e)
	}
	var legacy, worker HTTPRegionWorkspace
	defer legacy.Close()
	defer worker.Close()
	check := func(raw []byte, c HTTPMultiConfig, p *HTTPProfile) HTTPFilterResult {
		t.Helper()
		b, e := m.InspectInto(raw, c, p, &legacy)
		if e != nil {
			t.Fatal(e)
		}
		a, e := f.FilterInto(raw, c, p, &worker)
		if e != nil {
			t.Fatal(e)
		}
		if a.BaseAlert != b.Alert || a.Signals != b.Signals || a.Incomplete != b.Incomplete || a.Regions.Stats != b.Regions.Stats || a.Regions.Refocused != 0 || !slices.Equal(a.Regions.Fields, b.Regions.Fields) {
			t.Fatal("rank, coverage or request prediction changed")
		}
		if a.Alert && a.Review || !a.Alert && !a.Review && (b.Alert || b.Review || a.Incomplete) {
			t.Fatal("lost coverage")
		}
		return a
	}
	const start = "GET /shop HTTP/1.1\r\nCookie: "
	const tail = "\r\n\r\n"
	for _, name := range []string{"session", "theme", "other"} {
		a := check([]byte(start+name+"=onload=done"+tail), cfg, nil)
		if !a.BaseAlert || a.Alert || !a.Review || a.ScoredValues != 1 {
			t.Fatalf("ambiguous event was not reviewed, base=%v alert=%v review=%v evaluated=%d", a.BaseAlert, a.Alert, a.Review, a.ScoredValues)
		}
	}
	clean := []byte(start + "n=123; a=hello" + tail)
	a := check(clean, cfg, nil)
	if a.Alert || a.Review || a.ScoredValues != 0 || a.RequestTrees >= len(m.trees) {
		t.Fatal("clean path did not stop early")
	}
	a = check([]byte("GET /shop?name=alpha%00beta HTTP/1.1\r\nCookie: x=onload=done"+tail), cfg, nil)
	if !a.Alert || a.Signals&HTTPEncodedNUL == 0 {
		t.Fatal("lost context alert")
	}
	for _, raw := range []string{
		start + "pref=onload=done; file=../../etc/passwd" + tail,
		start + "file=../../etc/passwd; pref=onload=done" + tail,
	} {
		if a := check([]byte(raw), cfg, nil); !a.BaseAlert || !a.Alert {
			t.Fatal("lost independent sibling")
		}
	}
	for _, budget := range []HTTPMultiConfig{
		{Limits: ragel.RegionLimits{MaxRegions: 1}, Ranker: cfg.Ranker, Selection: cfg.Selection},
		{Selection: ragel.RegionSelection{MaxK: 1}, Ranker: cfg.Ranker},
	} {
		a := check([]byte(start+"pref=onload=done; a=123"+tail), budget, nil)
		if !a.Incomplete || a.Alert != a.BaseAlert {
			t.Fatal("coverage error vetoed alert")
		}
	}
	b, err := NewHTTPProfileBuilder(10, 10, 2)
	if err != nil {
		t.Fatal(err)
	}
	for k := 0; k < 2; k++ {
		if err = b.ObserveTrusted(clean, cfg, &worker); err != nil {
			t.Fatal(err)
		}
	}
	p, e := b.Freeze()
	if e != nil {
		t.Fatal(e)
	}
	a = check([]byte("GET /other HTTP/1.1"+tail), cfg, p)
	if a.Alert || !a.Review || a.Signals&HTTPUnknownRoute == 0 {
		t.Fatal("lost profile review")
	}
	if _, e = f.FilterInto(nil, cfg, p, &worker); e == nil || worker.values.active || worker.values.filtering || worker.context.active || worker.context.profile != nil {
		t.Fatal("failed call leaked context")
	}
	if _, e = f.FilterInto(clean, cfg, nil, nil); e == nil {
		t.Fatal("nil workspace")
	}
	if _, e = (*HTTPFilter)(nil).FilterInto(clean, cfg, nil, &worker); e == nil {
		t.Fatal("nil filter")
	}
	if _, e = NewHTTPFilter(m, nil); e == nil {
		t.Fatal("missing value model")
	}
}

func TestHTTPFilterLocalEvidence(t *testing.T) {
	f, e := DefaultHTTPFilter()
	if e != nil {
		t.Fatal(e)
	}
	var a, b httpValueSlot
	a.vector[DimPrimCmdShellMeta], a.vector[Dim2xSubCMDiUnix] = 1, 1
	b.vector[DimValueNewQuotes], b.vector[DimValueNewBrackets], b.vector[DimValueNewOperators] = 1, 1, 1
	if f.recovery(&a.vector) != nil || f.recovery(&b.vector) != nil {
		t.Fatal("unpaired evidence promoted")
	}
	a.vector[DimValueNewQuotes], a.vector[DimValueNewBrackets], a.vector[DimValueNewOperators] = 1, 1, 1
	if f.recovery(&a.vector) != &f.decision {
		t.Fatal("missed same-field corroboration")
	}
	a = httpValueSlot{}
	a.vector[Dim2xSubOpenRedirect] = 1
	if keep, cut := f.confirmation(&a, true); keep || cut != nil {
		t.Fatal("unconfirmed redirect")
	}
	a.bare, a.obfuscated = true, true
	if keep, _ := f.confirmation(&a, true); !keep {
		t.Fatal("lost corroborated redirect")
	}
	a = httpValueSlot{}
	a.vector[DimPrimCmdShellMeta] = 1
	for _, d := range []int{Dim2xSubURLAuthorityRisk, Dim2xSubOpenRedirect} {
		a.vector[d] = .8
		if keep, _ := f.confirmation(&a, true); !keep {
			t.Fatal("network cue masked execution")
		}
		a.vector[d] = 0
	}
	a = httpValueSlot{}
	a.vector[DimPrimXSSEventProto], a.vector[DimValueNewOperators], a.vector[DimValueNewBrackets] = 1, 1, 1
	if _, cut := f.confirmation(&a, true); cut != &f.high {
		t.Fatal("protocol-only cue accepted at weak cut")
	}
	a.eventAttr = true
	if _, cut := f.confirmation(&a, true); cut != &f.weak {
		t.Fatal("event attribute evidence lost")
	}
}

func TestHTTPFilterWorkers(t *testing.T) {
	_, cfg := multiDefaults(t)
	f, e := DefaultHTTPFilter()
	if e != nil {
		t.Fatal(e)
	}
	raw := regionCookieRequest(5)
	var w HTTPRegionWorkspace
	defer w.Close()
	for _, input := range [][]byte{raw, []byte("GET /shop HTTP/1.1\r\nCookie: x=onload=done\r\n\r\n")} {
		if n := testing.AllocsPerRun(50, func() {
			if _, err := f.FilterInto(input, cfg, nil, &w); err != nil {
				t.Fatal(err)
			}
		}); n != 0 {
			t.Fatalf("warm allocations %v", n)
		}
	}
	for i := 0; i < 4; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			var worker HTTPRegionWorkspace
			defer worker.Close()
			for j := 0; j < 20; j++ {
				got, err := f.FilterInto(raw, cfg, nil, &worker)
				if err != nil || got.Incomplete || got.Regions.Stats.InputFields != 5 || got.Regions.Refocused != 0 {
					t.Fatal("worker drift", err)
				}
			}
		})
	}
}

func BenchmarkHTTPFilterCookies(b *testing.B) {
	m, cfg := multiDefaults(b)
	f, e := DefaultHTTPFilter()
	if e != nil {
		b.Fatal(e)
	}
	for _, n := range []int{5, 32} {
		raw := regionCookieRequest(n)
		for _, mode := range []string{"Inspect", "Filter"} {
			b.Run(fmt.Sprintf("%s/%d", mode, n), func(b *testing.B) {
				var w HTTPRegionWorkspace
				defer w.Close()
				run := func() {
					var err error
					if mode == "Inspect" {
						_, err = m.InspectInto(raw, cfg, nil, &w)
					} else {
						_, err = f.FilterInto(raw, cfg, nil, &w)
					}
					if err != nil {
						b.Fatal(err)
					}
				}
				run()
				b.SetBytes(int64(len(raw)))
				b.ReportAllocs()
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					run()
				}
			})
		}
	}
}
