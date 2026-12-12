//go:build minirehs_regions

package secvec

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

const catalogFacet = `(((type:^book) OR (title:^geology)) OR ((volume:^12) OR (chapter:^two)))`
const catalogParts = "Build (Part 1) | Operating System (Part 2) | Run (Part 3)"

func TestCatalogScreen(t *testing.T) {
	f, cfg, w := screenWorker(t)
	const ref = "Referer: https://example.test/page\r\n"
	const form = "application/x-www-form-urlencoded"
	const object = "application/json"
	run := func(path, ref, media, body string) HTTPFilterResult {
		t.Helper()
		req := "POST " + path + " HTTP/1.1\r\nHost: example.test\r\n" + ref + "Content-Type: " + media + "\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
		r, err := f.ScreenInto([]byte(req), cfg, nil, w)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	body := "titles=" + escapeRecord(catalogParts)
	obj := `{"filter":"` + catalogFacet + `"}`
	for _, tc := range []struct{ media, body string }{{form, body}, {object, obj}} {
		r := run("/items", ref, tc.media, tc.body)
		if r.Alert || r.Review || r.Incomplete || r.Resolution != HTTPResolvedTitle || r.Attribution != (HTTPAttribution{}) {
			t.Errorf("unresolved %s base=%t alert=%t review=%t inc=%t signals=%v resolution=%v", tc.media, r.BaseAlert, r.Alert, r.Review, r.Incomplete, r.Signals, r.Resolution)
		}
		if r := run("/items", "", tc.media, tc.body); r.Resolution != 0 || !r.Alert {
			t.Errorf("missing context %s alert=%t", tc.media, r.Alert)
		}
		if r := run("/items?key=ok%00more", ref, tc.media, tc.body); !r.Alert || r.Signals&HTTPEncodedNUL == 0 || r.Resolution != 0 {
			t.Fatal("lost unrelated evidence", tc.media)
		}
	}
	for i, x := range []string{body + "&titles=copy", "titles=a&" + body, body + "&list=" + escapeRecord(catalogParts), body + "%3Bother", body + "%20", "target=" + escapeRecord(catalogParts), "titles=" + escapeRecord(escapeRecord(catalogParts))} {
		if r := run("/items", ref, form, x); r.Resolution&HTTPResolvedTitle != 0 {
			t.Error("unjustified resolution", i)
		}
	}
	cfg.Limits.MaxBytes = 32
	if r := run("/items", ref, form, body); !r.Incomplete || r.Resolution != 0 || !r.Alert && !r.Review {
		t.Fatal("truncated caption")
	}
}

func TestCatalogGrammar(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		test := func(s string, want ragel.FlagID, active bool) {
			t.Helper()
			if _, err := p.ScanStream([]byte(s), 0, summaryStreamOptions(e, len(s)), sc); err != nil {
				t.Fatal(err)
			}
			if sc.TrackHasFlag(ragel.TrackRaw, want) != active {
				t.Errorf("unexpected grammar for %q", s)
			}
		}
		for _, bad := range []string{
			catalogParts + " ", catalogParts + " | X (Part 5)", catalogParts + " | X (Other 4)",
			"Lead | " + catalogParts, "A (Part 1) | " + catalogParts, " " + catalogParts,
			strings.Replace(catalogParts, " 2", " 02", 1), strings.Replace(catalogParts, "Build", "A  B", 1),
			strings.Replace(catalogParts, "Build", strings.Repeat("a", 49), 1),
			strings.Replace(catalogParts, "Part", "P", 1),
			catalogParts[:len(catalogParts)-1], strings.Repeat(catalogParts, 2),
		} {
			test(bad, e.flags.numberedTitles, false)
		}
		s := catalogParts
		for i := 4; i <= 11; i++ {
			s += " | Title (Part " + strconv.Itoa(i) + ")"
		}
		test(s, e.flags.numberedTitles, true)
		test(catalogParts, e.flags.numberedTitles, true)
		for _, bad := range []string{catalogFacet + ";", catalogFacet[:len(catalogFacet)-1], "x" + catalogFacet, catalogFacet + catalogFacet, strings.Replace(catalogFacet, "type:^book", "1", 1), strings.Replace(catalogFacet, "^geology", "^foo()", 1)} {
			test(bad, e.flags.facetFilter, false)
		}
		test(catalogFacet, e.flags.facetFilter, true)
	}
}

func FuzzCatalogTitles(f *testing.F) {
	for _, s := range []string{"", catalogParts, catalogParts + " | End (Part 4)", "A (ab 1) | B (ab 2) | C (ab 3)", catalogParts + " | Title (Unit 4)", catalogParts + catalogParts, catalogFacet} {
		f.Add(s)
	}
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	defer sc.Close()
	item := regexp.MustCompile(`^([A-Za-z]+(?: [A-Za-z]+)*) \(([A-Za-z]{2,16}) ([1-9][0-9]?)\)$`)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 2048 {
			return
		}
		if _, err := e.prog.ScanStream([]byte(s), 0, summaryStreamOptions(e, len(s)), sc); err != nil {
			t.Fatal(err)
		}
		parts := strings.Split(s, " | ")
		ok := len(parts) >= 3 && len(s) <= 1024
		unit := ""
		for i, v := range parts {
			if !ok {
				break
			}
			p := item.FindStringSubmatch(v)
			ok = p != nil && len(p[1]) <= 48 && (i == 0 || p[2] == unit) && p[3] == strconv.Itoa(i+1)
			if ok {
				unit = p[2]
			}
		}
		if sc.TrackHasFlag(ragel.TrackRaw, e.flags.numberedTitles) != ok {
			t.Fatalf("expected recognition %t", ok)
		}
	})
}
