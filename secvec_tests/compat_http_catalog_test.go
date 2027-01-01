//go:build minirehs_regions

package secvec_tests

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

const catalogFacet = `(((type:^book) OR (title:^geology)) OR ((volume:^12) OR (chapter:^two)))`

const catalogParts = "Build (Part 1) | Operating System (Part 2) | Run (Part 3)"

func TestCatalogGrammar(t *testing.T) {
	for _, inputCase := range actionInputs(t) {
		test := func(s string, want string, active bool) {
			t.Helper()
			inputCase.read(t, []byte(s), func(a ragel.FlowActions) {
				if namedFlag(t, a, ragel.TrackRaw, want) != active {
					t.Errorf("unexpected grammar for %q", s)
				}
			})
		}
		for _, bad := range []string{
			catalogParts + " ", catalogParts + " | X (Part 5)", catalogParts + " | X (Other 4)",
			"Lead | " + catalogParts, "A (Part 1) | " + catalogParts, " " + catalogParts,
			strings.Replace(catalogParts, " 2", " 02", 1), strings.Replace(catalogParts, "Build", "A  B", 1),
			strings.Replace(catalogParts, "Build", strings.Repeat("a", 49), 1),
			strings.Replace(catalogParts, "Part", "P", 1),
			catalogParts[:len(catalogParts)-1], strings.Repeat(catalogParts, 2),
		} {
			test(bad, "numbered_titles", false)
		}
		s := catalogParts
		for i := 4; i <= 11; i++ {
			s += " | Title (Part " + strconv.Itoa(i) + ")"
		}
		test(s, "numbered_titles", true)
		test(catalogParts, "numbered_titles", true)
		for _, bad := range []string{catalogFacet + ";", catalogFacet[:len(catalogFacet)-1], "x" + catalogFacet, catalogFacet + catalogFacet, strings.Replace(catalogFacet, "type:^book", "1", 1), strings.Replace(catalogFacet, "^geology", "^foo()", 1)} {
			test(bad, "facet_filter", false)
		}
		test(catalogFacet, "facet_filter", true)
	}
}

func FuzzCatalogTitles(f *testing.F) {
	for _, s := range []string{"", catalogParts, catalogParts + " | End (Part 4)", "A (ab 1) | B (ab 2) | C (ab 3)", catalogParts + " | Title (Unit 4)", catalogParts + catalogParts, catalogFacet} {
		f.Add(s)
	}
	readers := actionInputs(f)
	item := regexp.MustCompile(`^([A-Za-z]+(?: [A-Za-z]+)*) \(([A-Za-z]{2,16}) ([1-9][0-9]?)\)$`)
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 2048 {
			return
		}
		for _, reader := range readers {
			reader.read(t, []byte(s), func(a ragel.FlowActions) {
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
				if namedFlag(t, a, ragel.TrackRaw, "numbered_titles") != ok {
					t.Fatalf("expected recognition %t", ok)
				}
			})
		}
	})
}
