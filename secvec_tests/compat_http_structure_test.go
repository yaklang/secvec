//go:build minirehs_regions

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestScalarArrayEvidence(t *testing.T) {
	const nested = `a:2:{i:4294967296;a:2:{s:5:"theme";s:4:"blue";s:4:"sort";i:2;}s:7:"enabled";b:1;}`
	for _, inputCase := range actionInputs(t) {
		check := func(x string, want bool) {
			t.Helper()
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				s := x
				if tr == ragel.TrackDecoded {
					s = strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
				}
				inputCase.read(t, []byte(s), func(a ragel.FlowActions) {
					if namedFlag(t, a, tr, "scalar_array") != want {
						t.Fatalf("invalid recognition on %d for %q; want %v", tr, x, want)
					}
				})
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

func TestGraphQueryGrammar(t *testing.T) {
	for _, inputCase := range actionInputs(t) {
		const sample = `query Catalog($where: Filter!) {\n items {\n entries(filter: $where) { id title }\n }\n}\n`
		inputCase.read(t, []byte(sample), func(a ragel.FlowActions) {
			lo, z, known := a.UnfencedSpan(ragel.TrackRaw, "nosql_ldap_op")
			if !known {
				t.Fatal("missing operation span")
			}
			pos := namedRegister(t, a, ragel.TrackRaw, "graph_variable")
			if pos != int32(strings.Index(sample, "$where")+1) || lo+1 != pos {
				t.Fatal(pos, lo, z, a.Statistics().HasDecoded, namedHits(t, a, ragel.TrackRaw, "nosql_ldap_op"))
			}
		})
	}
}
