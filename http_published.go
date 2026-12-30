//go:build minirehs_regions

package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
)

var (
	publishedReservedTablePrefixPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "sqlite_", FoldASCII: true},
				{ID: 0, Text: "pg_", FoldASCII: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	publishedReservedTableExactPlan = func() *ragel.BytePatternPlan {
		p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
			Patterns: []ragel.BytePattern{
				{ID: 0, Text: "information_schema", FoldASCII: true},
				{ID: 0, Text: "sys", FoldASCII: true},
				{ID: 0, Text: "mysql", FoldASCII: true},
			},
		})
		if err != nil {
			panic(err)
		}
		return p
	}()
	publishedRouteSlashPlan = ragel.CompileLabelSequencePlan(ragel.LabelSequenceSpec{Sep: '/'})
)

// HTTPPublishedRead declares that a service intentionally publishes every
// column and row of Table through one read-only GET parameter at Path.
// All three names are exact and case sensitive. An entry is a description
// of an existing application contract, never permission to run SQL.
type HTTPPublishedRead struct{ Path, Parameter, Table string }

// WithPublishedReads returns a copy with an explicit catalog, replacing any
// previous catalog. A nil receiver starts with no learned routes. Use only
// after trusted virtual-service and access checks, for a read-only endpoint
// that returns public data. Neither ObserveTrusted nor edge feedback can
// create entries. Passing no entries removes the catalog.
//
// Only ScreenInto and DetectInto consult this contract. The request must
// have a single parameter, one complete SELECT * FROM <table> and no
// competing evidence. Other SQL, including filters, joins, calls, comments,
// quoted identifiers, trailing text or a second statement, is out of scope.
func (p *HTTPProfile) WithPublishedReads(reads ...HTTPPublishedRead) (*HTTPProfile, error) {
	var profile HTTPProfile
	if p != nil {
		profile = *p
	}
	profile.published = nil
	if len(reads) == 0 {
		return &profile, nil
	}
	catalog := make(map[HTTPPublishedRead]struct{}, len(reads))
	for _, r := range reads {
		if !readRoute(r.Path) || !readName(r.Parameter) || !readName(r.Table) {
			return nil, errors.New("secvec: literal report path, parameter and table required")
		}
		if publishedReservedTablePrefixPlan.MatchPrefixString(r.Table) != 0 ||
			publishedReservedTableExactPlan.MatchExactString(r.Table) != 0 {
			return nil, errors.New("secvec: reserved report table")
		}
		catalog[r] = struct{}{}
	}
	profile.published = catalog
	return &profile, nil
}

func readRoute(s string) bool {
	if len(s) == 0 || len(s) > 512 || s[0] != '/' {
		return false
	}
	valid := true
	publishedRouteSlashPlan.ForEachString(s[1:], func(_ int, part string, isLast bool) bool {
		if (part == "" && !isLast) || part == "." || part == ".." {
			valid = false
			return false
		}
		for i := 0; i < len(part); i++ {
			b := part[i]
			if !isASCIIAlphaByte(b) && !jsonDigit(b) && b != '-' && b != '_' && b != '.' {
				valid = false
				return false
			}
		}
		return true
	})
	return valid
}

func readName(s string) bool {
	if len(s) == 0 || len(s) > 63 || !isASCIIAlphaByte(s[0]) {
		return false
	}
	for i := 1; i < len(s); i++ {
		b := s[i]
		if !isASCIIAlphaByte(b) && !jsonDigit(b) && b != '_' {
			return false
		}
	}
	return true
}
