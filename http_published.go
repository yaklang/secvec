//go:build minirehs_regions

package secvec

import (
	"errors"
	"strings"

	"github.com/yaklang/minirehs/ragel"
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
		t := strings.ToLower(r.Table)
		if strings.HasPrefix(t, "sqlite_") || strings.HasPrefix(t, "pg_") || t == "information_schema" || t == "sys" || t == "mysql" {
			return nil, errors.New("secvec: reserved report table")
		}
		catalog[r] = struct{}{}
	}
	profile.published = catalog
	return &profile, nil
}

func readRoute(s string) bool {
	if len(s) == 0 || len(s) > 512 || s[0] != '/' || strings.Contains(s, "//") {
		return false
	}
	for _, part := range strings.Split(s, "/") {
		if part == "." || part == ".." {
			return false
		}
		for i := 0; i < len(part); i++ {
			b := part[i]
			if !isASCIIAlphaByte(b) && !jsonDigit(b) && b != '-' && b != '_' && b != '.' {
				return false
			}
		}
	}
	return true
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

// The anchored prefix consumes the operation. The entire remaining token
// must be a configured name of at most 63 bytes. Normalization folds case.
// Use the retained offsets and require a literal, unescaped table token.
func (w *HTTPRegionWorkspace) publishedRead(f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch, v *PVec2x) bool {
	const cues = timeHints | 1<<(DimPrimSQLDML-24)
	c, st, e := &w.context, &sc.Stats, w.engine
	if f.loc != LocQuery || m.component != httpValueOnly || m.filename || m.formPlus || m.layers > 1 ||
		len(f.name)+1+len(f.value) != w.budget.publishedBytes || len(f.value) != st.BytesTotal ||
		len(f.name) > 63 || len(c.readPath) > 512 || len(f.value) > 3*(len(readTablePrefix)+63) ||
		!simpleHTTPText(st) || !singleFamily(v[:], cues) || sc.HasFlag(e.flags.hardSQLCore) || sc.HasFlag(e.flags.hardSQLConfirm) {
		return false
	}
	// Raw spaces in an HTTP request target cannot prove this production.
	// sqlSelectFrom also requires a third step (filter, comment or
	// quote). A published table read can only have the lexical cue.
	const tr = ragel.TrackDecoded
	if !st.HasDecoded || !sc.TrackHasFlag(tr, e.flags.readTablePrefix) || sc.TrackChainHits(tr, e.ids.sqlSelectFrom) != 0 ||
		st.NormLen <= len(readTablePrefix) || st.NormLen > len(readTablePrefix)+63 {
		return false
	}
	lo, hi := sc.NormRawRange(len(readTablePrefix), st.NormLen)
	if hi != len(f.value) || lo < len(readTablePrefix) || hi-lo != st.NormLen-len(readTablePrefix) {
		return false
	}
	_, ok := c.profile.published[HTTPPublishedRead{c.readPath, f.name, f.value[lo:hi]}]
	if ok {
		c.readHit = true
	}
	return ok
}
