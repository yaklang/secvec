package secvec

import (
	"bytes"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
)

// These references intentionally operate on isolated, closed fragments,
// independent of the incremental list parser under test.
func fragmentReference(b []byte) bool {
	if len(b) < 3 || len(b) > 512 {
		return false
	}
	terminal := bytes.IndexAny(b, " \t") > 0 || bytes.Equal(b, []byte("whoami")) || bytes.Equal(b, []byte("printenv"))
	if terminal && fieldplan.TokenUnit(b).HasAny(fieldplan.UnitOperation) {
		return true
	}
	return appliedOperation(b) || delayOperation(b)
}

type testCookieDelivery struct {
	name  string
	value string
	raw   []byte
	meta  httpFieldMeta
}
type testCookieRows struct {
	batch    *httpParamBatch
	names    []testCookieDelivery
	operands [][]byte
}

func (r *testCookieRows) add(x testCookieDelivery) {
	b := r.batch
	if b.regions != nil && b.regions.maxFields > 0 && len(b.slots) >= b.regions.maxFields {
		b.stats.OmittedFields++
		b.stats.mark(HTTPFieldLimit)
		return
	}
	b.slots = append(b.slots, httpParamRef{loc: LocCookie, name: x.name, value: x.value})
	r.operands = append(r.operands, x.raw)
	x.meta.rawWidth, x.meta.valueWidth = len(x.raw), len(x.value)
	b.views.fields = append(b.views.fields, x.meta)
}
func (r *testCookieRows) appendNames() {
	for _, d := range r.names {
		r.add(d)
	}
	r.names = nil
}
func (r *testCookieRows) collect(src []byte, index *ragel.ListNames, cur *ragel.ListCursor) (int, bool) {
	var e ragel.ListEvent
	b := r.batch
	n := 0
	var aggregate cookieEvidence
	var warning bool
	for cur.Next(&e, index, false) {
		n++
		key, val := cur.MemberForms()
		m := cookieplan.Describe(&e)
		warning = warning || m.OrphanHeader
		aggregate.commit(&e, fieldOrigin{})
		spelling := src[m.ProjectionStart:m.End]
		d := testCookieDelivery{name: "_raw", raw: spelling, value: string(src[m.Value:m.End]), meta: memberIdentity(&e, m, val, false)}
		if m.Assigned {
			d.name = string(src[m.Start:m.KeyEnd])
			if m.Identifier && b.regions != nil && b.regions.screen {
				r.names = append(r.names, testCookieDelivery{d.name, d.name, src[m.Start:m.KeyEnd], memberIdentity(&e, m, key, true)})
			}
			if !m.Pair && e.Value.Known && int(b.cookieProjections) < len(b.views.cookieMask) {
				b.views.cookieMask[b.cookieProjections] = e.Value.Mask
				b.cookieProjections++
				d.meta.cookieProjection = b.cookieProjections
				if e.ExtraKnown {
					d.meta.cookieObject = 128 | byte(e.ExtraForms)
				}
			}
		}
		r.add(d)
	}
	b.stats.CookieDuplicates += aggregate.duplicates
	b.stats.CookieFragments += aggregate.fragments
	b.stats.CookieAnomalies += aggregate.anomalies
	b.stats.CookieNamesIncomplete = b.stats.CookieNamesIncomplete || aggregate.unknownNames != 0
	return n, warning
}
func collectTestMembers(b *httpParamBatch, src []byte, index *ragel.ListNames, includeNames bool, audit ...*[][]byte) (int, bool) {
	if index == nil {
		index = new(ragel.ListNames)
	}
	c := cookieplan.RankedFields(b.regions != nil && b.regions.screen).Read(src)
	rows := testCookieRows{batch: b}
	n, warn := rows.collect(src, index, &c)
	if includeNames {
		rows.appendNames()
	}
	if len(audit) > 0 {
		*audit[0] = rows.operands
	}
	return n, warn
}
