//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var neutralScalarClass = fieldplan.CompileWireForms("(?:[a-zA-Z]+(?:[._-][a-zA-Z]*)?|[._-][a-zA-Z]+)")

type scalarAdmission struct {
	kind           scalarKind
	strict, listed bool
	column         scalarColumn
}

func (w *HTTPRegionWorkspace) httpScalarAdmission(index int, raw []byte, allowRecurringHdr, lists bool) (out scalarAdmission) {
	kind, ok := w.joinedScalarScope(index, raw, allowRecurringHdr)
	if ok && kind != joinedPending {
		c := readScalarColumn(raw)
		return scalarAdmission{kind: kind, strict: c.complete(), column: c}
	}
	var list, allowPercent bool
	if lists {
		list, allowPercent = w.delimitedScope(index, raw)
	}
	if !ok && !list {
		return
	}
	t := fieldplan.HTTPScalars()
	x := w.scalarSpelling.project(raw, t, list, w.frame.batch.slots[index].loc == LocCookie, allowPercent)
	out.column = x.column
	if ok && x.joined {
		f, m := &w.frame.batch.slots[index], &w.views.fields[index]
		out.kind, out.strict = x.parts.Joined(x.summary, fielddecision.ScalarRole{
			Cookie: f.loc == LocCookie, Identifier: m.identifier, Path: f.loc == LocPath,
			NumericOrVersion: !m.identifier && (f.loc == LocBody || f.loc == LocQuery || f.loc == LocHeader),
			Destination:      m.hasNameUse(f.name, useDestination),
		})
	}
	out.listed = x.listed
	return
}

// A field subscribed to the text reader has already produced all
// terminal evidence, including a negative or incomplete result.
func (w *HTTPRegionWorkspace) scalarCandidates(index int, raw []byte, extended, recurring, lists bool) (terminal, scalarAdmission) {
	if extended && len(raw) > 0 && len(raw) <= maxHTTPFastScalarBytes {
		out := w.httpScalarAdmission(index, raw, recurring, lists)
		if out.column.source.Distribution.Width > 0 {
			return out.column.terminal(), out
		}
	}
	return readTerminal(raw), scalarAdmission{}
}

const joinedPending scalarKind = 255

func (w *HTTPRegionWorkspace) isStrictCleanHTTPFastScalar(index int, raw []byte, allowRecurringHdr bool) (scalarKind, bool) {
	a := w.httpScalarAdmission(index, raw, allowRecurringHdr, false)
	return a.kind, a.strict
}
