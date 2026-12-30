//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
)

var neutralScalarClass = fieldplan.CompileWireForms("(?:[a-zA-Z]+(?:[._-][a-zA-Z]*)?|[._-][a-zA-Z]+)")

func (w *HTTPRegionWorkspace) httpScalarAdmission(index int, raw []byte, allowRecurringHdr, lists bool) (out scalarAdmission) {
	ok := w.joinedScalarScope(index, len(raw), allowRecurringHdr)
	var list, allowPercent bool
	if lists {
		list, allowPercent = w.delimitedScope(index, len(raw))
	}
	if !ok && !list {
		return
	}
	t := fieldplan.HTTPScalars()
	if w.collectWindows {
		t.Column = t.Windows
	}
	x := w.scalarSpelling.project(raw, t, list, w.frame.batch.slots[index].loc == LocCookie, allowPercent)
	out.column = x.column
	if ok && x.column.complete() {
		if x.dash {
			out.strict, out.kind = true, cleanDotTilde
			return
		}
		if x.time && !w.views.fields[index].identifier {
			out.strict, out.kind = true, cleanTimestamp
			return
		}
	}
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
	// Strict terminals and joined columns share one physical alphabet
	// subscription. Escaped list separators can never become token
	// characters, and other escaped spellings use the normal view plan.
	w.scalarSpelling.subscriber = nil
	if lists && w.context.screen && w.context.evidence.Kind == 0 && !w.context.telemetry.active && !w.context.securityReport.active && len(raw) >= 8 && len(raw) <= 1536 {
		f, m := &w.frame.batch.slots[index], &w.views.fields[index]
		if (f.loc == LocQuery || f.loc == LocBody) && !m.identifier && m.component == httpValueOnly {
			if w.scalarToken == nil {
				w.scalarToken = new(morpheme.TerminalToken)
			}
			w.scalarSpelling.subscriber = w.scalarToken
			w.scalarSpelling.mode = fieldMode(f.loc, m.container)
		}
	}
	if extended && len(raw) > 0 && len(raw) <= maxHTTPFastScalarBytes {
		out := w.httpScalarAdmission(index, raw, recurring, lists)
		if out.column.source.Distribution.Width > 0 {
			return out.column.terminal(), out
		}
	}
	if t := w.scalarSpelling.subscriber; t != nil && len(raw) <= maxPendingScalar {
		facts, ok := fieldplan.Standalone().ProjectTerminalReduced(ragel.FlowContent, raw, t, uint64(w.scalarSpelling.mode))
		if ok {
			return classifyTerminal(facts), scalarAdmission{}
		}
		return terminal{}, scalarAdmission{}
	}
	return readTerminal(raw), scalarAdmission{}
}

// Only committed metadata controls activation. All spelling predicates
// belong to the compiled field plan.
func (w *HTTPRegionWorkspace) joinedScalarScope(index, n int, allowRecurringHdr bool) bool {
	if n == 0 || n > maxHTTPFastScalarBytes {
		return false
	}
	b := &w.frame.batch
	f := &b.slots[index]
	if f.loc == LocHeader {
		if f.name == "user-agent" || f.name == "referer" {
			return false
		}
		if !allowRecurringHdr && n >= 8 && recurringHeader(f.name) {
			return false
		}
	}
	m := &w.views.fields[index]
	isValuelessCookie := !m.identifier && f.loc == LocCookie && m.component == httpNameOnly
	if (!m.identifier && m.component != httpValueOnly && !isValuelessCookie) || (m.identifier && m.component != httpNameOnly) ||
		m.filename || m.fileContent || m.literal || m.dotQuote ||
		(m.argument != 0 && !(m.argument == ragel.SyntaxJSON && !m.identifier && m.container == httpJSON)) ||
		m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || m.markdown ||
		m.plainText || m.terminalCommand || m.invalidEscapes != 0 ||
		((!m.identifier && !isValuelessCookie && n != len(f.value)) || ((m.identifier || isValuelessCookie) && n != len(f.name))) ||
		w.context.settings.observe(index) {
		return false
	}
	if m.identifier {
		if m.binding(f.name)&bindingPrototype != 0 {
			return false
		}
	} else if m.binding(f.name).affectsValue() {
		return false
	}
	return true
}

// Recognize clean segments with a delimiter (comma, colon or cookie pipe)
// in raw or percent-encoded form. Use the same compiled word facts in both forms.
// Only publish pending keys and field metadata after the proof succeeds.
func (w *HTTPRegionWorkspace) delimitedScope(index, n int) (admit, allowPercent bool) {
	if n < 5 || n > maxDelimitedScalarBytes {
		return false, false
	}
	f := &w.frame.batch.slots[index]
	m := &w.views.fields[index]
	isJSONBody := f.loc == LocBody && m.container == httpJSON && m.quotedRecord && !w.legacyJSONStrings
	if f.loc != LocCookie && f.loc != LocQuery && !(f.loc == LocBody && m.container == httpForm) && !isJSONBody {
		return false, false
	}
	if m.identifier || m.component != httpValueOnly || m.filename || m.fileContent || m.literal || m.dotQuote ||
		(m.argument != 0 && !(isJSONBody && m.argument == ragel.SyntaxJSON)) ||
		m.broken || m.conflict || m.truncated || m.overflow || m.noTrack ||
		m.markdown || m.plainText || m.terminalCommand || m.invalidEscapes != 0 || n != len(f.value) ||
		w.context.settings.observe(index) || m.binding(f.name).affectsValue() {
		return false, false
	}
	allowPct := !isJSONBody
	if f.loc != LocCookie {
		if m.hasNameUse(f.name, useDestination) {
			return false, false
		}
	}

	return true, allowPct
}
