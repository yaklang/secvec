//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

var printableColumn = ragel.CompilePercentPlan(ragel.PercentOptions{Reject: [4]uint64{0xffffffff, 1 << 63, ^uint64(0), ^uint64(0)}})
var preserveColumn = ragel.CompilePercentPlan(ragel.PercentOptions{AllowMalformed: true, PreserveEscapedNUL: true})

func admissionWord(w ragel.WordFacts) bool {
	return fielddecision.IdentifierWord(w.End-w.Start, w.Hits, w.Prefix&1 != 0, w.Prefix&2 != 0)
}

// Word decisions and lexical evidence have distinct subscriptions. A
// rejecting word never invalidates an otherwise committed transfer.
type admissionFacts struct {
	forms               uint64
	classes             ragel.Class
	mask, source        [4]uint64
	width               int
	wordRejected, valid bool
}

type fullWordAdmission int

func (width fullWordAdmission) accept(w ragel.WordFacts) bool {
	if w.Start == 0 && w.End == int(width) && w.Tags&fieldplan.NonAlpha == 0 {
		w.Hits = fieldplan.RelevantHits(w.Hits, int(width))
	}
	return admissionWord(w)
}
func textAdmission(r ragel.TextColumnSummary, rejected bool, status ragel.GrammarStatus) admissionFacts {
	return admissionFacts{source: r.Source, forms: r.Forms, classes: r.Classes, mask: r.Mask, width: r.Bytes, wordRejected: rejected, valid: r.Complete && r.SourceKnown && status == 0}
}
func (f admissionFacts) identifier(loc ParamLocation) bool {
	if !f.valid || f.wordRejected || f.classes&(vecplan.TextRepeated|vecplan.TextBinary|vecplan.TextEnvelope) != 0 {
		return false
	}
	if f.classes&vecplan.TextPrototype != 0 && (f.forms&vecplan.PlainWord == 0 || f.forms&vecplan.PossibleMember != 0) {
		return false
	}
	if loc == LocPath {
		return f.forms&vecplan.PathIdentifier != 0
	}
	return f.forms&vecplan.IdentifierField != 0
}

// admissionCommit tracks ownership of already submitted spellings. No
// reader or lexical cursor is retained by the admission predicates.
type admissionCommit struct {
	owner     *httpFieldMeta
	plan      *ragel.TextPlan
	facts     admissionFacts
	primary   ragel.PercentProjection
	alternate [2]ragel.PercentProjection
	used      int
}

func (c *admissionCommit) release() { *c = admissionCommit{} }

func (c *admissionCommit) projectionFor(owner *httpFieldMeta, p *ragel.PercentPlan) (ragel.PercentProjection, bool) {
	if c == nil || owner == nil || c.owner != owner {
		return ragel.PercentProjection{}, false
	}
	if _, _, _, known := c.primary.Read(p); known {
		return c.primary, true
	}
	for i := range c.alternate {
		v := c.alternate[i]
		if _, _, _, known := v.Read(p); known {
			return v, true
		}
	}
	return ragel.PercentProjection{}, false
}

type labelFacts struct{ header, admitted bool }

func labelAdmission(f admissionFacts) labelFacts {
	header := f.valid && f.forms != 0
	return labelFacts{header: header, admitted: header && (!maskHas(&f.mask, ' ') || !f.wordRejected)}
}

func tagAdmission(f admissionFacts, ref httpParamRef) bool {
	return ref.loc == LocQuery && ref.name != "" && f.valid && maskHas(&f.source, ':') && f.forms != 0 && f.classes&(vecplan.TextRepeated|vecplan.TextPrototype|vecplan.TextScheme) == 0
}
func telemetryAdmission(f admissionFacts) bool {
	return f.valid && f.forms != 0 && f.classes&(vecplan.TextRecordKey|vecplan.TextPrototype) == 0 && !f.wordRejected
}

func (c *admissionCommit) commitList(slot int, stopped bool, status ragel.GrammarStatus, bits uint64) bool {
	if c == nil || c.owner == nil || slot < 0 || slot >= httpScanLanes {
		return false
	}
	if _, _, _, known := c.primary.Read(containerPlan); known {
		c.owner.pendingLayer = uint8(slot + 1)
	}
	wire := c.owner.wireForm
	return status == 0 && !stopped && bits&1 == 0 && (wire&formChecked == 0 || wire&cookieplan.FormDelimited != 0)
}

func (c *admissionCommit) telemetry(m *httpFieldMeta, width int) (bool, bool) {
	if c.owner != m || m == nil || c.plan != vecplan.TelemetryFields() || c.used != width {
		return false, false
	}
	return telemetryAdmission(c.facts), true
}

// Unlike a bare identifier, a typed label has its own delimiters and
// terminal grammar. A vocabulary prefix veto is independent of closure.
func (f admissionFacts) typedLabel() bool {
	return f.valid && f.forms&vecplan.LabelAccepted != 0 && f.forms&vecplan.LabelReserved == 0 && f.classes&(vecplan.TextRepeated|vecplan.TextScheme|vecplan.TextPrototype) == 0
}

// Keep the grammar result even when the optional alphabet arena is full.
// An uncommitted or oversized spelling must not inherit a prior identity.
func (v *httpParamViews) cookieValueFacts(i int, pair ragel.ListPair) httpFieldMeta {
	m := httpFieldMeta{component: httpValueOnly}
	if pair.Equal < pair.Start || pair.Equal >= pair.End || pair.Unbalanced {
		return m
	}
	f := pair.Value
	if f.FormsKnown {
		m.wireForm = formChecked | uint16(f.Forms)
	}
	if f.Known && i >= 0 && i < len(v.cookieMask) {
		v.cookieMask[i] = f.Mask
		m.cookieProjection = uint8(i + 1)
	}
	return m
}
func (m *httpFieldMeta) prototypeRole() (bool, bool) {
	return m.wireForm&cookieplan.FormContainsKey != 0, m.wireForm&formChecked != 0
}
