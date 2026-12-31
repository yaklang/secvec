//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

// Source storage belongs to the caller. Only the committed projections
// and their delivery identity enter admissionCommit.
type admissionColumn struct {
	admissionCommit
	storage [3][4096]byte
	origin  [4096]uint16
	lex     ragel.LexicalCursor
}

func (c *admissionColumn) release() {
	for i := range c.storage {
		clear(c.storage[i][:c.used])
	}
	clear(c.origin[:c.used])
	c.lex.Reset(nil)
	c.admissionCommit.release()
}
func (c *admissionColumn) begin(owner *httpFieldMeta, width int) bool {
	c.release()
	if owner == nil || width <= 0 || width > len(c.origin) {
		return false
	}
	c.owner, c.used = owner, width
	return true
}

type scalarColumnSubscription struct {
	source ragel.ColumnReader
	words  scalarWordColumn
}

func (s *scalarColumnSubscription) release() {
	s.source.Reset()
	s.words.reset()
}

// Only the test input adapter supplies a source and drives the declared
// readers. No decision here receives a spelling after commit.
func (c *admissionColumn) capture(m *httpFieldMeta, input []byte, transfer bool, plan *ragel.TextPlan) admissionFacts {
	if !c.begin(m, len(input)) {
		return admissionFacts{}
	}
	words := fieldplan.Identifiers()
	leads := vecplan.IdentifierLeads()
	if !transfer {
		admit := admissionWord
		if plan == vecplan.FieldAdmission() {
			words = fieldplan.TextBinding().WholeWord
			admit = fullWordAdmission(len(input)).accept
		}
		r := plan.Start(words)
		rejected, status := r.FeedWordPrefixes(input, true, leads, admit)
		return textAdmission(r.Summary(), rejected, status)
	}
	r := plan.StartPercent(words, containerPlan, c.storage[0][:], c.origin[:])
	if r.ObserveLexicon(recordWords, &c.lex) != nil {
		return admissionFacts{}
	}
	var transfers [2]ragel.PercentColumn
	if transfers[0].Start(formContainerPlan, c.storage[1][:]) != nil || transfers[1].Start(preserveColumn, c.storage[2][:]) != nil {
		return admissionFacts{}
	}
	stopped, status := r.FeedColumns(input, true, leads, admissionWord, &transfers[0], &transfers[1])
	for i := range transfers {
		c.alternate[i] = transfers[i].Projection()
	}
	c.primary = r.Projection()
	c.plan, c.facts = plan, textAdmission(r.Summary(), stopped, status)
	return c.facts
}
func (c *admissionColumn) assignList(m *httpFieldMeta, slot int, input []byte) bool {
	if m == nil || slot < 0 || slot >= httpScanLanes {
		return false
	}
	m.pendingLayer = 0
	if !c.begin(m, len(input)) {
		return false
	}
	r := cookieplan.Parts().StartPercent(fieldplan.Identifiers(), containerPlan, c.storage[0][:], nil)
	if r.ObserveLexicon(recordWords, &c.lex) != nil {
		return false
	}
	stopped, status := r.FeedWordPrefixes(input, true, vecplan.IdentifierLeads(), admissionWord)
	c.primary = r.Projection()
	return c.commitList(slot, stopped, status, r.Parts.Bits[0])
}

func (c *admissionColumn) label(m *httpFieldMeta, source []byte) labelFacts {
	var transport [4096]byte
	f := recordLabel.Decode(source, transport[:])
	if f.Status != 0 || f.Written == 0 {
		return labelFacts{}
	}
	v := c.capture(m, transport[:f.Written], false, vecplan.LabelContent())
	return labelAdmission(v)
}
func identifierField(words *ragel.WordPlan, field []byte) bool {
	if words == nil {
		return false
	}
	s := vecplan.IdentifierReduction().Start(words)
	return s.Feed(field, true, admissionWord) == 0 && !s.Stopped
}

func (s *scalarColumnSubscription) subscribe(r *ragel.TextReader, p fieldplan.HTTPScalarPlan, width int, transfer bool) error {
	s.words.start(width)
	if err := r.ObserveColumn(p.Column, ragel.FlowContent, &s.source, width); err != nil {
		return err
	}
	if transfer {
		if err := r.ObserveSpelling(p.Wire, nil); err != nil {
			return err
		}
	}
	return r.ObserveWords(p.Words)
}

// The source transport ends here. Deliver each independent decoded
// spelling once to the declared numeric expression plan. No form decoding
// applies to a URI and a malformed JSON escape never reaches the plan.
func contractNumericInput(src []byte, json bool) bool {
	if len(src) == 0 || len(src) > vecplan.MaxNumericView {
		return false
	}
	var storage [2][vecplan.MaxNumericView]byte
	var value []byte
	if json {
		var alphabet [4]uint64
		emitted, _, ok := byteStringPlan.Decode(storage[0][:0], src, &alphabet)
		if !ok {
			return false
		}
		value = emitted
		if len(emitted) < len(src) && maskHas(&alphabet, '\\') {
			value, _, ok = byteStringPlan.Decode(storage[1][:0], emitted, nil)
			if !ok {
				return false
			}
		}
	} else {
		var ok bool
		value, ok = uriTextPlan.Decode(storage[0][:0], src, nil)
		if !ok {
			return false
		}
	}
	return vecplan.SQLExpressions().EvalNumericBytes(value, true)
}
