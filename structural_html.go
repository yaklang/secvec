package secvec

import "github.com/yaklang/minirehs/ragel"

// HTMLAttributeProjection samples valued attributes in the carrier's
// FieldView. Omitted includes parser and projection evictions. Unfinished
// counts values begun inside an uncommitted start tag. Neither counter
// establishes whether a browser would interpret the fragment as markup.
type HTMLAttributeProjection struct {
	Enabled             bool
	View                StructureTrack
	Retained            uint8
	Omitted, Unfinished uint16
	Evidence            [2]HTMLAttributeEvidence
}

// HTMLAttributeEvidence links one attribute to its opening tag, value
// and optional child invocation. Raw ranges are half-open in the scanned
// field or payload segment. All nonempty ranges must map together or all
// four ranges are zero. Empty values and absent calls have zero ranges.
// Use HTTPSourceMap to resolve the corresponding request byte ranges.
type HTMLAttributeEvidence struct {
	Span                               ragel.HTMLAttributeSpan
	RawTag, RawName, RawValue, RawCall [2]uint32
}

func (p *StructureProjection) projectHTMLAttributes(facts *ragel.SyntaxFacts, field *ragel.FieldSyntax, a *ragel.HTMLAttributeSet) {
	v := &p.HTMLAttributes
	v.View = p.FieldView()
	if v.View == StructureField {
		a = facts.Field.Attributes.Copy()
		if a == nil {
			return
		}
	}
	v.Enabled = true
	v.Unfinished, v.Omitted = a.Seen-a.Count, a.Count
	// Select the two most specific links, preferring earlier spans on
	// ties. Emit them in document order to preserve repeated names.
	first, second := -1, -1
	for i := range a.Spans[:min(a.Count, ragel.MaxHTMLAttributes)] {
		rank := a.Spans[i].Priority()
		if first < 0 || rank > a.Spans[first].Priority() {
			first, second = i, first
		} else if second < 0 || rank > a.Spans[second].Priority() {
			second = i
		}
	}
	if second >= 0 && second < first {
		first, second = second, first
	}
	for _, i := range [2]int{first, second} {
		if i < 0 {
			break
		}
		x := &v.Evidence[v.Retained]
		x.Span = a.Spans[i]
		x.project(facts, field, v.View)
		v.Retained++
		v.Omitted--
	}
}

func (e *HTMLAttributeEvidence) project(facts *ragel.SyntaxFacts, field *ragel.FieldSyntax, view StructureTrack) {
	x := &e.Span
	var mapped [4][2]uint32
	for j, span := range [4][2]uint32{{x.TagFrom, x.TagTo}, {x.NameFrom, x.NameTo}, {x.From, x.To}, {x.FirstCall.From, x.FirstCall.To}} {
		if span[0] == span[1] {
			continue
		}
		from, to := syntaxSource(facts, field, view, span[0], span[1])
		if from >= to {
			return
		}
		mapped[j] = [2]uint32{from, to}
	}
	e.RawTag, e.RawName, e.RawValue, e.RawCall = mapped[0], mapped[1], mapped[2], mapped[3]
}
