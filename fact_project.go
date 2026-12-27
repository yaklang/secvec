package secvec

import "github.com/yaklang/minirehs/ragel"

// fieldOrigin is independent of input lifetime. The raw envelope of a
// discontinuous value cannot be presented as a contiguous match.
type fieldOrigin struct {
	id         ragel.FlowIdentity
	start, end int
	view       ragel.GrammarView
}

// projectedField is the only value crossing from the feature projection
// into the scoring stage. It may be retained after the transport advances.
type projectedField struct {
	origin fieldOrigin
	vector PVec2x
}

type fieldOutput interface{ acceptField(projectedField) }

type projectionCoverage struct {
	fields, views, projected, shared, unavailable int
	// Pending transport does not commit a complete semantic decision.
	status ragel.GrammarStatus
}

func (p projectionCoverage) incomplete() bool {
	return p.status != 0 || p.unavailable != 0 || p.projected == 0
}

type fieldProjection struct {
	argument argumentEvidence
	cookies  cookieEvidence
	dst      fieldOutput
	coverage projectionCoverage
}

func (p *fieldProjection) CommitField(o ragel.FlowOutput) {
	f := o.Facts()
	c := &p.coverage
	c.fields++
	c.status |= f.Status
	id := o.Identity()
	from := fieldOrigin{id: id, start: f.RawStart, end: f.RawEnd}
	if id.Part == ragel.FlowCookieValue || id.Part == ragel.FlowCookieName && id.Bare {
		event, ok := o.Cookie()
		if !ok {
			c.unavailable++
			return
		}
		p.cookies.commit(event, from)
	}
	switch id.Part {
	case ragel.FlowContent, ragel.FlowCookieValue, ragel.FlowQueryValue, ragel.FlowFormValue:
		p.commitArgument(o, &f, from)
	}
	// Only the declared field role and original spelling can supply a
	// protocol constant. A decoded lookalike is a different observation.
	if f.Status == 0 && (id.Part == ragel.FlowCookieValue || id.Part == ragel.FlowHeaderValue) {
		if token, ok := o.Exact(ragel.RawView); ok && token != 0 {
			if e, found := protocolEntry(int(token)); found {
				c.views++
				c.projected++
				p.dst.acceptField(projectedField{origin: from, vector: e.prefix})
				return
			}
		}
	}
	// Protocol metadata is handled separately by the envelope consumer.
	// Never use a parameter spelling to classify protocol fields.
	if f.Role == flowWire || f.Role == 0 {
		c.unavailable++
		return
	}
	if f.Status != 0 {
		c.unavailable++
		return
	}
	// A derived alias carries exactly the same observations. Its provenance
	// is the wire view. A transformed view owns a separate model input.
	if o.Alias() {
		c.shared++
	} else if f.Derived.View != ragel.RawView {
		from.view = f.Derived.View
	}
	c.views++
	facts, ok := o.Terminal(from.view)
	if !ok {
		c.unavailable++
		return
	}
	p.consume(from, facts)
}

func (p *fieldProjection) consume(from fieldOrigin, facts ragel.TerminalFacts) {
	t := classifyTerminal(facts)
	if !t.admitted {
		p.coverage.unavailable++
		return
	}
	p.coverage.projected++
	p.dst.acceptField(projectedField{origin: from, vector: t.project(false)})
}
