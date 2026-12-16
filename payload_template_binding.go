package secvec

import "github.com/yaklang/minirehs/ragel"

// A variable in a Go template can have the same spelling as a database
// operator. Resolve only a single hit with a proven variable role. A
// second operator, a call, a pipeline or a second action stays visible.
func (s *payloadStream) templateVariable() bool {
	const tr = ragel.TrackRaw
	const hints = 1<<(DimPrimNoSQLLDAP-24) | 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24)
	sc, e := s.ws.sc, s.engine
	st := &sc.Stats
	id := e.ids.nosqlOp
	if s.pre.active&^hints != 0 || s.sum.dominantChainID != int(id) || s.sum.hardExploit || s.sum.hasEnc || s.sum.inCodeFence ||
		len(s.bytes) != len(s.raw) || len(s.bytes) != st.BytesTotal || st.BytesTotal > ragel.MaxLayoutBytes ||
		st.HasDecoded || st.HighBytes+st.Ctrls+st.NullBytes+st.B64Len != 0 || st.HasFences || st.Freq['{'] != 2 || st.Freq['}'] != 2 ||
		st.LexUnclosedQuote || sc.TrackChainHits(tr, id) != 1 || sc.TrackChainHits(tr, e.ids.sstiExprGadget) != 0 ||
		sc.HasFlag(e.flags.nosqlActivePunct) || sc.HasFlag(e.flags.fuzztagBadInside) || sc.HasFlag(e.flags.unclosedDoubleBrace) ||
		sc.HasFlag(e.flags.commandAction) || sc.HasFlag(e.flags.hardXSS) || sc.HasFlag(e.flags.oastCanaryHost) {
		return false
	}
	active := sc.TrackActiveChainWords(tr)
	for _, k := range [...]ragel.ChainID{id, e.ids.sstiExprGadget} {
		active[k/64] &^= 1 << (k % 64)
	}
	a, z := sc.TrackUnfencedSpan(tr, id)
	if active != [ragel.DirtyChainWords]uint64{} || a < 2 || z <= a || int(z) >= len(s.bytes) ||
		a != s.sum.needleRelFrom || z != s.sum.needleRelTo || s.bytes[a] != '$' {
		return false
	}
	p := templateCursor{valueCursor: valueCursor{argumentLayout: argumentLayout{s.bytes, sc.TrackRuns(tr)}}, start: int(a), end: int(z)}
	return p.action() && p.bound && p.take('}') && p.take('}') && p.i+1 == p.runs.Len() && len(p.at(p.i).text) == 0
}

type templateCursor struct {
	valueCursor
	start, end int
	bound      bool
}

// Match a whole variable, even when followed by one or more selectors.
// Neither a prefix match nor an identically spelled literal qualifies.
func (p *templateCursor) variable() bool {
	at := p.mark(p.i)
	if !p.take('$') || len(p.ident()) == 0 {
		return false
	}
	p.bound = p.bound || at == p.start && p.mark(p.i) == p.end
	return true
}

func (p *templateCursor) member() bool {
	if !p.variable() {
		return false
	}
	for p.take('.') {
		if len(p.ident()) == 0 {
			return false
		}
	}
	return true
}

func (p *templateCursor) declaration() bool {
	if !p.variable() {
		return false
	}
	p.take(' ')
	return p.take(':') && p.take('=') && p.take(' ')
}

func (p *templateCursor) literal(path bool) bool {
	if !p.take('"') {
		return false
	}
	for {
		if len(p.ident()) == 0 {
			return false
		}
		if p.take('"') {
			return true
		}
		if !p.take('-') && !(path && p.take('/')) {
			return false
		}
	}
}

func (p *templateCursor) action() bool {
	if !p.take('{') || !p.take('{') {
		return false
	}
	// No nested calls or dynamic template names. Use only the
	// separators and identifiers already indexed by the scanner.
	if p.at(p.i).after == '$' && len(p.at(p.i).text) == 0 {
		if !p.declaration() {
			return false
		}
		switch string(p.ident()) {
		case "eq", "ne":
			return p.take(' ') && p.member() && p.take(' ') && p.member()
		case "index":
			return p.take(' ') && p.member() && p.take(' ') && p.at(p.i).number() && p.number()
		}
		return false
	}
	switch string(p.ident()) {
	case "range", "with":
		if !p.take(' ') || !p.declaration() {
			return false
		}
		p.take('$')
		if !p.take('.') || len(p.ident()) == 0 {
			return false
		}
		for p.take('.') {
			if len(p.ident()) == 0 {
				return false
			}
		}
		return true
	case "if":
		if !p.take(' ') {
			return false
		}
		switch string(p.ident()) {
		case "not":
			return p.take(' ') && p.member()
		case "eq", "ne":
			return p.take(' ') && p.member() && p.take(' ') && p.at(p.i).number() && p.number()
		}
	case "template":
		if !p.take(' ') || !p.literal(true) || !p.take(' ') {
			return false
		}
		if p.at(p.i).after == '$' {
			return p.member()
		}
		if string(p.ident()) != "dict" {
			return false
		}
		for p.take(' ') {
			if !p.literal(false) || !p.take(' ') {
				return false
			}
			if p.at(p.i).after == '"' {
				if !p.literal(false) {
					return false
				}
			} else if !p.member() {
				return false
			}
		}
		return true
	}
	return false
}
