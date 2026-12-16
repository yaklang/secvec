package secvec

import "github.com/yaklang/minirehs/ragel"

// A join or map in a template can activate both the expression and
// reflection chains. Only explain them together if the full token
// layout binds every hit to a closed display pipeline. Dynamic property
// names, arbitrary tests, calls, mixed literals and trailing text fail.
func (s *payloadStream) templateDisplay() bool {
	const tr = ragel.TrackRaw
	const tmpl = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24)
	e, sc := s.engine, s.ws.sc
	st := &sc.Stats
	if s.pre.active&tmpl != tmpl || s.pre.active&^(tmpl|1<<(DimPrimSQLDML-24)) != 0 ||
		len(s.raw) != len(s.bytes) || st.BytesTotal != len(s.bytes) || st.BytesTotal > ragel.MaxLayoutBytes ||
		s.sum.hasEnc || s.sum.inCodeFence || s.sum.packerSignal != 0 || st.HasDecoded || st.HasFences ||
		st.HighBytes+st.Ctrls+st.NullBytes+st.B64Len != 0 || st.Freq['{'] != 2 || st.Freq['}'] != 2 ||
		st.LexUnclosedQuote || st.RawBracketImb != 0 || sc.HasFlag(e.flags.commandAction) || sc.HasFlag(e.flags.hardXSS) {
		return false
	}
	id := e.ids.sstiReflect
	if s.sum.dominantChainID != int(id) && s.sum.dominantChainID != int(e.ids.sstiExprGadget) {
		return false
	}
	p := valueCursor{argumentLayout: argumentLayout{s.bytes, sc.TrackRuns(tr)}}
	hits, selecting := p.displayPipeline()
	if hits == 0 || int(sc.TrackChainHits(tr, id)) != hits || int(sc.TrackUnfencedHits(tr, id)) != hits ||
		!p.take(' ') || !p.take('}') || !p.take('}') || p.i+1 != p.runs.Len() || len(p.at(p.i).text) != 0 {
		return false
	}
	words := sc.TrackActiveChainWords(tr)
	for _, k := range [...]ragel.ChainID{id, e.ids.sstiExprGadget} {
		words[k/64] &^= 1 << (k % 64)
	}
	if selecting {
		// The name of the selection filter can start (but cannot
		// advance or complete) a SELECT/FROM chain.
		k := e.ids.sqlSelectFrom
		if sc.TrackChainDepth(tr, k) > 1.0/3 {
			return false
		}
		words[k/64] &^= 1 << (k % 64)
	}
	return words == [ragel.DirtyChainWords]uint64{}
}

// Consume a literal numeric list, or select display columns from a
// collection. Map and join are the only reflection cues in this grammar.
func (p *valueCursor) displayPipeline() (hits int, selecting bool) {
	if !p.take('{') || !p.take('{') || !p.take(' ') {
		return 0, false
	}
	if p.take('[') {
		strings := p.at(p.i).after == '"'
		n := 0
		for {
			if strings && !p.take('"') || !p.at(p.i).number() {
				return 0, false
			}
			p.word = true
			if strings && !p.take('"') {
				return 0, false
			}
			n++
			if !p.comma() {
				break
			}
		}
		if n < 2 || !p.take(']') || !p.take('|') {
			return 0, false
		}
		name := string(p.ident())
		if strings {
			if name == "map" && p.take('(') && p.take('"') && string(p.ident()) == "int" && p.take('"') && p.take(')') && p.take('|') && string(p.ident()) == "sum" {
				return 1, false
			}
			return 0, false
		}
		selecting = name == "select"
		if !selecting && name != "reject" || !p.take('(') || !p.parityTest() || !p.take(')') || !p.take('|') {
			return 0, false
		}
	} else {
		switch string(p.ident()) {
		case "items", "users", "records", "rows", "products", "entries":
		default:
			return 0, false
		}
		if !p.take('|') {
			return 0, false
		}
		name := string(p.ident())
		if name == "selectattr" || name == "rejectattr" {
			if !p.take('(') || !p.displayColumn() || p.comma() && !p.parityTest() || !p.take(')') || !p.take('|') {
				return 0, false
			}
			name = string(p.ident())
		}
		if name != "map" || !p.take('(') || string(p.ident()) != "attribute" || !p.take('=') || !p.displayColumn() || !p.take(')') || !p.take('|') {
			return 0, false
		}
		hits++
	}
	if string(p.ident()) != "join" || !p.take('(') || !p.take('"') || !(p.take('|') || p.take(',') || p.take(' ')) || !p.take('"') || !p.take(')') {
		return 0, false
	}
	return hits + 1, selecting
}

func (p *valueCursor) displayColumn() bool {
	if !p.take('"') {
		return false
	}
	switch string(p.ident()) {
	case "id", "name", "label", "title", "active", "enabled", "visible":
		return p.take('"')
	}
	return false
}

func (p *valueCursor) parityTest() bool {
	if !p.take('"') {
		return false
	}
	key := string(p.ident())
	return (key == "even" || key == "odd") && p.take('"')
}
