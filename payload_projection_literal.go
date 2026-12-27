package secvec

import "github.com/yaklang/minirehs/ragel"

// Observe short potential projections. Their leading and closing bytes
// can be literal, entity encoded, or Unicode escapes.
func indexProjection(b []byte) bool {
	if len(b) < 16 || len(b) > 6*ragel.MaxLayoutBytes {
		return false
	}
	switch b[0] {
	case 's', 'S', '&', '\\':
		z := b[len(b)-1]
		return z == ')' || z == ';' || jsonDigit(z)
	}
	return false
}

// The dense-escape heuristic contributes both PackerObfusc and its
// derivative MultiPrimConfirm. A projection head can partially activate
// two SQL chains without ever finding a source or a timing operation.
// Keep all independent cues and the original model prediction. Recheck
// only these two dependent coordinates on a private vector copy.
func (s *payloadStream) escapedProjection(model *Model) bool {
	const hints = 1<<(DimPrimSQLDML-24) | 1<<(DimPrimSQLFunc-24) |
		1<<(Dim2xSubSQLiTimeError-24) | 1<<(Dim2xEvasionPackerObfusc-24)
	if model.effectiveDim() != DimPVec2x || s.pre.active&^hints != 0 ||
		max(s.vector[DimPrimSQLDML], s.vector[DimPrimSQLFunc], s.vector[Dim2xSubSQLiTimeError]) >= .35 ||
		s.vector[Dim2xMultiPrimConfirm] == 0 || s.sum.inCodeFence || len(s.raw) != len(s.bytes) {
		return false
	}
	sc, e := s.ws.sc, s.engine
	st := &sc.Stats
	const norm = ragel.TrackDecoded
	l := sc.TrackLayout(norm)
	if l == nil || l.Count < 3 || !indexProjection(s.raw) || st.BytesTotal != len(s.raw) || st.NestedLayers != 1 ||
		st.QueryPlusDecoded || st.B64Len != 0 || !st.ValidUTF8 || !st.NormValidUTF8 || st.HighBytes+st.NormHighBytes != 0 ||
		st.HasFences || st.NullBytes+st.Ctrls+st.BidiMarkHits+st.CommentHits+st.EvasionUnicodeHits+st.URLEncBytes != 0 ||
		!sc.TrackHasFlag(norm, e.flags.standaloneSQL) || sc.HasFlag(e.flags.hardSQLConfirm) || sc.HasFlag(e.flags.hardSQLCore) ||
		sc.HasFlag(e.flags.commandAction) || sc.HasFlag(e.flags.hardCmdWin) || sc.HasFlag(e.flags.hardCmdUnix) || sc.HasFlag(e.flags.hardUnixShellTok) {
		return false
	}
	if st.HexUniEsc >= 5 {
		if st.HTMLEntCount != 0 || st.HexUniEsc != st.JSONASCIIEscapes ||
			st.HexUniEsc != int(st.Freq['\\']) || st.BytesTotal-st.NormLen != st.HexUniEsc*5 {
			return false
		}
	} else if st.HTMLEntCount < 6 || st.HexUniEsc != 0 || st.HTMLEntCount != st.HTMLNumericASCII ||
		st.HTMLEntCount != int(st.Freq['&']) || st.Freq['&'] != st.Freq[';'] {
		return false
	}
	a, b := sc.NormRawRange(0, st.NormLen)
	if a != 0 || b != len(s.raw) {
		return false
	}
	// The raw packer chain also fires on a run of six \u00HH escapes.
	// Only attribute that chain to the representation if the *whole*
	// source consists of printable ASCII escapes, one for each result
	// byte. Recheck all other hard evidence without that chain.
	full := st.JSONASCIIEscapes >= 6 && st.JSONASCIIEscapes == st.NormLen &&
		st.BytesTotal == 6*st.NormLen && sc.TrackChainHits(ragel.TrackRaw, e.ids.packerObfusc) > 0
	if full {
		in := e.chainInput(st, sc.Actions())
		if s.vector[Dim2xEvasionPackerObfusc] != 1 || in.hardEvidence(0, s.sum.span, true, false, 0) {
			return false
		}
	} else if s.sum.hardExploit || s.vector[Dim2xEvasionPackerObfusc] != .92 {
		return false
	}
	for tr := ragel.TrackRaw; tr <= norm; tr++ {
		m := sc.TrackActiveChainWords(tr)
		if full && tr == ragel.TrackRaw {
			id := e.ids.packerObfusc
			m[id/64] &^= 1 << (id % 64)
		}
		for _, id := range [...]ragel.ChainID{e.ids.sqlTimeBlind, e.ids.sqlSelectFrom} {
			if sc.TrackChainHits(tr, id) != 0 {
				return false
			}
			m[id/64] &^= 1 << (id % 64)
		}
		if m != [ragel.DirtyChainWords]uint64{} {
			return false
		}
	}
	// The stronger raw signal requires the typed grammar even for
	// single calls. Retain the flat grammar for heuristic-only cues.
	if full || !(literalLayout{sc.NormBytes(), l}).scalarProjection() {
		if !(argumentLayout{sc.NormBytes(), sc.TrackRuns(norm)}).computedProjection() {
			return false
		}
	}
	// Use the same vector-only head for both sides. Otherwise dropping
	// the byte-level residual alone might account for the change.
	orig := model.PredictFast2x(s.vector)
	if !orig.IsAttack || orig.Label != ClassSuspiciousObfusc || orig.AllowlistVetoed || orig.IsOOD {
		return false
	}
	v := s.vector
	v[Dim2xEvasionPackerObfusc], v[Dim2xMultiPrimConfirm] = 0, 0
	p := model.PredictFast2x(v)
	return !p.IsAttack && !p.IsOOD && !p.AllowlistVetoed
}

// A single unqualified call without an input relation. Each argument
// must be one unqualified identifier or a number. No nullary call,
// nested expression, wildcard, string, alias, second clause or suffix.
func (t literalLayout) scalarProjection() bool {
	if x := t.at(0); x.after != ' ' || !httpEqualFold(x.text, "select") {
		return false
	}
	i := t.identifierEnd(1)
	if i < 0 || t.at(i).after != '(' {
		return false
	}
	for {
		i++
		if t.at(i).name() {
			i = t.identifierEnd(i)
		} else {
			i, _ = t.numericEnd(i)
			if i < 0 || !t.at(i).number() {
				return false
			}
		}
		switch t.at(i).after {
		case ')':
			return i+1 == int(t.l.Count) && len(t.at(i+1).text) == 0
		case ',':
			if a := t.at(i + 1); len(a.text) == 0 && a.after == ' ' {
				i++
			}
		default:
			return false
		}
	}
}
