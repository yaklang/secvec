package secvec

import "github.com/yaklang/minirehs/ragel"

// A reference in explanatory prose can look like a direct request or
// a command substitution. The content model is supporting evidence only.
// Require the same raw interval as the sole cue, closed delimiters and
// no competing command, navigation, decoding or executable context.
func (s *payloadStream) inlineReference(family string) bool {
	const raw = ragel.TrackRaw
	e, sc := s.engine, s.ws.sc
	st, f := &sc.Stats, &e.flags
	n := len(s.bytes)
	if n != len(s.raw) || n != st.BytesTotal || n < 40 || n > inlineLimit || s.sum.hardExploit || s.sum.hasEnc || s.sum.inCodeFence ||
		st.HasDecoded || !st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.HasFences || st.BidiMarkHits != 0 || st.WeirdSpaces != 0 || st.B64Len != 0 ||
		st.Alphas+st.HighBytes < 32 || st.Spaces < 3 || st.RawBracketImb != 0 || st.QuotesTick > 16 || s.vector[DimEvasionUnicodeSplit] != 0 {
		return false
	}
	for _, c := range [...]byte{'\n', '\r', '\t', '\\', '=', '?', '@', '$', '|', ';', '&', '%', '<', '>', '{', '}', '!', '#'} {
		if st.Freq[c] != 0 {
			return false
		}
	}
	if sc.HasFlag(f.highRiskFile) || sc.HasFlag(f.sensFileAnyHit) || sc.HasFlag(f.maskedSystemPath) ||
		sc.HasFlag(f.oastCanaryHost) || sc.HasFlag(f.highRiskSSRF) || sc.HasFlag(f.hardCmdUnix) || sc.HasFlag(f.hardCmdWin) ||
		sc.HasFlag(f.hardUnixShellTok) || sc.HasFlag(f.commandAction) || sc.HasFlag(f.pipeCommand) || sc.HasFlag(f.shellDelay) ||
		sc.HasFlag(f.trailingBareShellCmd) || sc.HasFlag(f.hardSQLCore) || sc.HasFlag(f.hardSQLConfirm) || sc.HasFlag(f.hardXSS) ||
		sc.HasFlag(f.promptImperativeTok) || sc.HasFlag(f.leadingCode) || sc.HasFlag(f.leadingComment) || sc.HasFlag(f.standaloneSQL) {
		return false
	}
	d, ok := sc.TrackSubState(raw, e.subs.docCtx).(*docContextTrackState)
	if !ok {
		return false
	}
	p := &d.inline
	var only [ragel.DirtyChainWords]uint64
	switch family {
	case ClassReconScanner:
		id := e.ids.reconScanner
		only[id>>6] = 1 << (id & 63)
		if s.pre.active != 0 || sc.TrackChainHits(raw, id) != 1 || sc.TrackActiveChainWords(raw) != only || st.QuotesTick != 2*int(p.paths) {
			return false
		}
		a, z := sc.TrackUnfencedSpan(raw, id)
		if a < int32(p.path) || z > int32(p.end) || a < 3 || a >= z || int(z) >= n {
			return false
		}
		switch string(s.bytes[a:z]) {
		case "/openapi.json", "/swagger.json", "/swagger-ui", "/v2/api-docs", "/v3/api-docs":
		default:
			return false
		}
		if p.links == 1 && p.paths == 0 {
			return st.Freq['['] == 1 && st.Freq[']'] == 1 && st.Freq[':'] <= 2 && st.QuotesTick+st.QuotesSingle+st.QuotesDouble == 0
		}
		return p.links == 0 && p.paths == 1 && st.Freq['['] == 0 && st.Freq[']'] == 0 && st.Freq[':'] <= 1
	case ClassCMDi:
		id := e.ids.cmdSubshell
		only[id>>6] = 1 << (id & 63)
		const hints = 1<<(DimPrimCmdShellMeta-24) | 1<<(Dim2xSubCMDiUnix-24)
		if s.pre.active != hints || s.sum.dominantChainID != int(id) || sc.TrackChainHits(raw, id) != 0 ||
			sc.TrackActiveChainWords(raw) != only || st.QuotesTick < 4 || st.QuotesTick%2 != 0 || st.Slashes != 0 ||
			st.QuotesSingle+st.QuotesDouble != 0 || s.sum.needleRelFrom < 2 || s.sum.needleRelTo != s.sum.needleRelFrom+4 {
			return false
		}
		return (argumentLayout{s.bytes, sc.TrackRuns(raw)}).inlineNames(int(s.sum.needleRelFrom))
	}
	return false
}

// Every backtick pair must enclose a single name with a prose boundary.
// Reuse the separator index from the scan, including preceding siblings.
func (t argumentLayout) inlineNames(start int) bool {
	found := false
	for i := 0; i < t.runs.Len(); i++ {
		if t.at(i).after != '`' {
			continue
		}
		from := t.mark(i)
		if from <= 0 || t.b[from-1] != ' ' && t.b[from-1] != '(' {
			return false
		}
		p := valueCursor{argumentLayout: t, i: i + 1}
		name := p.ident()
		if len(name) == 0 || len(name) > 48 || !p.take('`') {
			return false
		}
		if string(name) == "id" {
			if from != start {
				return false
			}
			found = true
		}
		next := p.at(p.i)
		if len(next.text) != 0 {
			return false
		}
		switch next.after {
		case ' ', '.', ',', ')', ':':
		default:
			return false
		}
		i = p.i - 1
	}
	return found
}
