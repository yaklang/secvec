package secvec

import "github.com/yaklang/minirehs/ragel"

// Content is supporting evidence only. Require an isolated lexical cue
// whose placement is consistent with its benign interpretation. Consult
// neither the content model nor the raw buffer for unrelated families.
func (r *PayloadDetection) checkContent(s *payloadStream) error {
	if r.Family != ClassReconScanner && r.Family != ClassCodeWebShell {
		return nil
	}
	sc, e, m := s.ws.sc, s.engine, &s.sum
	st := &sc.Stats
	const tr = ragel.TrackRaw
	if m.hardExploit || m.hasEnc || m.inCodeFence || st.HasDecoded || st.BytesTotal < 24 || !st.ValidUTF8 ||
		st.Ctrls != 0 || st.NullBytes != 0 || st.BidiMarkHits != 0 || st.B64Len != 0 ||
		st.Freq['\v']+st.Freq['\f']+st.Freq['\r'] != 0 ||
		s.vector[DimEvasionUnicodeSplit] != 0 || corroboratedPayload(e, sc, m, &r.Prediction, tr) {
		return nil
	}
	switch r.Family {
	case ClassReconScanner:
		// Only an interior path reference in prose. Direct requests, bare
		// paths, scanner product names and multiple probes are ineligible.
		if s.pre.active != 0 || st.Spaces < 4 || st.Alphas < 24 || st.WeirdSpaces != 0 ||
			st.Freq['='] != 0 || st.Freq['?'] != 0 ||
			sc.TrackChainHits(tr, e.ids.reconScanner) != 1 {
			return nil
		}
		i, j := sc.TrackUnfencedSpan(tr, e.ids.reconScanner)
		if i < 4 || int(j) >= len(s.bytes) || j <= i || s.bytes[i] != '/' ||
			!referenceDelimiter(s.bytes[i-1], s.bytes[j]) {
			return nil
		}
	case ClassCodeWebShell:
		// Account for *every* execution match and exclude PHP, input
		// dependencies, quoted commands and variable interpolation.
		const shell = 1 << (DimPrimWebShellCode - 24)
		hits := sc.TrackChainHits(tr, e.ids.webshellExecBare)
		if s.pre.active != shell || hits == 0 || int32(hits) != sc.TrackSlot(tr, e.slots.indentedAssert) ||
			m.dominantChainID != int(e.ids.webshellExecBare) || sc.TrackChainHits(tr, e.ids.webshellExecIn) != 0 ||
			sc.TrackChainHits(tr, e.ids.webshellPHP) != 0 || sc.HasFlag(e.flags.phpOpenTag) ||
			st.QuotesSingle+st.QuotesDouble+st.QuotesTick+st.Backslashes != 0 || st.Freq['$'] != 0 ||
			st.Freq['('] != st.Freq[')'] || st.Freq[';'] == 0 || st.Freq['\t'] == 0 && st.Freq['\n'] == 0 ||
			s.vector[DimReconScannerSignal] != 0 {
			return nil
		}
	}
	c := projectContent(e, sc, summaryDecodeBytes)
	scores, err := c.Scores()
	if err != nil {
		return err
	}
	if r.Family == ClassReconScanner && max(scores[ContentNatural], scores[ContentDocument], scores[ContentMarkdown]) >= .9 ||
		r.Family == ClassCodeWebShell && scores[ContentSource] >= .9 {
		r.Alert, r.Review = false, false
		r.Source = PayloadFromContext
	}
	return nil
}

func referenceDelimiter(before, after byte) bool {
	switch before {
	case 96, '"', '\'':
		return before == after
	case '(':
		return after == ')'
	case ' ':
		return after == ' ' || after == ',' || after == '.'
	}
	return false
}
