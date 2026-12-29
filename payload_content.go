package secvec

import "github.com/yaklang/minirehs/ragel"

// Content is supporting evidence only. Require an isolated lexical cue
// whose placement is consistent with its benign interpretation. Consult
// neither the content model nor the raw buffer for unrelated families.
func (r *PayloadDetection) checkContent(s *payloadStream) error {
	if r.Family == ClassPromptInjection && s.pre.active == 1<<(DimPrimXSSTagDOM-24) && !s.sum.hardExploit &&
		!s.ws.sc.Stats.HasDecoded && !s.ws.sc.HasFlag(s.engine.flags.promptImperativeTok) && len(s.raw) == len(s.bytes) &&
		onlyDocumentHits(s.ws.sc, ragel.TrackRaw, 1<<s.engine.ids.xssBreakoutTag|1<<s.engine.ids.xssDangerTagSink) &&
		plainHTML(s.raw) == "page" && singleHeading.Match(s.raw) {
		r.Alert, r.Review, r.Source = false, false, PayloadFromContext
		return nil
	}
	variable := r.Family == ClassNoSQLiLDAPi && s.templateVariable()
	display := r.Family == ClassSSTI && s.templateDisplay()
	representation := r.Family == ClassSSTI && s.typeDisplay()
	if variable || display || representation || (r.Family == ClassCMDi || r.Family == ClassReconScanner || r.Family == ClassSSRF) && s.inlineReference(r.Family) {
		c := projectContent(s.engine, s.ws.sc, summaryDecodeBytes)
		scores, err := c.Scores()
		if err != nil {
			return err
		}
		if variable && scores[ContentTemplate] >= .8 || display && scores[ContentTemplate] >= .9 ||
			representation && scores[ContentSource] >= .9 ||
			!variable && !display && !representation && max(scores[ContentNatural], scores[ContentMarkdown]) >= .9 {
			r.Alert, r.Review, r.Source = false, false, PayloadFromContext
			return nil
		}
	}
	const typeHints = 1<<(DimPrimDeserMagic-24) | 1<<(Dim2xSubDeserJavaJSON-24)
	if r.Family == ClassDeserialization && s.pre.active == typeHints &&
		!s.sum.hardExploit && !s.sum.inCodeFence && len(s.raw) == len(s.bytes) &&
		indexedReferences(s.ws.sc, s.engine) {
		r.Alert, r.Review, r.Source = false, false, PayloadFromContext
		return nil
	}
	if s.pre.active == 0 && (s.encodedWord(r.Family) || s.structuredLiteral(r.Family) || s.passiveFormat(r.Family)) {
		r.Alert, r.Review, r.Source = false, false, PayloadFromContext
		return nil
	}
	if (r.Family == ClassCMDi || r.Family == ClassSSTI) && !s.sum.hardExploit && !s.sum.inCodeFence &&
		s.sum.dominantChainID == int(s.engine.ids.cmdShellExec) {
		where := operandPosition(&s.engine.flags, &s.engine.ids, &s.ws.sc.Stats, s.actions.Results(), s.actions.Coordinates(), len(s.bytes), s.pre.active)
		// A quoted record can be assigned to the template family by
		// the classifier. Require neither template delimiters nor any
		// partial template chain, as checked on both tracks above.
		if where != noPlacement && (r.Family == ClassCMDi || where == caption && s.pre.active == operandHints) {
			r.Alert, r.Review, r.Source = false, false, PayloadFromContext
			return nil
		}
	}
	if s.pre.active == 1<<(Dim2xEvasionPackerObfusc-24) && s.binaryHeuristicOnly(&r.Prediction) {
		r.Alert, r.Review = false, false
		r.Source = PayloadFromBinary
		return nil
	}
	if r.Family != ClassReconScanner && r.Family != ClassCodeWebShell {
		return nil
	}
	sc, e, m := s.ws.sc, s.engine, &s.sum
	st := &sc.Stats
	const tr = ragel.TrackRaw
	if r.Family == ClassReconScanner && sc.TrackHasFlag(tr, e.flags.vulnAssessProbe) &&
		s.pre.active == 0 && !m.hardExploit && !m.hasEnc && !st.HasDecoded && st.ValidUTF8 &&
		st.Ctrls == 0 && st.NullBytes == 0 && st.BidiMarkHits == 0 && st.B64Len == 0 &&
		st.Freq['\v']+st.Freq['\f']+st.Freq['\r'] == 0 && s.vector[DimEvasionUnicodeSplit] == 0 &&
		sc.TrackChainHits(tr, e.ids.reconScanner) == 1 {
		if m.inCodeFence || s.vector[DimBenignConfigSysSignal] >= .75 {
			r.Alert, r.Review, r.Source = false, false, PayloadFromContext
			return nil
		}
		if m.docArticleSignal >= .35 || m.sourceCodeSignal >= .35 || m.minJSSignal >= .35 ||
			isChainEnclosedDocCode(sc.Actions(), e.ids.reconScanner, false) {
			c := projectContent(e, sc, summaryDecodeBytes)
			scores, err := c.Scores()
			if err != nil {
				return err
			}
			if max(scores[ContentNatural], scores[ContentDocument], scores[ContentMarkdown], scores[ContentSource]) >= .80 {
				r.Alert, r.Review, r.Source = false, false, PayloadFromContext
				return nil
			}
		}
	}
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

// Control bytes or malformed UTF-8 can raise the legacy BinaryCtrlRatio.
// This alone can set PackerObfusc to .92 and then raise NestedEncodeDepth
// and MultiPrimConfirm. These are dependent votes. Only resolve them on
// a single, fully scanned region with no partial or complete chain on
// any track. Keep the original vector and classifier result for callers.
func (s *payloadStream) binaryHeuristicOnly(p *Prediction) bool {
	m, sc, e := &s.sum, s.ws.sc, s.engine
	st := &sc.Stats
	n := st.BytesTotal
	if !m.zeroChainHits || m.hardExploit || m.inCodeFence || m.dominantChainID >= 0 ||
		n != len(s.raw) || s.vector[DimBinaryCtrlRatio] < .45 || s.vector[Dim2xEvasionPackerObfusc] != .92 {
		return false
	}
	if n < 20 {
		if p.Label != ClassSuspiciousObfusc || !shortBinaryScalar(st) {
			return false
		}
	} else if st.ValidUTF8 || 4*st.HighBytes < n ||
		s.vector[DimShannonEntropy]*8 < .82*float32(min(8., contentLog(n))) ||
		sc.LongestASCIIRun() >= min(16, (n+1)/2) {
		return false
	}
	// A malformed byte pair can also look like an overlong encoding.
	// Keep dense or layered rewrites, explicit escapes and other channels.
	if st.NestedLayers > 1 || st.URLEncBytes != 0 || st.HTMLEntCount != 0 ||
		st.B64Len != 0 || st.BidiMarkHits != 0 || st.CommentHits != 0 || st.HasFences ||
		st.HexUniEsc != st.EvasionUnicodeHits || st.EvasionUnicodeHits > 1+n/128 {
		return false
	}
	f := &e.flags
	if sc.HasFlag(f.highRiskFile) || sc.HasFlag(f.maskedSystemPath) || sc.HasFlag(f.sensFileAnyHit) ||
		sc.HasFlag(f.javaSerMagic) || sc.HasFlag(f.hardDeserPHPPy) || sc.HasFlag(f.hardJavaSorted) ||
		sc.HasFlag(f.hardFastjsonPkg) || sc.HasFlag(f.hardCmdUnix) || sc.HasFlag(f.hardCmdWin) ||
		sc.HasFlag(f.hardUnixShellTok) || sc.HasFlag(f.hardSQLCore) || sc.HasFlag(f.hardXSS) ||
		sc.HasFlag(f.phpOpenTag) || sc.HasFlag(f.xxeActive) || sc.HasFlag(f.oastCanaryHost) ||
		sc.HasFlag(f.highRiskSSRF) || sc.HasFlag(f.tmplDelims) || sc.HasFlag(f.promptImperativeTok) {
		return false
	}
	return !corroboratedPayload(e, sc, m, p, ragel.TrackRaw) &&
		(!st.HasDecoded || !corroboratedPayload(e, sc, m, p, ragel.TrackDecoded))
}

// Entropy has little power on a short integer or length-prefixed scalar.
// Require at least two nontext bytes and at most two potential ASCII
// characters in a single 128-bit word. Preserve both views if there was
// a rewrite other than raw NUL to space, or any text framing or escape.
func shortBinaryScalar(st *ragel.StreamStats) bool {
	n := st.BytesTotal
	binary := st.Ctrls + st.HighBytes
	if n > 16 || binary < 2 || n-binary > 2 || st.ValidUTF8 && st.HighBytes != 0 ||
		st.WeirdSpaces != 0 || st.EvasionUnicodeHits != 0 || st.Freq['%'] != 0 ||
		st.Backslashes != 0 || int(st.Freq[0]) != st.NullBytes || st.QueryPlusDecoded {
		return false
	}
	// Preserve interleaved text or delimiters separated by NULs.
	return !st.HasDecoded || st.NullBytes > 0 && n-binary <= 1 &&
		st.NormLen == n && st.NormSpaces == st.Spaces+st.NullBytes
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
