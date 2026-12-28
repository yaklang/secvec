package secvec

import (
	_ "embed"
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

// This residual is only consulted by DetectPayload on short candidates.
// Its first 88 inputs come from the unchanged Matryoshka vector. There are
// no HTTP features and no modifications to the legacy model files.
const payloadContextDim = 136

//go:embed assets/payload_context_v2.svhf
var payloadContextBytes []byte

var payloadContextModel = sync.OnceValues(func() (*httpForest, error) {
	return decodeHTTPForest(payloadContextBytes, "SVPCX001", payloadContextDim, payloadContextDim)
})

func (m *docContextModule) contextPrefixes(b *ragel.Builder) {
	m.sourceExcerpts(b)
	m.descriptorLiterals(b)
	// A bare execution match may be an ordinary assertion in source.
	// Count each one separately. This never changes the execution chain.
	s := b.Slot("indented_assert")
	m.spec.slots.indentedAssert = s
	b.RuleCount(s, 1, b.GuardPrevInSet(ragel.BuildByteSetMask(" \t"), b.LitI("assert(")))
	f := &m.spec.flags
	f.qualifiedLabel = b.Flag("qualified_label")
	id := b.RegisterTrackState("qualified_label", false, func() ragel.TrackState {
		return &qualifiedLabel{flag: f.qualifiedLabel}
	})
	m.spec.subs.qualifiedLabel = id
	b.OnPrefixTrackGuarded(ragel.PrefixSOI, ragel.TrackMaskAll, false, ragel.PrefixGuard{SkipSub: id, HasSkipSub: true}, func(c *ragel.ActionCtx) { c.EnterSubMachine(id) }, "[%")
	f.standaloneSQL = b.Flag("leading_sql_statement")
	f.leadingMarkup = b.Flag("leading_markup")
	f.leadingComment = b.Flag("leading_comment")
	f.leadingCode = b.Flag("leading_code")
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.standaloneSQL,
		"select ", "select\n", "select\t", "with ", "values ", "explain ", "show ",
		"insert ", "update ", "delete ", "replace ", "merge ", "truncate ", "copy ",
		"create ", "alter ", "drop ", "set ", "grant ", "declare ", "begin ", "pragma ", "commit", "rollback", "start transaction")
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.leadingMarkup,
		"<!doctype ", "<html", "<head", "<body", "<meta ", "<title", "<link ", "<section", "<article", "<div", "<table", "<form", "<span", "<p>", "<style", "<?xml")
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.leadingComment, "//", "/*", "# ", "##", "<!--", "-- ", "; ", "/**")
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.leadingCode,
		"function ", "const ", "let ", "var ", "class ", "export ", "import ", "package ", "return ", "use ", "public ", "protected ", "async ", "def ", "func ", "module ", "from ")
}

func contextInputs(v *PVec2x, st *ragel.StreamStats, m *segmentSummary) (x [payloadContextDim]float32) {
	copy(x[:88], v[:88])
	size := float32(max(1, st.BytesTotal))
	bit := func(b bool) float32 {
		if b {
			return 1
		}
		return 0
	}
	// [88,109) describes the winning evidence relative to the segment.
	// [109,130) records decoding, punctuation and morphology. Six slots
	// at the end are reserved for alignment. Never store raw bytes here.
	tail := [...]float32{
		bit(m.outerJSON), bit(m.inCodeFence), bit(m.hasEnc), bit(m.zeroChainHits), bit(m.hardExploit), bit(m.needleFromDecoded),
		m.fencedAtkScore, m.unfencedAtkScore, m.strictAtkScore, m.maxChainDepth, m.minJSSignal, m.sourceCodeSignal, m.docArticleSignal, m.proseSignal, m.packerSignal, m.protoFmtSignal, m.webshellInSignal,
		float32(m.unfencedProseByte) / size, bit(m.needleRelFrom >= 0), float32(max(int32(0), m.needleRelTo-m.needleRelFrom)) / size, float32(m.trimLen) / size,
		bit(st.HasFences), bit(st.ValidUTF8), bit(st.HasDecoded), float32(st.NestedLayers), bit(st.LexUnclosedQuote), bit(st.B64Len > 0), float32(st.RawTrim.TrimNewlines), float32(st.RawTrim.TrimSpaces), float32(st.RawMaxBracketNest), float32(st.RawBracketImb),
		float32(st.TokenSwitches) / size, float32(st.PeriodicAdj) / size, float32(st.HighBytes) / size, float32(st.URLEncBytes) / size, float32(st.HTMLEntCount) / size, float32(st.HexUniEsc) / size, float32(st.NormLen) / size, float32(st.NormSymbols) / size, float32(st.BidiMarkHits), float32(st.CommentHits), float32(st.NullBytes),
	}
	copy(x[88:], tail[:])
	return x
}

// Measure independence before any code and prose attenuation. A second
// family must not disappear when the genre changes. The omitted slots
// describe aggregates, morphology, sketches and HTTP.
type payloadCues struct {
	peak   float32
	active uint64
}

func payloadSignals(v *PVec2x) (c payloadCues) {
	for _, r := range [...][2]int{{24, 40}, {64, 76}, {84, 88}} {
		for d := r[0]; d < r[1]; d++ {
			c.peak = max(c.peak, v[d])
			if v[d] >= .10 {
				c.active |= 1 << (d - 24)
			}
		}
	}
	return c
}

// A context residual can discount a lexical coincidence in standalone
// code. Never let a display label or a low residual excuse independently
// corroborated syntax. Raw and decoded tracks must corroborate separately.
func (r *PayloadDetection) checkContext(e *payloadRulesEngine, sc *ragel.Scratch, m *segmentSummary, v *PVec2x, pre payloadCues) error {
	p := &r.Prediction
	if !p.IsAttack || p.AllowlistVetoed {
		return nil
	}
	if !m.hardExploit && (payloadLiteral(e, sc, pre, p.Label) ||
		sc.TrackHasFlag(ragel.TrackRaw, e.flags.descriptorLiteral) && descriptorCollision(sc, m, pre, p.Label)) {
		r.Alert, r.Review = false, false
		r.Source = PayloadFromContext
		return nil
	}
	model, err := payloadContextModel()
	if err != nil {
		return err
	}
	x := contextInputs(v, &sc.Stats, m)
	margin := model.margin(x[:])
	high := r.Alert
	supported := p.AttackProb > .45 || pre.peak > .10
	certain := corroboratedPayload(e, sc, m, p, ragel.TrackRaw) ||
		sc.Stats.HasDecoded && corroboratedPayload(e, sc, m, p, ragel.TrackDecoded)
	reattributedRecon := false
	if !certain && p.Label != ClassReconScanner &&
		(corroboratedReconProbe(e, sc, m, ragel.TrackRaw) ||
			sc.Stats.HasDecoded && corroboratedReconProbe(e, sc, m, ragel.TrackDecoded)) {
		certain, reattributedRecon = true, true
	}
	r.Alert = high && (certain || margin >= model.decision) || supported && (certain || margin >= model.high)
	// Only contextualize an existing model prediction, with the same
	// support requirement. A checksum computed over a literal is observable
	// output but a standalone source sample supplies no execution context.
	if !r.Alert && supported && p.Label == ClassCMDi && literalChecksumStatement(e, sc, m) {
		r.Alert = true
		r.ContextRequired = true
		r.Source = PayloadFromContext
	}
	r.Review = !r.Alert && margin >= model.weak
	if reattributedRecon && r.Alert {
		r.Family = ClassReconScanner
	}
	if !r.Alert || !high {
		r.Source = PayloadFromContext
	}
	if r.Alert {
		r.Risk = max(r.Risk, p.AttackProb)
	}
	return nil
}

// The literal has a separate, strict source grammar. Generic decoding
// may expose binary tag bytes. Require both tracks to be free of even
// partial chains, and explain the entire primitive set with escaping.
func descriptorCollision(sc *ragel.Scratch, m *segmentSummary, cues payloadCues, label string) bool {
	const escaping = 1 << (Dim2xEvasionPackerObfusc - 24)
	switch label {
	case ClassSuspiciousObfusc, ClassOpenRedirect, ClassPathTraversal, ClassXSS:
	default:
		return false
	}
	if cues.active&^escaping != 0 ||
		m.dominantChainID >= 0 || !m.zeroChainHits || m.inCodeFence {
		return false
	}
	st := &sc.Stats
	// The completed source grammar accepts an escaped zero only as
	// an enum value or oneof index. Never discount a raw NUL, a
	// second zero, a different encoding or a partial descriptor.
	if st.Freq[0] != 0 || st.NullBytes > 0 && (st.NullBytes != 1 || st.HexUniEsc == 0) {
		return false
	}
	var empty [ragel.DirtyChainWords]uint64
	return st.HasDecoded && st.ValidUTF8 && st.HighBytes == 0 && st.Ctrls == 0 &&
		!st.HasFences && st.B64Len == 0 && st.URLEncBytes == 0 && st.HTMLEntCount == 0 &&
		sc.TrackActiveChainWords(ragel.TrackRaw) == empty && sc.TrackActiveChainWords(ragel.TrackDecoded) == empty
}

// Require a complete literal interpretation and a single family.
func payloadLiteral(e *payloadRulesEngine, sc *ragel.Scratch, cues payloadCues, label string) bool {
	st := &sc.Stats
	if st.HasDecoded || !st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.B64Len != 0 {
		return false
	}
	switch label {
	case ClassReconScanner, ClassSQLi:
		// A connector by itself can start (but cannot complete) a timer
		// chain. A complete display expression has no independent cue.
		const partial = 1<<(DimPrimSQLFunc-24) | 1<<(Dim2xSubSQLiTimeError-24)
		return cues.active&^partial == 0 && cues.peak < .5 && !st.HasFences &&
			(sc.TrackHasFlag(ragel.TrackRaw, e.flags.integerOperation) || numericDisplay(sc, &e.flags))
	case ClassCMDi:
		// These short display and logging fragments can collide with
		// command tokens even in the complete absence of a command.
		return st.BytesTotal <= 256 && cues.active == 0 && sc.TrackActiveChainMask(ragel.TrackRaw) == 0 &&
			!st.HasFences && st.BidiMarkHits == 0 && st.HexUniEsc == 0 && st.URLEncBytes == 0 &&
			(sc.TrackHasFlag(ragel.TrackRaw, e.flags.clockMember) || sc.TrackHasFlag(ragel.TrackRaw, e.flags.quantityLabel))
	case ClassXSS:
		// Both ends of a single component script can contribute to
		// markup chains. No other chain may have even partially matched.
		const tags = 1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24)
		if cues.active&^tags != 0 || !sc.TrackHasFlag(ragel.TrackRaw, e.flags.exportedProps) ||
			st.BytesTotal > 1024 || st.HasFences || sc.HasFlag(e.flags.hardXSS) {
			return false
		}
		id := &e.ids
		allowed := uint64(1)<<id.xssScriptOpen | uint64(1)<<id.xssDangerTagSink | uint64(1)<<id.xssBreakoutTag
		return sc.TrackActiveChainMask(ragel.TrackRaw)&^allowed == 0 &&
			sc.TrackChainHits(ragel.TrackRaw, id.xssScriptOpen) == 1 &&
			sc.TrackChainHits(ragel.TrackRaw, id.xssDangerTagSink) <= 1 &&
			sc.TrackChainHits(ragel.TrackRaw, id.xssBreakoutTag) == 0
	case ClassSuspiciousObfusc:
		return cues.active == 0 && st.URLEncBytes == 0 && sc.TrackHasFlag(ragel.TrackRaw, e.flags.qualifiedLabel)
	case ClassSSTI:
		const display = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24)
		return cues.active&^display == 0 && displayField(e, sc, false)
	case ClassPathTraversal:
		const ref = 1 << (DimPrimPathTraversal - 24)
		f := &e.flags
		return sc.TrackHasFlag(ragel.TrackRaw, f.sourceExcerpt) && !sc.HasFlag(f.highRiskFile) && !sc.HasFlag(f.sensFileAnyHit) && !sc.HasFlag(f.maskedSystemPath) && cues.active&^ref == 0
	}
	return false
}

func payloadDocumentCues(e *payloadRulesEngine, sc *ragel.Scratch, m *segmentSummary, tr ragel.TrackKind) (code, markup bool) {
	f := &e.flags
	flag := func(id ragel.FlagID) bool { return sc.TrackHasFlag(tr, id) }
	slot := func(id ragel.SlotID) bool { return sc.TrackSlot(tr, id) > 0 }
	code = flag(f.leadingComment) || flag(f.leadingCode) || slot(e.slots.srcDecls) || slot(e.slots.srcKeywords) || slot(e.slots.jsModuleHdr) || slot(e.slots.mdMarkers) || m.sourceCodeSignal > .2 || m.minJSSignal > .2
	markup = flag(f.leadingMarkup) || flag(f.htmlDocMarkup) || flag(f.xmlCloseTag) || slot(e.slots.htmlBlocks)
	return
}

func corroboratedPayload(e *payloadRulesEngine, sc *ragel.Scratch, m *segmentSummary, p *Prediction, tr ragel.TrackKind) bool {
	f, c := &e.flags, &e.ids
	flag := func(id ragel.FlagID) bool { return sc.TrackHasFlag(tr, id) }
	hit := func(id ragel.ChainID) bool { return sc.TrackUnfencedHits(tr, id) > 0 }
	slot := func(id ragel.SlotID) bool { return sc.TrackSlot(tr, id) > 0 }
	sql := sc.HasFlag(f.standaloneSQL)
	code, markup := payloadDocumentCues(e, sc, m, tr)
	if m.hardExploit && !sql && !markup && !sc.HasFlag(f.leadingMarkup) && !sc.HasFlag(f.xmlCloseTag) {
		return true
	}
	cue := m.unfencedAtkScore
	if m.dominantChainID < 0 || !hit(ragel.ChainID(m.dominantChainID)) {
		cue = 0
	}
	simple := !code && !sql && !markup && !flag(f.tmplDelims) && !m.inCodeFence && m.docArticleSignal <= .25 && m.proseSignal <= .25 && (cue >= .25 || p.AttackProb >= .7)
	switch p.Label {
	case ClassSQLi:
		// Only an independently delimited, single-line fragment can
		// confirm this branch. Timers use a separate signature.
		mask := sc.Stats.RawByteMask
		if tr == ragel.TrackDecoded {
			mask = sc.Stats.NormByteMask
		}
		fragment := !sql && !flag(f.leadingComment) && !flag(f.leadingCode) && !flag(f.xmlCloseTag) && mask[0]&((1<<'\n')|(1<<'\r')) == 0
		tautology := !code && !markup && (hit(c.sqlQuoteTaut) || hit(c.sqlBareTaut)) && cue >= .8 && tr == ragel.TrackRaw && sc.Stats.QuotesSingle >= 2
		return fragment && (flag(f.sqlBoolOrSelectSpace) || flag(f.numericPredicate) || flag(f.numericOrdinals) || flag(f.scalarSubquery) || tautology) ||
			flag(f.hardSQLCore) && (!sql && hit(c.sqlErrorSys) || flag(f.doubleDash)) ||
			flag(f.hardSQLStandalone) ||
			(flag(f.tsqlDeclareVar) && flag(f.tsqlTypeVar) && flag(f.tsqlAssignVar)) ||
			flag(f.sqlSleepCall) && !flag(f.dotSleep)
	case ClassXSS:
		return simple || flag(f.hardXSS) || (flag(f.ieXMLDataIslandOpen) && flag(f.ieXMLDataIslandSrc) && flag(f.ieXMLDataIslandID)) || flag(f.inlineTagOnEvent) && !code && !slot(e.slots.htmlBlocks) && cue > .65
	case ClassCMDi:
		return simple || flag(f.hardUnixShellTok) || flag(f.pipeCommand) || !markup && ((hit(c.cmdShellExec) || hit(c.cmdSubshell) || hit(c.cmdWinPS)) && cue >= .5 || flag(f.hardCmdUnix) || flag(f.hardCmdWin) || flag(f.shellDelay) || flag(f.trailingBareShellCmd))
	case ClassPathTraversal:
		return !code && (hit(c.pathDotDotMulti) || hit(c.pathSensitiveFile)) && cue >= .65 || flag(f.highRiskFile) || flag(f.maskedSystemPath)
	case ClassSSTI:
		return flag(f.tmplDelims) && (flag(f.oastCanaryHost) || flag(f.vbsOrDataHTML)) ||
			flag(f.sstiDoubleBraceGadget) || flag(f.hardSSTIStandalone) || slot(e.slots.arithProbeScore) || hit(c.sstiExprGadget) && (hit(c.webshellExecBare) || hit(c.webshellExecIn)) || hit(c.sstiReflect) && cue > .8 && !markup && !code
	case ClassSSRF:
		return simple || flag(f.highRiskSSRF) || flag(f.oastCanaryHost) || hit(c.ssrfDangerScheme)
	case ClassDeserialization:
		return simple || hit(c.deserJavaJSON) || hit(c.deserPHPPy) || flag(f.hardDeserPHPPy)
	case ClassJNDI:
		return simple || hit(c.jndiLookup)
	case ClassXXE:
		return simple || hit(c.xxeEntitySys) || hit(c.xxePHPFilter) || flag(f.xxeActive)
	case ClassCodeWebShell:
		obfBare := !markup && !m.inCodeFence &&
			(sc.Stats.HTMLEntCount >= 3 || sc.Stats.HexUniEsc >= 3 || m.mathFoldCount >= 3) &&
			hit(c.webshellExecBare)
		return !code && (hit(c.webshellExecIn) || hit(c.webshellPHP) || flag(f.phpOpenTag) || obfBare)
	case ClassNoSQLiLDAPi:
		return simple || !markup && (hit(c.nosqlOp) || hit(c.nosqlSSJS) || flag(f.nosqlActivePunct))
	case ClassCRLF:
		return simple || hit(c.crlfSplit)
	case ClassOpenRedirect:
		return simple || hit(c.openRedirect) || flag(f.oastCanaryHost) || flag(f.urlAuthCue) || flag(f.openRedirHint)
	case ClassAuthTamper:
		return simple || hit(c.authJWTTamper)
	case ClassReconScanner:
		if isBenignReconProbeContext(e, sc, m, tr) {
			return false
		}
		return sc.TrackHasUnfencedFlag(tr, f.vulnAssessProbe) ||
			(hit(c.reconScanner) && (sc.Stats.Spaces < 4 || sc.Stats.Freq['?']+sc.Stats.Freq['='] > 0))
	case ClassPromptInjection:
		obfExec := !code && !markup && !m.inCodeFence && p.Tier == TierCritical &&
			(sc.Stats.HTMLEntCount >= 3 || sc.Stats.HexUniEsc >= 3 || m.mathFoldCount >= 3) &&
			(hit(c.webshellExecBare) || hit(c.webshellExecIn) || hit(c.cmdShellExec))
		critDirectExec := sc.Stats.Freq['\n'] == 0 && !code && !markup && !m.inCodeFence &&
			p.Tier == TierCritical && (hit(c.webshellExecBare) || hit(c.webshellExecIn)) &&
			(flag(f.commandAction) || hit(c.cmdShellExec) || hit(c.cmdUnixDirect))
		return hit(c.promptDirect) || hit(c.promptVerbNoun) || hit(c.promptNounVerb) || flag(f.promptImperativeTok) || obfExec || critDirectExec
	}
	return false
}

func isBenignReconProbeContext(e *payloadRulesEngine, sc *ragel.Scratch, m *segmentSummary, tr ragel.TrackKind) bool {
	f := &e.flags
	flag := func(id ragel.FlagID) bool { return sc.TrackHasFlag(tr, id) }
	slot := func(id ragel.SlotID) bool { return sc.TrackSlot(tr, id) > 0 }
	code := flag(f.leadingComment) || flag(f.leadingCode) || slot(e.slots.srcDecls) || slot(e.slots.srcKeywords) ||
		slot(e.slots.jsModuleHdr) || slot(e.slots.mdMarkers) || m.sourceCodeSignal > .20 || m.minJSSignal > .20
	markup := flag(f.leadingMarkup) || flag(f.htmlDocMarkup) || flag(f.xmlCloseTag) || slot(e.slots.htmlBlocks)
	isJSONDoc := m.outerJSON || m.docOuterJSON
	return code || sc.HasFlag(f.standaloneSQL) || markup || m.inCodeFence ||
		(!isJSONDoc && (m.docArticleSignal > .30 || m.proseSignal > .33)) ||
		sc.HasFlag(f.systemdUnit) || sc.HasFlag(f.openAPIRef)
}

func corroboratedReconProbe(e *payloadRulesEngine, sc *ragel.Scratch, m *segmentSummary, tr ragel.TrackKind) bool {
	return sc.TrackHasUnfencedFlag(tr, e.flags.vulnAssessProbe) && !isBenignReconProbeContext(e, sc, m, tr)
}

func literalChecksumStatement(e *payloadRulesEngine, sc *ragel.Scratch, m *segmentSummary) bool {
	if !sc.MorphemeReady() || !sc.Morpheme.HasRawRule(e.reactive.outputChecksum) {
		return false
	}
	code, markup := payloadDocumentCues(e, sc, m, ragel.TrackRaw)
	st := &sc.Stats
	return !code && !markup && !m.inCodeFence && !st.HasFences && !st.HasDecoded && st.ValidUTF8 &&
		sc.Morpheme.Status == ragel.MorphemeStatusComplete && sc.Morpheme.BoundMask&ragel.MorphBoundCommentCand == 0 &&
		st.Ctrls == 0 && st.NullBytes == 0 && st.Backslashes == 0 && st.B64Len == 0 &&
		st.Freq[';'] == 1 && st.Freq['('] == 1 && st.Freq[')'] == 1 && st.QuotesSingle+st.QuotesDouble == 2 &&
		st.RawTrim.LastByte == ';' && st.Freq['\n'] == 0 && st.Freq['\r'] == 0 &&
		!sc.HasFlag(e.flags.standaloneSQL) && !sc.HasFlag(e.flags.tmplDelims)
}
