package secvec

import (
	"crypto/sha256"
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
		sc.TrackHasFlag(ragel.TrackRaw, e.flags.descriptorLiteral) && descriptorMatch(&sc.Stats, sc.Actions()) && descriptorScope(m.zeroChainHits, m.dominantChainID >= 0, m.inCodeFence, pre.active, p.Label)) {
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
func descriptorScope(zeroChainHits, dominant, inCodeFence bool, active uint64, label string) bool {
	const escaping = 1 << (Dim2xEvasionPackerObfusc - 24)
	switch label {
	case ClassSuspiciousObfusc, ClassOpenRedirect, ClassPathTraversal, ClassXSS:
	default:
		return false
	}
	if active&^escaping != 0 ||
		dominant || !zeroChainHits || inCodeFence {
		return false
	}
	return true
}
func descriptorMatch(st *ragel.StreamStats, acts ragel.ActionFacts) bool {

	// The completed source grammar accepts an escaped zero only as
	// an enum value or oneof index. Never discount a raw NUL, a
	// second zero, a different encoding or a partial descriptor.
	if st.Freq[0] != 0 || st.NullBytes > 0 && (st.NullBytes != 1 || st.HexUniEsc == 0) {
		return false
	}
	var empty [ragel.DirtyChainWords]uint64
	return st.HasDecoded && st.ValidUTF8 && st.HighBytes == 0 && st.Ctrls == 0 &&
		!st.HasFences && st.B64Len == 0 && st.URLEncBytes == 0 && st.HTMLEntCount == 0 &&
		acts.ChainWords(ragel.TrackRaw) == empty && acts.ChainWords(ragel.TrackDecoded) == empty
}

// Isolate feature policy from the completed, immutable grammar evidence.
// The zero value has no recognized production.
type literalKind uint8

const (
	literalNone literalKind = iota
	literalArithmetic
	literalLog
	literalComponent
	literalQualified
	literalTemplate
	literalReference
	literalCount
)

func resolveLiteral(peak float32, active uint64, label string) literalKind {
	switch label {
	case ClassReconScanner, ClassSQLi:
		// A connector alone can start a timer chain without completing it.
		const partial = 1<<(DimPrimSQLFunc-24) | 1<<(Dim2xSubSQLiTimeError-24)
		if active&^partial == 0 && peak < .5 {
			return literalArithmetic
		}
	case ClassCMDi:
		if active == 0 {
			return literalLog
		}
	case ClassXSS:
		const tags = 1<<(DimPrimXSSTagDOM-24) | 1<<(Dim2xSubXSSBreakout-24)
		if active&^tags == 0 {
			return literalComponent
		}
	case ClassSuspiciousObfusc:
		if active == 0 {
			return literalQualified
		}
	case ClassSSTI:
		const display = 1<<(DimPrimTemplateExpr-24) | 1<<(Dim2xSubSSTIEngine-24)
		if active&^display == 0 {
			return literalTemplate
		}
	case ClassPathTraversal:
		if active&^(1<<(DimPrimPathTraversal-24)) == 0 {
			return literalReference
		}
	}
	return literalNone
}

func (d displayIDs) matches(st *ragel.StreamStats, a ragel.ActionFacts, k literalKind, rawVector func() ContentVector) bool {
	if st.HasDecoded || !st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.B64Len != 0 {
		return false
	}
	const raw = ragel.TrackRaw
	f, id := d.f, d.id
	switch k {
	case literalArithmetic:
		return !st.HasFences && (a.Flag(raw, f.integerOperation) || a.AnyFlag(f.numericDisplay))
	case literalLog:
		return st.BytesTotal <= 256 && a.ActiveChains(raw) == 0 && !st.HasFences && st.BidiMarkHits == 0 && st.HexUniEsc == 0 && st.URLEncBytes == 0 && (a.Flag(raw, f.clockMember) || a.Flag(raw, f.quantityLabel))
	case literalComponent:
		if !a.Flag(raw, f.exportedProps) || st.BytesTotal > 1024 || st.HasFences || a.AnyFlag(f.hardXSS) {
			return false
		}
		// Both ends can enter markup chains. Preserve any competing chain.
		allowed := uint64(1)<<id.xssScriptOpen | uint64(1)<<id.xssDangerTagSink | uint64(1)<<id.xssBreakoutTag
		return a.ActiveChains(raw)&^allowed == 0 && a.Chain(raw, id.xssScriptOpen).Hits == 1 && a.Chain(raw, id.xssDangerTagSink).Hits <= 1 && a.Chain(raw, id.xssBreakoutTag).Hits == 0
	case literalQualified:
		return st.URLEncBytes == 0 && a.Flag(raw, f.qualifiedLabel)
	case literalTemplate:
		return d.field(st, a, false, rawVector)
	case literalReference:
		return a.Flag(raw, f.sourceExcerpt) && !a.AnyFlag(f.highRiskFile) && !a.AnyFlag(f.sensFileAnyHit) && !a.AnyFlag(f.maskedSystemPath)
	}
	return false
}

// The decision path evaluates only the requested contributor.
func payloadLiteral(e *payloadRulesEngine, sc *ragel.Scratch, cues payloadCues, label string) bool {
	k := resolveLiteral(cues.peak, cues.active, label)
	return k != literalNone && e.displayIDs().matches(&sc.Stats, sc.Actions(), k, func() ContentVector { return projectContent(e, sc, summaryDecodeBytes) })
}

// LiteralSignals describes the independent pre-attenuation coordinates
// of a field. Active uses bit (dimension - 24).
type LiteralSignals struct {
	Peak   float32
	Active uint64
}

// MeasureLiteralSignals is shared with the decision path.
func MeasureLiteralSignals(v *PVec2x) LiteralSignals {
	if v == nil {
		return LiteralSignals{}
	}
	c := payloadSignals(v)
	return LiteralSignals{Peak: c.peak, Active: c.active}
}

// LiteralObservation is a detached explanation of one completed field.
// It cannot change a prediction, emit an alert or reopen a scanner.
type LiteralObservation struct {
	RawDescriptor, DecodedDescriptor bool
	RawDisplay, DecodedDisplay       int32
	RawChains                        uint64
	descriptor                       bool
	matches                          [literalCount]bool
}

// DisplayLiteral identifies a verified literal display production.
const DisplayLiteral = displayLiteral

// Capture reads committed actions. Other programs or expired deliveries
// clear the result. A model projection is requested only for a sized icon.
func (r *LiteralObservation) Capture(a ragel.FlowActions) bool {
	if r == nil {
		return false
	}
	*r = LiteralObservation{}
	if a.Status() != 0 {
		return false
	}
	prog, ids := declaredPayload()
	if !a.FromProgram(prog) {
		return false
	}
	st := a.Statistics()
	acts := a.Results()
	if !acts.Available(ragel.TrackRaw) {
		return false
	}
	d := displayIDs{&ids.flags, &ids.ids, &ids.regs, &ids.slots}
	r.RawDescriptor = acts.Flag(ragel.TrackRaw, d.f.descriptorLiteral)
	r.DecodedDescriptor = acts.Flag(ragel.TrackDecoded, d.f.descriptorLiteral)
	r.RawChains = acts.ActiveChains(ragel.TrackRaw)
	r.descriptor = r.RawDescriptor && descriptorMatch(&st, acts)
	if d.verified(acts, ragel.TrackRaw) {
		r.RawDisplay = acts.Register(ragel.TrackRaw, d.reg.displayExpression)
	}
	if st.HasDecoded && d.verified(acts, ragel.TrackDecoded) {
		r.DecodedDisplay = acts.Register(ragel.TrackDecoded, d.reg.displayExpression)
	}
	var missing bool
	for k := literalArithmetic; k < literalCount; k++ {
		r.matches[k] = d.matches(&st, acts, k, func() ContentVector {
			var p ContentObservation
			if !p.Capture(a, ContentDecodeLimit) {
				missing = true
				return ContentVector{}
			}
			return p.Vector()
		})
	}
	if missing {
		*r = LiteralObservation{}
		return false
	}
	return true
}

// Explains tests one family against the same independent evidence gates.
func (r *LiteralObservation) Explains(cues LiteralSignals, label string) bool {
	return r != nil && r.matches[resolveLiteral(cues.Peak, cues.Active, label)]
}

// DescriptorContext records which independent segment facts were present.
type DescriptorContext struct{ ZeroChainHits, DominantChain, InCodeFence bool }

// ExplainsDescriptor additionally requires a completed raw descriptor.
func (r *LiteralObservation) ExplainsDescriptor(c DescriptorContext, cues LiteralSignals, label string) bool {
	return r != nil && r.descriptor && descriptorScope(c.ZeroChainHits, c.DominantChain, c.InCodeFence, cues.Active, label)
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

// PayloadContextInfo identifies a loaded residual model and its operating
// points. It contains no model storage or mutable feature state.
type PayloadContextInfo struct {
	Width                int
	Weak, Decision, High float64
	Digest               [sha256.Size]byte
}

func contextInfo(m *httpForest, data []byte) *PayloadContextInfo {
	return &PayloadContextInfo{Width: m.width, Weak: m.weak, Decision: m.decision, High: m.high, Digest: sha256.Sum256(data)}
}

// InspectPayloadContext validates a serialized residual without installing it.
func InspectPayloadContext(data []byte) (*PayloadContextInfo, error) {
	m, err := decodeHTTPForest(data, "SVPCX001", payloadContextDim, payloadContextDim)
	if err != nil {
		return nil, err
	}
	return contextInfo(m, data), nil
}

// DefaultPayloadContext describes the residual used in payload decisions.
func DefaultPayloadContext() (*PayloadContextInfo, error) {
	m, err := payloadContextModel()
	if err != nil {
		return nil, err
	}
	return contextInfo(m, payloadContextBytes), nil
}
