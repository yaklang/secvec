package secvec

import (
	"crypto/sha256"
	_ "embed"
	"math"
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

type payloadTrackSnap struct {
	valid                 bool
	codeCues              bool
	markupCues            bool
	standaloneSQL         bool
	leadingComment        bool
	leadingCode           bool
	leadingMarkup         bool
	xmlCloseTag           bool
	htmlBlocks            bool
	tmplDelims            bool
	hasNewlineOrCR        bool
	activeChains          uint64
	unfencedChains        uint64
	escapedWord           bool
	hardSQLConfirm        bool
	sqlBoolOrSelectSpace  bool
	numericPredicate      bool
	numericOrdinals       bool
	scalarSubquery        bool
	hardSQLCore           bool
	doubleDash            bool
	hardSQLStandalone     bool
	tsqlVarTriple         bool
	sqlSleepNoDot         bool
	hardXSS               bool
	ieXMLDataIsland       bool
	inlineTagOnEvent      bool
	hardUnixShellTok      bool
	pipeCommand           bool
	hardCmdUnix           bool
	hardCmdWin            bool
	shellDelay            bool
	trailingBareShellCmd  bool
	highRiskFile          bool
	maskedSystemPath      bool
	oastCanaryHost        bool
	vbsOrDataHTML         bool
	sstiDoubleBraceGadget bool
	hardSSTIStandalone    bool
	arithProbeScore       bool
	highRiskSSRF          bool
	hardDeserPHPPy        bool
	xxeActive             bool
	phpOpenTag            bool
	nosqlActivePunct      bool
	urlAuthCue            bool
	openRedirHint         bool
	vulnAssessProbeUnf    bool
	vulnAssessProbe       bool
	promptImperativeTok   bool
	commandAction         bool
	systemdUnit           bool
	openAPIRef            bool
	reconScannerHits      int
	reconInDocCode        bool
	webshellExecBareHits  int
	webshellExecInHits    int
	webshellPHPHits       int
	indentedAssert        int32
	anyHardBinaryFlag     bool
}

type payloadEvalSnap struct {
	valid         bool
	stats         ragel.StreamStats
	raw           payloadTrackSnap
	dec           payloadTrackSnap
	lit           LiteralObservation
	rawContent    ContentVector
	hasRawContent bool
}

func captureTrackSnap(pl *payloadActions, st *ragel.StreamStats, act ragel.ActionFacts, tr ragel.TrackKind) payloadTrackSnap {
	f, id, sl := &pl.flags, &pl.ids, &pl.slots
	flag := func(fid ragel.FlagID) bool { return act.Flag(tr, fid) }
	slot := func(sid ragel.SlotID) bool { return act.Slot(tr, sid) > 0 }
	var unf uint64
	limit := int(id.numAttackChains)
	if limit > 64 {
		limit = 64
	}
	words := act.ChainWords(tr)
	for m := words[0]; m != 0; m &= m - 1 {
		cid := ragel.ChainID(trailingZeros64(m))
		if int(cid) >= limit {
			break
		}
		if act.Chain(tr, cid).Unfenced > 0 {
			unf |= uint64(1) << cid
		}
	}
	mask := st.RawByteMask
	if tr == ragel.TrackDecoded {
		mask = st.NormByteMask
	}
	inDocRecon := false
	if act.Chain(tr, id.reconScanner).Unfenced > 0 {
		_, last := act.ChainEnclosure(tr, id.reconScanner)
		if last&ragel.EnclLinkUnsafe == 0 {
			inDocRecon = last&(ragel.EnclOpenBacktick|ragel.EnclCloseBacktick) == (ragel.EnclOpenBacktick|ragel.EnclCloseBacktick) ||
				last&ragel.EnclPipeRow != 0 ||
				last&(ragel.EnclOpenBracket|ragel.EnclCloseLink) == (ragel.EnclOpenBracket|ragel.EnclCloseLink)
		}
	}
	return payloadTrackSnap{
		valid:                 true,
		codeCues:              flag(f.leadingComment) || flag(f.leadingCode) || slot(sl.srcDecls) || slot(sl.srcKeywords) || slot(sl.jsModuleHdr) || slot(sl.mdMarkers),
		markupCues:            flag(f.leadingMarkup) || flag(f.htmlDocMarkup) || flag(f.xmlCloseTag) || slot(sl.htmlBlocks),
		standaloneSQL:         flag(f.standaloneSQL),
		leadingComment:        flag(f.leadingComment),
		leadingCode:           flag(f.leadingCode),
		leadingMarkup:         flag(f.leadingMarkup),
		xmlCloseTag:           flag(f.xmlCloseTag),
		htmlBlocks:            slot(sl.htmlBlocks),
		tmplDelims:            flag(f.tmplDelims),
		hasNewlineOrCR:        mask[0]&((1<<'\n')|(1<<'\r')) != 0,
		activeChains:          act.ActiveChains(tr),
		unfencedChains:        unf,
		escapedWord:           flag(f.escapedWord),
		hardSQLConfirm:        flag(f.hardSQLConfirm),
		sqlBoolOrSelectSpace:  flag(f.sqlBoolOrSelectSpace),
		numericPredicate:      flag(f.numericPredicate),
		numericOrdinals:       flag(f.numericOrdinals),
		scalarSubquery:        flag(f.scalarSubquery),
		hardSQLCore:           flag(f.hardSQLCore),
		doubleDash:            flag(f.doubleDash),
		hardSQLStandalone:     flag(f.hardSQLStandalone),
		tsqlVarTriple:         flag(f.tsqlDeclareVar) && flag(f.tsqlTypeVar) && flag(f.tsqlAssignVar),
		sqlSleepNoDot:         flag(f.sqlSleepCall) && !flag(f.dotSleep),
		hardXSS:               flag(f.hardXSS),
		ieXMLDataIsland:       flag(f.ieXMLDataIslandOpen) && flag(f.ieXMLDataIslandSrc) && flag(f.ieXMLDataIslandID),
		inlineTagOnEvent:      flag(f.inlineTagOnEvent),
		hardUnixShellTok:      flag(f.hardUnixShellTok),
		pipeCommand:           flag(f.pipeCommand),
		hardCmdUnix:           flag(f.hardCmdUnix),
		hardCmdWin:            flag(f.hardCmdWin),
		shellDelay:            flag(f.shellDelay),
		trailingBareShellCmd:  flag(f.trailingBareShellCmd),
		highRiskFile:          flag(f.highRiskFile),
		maskedSystemPath:      flag(f.maskedSystemPath),
		oastCanaryHost:        flag(f.oastCanaryHost),
		vbsOrDataHTML:         flag(f.vbsOrDataHTML),
		sstiDoubleBraceGadget: flag(f.sstiDoubleBraceGadget),
		hardSSTIStandalone:    flag(f.hardSSTIStandalone),
		arithProbeScore:       slot(sl.arithProbeScore),
		highRiskSSRF:          flag(f.highRiskSSRF),
		hardDeserPHPPy:        flag(f.hardDeserPHPPy),
		xxeActive:             flag(f.xxeActive),
		phpOpenTag:            flag(f.phpOpenTag),
		nosqlActivePunct:      flag(f.nosqlActivePunct),
		urlAuthCue:            flag(f.urlAuthCue),
		openRedirHint:         flag(f.openRedirHint),
		vulnAssessProbeUnf:    act.Unfenced(tr, f.vulnAssessProbe),
		vulnAssessProbe:       flag(f.vulnAssessProbe),
		promptImperativeTok:   flag(f.promptImperativeTok),
		commandAction:         flag(f.commandAction),
		systemdUnit:           flag(f.systemdUnit),
		openAPIRef:            flag(f.openAPIRef),
		reconScannerHits:      int(act.Chain(tr, id.reconScanner).Hits),
		reconInDocCode:        inDocRecon,
		webshellExecBareHits:  int(act.Chain(tr, id.webshellExecBare).Hits),
		webshellExecInHits:    int(act.Chain(tr, id.webshellExecIn).Hits),
		webshellPHPHits:       int(act.Chain(tr, id.webshellPHP).Hits),
		indentedAssert:        act.Slot(tr, sl.indentedAssert),
		anyHardBinaryFlag: flag(f.highRiskFile) || flag(f.maskedSystemPath) || flag(f.sensFileAnyHit) ||
			flag(f.javaSerMagic) || flag(f.hardDeserPHPPy) || flag(f.hardJavaSorted) ||
			flag(f.hardFastjsonPkg) || flag(f.hardCmdUnix) || flag(f.hardCmdWin) ||
			flag(f.hardUnixShellTok) || flag(f.hardSQLCore) || flag(f.hardXSS) ||
			flag(f.phpOpenTag) || flag(f.xxeActive) || flag(f.oastCanaryHost) ||
			flag(f.highRiskSSRF) || flag(f.tmplDelims) || flag(f.promptImperativeTok),
	}
}

func trailingZeros64(x uint64) int {
	n := 0
	for x&1 == 0 {
		x >>= 1
		n++
	}
	return n
}

func (s *payloadEvalSnap) capture(pl *payloadActions, a ragel.FlowActions, st *ragel.StreamStats, act ragel.ActionFacts) {
	s.valid = true
	s.stats = *st
	s.raw = captureTrackSnap(pl, st, act, ragel.TrackRaw)
	if st.HasDecoded && st.NormLen > 0 && act.Available(ragel.TrackDecoded) {
		s.dec = captureTrackSnap(pl, st, act, ragel.TrackDecoded)
	}
	s.lit.Capture(a)
	if st.BytesTotal >= 24 && (s.raw.vulnAssessProbe || (s.raw.webshellExecBareHits > 0 && int32(s.raw.webshellExecBareHits) == s.raw.indentedAssert)) {
		var co ContentObservation
		if co.Capture(a, summaryDecodeBytes) {
			s.rawContent = co.Vector()
			s.hasRawContent = true
		}
	}
}

func (s *payloadEvalSnap) anyFlag(check func(*payloadTrackSnap) bool) bool {
	return check(&s.raw) || (s.dec.valid && check(&s.dec))
}

func (s *payloadEvalSnap) isBenignRecon(m *segmentSummary, dec bool) bool {
	t := &s.raw
	if dec {
		t = &s.dec
	}
	code := t.codeCues || m.sourceCodeSignal > .20 || m.minJSSignal > .20
	markup := t.markupCues
	isJSONDoc := m.outerJSON || m.docOuterJSON
	return code || s.anyFlag(func(x *payloadTrackSnap) bool { return x.standaloneSQL }) ||
		markup || m.inCodeFence ||
		(!isJSONDoc && (m.docArticleSignal > .30 || m.proseSignal > .33)) ||
		s.anyFlag(func(x *payloadTrackSnap) bool { return x.systemdUnit || x.openAPIRef })
}

func (s *payloadEvalSnap) corroboratedRecon(m *segmentSummary, dec bool) bool {
	t := &s.raw
	if dec {
		t = &s.dec
	}
	return t.vulnAssessProbeUnf && !s.isBenignRecon(m, dec)
}

func (s *payloadEvalSnap) corroborated(pl *payloadActions, m *segmentSummary, p *Prediction, dec bool) bool {
	t := &s.raw
	if dec {
		t = &s.dec
	}
	c := &pl.ids
	hit := func(cid ragel.ChainID) bool { return int(cid) < 64 && t.unfencedChains&(uint64(1)<<cid) != 0 }
	sql := s.anyFlag(func(x *payloadTrackSnap) bool { return x.standaloneSQL })
	code := t.codeCues || m.sourceCodeSignal > .2 || m.minJSSignal > .2
	markup := t.markupCues
	if m.hardExploit && !sql && !markup && !s.anyFlag(func(x *payloadTrackSnap) bool { return x.leadingMarkup || x.xmlCloseTag }) {
		return true
	}
	cue := m.unfencedAtkScore
	if m.dominantChainID < 0 || !hit(ragel.ChainID(m.dominantChainID)) {
		cue = 0
	}
	simple := !code && !sql && !markup && !t.tmplDelims && !m.inCodeFence && m.docArticleSignal <= .25 && m.proseSignal <= .25 && (cue >= .25 || p.AttackProb >= .7)
	switch p.Label {
	case ClassSQLi:
		fragment := !sql && !t.leadingComment && !t.leadingCode && !t.xmlCloseTag && !t.hasNewlineOrCR
		tautology := !code && !markup && (hit(c.sqlQuoteTaut) || hit(c.sqlBareTaut)) && cue >= .8 && !dec && s.stats.QuotesSingle >= 2
		return fragment && (t.sqlBoolOrSelectSpace || t.numericPredicate || t.numericOrdinals || t.scalarSubquery || tautology) ||
			t.hardSQLCore && (!sql && hit(c.sqlErrorSys) || t.doubleDash) ||
			t.hardSQLStandalone || t.tsqlVarTriple || t.sqlSleepNoDot
	case ClassXSS:
		return simple || t.hardXSS || t.ieXMLDataIsland || t.inlineTagOnEvent && !code && !t.htmlBlocks && cue > .65
	case ClassCMDi:
		return simple || t.hardUnixShellTok || t.pipeCommand || !markup && ((hit(c.cmdShellExec) || hit(c.cmdSubshell) || hit(c.cmdWinPS)) && cue >= .5 || t.hardCmdUnix || t.hardCmdWin || t.shellDelay || t.trailingBareShellCmd)
	case ClassPathTraversal:
		return !code && (hit(c.pathDotDotMulti) || hit(c.pathSensitiveFile)) && cue >= .65 || t.highRiskFile || t.maskedSystemPath
	case ClassSSTI:
		return t.tmplDelims && (t.oastCanaryHost || t.vbsOrDataHTML) ||
			t.sstiDoubleBraceGadget || t.hardSSTIStandalone || t.arithProbeScore ||
			hit(c.sstiExprGadget) && (hit(c.webshellExecBare) || hit(c.webshellExecIn)) ||
			hit(c.sstiReflect) && cue > .8 && !markup && !code
	case ClassSSRF:
		return simple || t.highRiskSSRF || t.oastCanaryHost || hit(c.ssrfDangerScheme)
	case ClassDeserialization:
		return simple || hit(c.deserJavaJSON) || hit(c.deserPHPPy) || t.hardDeserPHPPy
	case ClassJNDI:
		return simple || hit(c.jndiLookup)
	case ClassXXE:
		return simple || hit(c.xxeEntitySys) || hit(c.xxePHPFilter) || t.xxeActive
	case ClassCodeWebShell:
		obfBare := !markup && !m.inCodeFence &&
			(s.stats.HTMLEntCount >= 3 || s.stats.HexUniEsc >= 3 || m.mathFoldCount >= 3) &&
			hit(c.webshellExecBare)
		return !code && (hit(c.webshellExecIn) || hit(c.webshellPHP) || t.phpOpenTag || obfBare)
	case ClassNoSQLiLDAPi:
		return simple || !markup && (hit(c.nosqlOp) || hit(c.nosqlSSJS) || t.nosqlActivePunct)
	case ClassCRLF:
		return simple || hit(c.crlfSplit)
	case ClassOpenRedirect:
		return simple || hit(c.openRedirect) || t.oastCanaryHost || t.urlAuthCue || t.openRedirHint
	case ClassAuthTamper:
		return simple || hit(c.authJWTTamper)
	case ClassReconScanner:
		if s.isBenignRecon(m, dec) {
			return false
		}
		return t.vulnAssessProbeUnf ||
			(hit(c.reconScanner) && (s.stats.Spaces < 4 || s.stats.Freq['?']+s.stats.Freq['='] > 0))
	case ClassPromptInjection:
		obfExec := !code && !markup && !m.inCodeFence && p.Tier == TierCritical &&
			(s.stats.HTMLEntCount >= 3 || s.stats.HexUniEsc >= 3 || m.mathFoldCount >= 3) &&
			(hit(c.webshellExecBare) || hit(c.webshellExecIn) || hit(c.cmdShellExec))
		critDirectExec := s.stats.Freq['\n'] == 0 && !code && !markup && !m.inCodeFence &&
			p.Tier == TierCritical && (hit(c.webshellExecBare) || hit(c.webshellExecIn)) &&
			(t.commandAction || hit(c.cmdShellExec) || hit(c.cmdUnixDirect))
		return hit(c.promptDirect) || hit(c.promptVerbNoun) || hit(c.promptNounVerb) || t.promptImperativeTok || obfExec || critDirectExec
	}
	return false
}

func (r *PayloadDetection) checkContextSnap(pl *payloadActions, snap *payloadEvalSnap, m *segmentSummary, v *PVec2x, pre payloadCues) error {
	p := &r.Prediction
	if !p.IsAttack || p.AllowlistVetoed || !snap.valid {
		return nil
	}
	cues := LiteralSignals{Peak: pre.peak, Active: pre.active}
	desc := DescriptorContext{ZeroChainHits: m.zeroChainHits, DominantChain: m.dominantChainID >= 0, InCodeFence: m.inCodeFence}
	if !m.hardExploit && (snap.lit.Explains(cues, p.Label) || snap.lit.ExplainsDescriptor(desc, cues, p.Label)) {
		r.Alert, r.Review = false, false
		r.Source = PayloadFromContext
		return nil
	}
	model, err := payloadContextModel()
	if err != nil {
		return err
	}
	x := contextInputs(v, &snap.stats, m)
	margin := model.margin(x[:])
	high := r.Alert
	supported := p.AttackProb > .45 || pre.peak > .10
	certain := snap.corroborated(pl, m, p, false) || snap.dec.valid && snap.corroborated(pl, m, p, true)
	reattributedRecon := false
	if !certain && p.Label != ClassReconScanner &&
		(snap.corroboratedRecon(m, false) || snap.dec.valid && snap.corroboratedRecon(m, true)) {
		certain, reattributedRecon = true, true
	}
	r.Alert = high && (certain || margin >= model.decision) || supported && (certain || margin >= model.high)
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

func shortBinaryScalarStats(st *ragel.StreamStats) bool {
	n := st.BytesTotal
	binary := st.Ctrls + st.HighBytes
	if n > 16 || binary < 2 || n-binary > 2 || st.ValidUTF8 && st.HighBytes != 0 ||
		st.WeirdSpaces != 0 || st.EvasionUnicodeHits != 0 || st.Freq['%'] != 0 ||
		st.Backslashes != 0 || int(st.Freq[0]) != st.NullBytes || st.QueryPlusDecoded {
		return false
	}
	return !st.HasDecoded || st.NullBytes > 0 && n-binary <= 1 &&
		st.NormLen == n && st.NormSpaces == st.Spaces+st.NullBytes
}

func (s *payloadEvalSnap) encodedWord(m *segmentSummary, family string, rawLen int) bool {
	st := &s.stats
	if family == ClassPromptInjection || m.hardExploit || m.inCodeFence ||
		st.BytesTotal != rawLen || st.BytesTotal > summaryDecodeBytes ||
		!st.ValidUTF8 || st.HasFences || st.Ctrls != 0 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.BidiMarkHits != 0 || st.LatinFoldHits != 0 || st.HTMLEntCount != 0 ||
		st.HexUniEsc != 0 || st.EvasionUnicodeHits != 0 || st.CommentHits != 0 ||
		s.raw.activeChains|s.dec.activeChains != 0 ||
		s.anyFlag(func(x *payloadTrackSnap) bool {
			return x.commandAction || x.promptImperativeTok || x.hardSQLCore || x.hardSQLConfirm ||
				x.hardCmdUnix || x.hardCmdWin || x.hardUnixShellTok || x.hardXSS
		}) {
		return false
	}
	if !st.HasDecoded {
		return family == ClassOpenRedirect && st.BytesTotal >= 12 && st.BytesTotal == 6*int(st.Freq['\\']) &&
			s.raw.escapedWord
	}
	if st.NormSymbols != 0 || st.NormHighBytes == 0 {
		return false
	}
	escapes, plus := int(st.Freq['%']), int(st.Freq['+'])
	return st.NormValidUTF8 && st.NestedLayers >= 1 && st.NestedLayers <= 2 &&
		st.NormLetterBytes == st.NormHighBytes &&
		escapes > 0 && st.URLEncBytes == 3*escapes && (plus == 0 || st.QueryPlusDecoded) &&
		st.BytesTotal-st.NormLen == 2*st.NestedLayers*escapes &&
		escapes+plus == st.NormHighBytes+st.NormBlanks &&
		st.Alphas+st.Digits+escapes+plus == st.BytesTotal &&
		st.NormAlphas+st.NormDigits+st.NormHighBytes+st.NormBlanks == st.NormLen
}

func (r *PayloadDetection) checkContentSnap(pl *payloadActions, snap *payloadEvalSnap, m *segmentSummary, v *PVec2x, pre payloadCues, rawLen int) {
	if !snap.valid || (!r.Alert && !r.Review) {
		return
	}
	st := &snap.stats
	if pre.active == 0 && snap.encodedWord(m, r.Family, rawLen) {
		r.Alert, r.Review, r.Source = false, false, PayloadFromContext
		return
	}
	if pre.active == 1<<(Dim2xEvasionPackerObfusc-24) &&
		m.zeroChainHits && !m.hardExploit && !m.inCodeFence && m.dominantChainID < 0 &&
		st.BytesTotal == rawLen &&
		v[DimBinaryCtrlRatio] >= .45 && v[Dim2xEvasionPackerObfusc] == .92 &&
		((st.BytesTotal < 20 && r.Prediction.Label == ClassSuspiciousObfusc && shortBinaryScalarStats(st)) ||
			(st.BytesTotal >= 20 && !st.ValidUTF8 && 4*st.HighBytes >= st.BytesTotal &&
				v[DimShannonEntropy]*8 >= .82*float32(min(8.0, math.Log2(float64(st.BytesTotal)))))) &&
		st.NestedLayers <= 1 && st.URLEncBytes == 0 && st.HTMLEntCount == 0 &&
		st.B64Len == 0 && st.BidiMarkHits == 0 && st.CommentHits == 0 && !st.HasFences &&
		st.HexUniEsc == st.EvasionUnicodeHits && st.EvasionUnicodeHits <= 1+st.BytesTotal/128 &&
		!snap.anyFlag(func(x *payloadTrackSnap) bool { return x.anyHardBinaryFlag }) &&
		!snap.corroborated(pl, m, &r.Prediction, false) &&
		(!snap.dec.valid || !snap.corroborated(pl, m, &r.Prediction, true)) {
		r.Alert, r.Review, r.Source = false, false, PayloadFromBinary
		return
	}
	if r.Family == ClassCMDi && pre.peak == 0 && pre.active == 0 &&
		m.zeroChainHits && !m.hardExploit && !m.inCodeFence && m.dominantChainID < 0 &&
		!st.HasDecoded && st.BytesTotal >= 6 && st.BytesTotal <= 64 &&
		st.ValidUTF8 && st.HighBytes == 0 && st.Ctrls == 0 && st.NullBytes == 0 &&
		!st.HasFences && st.B64Len == 0 && st.RawBracketImb == 0 && !st.LexUnclosedQuote &&
		st.Freq['('] == 1 && st.Freq[')'] == 1 && st.Freq['.'] == 1 &&
		st.Digits >= 1 && st.Alphas >= 4 && st.Spaces <= 1 &&
		isASCIIAlphaByte(st.RawTrim.FirstByte) && isASCIIAlphaByte(st.RawTrim.LastByte) &&
		!snap.raw.anyHardBinaryFlag {
		const (
			allowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '(') | (1 << ')') | (1 << '-') | (1 << '.')
			allowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		)
		if st.RawByteMask[0]&^allowed0 == 0 && st.RawByteMask[1]&^allowed1 == 0 && st.RawByteMask[2]|st.RawByteMask[3] == 0 {
			r.Alert, r.Review, r.Source = false, false, PayloadFromContext
			return
		}
	}
	if r.Family == ClassReconScanner && snap.raw.vulnAssessProbe &&
		pre.active == 0 && !m.hardExploit && !m.hasEnc && !st.HasDecoded && st.ValidUTF8 &&
		st.Ctrls == 0 && st.NullBytes == 0 && st.BidiMarkHits == 0 && st.B64Len == 0 &&
		st.Freq['\v']+st.Freq['\f']+st.Freq['\r'] == 0 && v[DimEvasionUnicodeSplit] == 0 &&
		snap.raw.reconScannerHits == 1 {
		if m.inCodeFence || v[DimBenignConfigSysSignal] >= .75 {
			r.Alert, r.Review, r.Source = false, false, PayloadFromContext
			return
		}
		if (m.docArticleSignal >= .35 || m.sourceCodeSignal >= .35 || m.minJSSignal >= .35 || snap.raw.reconInDocCode) && snap.hasRawContent {
			if scores, err := snap.rawContent.Scores(); err == nil &&
				max(scores[ContentNatural], scores[ContentDocument], scores[ContentMarkdown], scores[ContentSource]) >= .80 {
				r.Alert, r.Review, r.Source = false, false, PayloadFromContext
				return
			}
		}
	}
	if r.Family == ClassCodeWebShell && !m.hardExploit && !m.hasEnc && !m.inCodeFence &&
		!st.HasDecoded && st.BytesTotal >= 24 && st.ValidUTF8 &&
		st.Ctrls == 0 && st.NullBytes == 0 && st.BidiMarkHits == 0 && st.B64Len == 0 &&
		st.Freq['\v']+st.Freq['\f']+st.Freq['\r'] == 0 && v[DimEvasionUnicodeSplit] == 0 &&
		!snap.corroborated(pl, m, &r.Prediction, false) {
		const shell = 1 << (DimPrimWebShellCode - 24)
		hits := snap.raw.webshellExecBareHits
		if pre.active == shell && hits > 0 && int32(hits) == snap.raw.indentedAssert &&
			m.dominantChainID == int(pl.ids.webshellExecBare) && snap.raw.webshellExecInHits == 0 &&
			snap.raw.webshellPHPHits == 0 && !snap.anyFlag(func(x *payloadTrackSnap) bool { return x.phpOpenTag }) &&
			st.QuotesSingle+st.QuotesDouble+st.QuotesTick+st.Backslashes == 0 && st.Freq['$'] == 0 &&
			st.Freq['('] == st.Freq[')'] && st.Freq[';'] != 0 && (st.Freq['\t'] != 0 || st.Freq['\n'] != 0) &&
			v[DimReconScannerSignal] == 0 && snap.hasRawContent {
			if scores, err := snap.rawContent.Scores(); err == nil && scores[ContentSource] >= .9 {
				r.Alert, r.Review, r.Source = false, false, PayloadFromContext
				return
			}
		}
	}
}

func hasNonDeserHardPrimitiveVec(v *PVec2x) bool {
	return v[DimPrimSQLDML] >= 0.70 || v[DimPrimSQLFunc] >= 0.70 || v[DimPrimTautology] >= 0.70 ||
		v[DimPrimXSSTagDOM] >= 0.70 || v[DimPrimXSSEventProto] >= 0.70 ||
		v[DimPrimCmdShellMeta] >= 0.70 || v[DimPrimPathTraversal] >= 0.70 ||
		v[DimPrimSSRFNetScheme] >= 0.75 || v[Dim2xSubJNDILookup] >= 0.70 ||
		v[Dim2xSubSSTIEngine] >= 0.75 || v[DimPrimXXEEntity] >= 0.70 ||
		v[DimPrimWebShellCode] >= 0.70 || v[Dim2xSubCRLFHeaderSplit] >= 0.75 ||
		v[Dim2xSubAuthJWTTamper] >= 0.75
}

func (r *PayloadDetection) applyTwoTierSerialization(m *segmentSummary, v *PVec2x) {
	r.SerializedContent |= m.serializedContent
	if !r.Alert && !r.Review {
		return
	}
	if m.benignSerialized && (r.Family == ClassDeserialization || r.Family == ClassSuspiciousObfusc || r.Family == "") {
		if !hasNonDeserHardPrimitiveVec(v) {
			r.Alert, r.Review, r.Source = false, false, PayloadFromContext
		}
	}
}
