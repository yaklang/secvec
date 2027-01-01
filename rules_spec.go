package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

var trimWSLUT = [256]bool{
	' ':  true,
	'\t': true,
	'\n': true,
	'\v': true,
	'\f': true,
	'\r': true,
}

// embedRulesSpec holds all compile-time Ragel IDs shared across the 6 declarative
// sub-machine modules compiled into one single-walk *ragel.Program via
// ragel.CompileMergedWithOptions.
type embedRulesSpec struct {
	ids           payloadChainIDs
	flags         payloadFlagIDs
	slots         payloadSlotIDs
	regs          payloadRegIDs
	subs          payloadSubIDs
	dfas          payloadDFAIDs
	reactive      reactiveMorphemeSpec
	sqlChainMask  [ragel.DirtyChainWords]uint64
	sstiChainMask [ragel.DirtyChainWords]uint64
	pathChainMask [ragel.DirtyChainWords]uint64
}

type payloadRegIDs struct {
	links                       vecplan.LinkObservations
	uriAuthorityEnd             ragel.RegID
	uriAuthorityCount           ragel.RegID
	classHeader, streamHeader   bindingRegisters
	attributeStart              ragel.RegID
	attributeEnd                ragel.RegID
	scriptEnd, activeMarkup     ragel.RegID
	displayExpression           ragel.RegID
	reportQuery                 ragel.RegID
	reportTail                  ragel.RegID
	scalarLaunch                ragel.RegID
	graphVariable               ragel.RegID
	javaSerMagicOffset          ragel.RegID
	obfSSRFRisk                 ragel.RegID
	obfRedirRisk                ragel.RegID
	bareOpenRedirScore          ragel.RegID
	ctxOpenRedirNoCanaryScore   ragel.RegID
	ctxOpenRedirWithCanaryScore ragel.RegID
	regexRuleScore              ragel.RegID
	cfgLogScore                 ragel.RegID
	directiveStart              ragel.RegID
	directiveEnd                ragel.RegID
	docObsFacts                 ragel.RegID
	shortShellEnd               ragel.RegID
	shortShellKind              ragel.RegID
	scalarProofBehavior         ragel.RegID
	scalarNavBehavior           ragel.RegID
	uriDestDomain               ragel.RegID
	ormVerifyBits               ragel.RegID
	tmplVerifyBits              ragel.RegID
	morphemeDecision            ragel.RegID
	morphemeSpanStart           ragel.RegID
	morphemeSpanEnd             ragel.RegID
	structColdBehavior          ragel.RegID
}

// Context constraint flags packed into bits 8..18 of structColdBehavior
// (low 8 bits carry scalarBeh* codes).
const (
	structFlagNotHeader        int32 = 1 << 8  // do not fire on LocHeader
	structFlagNotPath          int32 = 1 << 9  // do not fire on LocPath (e.g. FileUpload)
	structFlagNotOpaqueBody    int32 = 1 << 10 // do not fire on LocBody + (httpOpaque|httpMultipart)
	structFlagNotIdentityKey   int32 = 1 << 11 // do not fire when key is identityTarget
	structFlagFormOrCookieDec  int32 = 1 << 12 // on TrackDecoded, require NestedLayers<=1 && (isForm||LocCookie)
	structFlagNotPassiveKey    int32 = 1 << 13 // do not fire when key is passive (Resource path)
	structFlagDecodedView      int32 = 1 << 14 // evidence came from JSON/percent decoded view
	structFlagBodyOnly         int32 = 1 << 15 // requires LocBody + (httpOpaque|httpMultipart)
	structFlagPayloadSkip      int32 = 1 << 16 // skip on standalone payload_detect (HTTP-only constraint)
	structFlagRequireScalarVec int32 = 1 << 17 // require behaviorScalarVec(v) (no source/article/minJS suppression)
	structFlagRequireNoProse   int32 = 1 << 18 // also suppress when Dim2xSuppressProse > 0
	structFlagFormOnly         int32 = 1 << 19 // requires LocQuery or httpForm ('+' decoded as space)
	structFlagPathOnly         int32 = 1 << 20 // requires LocPath (leading '/' stripped before Base64)
)

type payloadSubIDs struct {
	uriAuth            ragel.SubMachineID
	uriRedir           ragel.SubMachineID
	regexDef           ragel.SubMachineID
	configLog          ragel.SubMachineID
	shortShellTail     ragel.SubMachineID
	docCtx             ragel.SubMachineID
	regionGrams        ragel.SubMachineID
	descriptorLiteral  ragel.SubMachineID
	qualifiedLabel     ragel.SubMachineID
	quantityLabel      ragel.SubMachineID
	scalarStream       ragel.SubMachineID
	scalarProveRare    ragel.SubMachineID
	scalarDecodedProve ragel.SubMachineID
	scalarBase64Prove  ragel.SubMachineID
	morphemeIsland     ragel.SubMachineID
	structCold         ragel.SubMachineID
	wireB64Cold        ragel.SubMachineID
}

type payloadDFAIDs struct {
	arithBrace ragel.DFAID
	arithParen ragel.DFAID
}

func trackTrimStats(st *ragel.StreamStats, isDec bool) *ragel.TrackTrimStats {
	if isDec {
		return &st.NormTrim
	}
	return &st.RawTrim
}

// A literal on a completed track can be rejected from its alphabet
// before a positional check. Only fold ASCII letters. In particular,
// case folding must not merge punctuation with bytes 32 positions away.
type trackLiteral struct {
	text string
	need [4]uint64
}

func newTrackLiteral(lower string) trackLiteral {
	return trackLiteral{text: lower, need: ragel.BuildByteSetMask(lower)}
}

func (t *trackLiteral) possible(m *[4]uint64) bool {
	const upper uint64 = (1<<26 - 1) << ('A' - 64)
	return t.need[0]&^m[0] == 0 && t.need[1]&^(m[1]|(m[1]&upper)<<32) == 0 &&
		t.need[2]&^m[2] == 0 && t.need[3]&^m[3] == 0
}

// Keep each vocabulary in its owning policy. The stream compiler owns
// alphabet compression, suffix closure, transitions and whole-view queries.
type miniMaskACPat struct {
	bit int
	lit string
}
type miniMaskAC struct{ *ragel.LiteralMask }

func newMiniMaskAC(pats []miniMaskACPat) *miniMaskAC {
	spec := make([]ragel.LiteralBit, len(pats))
	for i, p := range pats {
		spec[i] = ragel.LiteralBit{Bit: p.bit, Text: p.lit}
	}
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return &miniMaskAC{m}
}

func (ac *miniMaskAC) step(s uint16, b byte) (uint16, uint64, uint64) {
	return ac.Step(s, b)
}
func (ac *miniMaskAC) matches(b []byte) uint64 {
	out, _ := ac.Matches(b)
	return out
}
func (ac *miniMaskAC) matchesMasked(b []byte, m *[4]uint64) uint64 {
	out, _ := ac.MatchesMasked(b, m)
	return out
}
