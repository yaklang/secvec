package secvec

import "github.com/yaklang/minirehs/ragel"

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
	ids      payloadChainIDs
	flags    payloadFlagIDs
	slots    payloadSlotIDs
	regs     payloadRegIDs
	subs     payloadSubIDs
	dfas     payloadDFAIDs
	reactive reactiveMorphemeSpec
}

type payloadRegIDs struct {
	uriAuthorityEnd             ragel.RegID
	classHeader, streamHeader   bindingRegisters
	attributeStart              ragel.RegID
	attributeEnd                ragel.RegID
	scriptEnd, activeMarkup     ragel.RegID
	displayExpression           ragel.RegID
	reportQuery                 ragel.RegID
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
}

type payloadSubIDs struct {
	uriAuth        ragel.SubMachineID
	uriRedir       ragel.SubMachineID
	regexDef       ragel.SubMachineID
	configLog      ragel.SubMachineID
	shortShellTail ragel.SubMachineID
	docCtx         ragel.SubMachineID
	regionGrams    ragel.SubMachineID
}

type payloadDFAIDs struct {
	arithBrace ragel.DFAID
	arithParen ragel.DFAID
}

func trackHasByte(sc *ragel.Scratch, tr ragel.TrackKind, b byte) bool {
	if tr == ragel.TrackDecoded {
		return (sc.Stats.NormByteMask[b>>6] & (uint64(1) << (b & 63))) != 0
	}
	return (sc.Stats.RawByteMask[b>>6] & (uint64(1) << (b & 63))) != 0
}

func trackTrimStats(st *ragel.StreamStats, isDec bool) *ragel.TrackTrimStats {
	if isDec {
		return &st.NormTrim
	}
	return &st.RawTrim
}

func trackCharCounts(st *ragel.StreamStats, isDec bool) (alphas, digits, vowels, blanks, spaces, newlines, slashes, highBytes, symbols int, validUTF8 bool) {
	if isDec {
		return st.NormAlphas, st.NormDigits, st.NormVowels, st.NormBlanks, st.NormSpaces, st.NormNewlines, st.NormSlashes, st.NormHighBytes, st.NormSymbols, st.NormValidUTF8
	}
	blanks = st.Spaces - st.WeirdSpaces
	if blanks < 0 {
		blanks = 0
	}
	return st.Alphas, st.Digits, st.Vowels, blanks, st.Spaces, int(st.Freq['\n']), st.Slashes, st.HighBytes, st.Symbols, st.HighBytes == 0 || st.ValidUTF8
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
