package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/asciispan"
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
	ids   payloadChainIDs
	flags payloadFlagIDs
	slots payloadSlotIDs
	regs  payloadRegIDs
	subs  payloadSubIDs
	dfas  payloadDFAIDs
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

// miniMaskAC is a zero-allocation, compile-time-built case-insensitive Aho-Corasick
// bitmask automaton used inside complex multi-branch TrackState lexers (such as
// defensive rule inspection and config/log classification) so literal recognition
// never performs secondary ScanStream passes or strings/bytes searches.
type miniMaskAC struct {
	alphaMap   [256]uint8
	alphaShift uint8
	trans      []uint16
	out0       []uint64
	out1       []uint64
}

type miniMaskACPat struct {
	bit int
	lit string
}

func newMiniMaskAC(pats []miniMaskACPat) *miniMaskAC {
	type node struct {
		next [256]int
		fail int
		o0   uint64
		o1   uint64
	}
	nodes := make([]node, 1, 128)
	for i := range nodes[0].next {
		nodes[0].next[i] = -1
	}
	var used [256]bool
	for _, p := range pats {
		if len(p.lit) == 0 {
			continue
		}
		cur := 0
		for i := 0; i < len(p.lit); i++ {
			// Pattern tables may be built before init populates asciiLowerLUT.
			c := toLowerASCII(p.lit[i])
			used[c] = true
			nx := nodes[cur].next[c]
			if nx < 0 {
				nx = len(nodes)
				nodes = append(nodes, node{})
				for j := range nodes[nx].next {
					nodes[nx].next[j] = -1
				}
				nodes[cur].next[c] = nx
			}
			cur = nx
		}
		if p.bit < 64 {
			nodes[cur].o0 |= uint64(1) << uint(p.bit)
		} else if p.bit < 128 {
			nodes[cur].o1 |= uint64(1) << uint(p.bit-64)
		}
	}

	var alphaMap [256]uint8
	var reps []byte
	// Class zero always resets the state. Its placeholder must never
	// enter the failure queue, even if a pattern has a literal NUL.
	reps = append(reps, 0)
	for b := 0; b < 256; b++ {
		if b >= 'A' && b <= 'Z' {
			continue
		}
		if used[b] {
			cls := uint8(len(reps))
			reps = append(reps, byte(b))
			alphaMap[b] = cls
			if b >= 'a' && b <= 'z' {
				alphaMap[b-'a'+'A'] = cls
			}
		}
	}
	numClasses := len(reps)
	var shift uint8 = 1
	for (1 << shift) < numClasses {
		shift++
	}
	stride := 1 << shift

	// Build failure links via BFS and materialize total goto transitions.
	queue := make([]int, 0, len(nodes))
	for _, rep := range reps[1:] {
		c := int(rep)
		nx := nodes[0].next[c]
		if nx >= 0 {
			nodes[nx].fail = 0
			queue = append(queue, nx)
		} else {
			nodes[0].next[c] = 0
		}
	}
	for head := 0; head < len(queue); head++ {
		r := queue[head]
		for _, rep := range reps[1:] {
			c := int(rep)
			u := nodes[r].next[c]
			if u >= 0 {
				f := nodes[nodes[r].fail].next[c]
				if f < 0 {
					f = 0
				}
				nodes[u].fail = f
				nodes[u].o0 |= nodes[f].o0
				nodes[u].o1 |= nodes[f].o1
				queue = append(queue, u)
			} else {
				nx := nodes[nodes[r].fail].next[c]
				if nx < 0 {
					nx = 0
				}
				nodes[r].next[c] = nx
			}
		}
	}

	ac := &miniMaskAC{
		alphaMap:   alphaMap,
		alphaShift: shift,
		trans:      make([]uint16, len(nodes)*stride),
		out0:       make([]uint64, len(nodes)),
		out1:       make([]uint64, len(nodes)),
	}
	for s := range nodes {
		ac.out0[s] = nodes[s].o0
		ac.out1[s] = nodes[s].o1
		row := s * stride
		for ci, rep := range reps[1:] {
			nx := nodes[s].next[rep]
			if nx < 0 {
				nx = 0
			}
			v := uint16(nx)
			if nodes[nx].o0 != 0 || nodes[nx].o1 != 0 {
				v |= 0x8000
			}
			ac.trans[row+ci+1] = v
		}
	}
	return ac
}

func (ac *miniMaskAC) step(state uint16, b byte) (uint16, uint64, uint64) {
	raw := ac.trans[(int(state)<<int(ac.alphaShift))|int(ac.alphaMap[b])]
	if raw < 0x8000 {
		return raw, 0, 0
	}
	nxt := raw & 0x7fff
	return nxt, ac.out0[nxt], ac.out1[nxt]
}

// matches collects the first 64 output bits of a compiled literal set
// in one pass. The lifetime and the alphabet are those of this view.
func (ac *miniMaskAC) matches(b []byte) (out uint64) {
	var state uint16
	for _, ch := range b {
		var bits uint64
		state, bits, _ = ac.step(state, ch)
		out |= bits
	}
	return
}

// literalSet is a whole-view consumer of the same automaton. States are
// private to a call. Store row offsets in place when the table fits in
// 16 bits, removing a dependent shift from every transition. Streaming
// observers keep their original state IDs and both output words.
type literalSet struct {
	*miniMaskAC
	ends   *asciispan.Pairs
	maxLen int
}

func newLiteralSet(pats []miniMaskACPat) *literalSet {
	ac := newMiniMaskAC(pats)
	if len(ac.trans) <= 1<<16 {
		for i, n := range ac.trans {
			ac.trans[i] = (n & 0x7fff) << ac.alphaShift
		}
	}
	set := &literalSet{miniMaskAC: ac}
	// A literal cannot end before its final pair. A compressed pair
	// table may over-admit, so only discard impossible prefix bytes.
	// Unsupported alphabets and single-byte patterns use the full DFA.
	var rows [256]uint64
	for _, p := range pats {
		n := len(p.lit)
		if n < 2 || p.lit[n-1] >= 128 || p.lit[n-2] >= 128 {
			return set
		}
		set.maxLen = max(set.maxLen, n)
		a, z := toLowerASCII(p.lit[n-2]), toLowerASCII(p.lit[n-1])
		pair := uint64(1) << (z & 63)
		if z >= 'a' && z <= 'z' {
			pair |= 1 << ((z - 32) & 63)
		}
		rows[a] |= pair
		if a >= 'a' && a <= 'z' {
			rows[a-32] |= pair
		}
	}
	if set.maxLen >= 2 {
		set.ends = asciispan.NewPairs(&rows)
	}
	return set
}

func (ac *literalSet) matches(b []byte) (out uint64) {
	if len(ac.trans) > 1<<16 {
		return ac.miniMaskAC.matches(b)
	}
	if ac.ends != nil && len(b) >= 64 {
		k, hits := ac.ends.Scan(b)
		if hits != 0 {
			k += bits.TrailingZeros32(hits) - 32
		}
		// The first still possible terminal starts at k. Preserve
		// enough of the preceding block for the longest literal.
		b = b[max(0, k+2-ac.maxLen):]
	}
	var offset uint16
	for _, ch := range b {
		offset = ac.trans[offset|uint16(ac.alphaMap[ch])]
		out |= ac.out0[offset>>ac.alphaShift]
	}
	return
}
