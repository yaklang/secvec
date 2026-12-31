package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"math/bits"
)

// A reference is narrower than a code-like passage. Every unfenced marker
// must have a corresponding complete, closed role in this same interval.
// These reductions contain no input, references to matcher state or vectors.
type citationKind uint8

const (
	noCitation citationKind = iota
	captionedRead
	inlineExamples
	formatArguments
	annotatedLiterals
)

type citationFacts struct {
	kind     citationKind
	repeated bool
}

func onlyChains(a ragel.ActionFacts, t ragel.TrackKind, allowed uint64) bool {
	for i, w := range a.ChainWords(t) {
		if i == 0 {
			w &^= allowed
		}
		for ; w != 0; w &= w - 1 {
			if a.Chain(t, ragel.ChainID(i*64+bits.TrailingZeros64(w))).Unfenced > 0 {
				return false
			}
		}
	}
	return true
}

func classifyCitation(plan *payloadActions, a ragel.ActionFacts, st *ragel.StreamStats) citationFacts {
	const raw = ragel.TrackRaw
	if st.HasFences || st.NullBytes != 0 || st.B64Len != 0 || st.BidiMarkHits != 0 || !st.ValidUTF8 || !a.Available(raw) {
		return citationFacts{}
	}
	slots, id := &plan.slots.citations, &plan.ids
	n := func(slot ragel.SlotID) int { return int(a.Slot(raw, slot)) }
	hits := func(c ragel.ChainID) int { return int(a.Chain(raw, c).Unfenced) }
	if k := n(slots.Sample); k >= 2 && n(slots.Label) == k && n(slots.Body) == k && st.RawTrim.TrimNewlines+1 == 3*k &&
		n(slots.Special) == 1 && n(slots.QuotedSpecial) == 1 && !st.HasDecoded &&
		a.Flag(raw, plan.flags.annotatedLiterals) && onlyChains(a, raw, 1<<id.cmdWinPS|1<<id.cmdShellExec) {
		return citationFacts{kind: annotatedLiterals}
	}
	if st.HasDecoded {
		return citationFacts{}
	}
	if k := n(slots.Format); k >= 2 && n(slots.Opening) == 2*k && st.Freq[':']+st.Freq['='] != 0 &&
		st.QuotesDouble >= k*2 && !a.Flag(raw, plan.flags.templateOperand) && a.Slot(raw, plan.slots.arithProbeScore) == 0 &&
		hits(id.sstiReflect) == k && hits(id.sstiExprGadget) <= k && onlyChains(a, raw, 1<<id.sstiExprGadget|1<<id.sstiReflect) {
		return citationFacts{kind: formatArguments}
	}
	tools, headings := n(slots.Lookup), n(slots.Case)
	if tools+headings == 0 || tools+headings > 8 || tools != hits(id.cmdShellExec) || headings != hits(id.sqlErrorSys) {
		return citationFacts{}
	}
	allowed := uint64(1)<<id.cmdShellExec | 1<<id.sqlErrorSys
	if hits(id.sqlSelectFrom) > 0 {
		// A second SELECT must be a separate closed caption or simple
		// read, in either order. A third read invalidates the proof.
		if tools == 0 && headings == 1 && n(slots.QueryCaption) == 1 && n(slots.Read) <= 2 &&
			n(slots.Read) == 1+n(slots.ReadCaption)+n(slots.ReadRow) &&
			onlyChains(a, raw, allowed|1<<id.sqlSelectFrom) {
			return citationFacts{kind: captionedRead}
		}
		return citationFacts{}
	}
	if n(slots.Invocation) == tools && n(slots.Heading) == headings && n(slots.Read) == 0 && onlyChains(a, raw, allowed) {
		return citationFacts{kind: inlineExamples, repeated: tools+headings >= 2}
	}
	return citationFacts{}
}

func (c citationFacts) reference(m *segmentSummary, p *Prediction) bool {
	if m.inCodeFence || m.needleFromDecoded || m.dominantChainID < 0 {
		return false
	}
	switch c.kind {
	case captionedRead:
		return !m.hardExploit && p.IsAttack && p.Label == ClassSQLi
	case inlineExamples:
		return !m.hardExploit && (!p.IsAttack || p.Label == ClassSQLi || p.Label == ClassCMDi) &&
			(c.repeated || m.docArticleSignal >= .40)
	case annotatedLiterals:
		return p.Label == ClassCMDi
	case formatArguments:
		return p.Label == ClassSSTI
	}
	return false
}
