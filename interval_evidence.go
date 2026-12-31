package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/vecplan"
)

// intervalProof is detached before the action lane advances. Both offsets
// are in the original message, even for a transformed spelling.
type intervalProof struct {
	family string
	match  PayloadMatch
}

func localProof(ev ragel.IntervalDelivery, start, end int, decoded bool, family, role string) intervalProof {
	if start < 0 || start >= end || end > ev.Span.End-ev.Span.Start {
		return intervalProof{}
	}
	return intervalProof{family, PayloadMatch{
		Index: ev.Index, ByteStart: ev.Span.Start + start, ByteEnd: ev.Span.Start + end,
		DominantChain: role, Decoded: decoded, Localized: true,
	}}
}

// A complete scalar predicate can own the whole argument only. An
// attribute register, in contrast, owns its own bounded occurrence. Its
// producer has already mapped the two endpoints into raw coordinates.
func (z *payloadIntervals) localProof(ev ragel.IntervalDelivery, v *PVec2x) intervalProof {
	s, st := &z.seed.sum, &z.stats
	n := ev.Span.End - ev.Span.Start
	if ev.Parent.Status() != 0 || n <= 0 || n != st.BytesTotal || ev.Span.Start != s.span.Start ||
		ev.Span.End != s.span.End || ev.Span.Start < 0 || ev.Span.End > z.width || s.inCodeFence ||
		s.benignSerialized || (z.selected && z.best.Alert && z.best.Evidence.Index == ev.Index) {
		return intervalProof{}
	}
	a := ev.Parent.Results()
	reg, f := &z.plan.regs, &z.plan.flags
	attr := vecplan.AttributeRegisters{Start: reg.attributeStart, End: reg.attributeEnd}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if !a.Available(tr) {
			continue
		}
		if lo, hi := attr.RawSpan(a, tr, n); hi > lo {
			return localProof(ev, lo, hi, tr == ragel.TrackDecoded, ClassXSS, "active_attribute")
		}
	}
	if n != z.width || st.HasFences || st.NullBytes != 0 || v[Dim2xSuppressSourceCode] != 0 {
		return intervalProof{}
	}
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if !a.Available(tr) || a.FenceTransitions(tr) != 0 {
			continue
		}
		decoded := tr == ragel.TrackDecoded
		switch {
		case a.Flag(tr, f.numericPredicate):
			return localProof(ev, 0, n, decoded || st.HighBytes != 0, ClassSQLi, "numeric_predicate")
		case a.Flag(tr, f.numericOrdinals):
			return localProof(ev, 0, n, decoded || st.HighBytes != 0, ClassSQLi, "numeric_ordinals")
		case a.Flag(tr, f.templateProduct):
			return localProof(ev, 0, n, decoded || a.Flag(tr, f.templateFolded), ClassSSTI, "template_arithmetic")
		case a.Flag(tr, f.templateRuntime):
			return localProof(ev, 0, n, decoded || a.Flag(tr, f.templateFolded), ClassSSTI, "template_runtime")
		case a.Flag(tr, f.headerTransition):
			return localProof(ev, 0, n, decoded, ClassCRLF, "header_transition")
		}
	}
	arg := fielddecision.ArgumentFacts{
		Raw:        a.Register(ragel.TrackRaw, reg.scalarLaunch),
		Derived:    a.Register(ragel.TrackDecoded, reg.scalarLaunch),
		HasDerived: a.Available(ragel.TrackDecoded),
	}
	role, decoded := arg.Selected()
	if role != 0 && st.HighBytes == 0 {
		switch role {
		case fielddecision.CommandArgument:
			return localProof(ev, 0, n, decoded, ClassCMDi, "shell_command")
		case fielddecision.PipelineArgument:
			return localProof(ev, 0, n, decoded, ClassCMDi, "shell_pipeline")
		case fielddecision.ExpressionArgument:
			return localProof(ev, 0, n, decoded, ClassCMDi, "process_expression")
		case fielddecision.AddressArgument:
			return localProof(ev, 0, n, decoded, ClassCMDi, "command_address")
		}
	}
	return intervalProof{}
}

// A physical partition may straddle the end of a fence. The enclosing
// interval alone can neither prove nor rule out an active occurrence.
// Bind a complete region to the unfenced chain in the same raw lane.
func (z *payloadIntervals) documentWitness(ev ragel.IntervalDelivery) (intervalProof, bool) {
	s, st := &z.seed.sum, &z.stats
	miss := intervalProof{}
	if z.count < 2 || ev.Parent.Status() != 0 || s.benignSerialized || ev.Span.Start != s.span.Start || ev.Span.End != s.span.End || ev.Span.End-ev.Span.Start != st.BytesTotal || st.NullBytes != 0 {
		return miss, false
	}
	a, ids := ev.Parent.Results(), &z.plan.ids
	const lane = ragel.TrackRaw
	if !a.Available(lane) {
		return miss, false
	}
	switch ragel.ChainID(s.dominantChainID) {
	case ids.xssDangerTagSink, ids.xssBreakoutTag, ids.xssScriptOpen:
		span := uint32(a.Register(lane, z.plan.regs.activeMarkup))
		begin, end := int32(span>>16), int32(span&65535)
		chain := ragel.ChainID(s.dominantChainID)
		lo, hi := a.UnfencedSpan(lane, chain)
		if span == 0 || lo < begin || hi <= lo || hi > end || a.Chain(lane, chain).Unfenced == 0 {
			return miss, false
		}
		hit := locatePayload(ev, int(chain), begin, end, false, false)
		return intervalProof{ClassXSS, hit}, hit.Localized
	case ids.sqlUnionFrom:
		// A detached query reference must not absorb a live quoted argument.
		// Require two completed, overlapping productions outside all fences.
		f := &z.plan.flags
		if s.inCodeFence || !s.hardExploit || s.needleFromDecoded || st.QuotesSingle+st.QuotesDouble == 0 ||
			!a.Unfenced(lane, f.hardSQLCore) || !a.Unfenced(lane, f.hardSQLConfirm) ||
			a.Chain(lane, ids.sqlUnionFrom).Unfenced == 0 || a.Chain(lane, ids.sqlSelectFrom).Unfenced == 0 {
			return miss, false
		}
		lo, hi := a.UnfencedSpan(lane, ids.sqlUnionFrom)
		x, y := a.UnfencedSpan(lane, ids.sqlSelectFrom)
		if lo < 0 || x <= lo || x >= hi || y <= x {
			return miss, false
		}
		hit := locatePayload(ev, int(ids.sqlUnionFrom), lo, max(hi, y), false, false)
		return intervalProof{ClassSQLi, hit}, hit.Localized
	}
	return miss, false
}
