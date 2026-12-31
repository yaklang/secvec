//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// reviewTrack is an owned reduction of one completed interpretation.
// Pooling a coordinate for ranking does not establish which track
// supplied it. An active fact in another field cannot complete this one.
type reviewTrack struct {
	bare, redirected, obfuscated, canary                            bool
	event, active, pseudo, direct, packed                           bool
	template, arithmetic, command, substitution, binary, expression bool
	hardCommand, timedCommand                                       bool
}

func (r *reviewTrack) capture(a *ragel.ActionFacts, t ragel.TrackKind, plan *embedRulesSpec, literals ragel.LiteralProjection, fenced bool) {
	if !a.Available(t) {
		return
	}
	ids, flags := &plan.ids, &plan.flags
	r.bare = a.Register(t, plan.regs.bareOpenRedirScore) > 0
	r.redirected = a.Chain(t, ids.openRedirect).Hits != 0
	r.obfuscated = a.Register(t, plan.regs.obfRedirRisk) > 0
	r.canary = a.Flag(t, flags.oastCanaryHost)
	event := a.Chain(t, ids.xssEventAttr)
	r.event = event.Hits != 0
	r.direct = a.Chain(t, ids.xssDirectCall).Hits != 0
	r.packed = a.Chain(t, ids.packerObfusc).Hits != 0
	r.expression = a.Chain(t, ids.sstiExprGadget).Hits != 0
	r.template = r.expression || a.Chain(t, ids.sstiReflect).Hits != 0
	r.command = a.Chain(t, ids.cmdShellExec).Hits != 0
	sub := a.Chain(t, ids.cmdSubshell)
	r.substitution = sub.Hits != 0
	r.binary = a.Chain(t, ids.cmdUnixDirect).Hits != 0
	proto := a.Chain(t, ids.xssPseudoProto)
	if fenced || a.FenceTransitions(t) != 0 {
		return
	}
	r.pseudo = proto.Unfenced != 0
	r.active = a.Flag(t, flags.hardXSS) || a.Chain(t, ids.xssScriptOpen).Unfenced != 0
	if !r.active && event.Unfenced != 0 {
		// The document mask is subscribed by the embedding program. Require
		// the markup and the event on the same spelling; no literal lookup.
		mask, ok := literals.Mask(projectionDocumentTerms.LiteralMask)
		r.active = ok && mask[0]&projectionFrame != 0
	}
	r.arithmetic = a.Slot(t, plan.slots.arithProbeScore) >= 90
	r.hardCommand = sub.Unfenced != 0 || a.Flag(t, flags.hardCmdUnix)
	r.timedCommand = a.Flag(t, flags.shellDelay)
}

// Only unambiguous, available tracks participate. These cues are
// inputs to the existing review policy, not independent decisions.
func (r *reviewTrack) project(dst *httpValueSlot, derived bool) {
	v, t := &dst.vector, &dst.tracks
	if v[Dim2xSubOpenRedirect] > 0 {
		dst.bare = dst.bare || r.bare
		dst.obfuscated = dst.obfuscated || r.obfuscated
		dst.redirect = dst.redirect || r.redirected
		dst.redirectWitness = dst.redirectWitness || r.redirected && r.obfuscated
		dst.canary = dst.canary || r.canary
	}
	if v[DimPrimXSSEventProto] > 0 || v[DimPrimXSSTagDOM] > 0 {
		dst.eventAttr = dst.eventAttr || r.event
		dst.activeTagSink = dst.activeTagSink || r.active || v[DimPrimXSSTagDOM] > 0 && r.pseudo
		t.blockPass = t.blockPass || r.direct || r.pseudo
	}
	if v[DimPrimTemplateExpr] > 0 || v[Dim2xSubSSTIEngine] > 0 {
		dst.template = dst.template || r.template
		dst.arithProbe = dst.arithProbe || r.arithmetic
		t.expression = t.expression || derived && r.expression
	}
	cmd := v[DimPrimCmdShellMeta] > 0 || v[DimPrimCmdBinOS] > 0
	if cmd || v[Dim2xSubCMDiUnix] > 0 {
		dst.hardSubshell = dst.hardSubshell || r.hardCommand
		dst.subshellCmd = dst.subshellCmd || r.hardCommand || r.timedCommand
	}
	if cmd && derived {
		t.command, t.subshell, t.binary = r.command, r.substitution, r.binary
	}
	if v[Dim2xEvasionPackerObfusc] > 0 && r.packed {
		t.blockPass = true
	}
}

// Account for every admitted occurrence before Top-K. Missing a veto in
// a sibling permits the review model to discard independent evidence.
// This is a review constraint, never a stand-alone alert.
func (s *httpValueScratch) recordReviewAnomaly(f *ragel.FieldFacts, loc ParamLocation, key httpKeyFacts) {
	if s.hardAnomaly && s.blockPass {
		return
	}
	st := &s.column.stats
	bad := f.Raw.Mask[0]&0xffffffff != 0 || f.Raw.Mask[1]>>63 != 0
	var normalized uint64
	if f.Derived.View != ragel.RawView {
		normalized = f.Derived.Mask[0] & 0xffffffff
		bad = bad || f.Derived.Mask[1]>>63 != 0
	}
	if s.column.width > 0 {
		bad = bad || st.NullBytes != 0 || st.Ctrls != 0 || !st.ValidUTF8
		if st.HasDecoded {
			bad = bad || !st.NormValidUTF8 || st.NormByteMask[1]>>63 != 0
			normalized |= st.NormByteMask[0] & 0xffffffff
		}
	}
	if !bad && normalized == 0 {
		return
	}
	s.blockPass = true
	var allowed uint64
	if loc == LocBody || loc == LocQuery || loc == LocCookie || loc == LocHeader && !key.has(useReserved) {
		allowed = 1<<'\t' | 1<<'\r' | 1<<'\n'
	}
	s.hardAnomaly = s.hardAnomaly || bad || normalized&^allowed != 0
}
