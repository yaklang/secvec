//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	fd "github.com/yaklang/secvec/internal/fielddecision"
	"github.com/yaklang/secvec/vecplan"
	"sync"
)

// Admission is a property of a committed, full-width delivery. All masks
// refer to the program that supplied the actions, including secondary
// tracks. Refocusing or a different decode budget requires another policy.
type morphologyPlan struct {
	reduction *ragel.RegionReduction[*ragel.ColumnFormReader]
	effects   *ragel.EffectPlan
	p         *payloadActions
}

var morphologySubscription = sync.OnceValues(func() (*morphologyPlan, error) {
	prog, _ := declaredPayload()
	p, err := standaloneActions()
	if err != nil {
		return nil, err
	}
	grammar, err := vecplan.MorphologyForms(maxPendingRaw)
	if err != nil {
		return nil, err
	}
	reduction, err := ragel.CompileRegionReduction(0, grammar.Reader)
	if err != nil {
		return nil, err
	}
	const visible = ragel.TrackMaskRaw | ragel.TrackMaskDecoded
	flags := &p.flags
	effects, err := ragel.CompileEffectPlan(
		ragel.EffectGroup{Tracks: visible, Output: fd.Shape, FlagSet: prog.DecisionFlags(wordRejectFlags(flags))},
		ragel.EffectGroup{Tracks: visible, Output: fd.ProjectionText, FlagSet: prog.DecisionFlags(textRejectFlags(flags))},
		ragel.EffectGroup{Tracks: visible, Output: fd.ProjectionFull, SlotSet: wordSlotMask(&p.slots), ChainActivity: true},
		ragel.EffectGroup{Tracks: ragel.TrackMaskBase64, Output: fd.Secondary, Flags: []ragel.FlagID{flags.javaSerMagic}, ChainActivity: true},
	)
	if err != nil {
		return nil, err
	}
	return &morphologyPlan{reduction, effects, p}, nil
})

type morphologyColumn struct {
	actions ragel.FlowActions
	forms   uint64
	known   bool
	limits  int
	effects fd.Effects
}

func (p *morphologyPlan) commit(a ragel.FlowActions, forms ragel.ColumnFormsResult, limit int) morphologyColumn {
	st := a.Statistics()
	x := a.Effects(p.effects)
	required := ragel.TrackMaskRaw
	if st.HasDecoded {
		required |= ragel.TrackMaskDecoded
	}
	if st.B64Len > 0 {
		required |= ragel.TrackMaskBase64
	}
	ok := forms.Status == 0 && forms.Width == st.BytesTotal && a.Status() == 0 && x.Valid&required == required
	return morphologyColumn{actions: a, forms: forms.Forms, known: ok, limits: limit, effects: fd.Effects{Raw: x.Raw, Decoded: x.Decoded, Base64: x.Base64, Known: ok, HasDecoded: st.HasDecoded, Zero: x.ZeroDecision}}
}
func (c *morphologyColumn) singlePercent() (bool, bool) {
	if !c.known {
		return false, false
	}
	st := c.actions.Statistics()
	full := c.limits <= 0 || st.BytesTotal <= c.limits
	return full && st.HasDecoded && st.URLEncBytes > 0 && st.NormHighBytes == 0 && st.HTMLEntCount == 0 && st.NestedLayers <= 1 && c.forms&vecplan.ColumnLiteralPercent != 0, true
}

func (p *morphologyPlan) project(c morphologyColumn, word, delay, focus bool, witness *segmentWitness) (v PVec2x, keys ProjectionKeys, ok bool) {
	*witness = segmentWitness{}
	if !c.known || focus {
		return
	}
	a := c.actions
	st := a.Statistics()
	n := st.BytesTotal
	rawShape, derivedShape, ready := c.effects.Ranked(st.HasDecoded)
	if !ready || n < 1 || n > maxPendingRaw || c.limits > 0 && n > c.limits || st.HighBytes != 0 || st.Ctrls != 0 || st.Backslashes != 0 || c.forms&(vecplan.ColumnRecordType|vecplan.ColumnJump) != 0 {
		return
	}
	if word && (c.forms&vecplan.ColumnProduct == 0 || rawShape || derivedShape || st.HasDecoded || st.B64Len > 0) {
		return
	}
	if st.NormHighBytes > 0 {
		if !st.SingleLayerURL || !st.NormValidUTF8 || st.NormLetterBytes != st.NormHighBytes || n > 256 {
			return
		}
	} else if c.forms&vecplan.ColumnUnsafeEscape != 0 {
		return
	}
	if st.NormByteMask[0]&1 != 0 || maskHas(&st.RawByteMask, '#') || maskHas(&st.NormByteMask, '#') {
		return
	}
	act := a.Results()
	flags := &p.p.flags
	if act.AnyFlag(flags.highRiskSSRF) || act.AnyFlag(flags.internalSSRFHost) || act.AnyFlag(flags.openRedirHint) || act.AnyFlag(flags.javaSerMagic) || act.AnyFlag(flags.trimSufDoubleDash) {
		return
	}
	sp := SegmentSpan{Kind: SegKindPlain, End: n}
	in := p.p.inputs(&st, act)
	sum, _ := in.summarize(sp, 0, false, a.Coordinates())
	cv := canonicalView{}
	cv.syncFromStats(&st)
	q := vectorFrame{frameInputs: frameInputs{whole: n, segment: n, width: n, profile: SensitivityBalanced, unclosed: st.LexUnclosedQuote, imbalance: st.LexBracketImb}}
	var cols operatorColumns
	q.scores, q.pairs = q.prepare(&in, &cv, sp, &sum, false, false, &cols)
	if !q.zeroChains {
		return
	}
	pi := primitiveInput{forms: p.p.numbers.forms, stats: &st, cv: &cv, flags: flags, regs: &p.p.regs, ids: &p.p.ids, independent: &p.p.independent, actions: act.Scalars(), docTerms: documentOperandsFrom(a.Literals(ragel.TrackRaw))}
	var pending *pendingSpectrum
	var storage pendingSpectrum
	if delay {
		pending = &storage
	}
	h := shannonEntropyMasked(&st.Freq, &st.RawByteMask, n)
	if !q.coordinates(&pi, &p.p.slots, h, &sum, &v, pending) {
		if q.wantsWitness(&sum) {
			var checked segmentWitness
			raw := observedTerms(a.Literals(ragel.TrackRaw))
			if raw.narrowing(&st) && st.Narrowing.Count > 0 {
				if !st.Narrowing.HasText {
					return
				}
				if _, hit := evaluateGhostNarrowing(st.Narrowing, false, true); hit {
					return
				}
			}
			if raw.vectorWitness(n, &st.RawTrim, &st.RawByteMask, st.URLEncBytes, act, ragel.TrackRaw, flags, a, &checked) || checked.rawOK {
				return
			}
			if st.HasDecoded && st.NormLen > 0 && observedTerms(a.Literals(ragel.TrackDecoded)).vectorWitness(st.NormLen, &st.NormTrim, &st.NormByteMask, st.URLEncBytes, act, ragel.TrackDecoded, flags, a, &checked) || checked.decodedOK {
				return
			}
		}
		q.finish(&pi, &p.p.slots, q.documentScores(&pi, &sum, &v), &sum, &v, pending)
	}
	finalizeSingleSegmentGenre(&v, &sum, SensitivityBalanced)
	if maxParamSlotAttack(&v) != 0 {
		return
	}
	if delay {
		keys = ProjectionKeys{Width: storage.n, Normalized: storage.normalized, Merge: storage.merge, View: storage.deferred}
	}
	*witness = segmentWitness{ready: true, morphologyOnly: true}
	return v, keys, true
}

// A track cannot discharge a sibling field. Require the declared spelling,
// counters and physical ownership before considering independent signals.
func (p *morphologyPlan) behavior(a ragel.ActionFacts, st *ragel.StreamStats, v *PVec2x, tr ragel.TrackKind, mask *[4]uint64, width int, first byte, loc ParamLocation, name string, m *httpFieldMeta) (HTTPBehavior, bool) {
	if !a.Available(tr) || name == "" || m == nil || m.component != httpValueOnly || m.truncated || tr > ragel.TrackDecoded {
		return 0, false
	}
	n, bits, edge := st.BytesTotal, &st.RawByteMask, st.RawTrim.FirstByte
	if tr == ragel.TrackDecoded {
		if !st.HasDecoded {
			return 0, false
		}
		n, bits, edge = st.NormLen, &st.NormByteMask, st.NormTrim.FirstByte
	}
	if width != n || *mask != *bits || edge != first {
		return 0, false
	}
	f := &p.p.flags
	switch {
	case a.Flag(tr, f.callbackEndpoint):
		return HTTPBehaviorCallback, true
	case a.Flag(tr, f.hardCmdWin) || a.Flag(tr, f.hardCmdUnix):
		return HTTPBehaviorCommand, true
	case a.Flag(tr, f.hardSQLCore) || a.Flag(tr, f.hardSQLConfirm):
		return HTTPBehaviorSQL, true
	case a.Flag(tr, f.hardXSS):
		return HTTPBehaviorActiveMarkup, true
	case a.Flag(tr, f.hardXXE):
		return HTTPBehaviorExternalEntity, true
	case a.Flag(tr, f.highRiskSSRF):
		return HTTPBehaviorSSRF, true
	case a.Flag(tr, f.javaSerMagic):
		return HTTPBehaviorDeserialization, true
	case loc == LocHeader && maskHas(bits, '\r') && maskHas(bits, '\n'):
		return HTTPBehaviorHeaderBoundary, true
	}
	return 0, maxParamSlotAttack(v) == 0
}
