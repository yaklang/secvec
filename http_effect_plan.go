//go:build minirehs_regions

package secvec

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fielddecision"
)

// Field action subscriptions are compiled with the owning engine. Never
// bind a synthetic or independently compiled engine to another one's IDs.
func compileHTTPFieldEffects(e *payloadRulesEngine) *ragel.EffectPlan {
	f, r := &e.flags, &e.regs
	const views = ragel.TrackMaskRaw | ragel.TrackMaskDecoded
	p, err := ragel.CompileEffectPlan(
		ragel.EffectGroup{Output: morphologyBoolLit, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphBoolLit}},
		ragel.EffectGroup{Output: morphologyPureInt, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphPureInt}},
		ragel.EffectGroup{Output: morphologyPureFloat, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphPureFloat}},
		ragel.EffectGroup{Output: morphologyPureAlpha, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphPureAlpha}},
		ragel.EffectGroup{Output: morphologyCleanIdent, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphCleanIdent}},
		ragel.EffectGroup{Output: morphologyStandardUUID, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphStandardUUID}},
		ragel.EffectGroup{Output: morphologyPureHex, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphPureHex}},
		ragel.EffectGroup{Output: morphologyTrailingDotJWT, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphTrailingDotJWT}},
		ragel.EffectGroup{Output: morphologyJWTBody, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphJWTBody}},
		ragel.EffectGroup{Output: morphologyApostropheProse, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.morphApostropheProse}},
		ragel.EffectGroup{Output: morphologyStructJSONRich, Tracks: views, Flags: []ragel.FlagID{f.morphStructJSONRich}},
		ragel.EffectGroup{Output: morphologyStructJSONBare, Tracks: views, Flags: []ragel.FlagID{f.morphStructJSONBare}},
		ragel.EffectGroup{Output: morphologyFormKV, Tracks: views, Flags: []ragel.FlagID{f.morphFormKV}},
		ragel.EffectGroup{Output: morphologySingleCleanKV, Tracks: views, Flags: []ragel.FlagID{f.morphSingleCleanKV}},
		ragel.EffectGroup{Output: morphologyCleanEmail, Tracks: views, Flags: []ragel.FlagID{f.morphCleanEmail}},
		ragel.EffectGroup{Output: morphologyCleanTimestamp, Tracks: views, Flags: []ragel.FlagID{f.morphCleanTimestamp}},
		ragel.EffectGroup{Output: morphologySchemeHTTP, Tracks: views, Flags: []ragel.FlagID{f.uriSchemeHTTP}},
		ragel.EffectGroup{Output: morphologyCleanPath, Tracks: views, Flags: []ragel.FlagID{f.cleanSingleSlashPath}},
		ragel.EffectGroup{Output: morphologyDoubleSlash, Tracks: views, Flags: []ragel.FlagID{f.trimPfxDoubleSlash}},
		ragel.EffectGroup{Output: morphologySchemeStd6, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.uriSchemeStd6}},
		ragel.EffectGroup{Output: morphologyPathLead, Tracks: ragel.TrackMaskRaw, Flags: []ragel.FlagID{f.uriPathLead}},
		ragel.EffectGroup{Output: fielddecision.ProjectionFull, Tracks: views, SlotSet: e.wordSlots, ChainActivity: true},
		ragel.EffectGroup{Output: fielddecision.ProjectionText, Tracks: views, FlagSet: e.textReject},
		ragel.EffectGroup{Output: fielddecision.Shape, Tracks: views, FlagSet: e.wordReject},
		ragel.EffectGroup{Output: fielddecision.Reject, Tracks: views, FlagSet: sparseTextRejectFlags(e)},
		ragel.EffectGroup{Output: fielddecision.SlotOrChain, Tracks: views, SlotSet: sparseThreatSlotMask(&e.slots), ChainActivity: true},
		ragel.EffectGroup{Output: fielddecision.URL, Tracks: views, Regs: []ragel.RegID{r.obfSSRFRisk, r.obfRedirRisk, r.bareOpenRedirScore}},
		ragel.EffectGroup{Output: fielddecision.Executable, Tracks: views, Flags: []ragel.FlagID{f.httpExecutable}},
		ragel.EffectGroup{Output: fielddecision.Header, Tracks: ragel.TrackMaskAll, Flags: []ragel.FlagID{f.headerTransition}},
		ragel.EffectGroup{Output: fielddecision.Native, Tracks: ragel.TrackMaskAll, Flags: []ragel.FlagID{f.nativeWord, f.nativeBinding}},
		ragel.EffectGroup{Output: fielddecision.Program, Tracks: ragel.TrackMaskAll, Flags: []ragel.FlagID{f.templateRuntime, f.sliceProgram}},
		ragel.EffectGroup{Output: fielddecision.Launch, Tracks: views, Regs: []ragel.RegID{r.scalarLaunch}},
		ragel.EffectGroup{Output: fielddecision.Markup, Tracks: ragel.TrackMaskRaw, Regs: []ragel.RegID{r.activeMarkup}},
		ragel.EffectGroup{Output: fielddecision.Markup, Tracks: views, Regs: []ragel.RegID{r.attributeEnd}},
		ragel.EffectGroup{Output: fielddecision.Interrupted, Tracks: views, Flags: []ragel.FlagID{f.interruptedClause}},
		ragel.EffectGroup{Output: fielddecision.Secondary, Tracks: ragel.TrackMaskBase64, Flags: []ragel.FlagID{f.javaSerMagic}, ChainWord: true},
		ragel.EffectGroup{Output: fielddecision.ClassicalEncoded, Tracks: views, Flags: []ragel.FlagID{f.classicalEncoded}},
		ragel.EffectGroup{Output: fielddecision.ClassicalAuthority, Tracks: views, Flags: []ragel.FlagID{f.classicalAuthority}},
		ragel.EffectGroup{Output: fielddecision.ClassicalExpression, Tracks: views, Flags: []ragel.FlagID{f.classicalExpr}},
		ragel.EffectGroup{Output: fielddecision.ClassicalObject, Tracks: views, Flags: []ragel.FlagID{f.classicalObject}},
		ragel.EffectGroup{Output: fielddecision.ClassicalMarkup, Tracks: views, Flags: []ragel.FlagID{f.classicalMarkup}},
	)
	if err != nil {
		panic(err)
	}
	return p
}

var defaultHTTPFieldEffects = sync.OnceValue(func() *ragel.EffectPlan { return compileHTTPFieldEffects(getRulesEngine()) })

func fieldEffects(v ragel.EffectOutput) fielddecision.Effects {
	return fielddecision.Effects{Raw: v.Raw, Decoded: v.Decoded, Base64: v.Base64, Known: v.Valid&ragel.TrackMaskRaw != 0, HasDecoded: v.Valid&ragel.TrackMaskDecoded != 0, Zero: v.ZeroDecision}
}

// The compatibility scan may still serve other roles. Both modes use the
// same compiled plan. Only the current lane can resolve receipt by index.
func (w *HTTPRegionWorkspace) fieldEffects(index int, sc *ragel.Scratch) fielddecision.Effects {
	current := sc == w.embed.sc && w.postCache.index == index
	if current && w.postCache.effects.Known {
		return w.postCache.effects
	}
	if w.effectPlan == nil {
		w.effectPlan = compileHTTPFieldEffects(w.engine)
	}
	x := fieldEffects(w.effectPlan.Project(sc))
	if current {
		w.postCache.effects = x
	}
	return x
}

func (w *HTTPRegionWorkspace) allowURLFieldEffects(index int, sc *ragel.Scratch) bool {
	_, _, ok := w.fieldEffects(index, sc).Sparse(true)
	return ok
}

func absentEffects(v fielddecision.Effects, decoded, shape bool) (absent classicalPlan) {
	m := v.Classical(decoded, shape)
	if m&fielddecision.ClassicalEncoded == 0 {
		absent |= checkEncoded
	}
	if m&fielddecision.ClassicalAuthority == 0 {
		absent |= checkAuthority
	}
	if m&fielddecision.ClassicalExpression == 0 {
		absent |= checkExpression
	}
	if m&fielddecision.ClassicalObject == 0 {
		absent |= checkStructure
	}
	if m&fielddecision.ClassicalMarkup == 0 {
		absent |= checkMarkupAuth
	}
	return absent
}
