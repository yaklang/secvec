//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

// The remaining spelling obligations are explicit. A collector never
// recomputes a prefix or starts a second whole-field vector. The bounded
// focus mode still has a distinct subspan and its own coordinate origin.
func (w *HTTPRegionWorkspace) outstandingRank(i int, raw []byte, sc *ragel.Scratch, late *pendingSpectrum, d *fieldProjectionDemand) {
	e, r := w.engine, &w.rankOutput
	plan := rankPlan{&e.flags, &e.slots, &e.regs, &e.ids, &e.primitiveFlags, e.prog.NumChains()}
	resumed := d != nil && d.started
	n := len(raw)
	in := rankInput{&sc.Stats, sc.Actions(), sc.ProjectLiterals(ragel.TrackRaw, sc.Stats.BytesTotal), sc.ProjectLiterals(ragel.TrackDecoded, sc.Stats.NormLen), sc.Coordinates(), w.embed.keepTypeEvidence}
	if !resumed {
		if !(d != nil && featureplan.Eager) && !w.refocus && w.audit.contentMin() == 0 {
			fx := w.fieldEffects(i, sc)
			var choice projectionChoice
			if d != nil && d.selected {
				choice = d.choice
			} else {
				choice = resolveMorphology(in.stats, fx, n, w.decodeLimit())
			}
			if choice != 0 && (choice.complete() || w.corroborateMorphology(i, raw, choice, fx)) {
				r.witness = segmentWitness{ready: true, decodedReady: true, morphologyOnly: true}
				r.summary = segmentSummary{}
				r.prepare(choice, in.stats, fx, rawHistogramEntropy(sc, n), late)
				return
			}
		}
		plan.open(r, &in, n, w.embed.docOuterJSON)
	}
	if n == 0 {
		r.seal()
		return
	}
	draft := &r.draft
	if draft.phase == rankContext {
		var context documentAnswers
		if !draft.context.empty() {
			context = documentContext(e, sc, raw, draft.context)
		}
		plan.bind(r, &in, &w.embed.operators, context)
	}
	q := &draft.frame
	src := raw
	if draft.phase == rankFocus {
		if d != nil && w.refocus && q.allowsFocus() {
			w.embed.cv = r.view
			src = w.embed.focusSegment(e, raw, &r.summary, true)
			if len(src) < n {
				w.resetPostC99Cache(i)
				w.refocused++
				q.width = len(src)
				in = rankInput{&sc.Stats, sc.Actions(), sc.ProjectLiterals(ragel.TrackRaw, sc.Stats.BytesTotal), sc.ProjectLiterals(ragel.TrackDecoded, sc.Stats.NormLen), sc.Coordinates(), w.embed.keepTypeEvidence}
			}
		}
		plan.emit(r, &in, rawHistogramEntropy(sc, q.width), late)
	}
	if draft.phase == rankClosedWitness || draft.phase == rankWitness {
		var wire *fieldProjections
		if len(src) == n {
			wire = w.wireProjection(&w.views.fields[i], in.stats)
		}
		if draft.phase == rankClosedWitness {
			if cm, ok := wire.literals(sc, ragel.TrackRaw, n).classicalView(src, 0, in.stats.RawByteMask, q.width, true, classicalExclusions(in.acts, ragel.TrackRaw, &e.flags), wire); !ok && cm.serialized == 0 {
				r.witness.ready, r.witness.decodedReady = true, true
			}
			r.seal()
			return
		}
		collectSelectedWitness(&r.witness, src, sc, &e.flags, wire, draft.need&needNarrowing != 0, draft.need&needRawClassical != 0, draft.need&needDerivedClassical != 0)
		q.consumeWitness(&r.witness, &r.value, &r.summary, in.stats)
		plan.afterWitness(r, &in, late)
	}
	if draft.phase == rankDocument {
		w.embed.cv = r.view
		doc := w.embed.collectDocumentEvidence(q, &e.flags, &e.ids, src, &r.value)
		plan.close(r, &in, doc, late)
	}
}
