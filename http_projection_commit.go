//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// A hit occupies its original logical position. No raw lane, spellings,
// borrowed scratch or previous message are supplied by the scanner.
// Only the neutral prefix is shared. Ranking and peers are request local.
func (w *HTTPRegionWorkspace) commitPinnedProjection(i int) {
	w.batchStart = i + 1
	w.resetPostC99Cache(i)
	if m := &w.views.fields[i]; m.committedProjection {
		end := i + 1 + int(m.copies) + int(m.extraCopies)
		for j := i; j < end; j++ {
			if j != i {
				w.resetPostC99Cache(j)
			}
			w.batchStart = j + 1
			field := &w.views.fields[j]
			w.acceptProjection(j, &w.frame.batch.committed[field.projectionID-1])
		}
		m.copies, m.extraCopies = 0, 0
		return
	}
	var v PVec2x
	var window ragel.SyntaxWindow
	if q := w.headers.consume(i); q != nil {
		e := q.entry
		if w.sparseActive && e.zeroSignal {
			var source sparseProjection
			var detail *sparseProjection
			if w.needsSparseProjection(i) {
				copy(source.value[:88], e.prefix[:])
				source.window = e.window
				detail = &source
			}
			if w.collectGlobal && w.collectWindows {
				w.observeNeutralWindow(e.window)
			}
			w.commitZeroSignalValue(i, e.length, e.shape, e.fit, nil, nil, detail)
			if w.trace != nil {
				w.trace[i].InferredPlus = e.plus
				w.trace[i].NormalizedBytes = e.normalized
			}
			return
		}
		copy(v[:88], e.prefix[:])
		window = e.window
	} else {
		slot, hit := w.neutral.consume(i)
		if !hit {
			panic("secvec: missing pinned field projection")
		}
		e := w.neutral.prefix(slot)
		copy(v[:88], e.prefix[:])
		window = e.window
	}
	if slot := w.commitProjectedOutput(i, &v, ragel.RegionOutput{}, nil, window, nil, false, false, 0); slot >= 0 {
		f := w.frame.batch.slots[i]
		w.values.commit(slot, i, &v, f.loc, &w.views.fields[i], len(f.value), false, nil)
	}
	if w.context.active && w.context.securityReport.active && !w.views.fields[i].identifier {
		w.context.securityReport.field(w.frame.batch.slots[i], &w.views.fields[i], &v, nil, ragel.ActionFacts{}, nil)
	}
	if w.execution != nil {
		w.traceObservedOutput(i, ragel.RegionOutput{}, nil)
	}
}

func (w *HTTPRegionWorkspace) commitProjectedOutput(index int, v *PVec2x, out ragel.RegionOutput, st *ragel.StreamStats, window ragel.SyntaxWindow, pending *pendingSpectrum, decimal, neutral bool, risk float32) int {
	if ragel.WorkEnabled && w.work != nil {
		if f, ok := w.work.index(index); ok {
			w.work.add("commit-ranked", f.loc, f.view.End-f.view.Start)
		}
	}
	retained := -1
	f := w.frame.batch.slots[index]
	var score float32
	if m := &w.views.fields[index]; m.identifier {
		// Do not count a name as another value, a duplicate parameter
		// or an independent vote from the value model. A dotted label
		// alone cannot be a callback. A bare identifier is weaker than
		// the normal expansion threshold.
		w.totals.identifiers++
		w.totals.identifierBytes += len(f.value)
		m.shape, m.fit = fieldShape(v)
		m.risk = risk
		score = .01 + .02*risk
	} else {
		w.totals.observe(&w.views, index, f.loc, f.name, v, risk)
		if w.budget.business != nil {
			var acts ragel.ActionFacts
			if st != nil {
				acts = out.Actions()
			}
			w.business.fieldOutput(w, index, v, st, acts)
		}
		score = httpRegionScore(v, risk)
		if w.collectGlobal {
			if f.loc == LocCookie {
				w.activeCookieValues++
			}
			if decimal {
				w.aggregate.shape.decimal(v)
			} else {
				w.aggregate.shape.observe(&w.aggregate.evidence, &w.aggregate.hits, v, f.loc, risk, score, window, w.values.globalPeaks)
			}
		}
		score = rankFieldPrefix(w.ranker, v, score, st, pending)
	}
	if w.trace != nil || w.wireTrace != nil {
		w.traceField(index, score, risk)
		if st != nil && w.trace != nil {
			w.trace[index].InferredPlus = st.QueryPlusDecoded
			w.trace[index].NormalizedBytes = st.NormLen
		}
	}
	loc := locationIndex(f.loc)
	w.peak[loc] = max(w.peak[loc], score)
	if w.views.fields[index].identifier {
		if slot := w.identifiers.offer(index, score, v, window, st, pending); slot >= 0 {
			if w.content.mode != ContentOff {
				w.retainContentOutput(slot, index, out, v, st)
			}
			if w.semantic != nil {
				w.semantic.captureName(w, slot, index, st != nil)
			} else if w.structure != nil {
				w.structure.retain(slot, index, true)
			}
		}
		return -1
	}
	if w.context.active {
		if w.context.screen && risk < minHTTPValueRisk && score >= minHTTPValueRank && !neutral {
			w.context.unresolvedConflict = true
		}
		w.context.fieldAt(index, f, &w.views.fields[index], v, score, st)
	}
	if w.probe != nil && w.collectGlobal {
		if w.probe.useDense {
			if decimal {
				w.probe.denseGlobal.observeDecimal(v)
			} else {
				w.probe.denseGlobal.observeSelected(v, f.loc, risk, httpRegionScore(v, risk), window, nil)
			}
		}
		w.probe.offer(index, score, risk, len(f.value), &w.views.fields[index], v, window)
	}
	slot, ok := w.top.Offer(index, score)
	if ok {
		w.keptValues++
		if score < w.worstValueScore {
			w.worstValueScore = score
		}
	}
	if w.semantic != nil && w.semantic.values != nil {
		if ok {
			w.semantic.values.replace(w.semantic, slot)
		} else if st != nil {
			w.semantic.values.keep(w, -1, index, score)
		}
	}
	if ok {
		if slot < len(w.late) && w.late[slot].n != 0 {
			w.late[slot] = retainedSpectrum{}
		}
		if pending != nil && pending.n != 0 {
			if !w.delayKeys || w.values.active && (!w.values.filtering || risk >= minHTTPValueRisk) ||
				!w.saveSpectrum(slot, v, st, pending) {
				pending.finish(v, st)
			}
		}
		if w.semantic != nil {
			w.semantic.capture(w, slot, index, st != nil)
			if st != nil && w.semantic.values != nil {
				w.semantic.values.keep(w, slot, index, score)
			}
		} else if w.structure != nil {
			w.structure.retain(slot, index, false)
		}
		if w.content.mode != ContentOff {
			w.retainContentOutput(slot, index, out, v, st)
		}
		if slot == len(w.prefixes) {
			w.prefixes = append(w.prefixes, [88]float32{})
		}
		copy(w.prefixes[slot][:], v[:88])
		if w.values.active {
			retained = w.values.reserve(slot, risk)
		}
		if w.collectWindows {
			if slot == len(w.windows) {
				w.windows = append(w.windows, window)
			} else {
				w.windows[slot] = window
			}
		}
	}
	if index < w.sampling.active {
		w.sampling.retainOutput(w, index, out, v, st, slot, ok)
	}
	return retained
}

// Use the same ranking function for subscribed neutral prefixes and
// screened fields. Only the caller's deferred keys may be consumed.
func rankFieldPrefix(r *HTTPRegionRanker, v *PVec2x, score float32, st *ragel.StreamStats, pending *pendingSpectrum) float32 {
	if r == nil || len(r.trees) == 0 {
		return score
	}
	if pending == nil || pending.n == 0 {
		return r.rank(v[:88], score)
	}
	if p, ok := r.tryBandRank(v[:88], true); ok {
		return regionPriority(p, score)
	}
	if !r.canDeferSpectrum(v[:88]) {
		pending.finish(v, st)
	}
	return regionPriority(r.fullProbability(v[:88]), score)
}
