//go:build minirehs_regions

package secvec

// DetectResultWithCandidatesInto returns the ordinary result plus any
// family scores and field signals observed while producing that result.
// All diagnostics are detached, including after the workspace is reused.
func (d *HTTPDetector) DetectResultWithCandidatesInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, input HTTPInputState) (CandidateResult, error) {
	if w != nil {
		w.beginFamilies()
		defer w.endFamilies()
	}
	r, err := d.DetectResultInto(raw, cfg, profile, w, input)
	if err != nil {
		return CandidateResult{DetectionResult: r}, err
	}
	return w.candidateResult(r), nil
}

// ShadowResultWithCandidatesInto preserves the exact detector and shadow
// contracts of ShadowResultInto. Only the first result borrows storage.
func (d *HTTPDetector) ShadowResultWithCandidatesInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, input HTTPInputState) (HTTPDetection, HTTPShadowDecision, CandidateResult, error) {
	if w != nil {
		w.beginFamilies()
		defer w.endFamilies()
	}
	r, shadow, out, err := d.ShadowResultInto(raw, cfg, profile, w, input)
	if err != nil {
		return r, shadow, CandidateResult{DetectionResult: out}, err
	}
	return r, shadow, w.candidateResult(out), nil
}

// Retain only score rows and classifier metadata, never input bytes.
// The dormant workspace has no trace and pays no allocation cost.
func (w *HTTPRegionWorkspace) beginFamilies() {
	if w.familyScratch == nil {
		w.familyScratch = new(familyTrace)
	}
	w.families = w.familyScratch
}

func (w *HTTPRegionWorkspace) endFamilies() {
	t := w.families
	heads := t.heads[:0]
	if cap(heads) > 64 {
		heads = nil
	}
	*t = familyTrace{heads: heads}
	w.families = nil
}

// Inspect only the already selected vectors of ordinary value fields.
// Keep distinct locations, never combine their coordinates into a score.
func (w *HTTPRegionWorkspace) observeFamilySignals(regions []HTTPRegion) {
	for i := range regions {
		v := &regions[i]
		if v.Identifier || uint(v.Index) >= uint(len(w.views.fields)) || v.Vector[DimHTTPParamIncomplete] != 0 {
			continue
		}
		m := &w.views.fields[v.Index]
		if !morphemeParameter(v.Location, m) || m.conflict || m.truncated || m.broken {
			continue
		}
		w.families.observeSignals((*PVec2x)(&v.Vector), v.Index, v.Location)
	}
}

func (w *HTTPRegionWorkspace) candidateResult(out DetectionResult) CandidateResult {
	t := w.families
	r := t.result(out)
	if !out.Alert || !out.Coverage.Complete {
		return r
	}
	for _, h := range t.heads {
		if !h.recovered || h.items[0].Family == out.Family || uint(h.index) >= uint(len(w.views.fields)) {
			continue
		}
		m := &w.views.fields[h.index]
		a := m.island
		if a.family() != h.items[0].Family || !morphemeParameter(h.loc, m) || m.conflict || m.truncated || m.broken {
			continue
		}
		s := FamilyWitness{FamilyCandidate: h.items[0], FieldIndex: h.index, Location: h.loc, Decoded: a.decoded}
		if h.index < len(w.resultSpans) {
			p := w.resultSpans[h.index]
			if a.wire {
				p = HTTPFieldSpan{0, out.Coverage.InputBytes}
			}
			if p.Start >= 0 && p.End <= out.Coverage.InputBytes && a.start < a.end && int(a.end) <= p.End-p.Start {
				s.Start, s.End = p.Start+int(a.start), p.Start+int(a.end)
			}
		}
		r.Witnesses = append(r.Witnesses, s)
		if len(r.Witnesses) == familyLimit {
			break
		}
	}
	return r
}
