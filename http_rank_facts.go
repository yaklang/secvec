//go:build minirehs_regions

package secvec

// Keep just the facts that survive selection, indexed by the same physical
// slots as httpStructures. Neither names nor field bytes belong here.
type rankObservations struct {
	active        bool
	current       structureDomain
	values, names []rankStorage
}
type rankStorage struct {
	storage *StructureObservation
	present bool
}

func (h *httpStructures) keepFacts(slot, index int, name bool) {
	d := &h.replay
	pool := &d.values
	if name {
		pool = &d.names
	}
	for len(*pool) <= slot {
		*pool = append(*pool, rankStorage{})
	}
	record := &(*pool)[slot]
	record.present = false
	if h.index != index || d.current.index != index {
		return
	}
	if record.storage == nil {
		record.storage = new(StructureObservation)
	}
	record.present = record.storage.Capture(StructureFacts{
		domain: d.current, syntax: h.facts, readings: h.readings,
	})
}

func (w *HTTPRegionWorkspace) keepStructures() func() {
	h := w.structure
	if h == nil {
		return nil
	}
	h.replay.active = true
	return func() { h.replay.active = false }
}

// bindRanks consumes the final sort without another lookup by field name.
// Slots are local to a lane. Disjoint value and identifier ranks may both
// refer to slot zero.
func (w *HTTPRegionWorkspace) bindRanks(fields []HTTPRegion) []httpRankInput {
	clear(w.rankInputs)
	w.rankInputs = w.rankInputs[:0]
	for i := range fields {
		v := &fields[i]
		w.rankInputs = append(w.rankInputs, httpRankInput{score: v.Rank, window: v.Window, identifier: v.Identifier})
	}
	h := w.structure
	if h == nil || !h.replay.active {
		return w.rankInputs
	}
	ranked := w.top.Finish()
	for j := range fields {
		ranks, pool, k := ranked, h.replay.values, j
		// An inline name can be resolved by its enclosing context
		// after admission. Only the trailing lane has its own slot pool.
		if j >= len(ranked) {
			k -= len(ranked)
			ranks, pool = w.identifiers.top.Finish(), h.replay.names
		}
		if uint(k) >= uint(len(ranks)) {
			continue
		}
		slot := ranks[k].Slot
		if uint(slot) >= uint(len(pool)) || !pool[slot].present {
			continue
		}
		r := &w.rankInputs[j]
		r.structure = pool[slot].storage
		o := h.options.Track
		r.joint = o.FieldProfile && o.Sequence && o.MarkupRelations && o.SQLRelations
	}
	return w.rankInputs
}

// Structure returns the committed syntax of a retained field by zero-based
// rank. It is absent for scalars and when no structure was subscribed or
// delivered. Its lifetime follows the enclosing inspection.
func (f *HTTPInspectionFacts) Structure(i int) (StructureFacts, bool) {
	if f == nil || uint(i) >= uint(len(f.ranks)) || i >= len(f.fields) || f.ranks[i].structure == nil {
		return StructureFacts{}, false
	}
	data := f.ranks[i].structure.Facts()
	index, ok := f.fields[i].Index()
	if !ok || !data.domain.field || data.domain.index != index {
		return StructureFacts{}, false
	}
	return data, true
}

// HTTPRankProjection contains the separate field and profile coordinates
// and both readings of the joint vector. Rank is one-based. A projection
// does not confer eligibility to score an incomplete field.
type HTTPRankProjection struct {
	Index, Rank                     int
	Identifier, Hypothesis, Limited bool
	Wire                            [128]float32
	Profile                         [88]float32
	Joint, Original                 HTTPJointVector
}

// ProjectRankInto materializes both model inputs without a scanner. Install
// JointRankStructure before InspectFactsInto. An absent subscription or
// missing observation leaves dst untouched.
func (f *HTTPInspectionFacts) ProjectRankInto(i int, dst *HTTPRankProjection) bool {
	a, ok := f.Structure(i)
	if !ok || dst == nil || !f.ranks[i].joint {
		return false
	}
	var field HTTPParamVector
	var p StructureProjection
	if !f.fields[i].ProjectInto(&field) || !a.ProjectInto(&p) {
		return false
	}
	dst.Index, dst.Rank, dst.Identifier = a.domain.index, i+1, f.ranks[i].identifier
	dst.Limited, dst.Hypothesis = p.Limited(), p.FieldIsHypothesis()
	dst.Wire, dst.Profile = p.FieldRankVectors(&field)
	dst.Joint.combine(&dst.Wire, &dst.Profile, &p)
	dst.Original = dst.Joint
	dst.Original.UseOriginal(&p)
	return true
}
