package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// FootprintVector describes occupancy on four independent tracks.
// The first four 32-coordinate blocks are raw, field, normalized
// and Base64. Three 16-coordinate blocks then compare the field,
// normalized and Base64 views with the raw grid using source mappings.
// A zero block is absent. Check the corresponding track status and
// mapping coverage before comparing values.
type FootprintVector [176]float32

const FootprintVersion = "secvec.footprint.v1"

// FootprintFeatureNames returns a detached schema in projection order.
func FootprintFeatureNames() (out [len(FootprintVector{})]string) {
	names := [32]string{
		"present", "cell_size", "extent", "tokens", "words", "punctuation", "names", "values",
		"operators", "keywords", "comments", "calls", "scopes", "nested", "recovery", "relations",
		"sql", "html", "javascript", "css", "xml", "json", "promql", "competition",
		"token_in_relation", "punctuation_in_value", "keyword_in_relation", "operator_in_relation",
		"name_in_call", "recovery_in_relation", "relation_runs", "relation_fill",
	}
	for j, track := range [...]string{"raw", "field", "normalized", "base64"} {
		for i, k := range names {
			out[j*32+i] = track + "_" + k
		}
	}
	pairs := [16]string{"present", "mapped", "raw_extent", "all_mapped",
		"tokens_iou", "punctuation_added", "operators_added", "keywords_added",
		"values_added", "calls_added", "relations_added", "relations_lost",
		"relations_iou", "language_agreement", "recovery_added", "recovery_lost"}
	for j, track := range [...]string{"field", "normalized", "base64"} {
		for i, k := range pairs {
			out[128+j*16+i] = track + "_to_raw_" + k
		}
	}
	return
}

// Measures are upper bounds on touched bytes. For a conditional
// fraction both numerator and denominator are measured on the same
// grid. Shared cells can represent adjacent, unrelated events.
func footprintBlock(v []float32, p *ragel.SyntaxFootprint) {
	if p == nil {
		return
	}
	var all, mixed uint64
	for _, cells := range p.ByLanguage {
		mixed |= all & cells
		all |= cells
	}
	v[0] = 1
	v[1] = float32(p.Shift) / 18 // up to 2^24 bytes across 64 cells
	v[2] = structureCount(p.Extent)
	if p.Extent == 0 {
		return
	}
	inv := 1 / float32(p.Extent)
	for i, m := range [...]uint64{p.Tokens, p.Words, p.Punctuation, p.Names, p.Values, p.Operators, p.Keywords, p.Comments, p.Calls, p.Scopes, p.Nested, p.Recovery, all} {
		v[3+i] = float32(p.Bytes(m)) * inv
	}
	for i, m := range p.ByLanguage {
		v[16+i] = float32(p.Bytes(m)) * inv
	}
	for i, pair := range [...][2]uint64{
		{all, mixed}, {p.Tokens, all}, {p.Punctuation, p.Values}, {p.Keywords, all},
		{p.Operators, all}, {p.Names, p.Calls}, {p.Recovery, all},
	} {
		v[23+i] = structureRatio(float32(p.Bytes(pair[0]&pair[1])), float32(p.Bytes(pair[0])))
	}
	if all != 0 {
		// Exact number of disjoint runs on this grid, including bit 63.
		v[30] = structureCount(uint32(bits.OnesCount64(all &^ (all << 1))))
		span := (^uint64(0) << bits.TrailingZeros64(all)) & (^uint64(0) >> bits.LeadingZeros64(all))
		v[31] = structureRatio(float32(p.Bytes(all)), float32(p.Bytes(span)))
	}
}

func (v *FootprintVector) project(facts *ragel.SyntaxFacts) {
	raw := facts.Raw.Footprint.Copy()
	footprintBlock(v[:32], raw)
	for i, t := range [...]*ragel.SyntaxFootprint{
		facts.Field.Footprint.Copy(), facts.Decoded.Footprint.Copy(), facts.Base64.Footprint.Copy(),
	} {
		if t == nil {
			continue
		}
		footprintBlock(v[(i+1)*32:(i+2)*32], t)
		var a ragel.SyntaxAlignment
		var ok bool
		if i == 0 {
			a, ok = facts.FieldAlignment()
		} else {
			a, ok = facts.TrackAlignment([2]ragel.TrackKind{ragel.TrackDecoded, ragel.TrackBase64}[i-1])
		}
		if ok {
			alignFootprint(v[128+i*16:144+i*16], raw, t, &a)
		}
	}
}

// Compare only within mapped support. A missing projection must not
// create a spurious loss. Changes are fractions of comparable raw bytes,
// not differences of marginal frequencies on unequal coordinate systems.
func alignFootprint(v []float32, raw, t *ragel.SyntaxFootprint, a *ragel.SyntaxAlignment) {
	v[0] = 1
	if t.Extent == 0 || raw.Extent == 0 {
		return
	}
	support, missing := a.Project(t.Cells(0, t.Extent))
	comparable := float32(raw.Bytes(support))
	v[1] = float32(t.Extent-t.Bytes(missing)) / float32(t.Extent)
	v[2] = comparable / float32(raw.Extent)
	v[3] = contentBit(missing == 0)
	if support == 0 {
		return
	}
	project := func(cells uint64) uint64 {
		mapped, _ := a.Project(cells)
		return mapped
	}
	share := func(m uint64) float32 { return float32(raw.Bytes(support&m)) / comparable }
	iou := func(x, y uint64) float32 {
		return structureRatio(float32(raw.Bytes(support&x&y)), float32(raw.Bytes(support&(x|y))))
	}
	v[4] = iou(raw.Tokens, project(t.Tokens))
	v[5] = share(project(t.Punctuation) &^ raw.Punctuation)
	v[6] = share(project(t.Operators) &^ raw.Operators)
	v[7] = share(project(t.Keywords) &^ raw.Keywords)
	v[8] = share(project(t.Values) &^ raw.Values)
	v[9] = share(project(t.Calls) &^ raw.Calls)
	var before, after, agree uint64
	for i, prior := range raw.ByLanguage {
		post := project(t.ByLanguage[i])
		before |= prior
		after |= post
		agree |= prior & post
	}
	v[10] = share(after &^ before)
	v[11] = share(before &^ after)
	v[12] = iou(before, after)
	v[13] = structureRatio(float32(raw.Bytes(agree)), float32(raw.Bytes(before&after)))
	recovery := project(t.Recovery)
	v[14] = share(recovery &^ raw.Recovery)
	v[15] = share(raw.Recovery &^ recovery)
}
