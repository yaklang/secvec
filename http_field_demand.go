//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

// The 18 ratios (96..113) can be projected on demand. Confirmation
// reads the corresponding integer counts for the two presence checks.
// Keep the sufficient statistics by value because the current
// scanner lane can be overwritten before either forest is evaluated.
// In particular, never retain the scanner or a borrowed histogram.
type httpValueCounts struct {
	inv   float32
	rates [DimValueDot - DimValueDigits]float32
	freq  [DimValueSlash - DimValueDot]uint16
}

const valuePunctuation = ".=|:$&,~-_"

func (p *httpValueCounts) put(v []float32, dims []uint8) {
	if p.inv == 0 {
		return
	}
	for _, d := range dims {
		if d < DimValueDot {
			v[d] = p.rates[d-DimValueDigits] * p.inv
		} else {
			v[d] = float32(p.freq[d-DimValueDot]) * p.inv
		}
	}
}

// hasAssignmentMarker is the exact positive-ratio predicate used
// before any tree has requested its features. The numerator suffices
// for a nonempty detailed field. Scalar and eager slots have no counts.
func (s *httpValueSlot) hasAssignmentMarker() bool {
	if s.counts.inv != 0 {
		return s.counts.freq[DimValueDollar-DimValueDot] != 0 || s.counts.freq[DimValueEqual-DimValueDot] != 0
	}
	return s.vector[DimValueDollar] > 0 || s.vector[DimValueEqual] > 0
}

type httpReviewGroups uint8

const (
	reviewValue httpReviewGroups = 1 << iota
	reviewWindow
	reviewRole
	reviewRisk
	reviewFlags
	reviewAll = reviewValue | reviewWindow | reviewRole | reviewRisk | reviewFlags
)

func (g httpReviewGroups) put(v []float32, s *httpValueSlot, r *HTTPRegion) {
	c := s.reviewCues(r.Location)
	g.fill(v, &s.vector, &r.Vector, r.Window, &c)
}

// fill accepts only independent projected inputs and committed cues. Lazy
// evaluation and offline captures use the same groups in the same order.
func (g httpReviewGroups) fill(v []float32, value *HTTPValueVector, field *HTTPParamVector, window ragel.SyntaxWindow, s *reviewCues) {
	if g&reviewValue != 0 {
		copy(v[:160], value[:])
	}
	if g&reviewWindow != 0 {
		win := windowFeatures(window)
		copy(v[160:168], win[:])
	}
	if g&reviewRole != 0 {
		copy(v[168:178], field[DimHTTPParamRole:DimHTTPParamCount])
	}
	if g&reviewRisk != 0 {
		copy(v[178:184], field[DimHTTPParamRisk:DimHTTPParamRoleRisk])
	}
	if g&reviewFlags != 0 {
		for j, flag := range [...]bool{s.redirect, s.obfuscated, s.bare, s.canary, s.template, s.eventAttr, s.passive, s.sqlEvidence} {
			v[184+j] = httpBit(flag)
		}
	}
}

func reviewGroup(j uint16) httpReviewGroups {
	switch {
	case j < 160:
		return reviewValue
	case j < 168:
		return reviewWindow
	case j < 178:
		return reviewRole
	case j < 184:
		return reviewRisk
	default:
		return reviewFlags
	}
}

func planHTTPField(c, high *httpTreeCut) []httpFeatureStep {
	p := featureplan.Compile(c.forest.width, c.forest.trees, splitFeature)
	stop := c.firstPossibleExit(high)
	var seen httpReviewGroups
	var steps []httpFeatureStep
	for b, cols := range p.First {
		at := b * featureplan.BlockSize
		if at < stop {
			at = 0
		}
		for _, j := range cols {
			var add httpReviewGroups
			if p.Width == len(HTTPReviewVector{}) {
				add = reviewGroup(j) &^ seen
				seen |= add
			}
			ratio := j >= DimValueDigits && j < DimValueSlash
			if !ratio && add == 0 {
				continue
			}
			if len(steps) == 0 || steps[len(steps)-1].before != at {
				steps = append(steps, httpFeatureStep{before: at})
			}
			s := &steps[len(steps)-1]
			s.review |= add
			if ratio {
				s.dims = append(s.dims, uint8(j))
			}
		}
	}
	return steps
}

func (c *httpTreeCut) testField(v []float32, high *httpTreeCut, slot *httpValueSlot, region *HTTPRegion) (bool, bool, int) {
	if slot == nil || region == nil && slot.counts.inv == 0 {
		return c.test(v, high)
	}
	hit, confident, n, _ := c.testProjectedPrefix(v, high, c.fields, httpFeatureSource{slot: slot, region: region})
	return hit, confident, n
}
