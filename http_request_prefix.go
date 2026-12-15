//go:build minirehs_regions

package secvec

import "github.com/yaklang/secvec/internal/featureplan"

type httpRequestGuard struct {
	cut     float32
	feature uint8
	left    bool
}

type httpRequestPrefix struct {
	guards    []httpRequestGuard
	sum       float64
	trees     int
	hit, high bool
}

// Plain fields with no decoding often share paths through the request
// prefix. Use a synthetic vector with perfect encoding fit and intersect
// the comparisons made along its paths. No request data is retained.
//
// Each passing comparison proves the same branch, including unordered
// inputs going right. Equal leaves in the original order give equal sums
// at every eight-tree boundary, so the first exit and resumable score
// are identical. Only use the shortcut for a fully materialized pool.
func (f *HTTPFilter) compileRequestPrefix() *httpRequestPrefix {
	c := &f.request
	if featureplan.Eager || !f.pool.dense || c.levels == nil || c.forest.width != len(HTTPMultiVector{}) {
		return nil
	}
	var x HTTPMultiVector
	x[128+DimHTTPParamEncodingFit] = 1
	p := new(httpRequestPrefix)
	p.hit, p.high, p.trees, p.sum = c.testPrefix(x[:], &f.highRequest)
	if p.trees == 0 {
		return nil
	}
	var at [2][len(HTTPMultiVector{})]uint16
	for _, tree := range c.forest.trees[:p.trees] {
		n := tree[0]
		for n.feature != httpParamLeaf {
			dim := n.feature
			left := float64(x[dim]) <= n.value
			cut := httpSplitFloor(n.value)
			idx := &at[0][dim]
			if left {
				n = tree[n.left]
			} else {
				idx = &at[1][dim]
				n = tree[n.right]
			}
			if *idx == 0 {
				p.guards = append(p.guards, httpRequestGuard{cut, uint8(dim), left})
				*idx = uint16(len(p.guards))
			} else {
				g := &p.guards[*idx-1]
				if left {
					g.cut = min(g.cut, cut)
				} else {
					g.cut = max(g.cut, cut)
				}
			}
		}
	}
	return p
}

func (p *httpRequestPrefix) matches(v *HTTPMultiVector) bool {
	for _, g := range p.guards {
		if (v[g.feature] <= g.cut) != g.left {
			return false
		}
	}
	return true
}

func (f *HTTPFilter) testRequest(r *HTTPMultiReport, steps []httpFeatureStep) (bool, bool, int, float64) {
	if p := f.prefix; p != nil && len(steps) == 0 && p.matches(&r.Vector) {
		return p.hit, p.high, p.trees, p.sum
	}
	return f.request.testBlocks(r.Vector[:], &f.highRequest, steps, httpFeatureSource{report: r}, f.pool.first)
}
