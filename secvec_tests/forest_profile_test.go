package secvec_tests

import (
	"math"
	"testing"

	"github.com/yaklang/secvec"
)

func compileForest(t testing.TB, s secvec.RankForestSpec) *secvec.RankForestPlan {
	t.Helper()
	p, err := s.Compile()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func readRankTrace(t testing.TB, p *secvec.RankForestPlan, v []float32) secvec.RankTrace {
	t.Helper()
	r, ok := p.Trace(v)
	if !ok {
		t.Fatal("input not covered by rank trace")
	}
	return r
}

// Independent scalar traversal. Equality goes left. Unordered inputs go right.
func referenceRankLeaf(nodes []secvec.RankNode, v []float32) float64 {
	n := nodes[0]
	for n.Feature != secvec.RankLeaf {
		if float64(v[n.Feature]) <= n.Value {
			n = nodes[n.Left]
		} else {
			n = nodes[n.Right]
		}
	}
	return n.Value
}

func referenceRankMargin(s secvec.RankForestSpec, v []float32) float64 {
	total := s.Bias
	for _, tree := range s.Trees {
		total += referenceRankLeaf(tree, v)
	}
	return total
}

func TestRankForestInputOwnership(t *testing.T) {
	leaf := secvec.RankNode{Feature: secvec.RankLeaf, Value: -2}
	pair := []secvec.RankNode{{Left: 1, Right: 2}, leaf, {Feature: secvec.RankLeaf, Value: 1}}
	s := secvec.RankForestSpec{Width: 1, Trees: [][]secvec.RankNode{pair}}
	p := compileForest(t, s)
	pair[1].Value = 999
	if v := readRankTrace(t, p, []float32{0}); v.Score != -2 || v.Margin != -2 {
		t.Fatal("rank plan borrowed mutable input")
	}
	if _, ok := p.Trace(nil); ok {
		t.Fatal("short vector accepted")
	}
	for _, malformed := range [][]secvec.RankNode{nil, {{Left: 1, Right: 1}, leaf}, {{Left: 1, Right: 3}, leaf, leaf}, {{Left: 1, Right: 2, Feature: 1}, leaf, leaf}, {leaf, leaf}, {{Feature: secvec.RankLeaf, Right: 1}}, {{Feature: secvec.RankLeaf, Value: math.NaN()}}} {
		s.Trees[0] = malformed
		if _, err := s.Compile(); err == nil {
			t.Fatal("malformed source compiled")
		}
	}
}
