package secvec

import (
	"math"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/featureplan"
)

// SVSEMR01 reports margins. Unlike a binary decision, a margin needs
// every leaf. Project the input groups and ordered keys just before their
// first block, and share them across the three replicas. Expression and
// joint models follow separate continuations of the structure score.
type semanticForest struct {
	*rankForest
	steps []semanticStep
}

type semanticStep struct {
	groups  interpretationPlan
	keys    []uint16
	columns []uint8
}

// A value copy forks the dependency state without sharing new keys.
type semanticSeen struct {
	groups interpretationPlan
	keys   [semanticWidth / 64]uint64
}

func (m *PayloadSemanticRankModel) compile(f *httpForest, seen *semanticSeen) *semanticForest {
	p := featureplan.Compile(f.width, f.trees, splitFeature)
	r := &semanticForest{rankForest: compileRankForest(f), steps: make([]semanticStep, len(p.First))}
	m.needsKeys = m.needsKeys || r.fallback == nil
	keys := featureplan.FeatureMask(seen.keys[:])
	for i, cols := range p.First {
		step := &r.steps[i]
		for _, col := range cols {
			if int(col) >= semanticWidth {
				step.columns = append(step.columns, uint8(int(col)-semanticWidth))
				m.usedCount++
				continue
			}
			g := interpretationDemand(col)
			if g == 0 {
				g = projectDirect
			}
			m.plan |= g
			step.groups |= g &^ seen.groups
			seen.groups |= g
			// Scalar trees never initialize ordered keys for a later
			// compiled replica, even when they share the same features.
			if r.fallback == nil && !keys.Has(int(col)) {
				keys.Set(int(col))
				step.keys = append(step.keys, col)
			}
		}
	}
	return r
}

func (step *semanticStep) project(x *semanticInput, m *PayloadSemanticRankModel, grams *ragel.FieldGrams) {
	if step.groups != 0 && x.view != nil {
		(*InterpretationVector)(x.values[:semanticWidth]).projectGroups(x.view, step.groups)
	}
	for _, j := range step.keys {
		x.keys[j] = rankKey(x.values[j])
	}
	for _, col := range step.columns {
		j := semanticWidth + int(col)
		bit := m.columns[col]
		value := float32(grams[bit>>6] >> (bit & 63) & 1)
		x.values[j] = value
		x.keys[j] = math.Float32bits(value) | 1<<31 // value is zero or one
	}
}

func (f *semanticForest) margin(x *semanticInput, m *PayloadSemanticRankModel, g *ragel.FieldGrams) float64 {
	if featureplan.Eager {
		if g != nil {
			for i, bit := range m.columns {
				x.values[semanticWidth+i] = float32(g[bit>>6] >> (bit & 63) & 1)
			}
		}
		if f.fallback == nil {
			x.keys.encode(x.values[:f.width])
		}
		return f.score(x.values[:f.width], &x.keys)
	}
	sum := f.bias
	if f.fallback == nil {
		for i := range f.blocks {
			f.steps[i].project(x, m, g)
			sum = f.blocks[i].add(sum, &x.keys)
		}
		return sum
	}
	trees := f.fallback.trees
	for i := range f.steps {
		f.steps[i].project(x, m, g)
		start := i * featureplan.BlockSize
		for _, t := range trees[start:min(start+featureplan.BlockSize, len(trees))] {
			sum += httpLeaf(t, x.values[:])
		}
	}
	return sum
}
