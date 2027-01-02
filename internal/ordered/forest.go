package ordered

// Forest stores a Matryoshka-compatible ensemble of symmetric (oblivious) decision trees
// fitted via 2nd-order Newton gradient boosting on neural logit residuals, plus optional
// Neyman-Pearson calibrated per-class logit biases.
type Forest struct {
	NumTrees   int       `json:"num_trees"`
	Depth      int       `json:"depth"`
	OutClasses int       `json:"out_classes"`
	FeatIdx    []uint16  `json:"feat_idx,omitempty"`    // [NumTrees * Depth]
	Thresholds []float32 `json:"thresholds,omitempty"`  // [NumTrees * Depth]
	LeafValues []float32 `json:"leaf_values,omitempty"` // [NumTrees * (1<<Depth) * OutClasses]
	ClassBias  []float32 `json:"class_bias,omitempty"`  // [OutClasses]
}

// AddLogits accumulates the bias and ordered tree outputs in logits.
// The feature prefix, split arithmetic and addition order match the
// scalar prediction contract even when processing four trees at a time.
func (f *Forest) AddLogits(x []float32, usableD int, logits []float64) {
	if f == nil || len(logits) == 0 {
		return
	}
	outC := min(len(logits), f.OutClasses)
	if len(f.ClassBias) >= outC {
		for c := 0; c < outC; c++ {
			logits[c] += float64(f.ClassBias[c])
		}
	}
	if f.NumTrees <= 0 || f.Depth <= 0 || f.Depth > 10 || outC <= 0 {
		return
	}
	numLeaves := 1 << uint(f.Depth)
	leafStride := numLeaves * f.OutClasses
	if len(f.FeatIdx) < f.NumTrees*f.Depth || len(f.Thresholds) < f.NumTrees*f.Depth ||
		len(f.LeafValues) < f.NumTrees*leafStride {
		return
	}
	limD := min(usableD, len(x))
	// Interleave independent paths but accumulate the selected leaves in
	// tree order. Reassociation changes the result for mixed magnitudes.
	t := 0
	for ; t+4 <= f.NumTrees; t += 4 {
		var a, b, c, d int
		for l := 0; l < f.Depth; l++ {
			k := t*f.Depth + l
			a = a<<1 | f.splitBit(x, limD, k)
			b = b<<1 | f.splitBit(x, limD, k+f.Depth)
			c = c<<1 | f.splitBit(x, limD, k+2*f.Depth)
			d = d<<1 | f.splitBit(x, limD, k+3*f.Depth)
		}
		a = t*leafStride + a*f.OutClasses
		b = (t+1)*leafStride + b*f.OutClasses
		c = (t+2)*leafStride + c*f.OutClasses
		d = (t+3)*leafStride + d*f.OutClasses
		la, lb := f.LeafValues[a:a+outC], f.LeafValues[b:b+outC]
		lc, ld := f.LeafValues[c:c+outC], f.LeafValues[d:d+outC]
		for j := 0; j < outC; j++ {
			v := logits[j] + float64(la[j])
			v += float64(lb[j])
			v += float64(lc[j])
			logits[j] = v + float64(ld[j])
		}
	}
	for ; t < f.NumTrees; t++ {
		leaf := 0
		base := t * f.Depth
		for l := 0; l < f.Depth; l++ {
			leaf = (leaf << 1) | f.splitBit(x, limD, base+l)
		}
		lvOff := t*leafStride + leaf*f.OutClasses
		lv := f.LeafValues[lvOff : lvOff+outC]
		for c := 0; c < outC; c++ {
			logits[c] += float64(lv[c])
		}
	}
}

func (f *Forest) splitBit(x []float32, limD, k int) int {
	fi := int(f.FeatIdx[k])
	if fi < limD && x[fi] > f.Thresholds[k] {
		return 1
	}
	return 0
}
