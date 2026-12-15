// Package featureplan compiles static model dependencies. A plan only
// describes its own consumer. Callers must include any other readers
// (policy, diagnostics, training, public vectors) before omitting work.
package featureplan

const BlockSize = 8

// FeatureMask stores feature j in bit j%64 of word j/64.
type FeatureMask []uint64

func New(width int) FeatureMask { return make(FeatureMask, (width+63)/64) }

func (m FeatureMask) Has(j int) bool {
	return m[j/64]&(uint64(1)<<(j%64)) != 0
}

func (m FeatureMask) Set(j int) { m[j/64] |= uint64(1) << (j % 64) }

// Plan records every split, including both arms of conditional branches.
// First[b] lists coordinates first read in block b, in wire order. Ranges
// are disjoint so a coordinate may be accumulated directly into its slot.
type Plan struct {
	Width int         `json:"width"`
	Mask  FeatureMask `json:"mask"`
	First [][]uint16  `json:"first,omitempty"`
}

// Compile expects validated trees. The leaf sentinel is outside every
// schema. A final, partial block is legal for the scalar evaluator.
func Compile[N any](width int, trees [][]N, feature func(N) uint16) Plan {
	p := Plan{width, New(width), make([][]uint16, (len(trees)+BlockSize-1)/BlockSize)}
	for i, tree := range trees {
		for _, n := range tree {
			j := int(feature(n))
			if j == Leaf || p.Mask.Has(j) {
				continue
			}
			p.Mask.Set(j)
			b := i / BlockSize
			p.First[b] = append(p.First[b], uint16(j))
		}
	}
	return p
}
