package secvec

import (
	"hash/maphash"
	"math/bits"
	"slices"
)

// Group rows contain only indices and statistics. The caller owns all
// names and metadata until release. A bucket head and the link for the
// field with the same index are independent, even for out-of-order visits.
type httpGroupRow struct {
	first, next uint32
	owner       uint32
	stats       httpGroupStats
}

type httpGroupIndex struct {
	refs []httpParamRef
	rows []httpGroupRow
	seed maphash.Seed
}

func (g *httpGroupIndex) begin(slots []httpParamRef, storage *[]httpGroupRow) {
	if g.seed == (maphash.Seed{}) {
		g.seed = maphash.MakeSeed()
	}
	*storage = slices.Grow(*storage, len(slots))
	g.rows = (*storage)[:len(slots)]
	g.refs = slots
}

func (g *httpGroupIndex) bucket(m *httpFieldMeta, f *httpParamRef) int {
	// The high half of h*n maps a 64-bit hash to [0,n). The input
	// lengths need not be powers of two. Only equality decides a match.
	h := maphash.String(g.seed, f.name) ^ m.parent ^ uint64(m.scope)
	h *= 0x9e3779b97f4a7c15
	k, _ := bits.Mul64(h, uint64(len(g.rows)))
	return int(k)
}

const httpGroupChainLimit = 16

// Spill after a bounded collision chain. The same key always follows
// the same chain and no key is removed until the request ends.
func (g *httpGroupIndex) find(v *httpParamViews, i int, insert bool) (uint32, bool) {
	f, m := &g.refs[i], &v.fields[i]
	h := &g.rows[g.bucket(m, f)]
	n := 0
	for j := h.first; j != 0; j = g.rows[j-1].next {
		x, a := &g.refs[j-1], &v.fields[j-1]
		if a.scope == m.scope && a.parent == m.parent && x.loc == f.loc && x.name == f.name {
			return j, true
		}
		n++
	}
	if !insert || n >= httpGroupChainLimit {
		return 0, false
	}
	g.rows[i].next = h.first
	h.first = uint32(i + 1)
	return h.first, false
}
