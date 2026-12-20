package asciispan

// Pairs accelerates a byte-pair predicate of the form
// rows[first] & (1 << (second & 63)) != 0. Each half of the ASCII
// alphabet can encode eight distinct, non-empty sets of second bytes.
type Pairs struct {
	first, second [128]byte
}

// NewPairs returns nil when a table needs the scalar path.
func NewPairs(rows *[256]uint64) *Pairs {
	if !pairBlocks {
		return nil
	}
	var p Pairs
	for _, r := range rows[128:] {
		if r != 0 {
			return nil
		}
	}
	for base := 0; base < 128; base += 64 {
		var set [8]uint64
		for j, row := range rows[base : base+64] {
			if row == 0 {
				continue
			}
			k := 0
			for k < len(set) && set[k] != 0 && set[k] != row {
				k++
			}
			if k == len(set) {
				return nil
			}
			set[k] = row
			p.first[base+j] = 1 << k
			for b := 0; b < 64; b++ {
				if row>>b&1 != 0 {
					p.second[base+b] |= 1 << k
				}
			}
		}
	}
	return &p
}

// Scan consumes complete blocks of 32 starts, leaving the lookahead
// byte to the caller. Stop at the first non-empty block. Its set bits
// correspond to starts n-32 through n-1 in increasing order.
func (p *Pairs) Scan(data []byte) (n int, hits uint32) {
	if len(data) <= 32 {
		return 0, 0
	}
	return scanPairs(p, data)
}
