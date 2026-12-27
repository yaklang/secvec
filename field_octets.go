package secvec

import "github.com/yaklang/minirehs/ragel"

// The binary string grammar is deliberately separate from strict JSON.
// It accepts unknown units literally and can serve bounded byte prefixes.
// The second layer belongs to a particular *width* of the first.
type octetTrack struct {
	first, second       ragel.OctetCursor
	firstBytes          [4096]byte
	nextBytes           [1024]byte
	firstUsed, nextUsed int
	active              bool
}

func (o *octetTrack) reset() {
	if !o.active {
		return
	}
	o.first, o.second = ragel.OctetCursor{}, ragel.OctetCursor{}
	o.active = false
}

func (o *octetTrack) release() {
	o.reset()
	clear(o.firstBytes[:o.firstUsed])
	clear(o.nextBytes[:o.nextUsed])
	o.firstUsed, o.nextUsed = 0, 0
}

// Only the widest consumer requests a presence mask. A shorter reader
// borrows bytes without drawing conclusions from beyond its window.
func (o *octetTrack) read(b, local []byte, next bool) ([]byte, [4]uint64) {
	if o != nil {
		o.active = true
		c, dst, used := &o.first, o.firstBytes[:], &o.firstUsed
		if next {
			c, dst, used = &o.second, o.nextBytes[:], &o.nextUsed
		}
		if len(local) <= len(dst) {
			c.Subscribe(recordOctets)
			if data, ok := c.Prefix(byteStringPlan, dst[:len(local)], b); ok {
				*used = max(*used, len(data))
				return data, c.Mask()
			}
		}
	}
	// A private transform, or the second layer of a shorter first
	// prefix, has its own input boundary. No access to an owner's state.
	n, mask := unescapeJSONIntoStackBufMasked(b, local)
	return local[:n:n], mask
}

func (v *fieldProjections) literals(sc *ragel.Scratch, tr ragel.TrackKind, n int) literalEvidence {
	f := trackLiterals(sc, tr, n)
	if v != nil && f.size == n && n > 0 && (tr == ragel.TrackRaw || tr == ragel.TrackDecoded) {
		f.octets = &v.octets[tr]
		if v.records != nil {
			f.record = &v.records[tr]
			if !f.octets.active {
				f.octets.resume(sc, tr, n)
			}
		}
	}
	return f
}

// Adopt an already committed first layer. A wider destination continues
// exactly at its cursor. A second layer describes the parent's exact
// width, which may differ from a later, wider first-layer request.
func (o *octetTrack) resume(sc *ragel.Scratch, tr ragel.TrackKind, n int) {
	if sc.ContinueOctets(tr, recordOctets, 1, n, &o.first, o.firstBytes[:]) {
		o.active = true
		_, k := o.first.Progress()
		o.firstUsed = max(o.firstUsed, k)
		if sc.ContinueOctets(tr, recordOctets, 2, k, &o.second, o.nextBytes[:]) {
			_, n := o.second.Progress()
			o.nextUsed = max(o.nextUsed, n)
		}
	}
}

func (o *octetTrack) recordWindow(b, dst []byte, next bool) ([]byte, ragel.OctetFacts) {
	if o != nil {
		c, buf, used := &o.first, o.firstBytes[:], &o.firstUsed
		if next {
			c, buf, used = &o.second, o.nextBytes[:], &o.nextUsed
		}
		if c.Subscribe(recordOctets) {
			if data, ok := c.Prefix(byteStringPlan, buf[:len(dst)], b); ok {
				o.active = true
				*used = max(*used, len(data))
				if f, ok := c.Facts(recordOctets); ok {
					return data, f
				}
			}
		}
	}
	var c ragel.OctetCursor
	c.Subscribe(recordOctets)
	v, _ := c.Prefix(byteStringPlan, dst, b)
	f, _ := c.Facts(recordOctets)
	return v, f
}
