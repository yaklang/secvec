//go:build minirehs_regions

package secvec

// The reserve can widen only the raw aggregate allowance. It never raises
// the per-field record limit, transform allowance or number of decisions.
func (r *httpRegionBudget) configureReserve(b HTTPByteBudget, slots chan struct{}) {
	if b.StandardBytes <= 0 {
		return
	}
	ceiling := r.maxBytes
	if r.decodeBytes > 0 && (ceiling == 0 || r.decodeBytes < ceiling) {
		ceiling = r.decodeBytes
	}
	if ceiling <= b.StandardBytes {
		return
	}
	r.maxBytes = b.StandardBytes
	r.decodeBytes = b.StandardBytes
	r.bulkSlots, r.bulkLimit = slots, ceiling
	r.recordReserve = b.RecordReserve
}

// reserveBody is called once per envelope, before admitting a body field.
// A contended slot cannot change metadata or block the calling goroutine.
func (r *httpRegionBudget) reserveBody(width int, record bool) {
	if r.bulkHeld || r.bulkBusy || r.bulkLimit <= r.maxBytes || width <= r.maxBytes-r.used || width > r.bulkLimit || width < 0 || record && !r.recordReserve {
		return
	}
	if r.bulkSlots != nil {
		select {
		case r.bulkSlots <- struct{}{}:
			r.bulkHeld = true
		default:
			r.bulkBusy = true
			return
		}
	}
	if record {
		r.bulkField = r.maxBytes
	}
	r.maxBytes = r.bulkLimit
}
