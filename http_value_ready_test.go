//go:build minirehs_regions

package secvec

import "testing"

// Value-model ratios can stay deferred only if earlier policy consumers
// use the equivalent counts at the same occurrence and spelling.
func TestCommittedValuePolicyReadiness(t *testing.T) {
	f := new(HTTPFilter)
	for _, key := range []int{0, DimValueDollar, DimValueEqual, DimValueColon, DimValuePipe} {
		for _, group := range []int{0, DimValueGrouping, DimValueBraces} {
			for _, dist := range []bool{false, true} {
				var a, b httpValueSlot
				a.vector[DimPrimNoSQLLDAP] = .92
				if group > 0 {
					a.vector[group] = .01
				}
				b = a
				b.counts.inv = 1.0 / 116
				if key > 0 {
					b.counts.freq[key-DimValueDot] = 1
					a.vector[key] = 1.0 / 116
					if dist {
						b.vector[key] = a.vector[key]
					}
				}
				eager, p := f.confirmation(&a, true)
				lazy, q := f.confirmation(&b, true)
				expected := &f.high
				if group != 0 && (key == DimValueDollar || key == DimValueEqual) {
					expected = &f.decision
				}
				if eager || lazy || p != expected || q != p {
					t.Fatalf("pre-forest policy changed for dimension %d and grouping %d, projected=%v, full decision=%v deferred decision=%v", key, group, dist, p == &f.decision, q == &f.decision)
				}
			}
		}
	}
}
