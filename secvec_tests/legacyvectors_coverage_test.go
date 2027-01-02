package secvec_tests

import "testing"

// Assert nonzero support independently of the implementation. For instance,
// a correct zero on every fixture cannot exercise a deleted dimension.
func TestFrozenCoverage(t *testing.T) {
	var payload [88]bool
	var context, param [40]bool
	var transport, sketch [64]bool
	mark := func(seen []bool, values []float32) {
		for i, x := range values {
			seen[i] = seen[i] || x != 0
		}
	}
	cases := payloads(t)
	wide, fields := 0, 0
	for _, tc := range cases {
		mark(payload[:], tc.want[:88])
		if v, ok := wideSketches[tc.name]; ok {
			wide++
			mark(sketch[:], v[:])
		}
	}
	for _, tc := range flows {
		mark(context[:], tc.want[88:])
		for _, f := range tc.fields {
			fields++
			mark(context[:], f.slot[88:])
			mark(param[:], f.paramTail[88:])
		}
	}
	mark(transport[:], dashboardTail[128:192])
	mark(transport[:], spaTail[128:192])
	if len(cases) < 58 || wide != len(wideSketches) || wide < 8 || len(flows) < 28 || fields < 61 {
		t.Errorf("incomplete fixture inventory: payloads=%d wide=%d HTTP=%d slots=%d", len(cases), wide, len(flows), fields)
	}
	for _, group := range []struct {
		name       string
		start, min int
		seen       []bool
	}{
		{"payload", 0, 88, payload[:]},
		{"HTTP context", 88, 34, context[:]},
		{"HTTPParam suffix", 88, 40, param[:]},
		{"transport", 128, 25, transport[:]},
		{"payload sketch", 192, 64, sketch[:]},
	} {
		var gaps []int
		for i, on := range group.seen {
			if !on {
				gaps = append(gaps, group.start+i)
			}
		}
		n := len(group.seen) - len(gaps)
		t.Logf("%s nonzero %d/%d, only zero at %v", group.name, n, len(group.seen), gaps)
		if n < group.min {
			t.Errorf("%s lost nonzero support, want at least %d", group.name, group.min)
		}
	}
}
