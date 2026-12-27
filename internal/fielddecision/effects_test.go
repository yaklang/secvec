//go:build minirehs_regions

package fielddecision

import "testing"

func TestEffectViewProof(t *testing.T) {
	for i, c := range []struct {
		x                      Effects
		quiet, allow, raw, dec bool
	}{
		{Effects{}, false, false, false, false},
		{Effects{Known: true, Zero: true}, true, true, false, false},
		{Effects{Known: true, Zero: true, Base64: Secondary}, false, false, false, false},
		{Effects{Known: true, Raw: Shape}, true, true, true, false},
		{Effects{Known: true, Raw: Shape | URL}, false, true, false, false},
		{Effects{Known: true, Raw: Shape | Executable, HasDecoded: true, Decoded: Reject}, true, true, true, false},
		{Effects{Known: true, Raw: Shape, HasDecoded: true, Decoded: Executable}, false, false, false, false},
		{Effects{Known: true, Raw: URL, HasDecoded: true, Decoded: Shape}, false, true, false, false},
		{Effects{Known: true, Raw: Reject, HasDecoded: true, Decoded: Shape}, true, true, false, true},
		{Effects{Known: true, Raw: Shape | Reject, HasDecoded: true}, false, false, false, false},
		{Effects{Known: true, Raw: Header, HasDecoded: true}, false, false, false, false},
		{Effects{Known: true, Base64: Program}, false, false, false, false},
		{Effects{Known: true, Base64: Executable}, true, true, false, false},
		{Effects{Known: true, Base64: Native}, false, false, false, false},
		{Effects{Known: true, Raw: Launch}, false, false, false, false},
		{Effects{Known: true, HasDecoded: true, Decoded: Markup}, false, false, false, false},
		{Effects{Known: true, Raw: SlotOrChain}, false, false, false, false},
	} {
		a, b, ok := c.x.Sparse(false)
		_, _, allow := c.x.Sparse(true)
		if ok != c.quiet || a != c.raw || b != c.dec || allow != c.allow {
			t.Fatalf("case %d got %t %t %t %t", i, ok, a, b, allow)
		}
	}
}
