//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"testing"

	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

// Independent test oracle. Production transforms the case-preserving
// alphabet of a committed field without reading its spelling again.
func referencePresence(raw []byte) (mask [4]uint64) {
	for _, b := range raw {
		if b >= 'A' && b <= 'Z' {
			b += 32
		}
		mask[b/64] |= uint64(1) << (b % 64)
	}
	return
}

func TestFieldRoleBoundaryFacts(t *testing.T) {
	if v := secvec.ProjectCookieValue(cookieplan.Spelling{}); v != (secvec.CookieValueFacts{}) {
		t.Fatal("unmeasured evidence")
	}
	for i := 0; i <= 256; i++ {
		b := []byte{byte(i), 'a', '2'}
		v := cookieplan.ReadSpelling(b)
		if !v.Measured || v.Width != len(b) || vecplan.FoldedMask(v.Mask) != referencePresence(b) {
			t.Fatalf("cookie alphabet %d", i)
		}
		for _, hint := range []bool{true, false} {
			if plans.ReadBrowserValue(b, hint).Mask != referencePresence(b) {
				t.Fatalf("browser alphabet %d", i)
			}
		}
	}
	for _, n := range []int{0, 1, 2, 3, 383, 384, 385} {
		b := bytes.Repeat([]byte("A"), n)
		v := plans.ReadNegotiation(b)
		if v.Measured != (n >= 3 && n <= 384) || v.Measured && v.Mask != referencePresence(b) {
			t.Fatalf("negotiation bounds %d", n)
		}
	}
	for _, s := range []string{"CON", "PRN", "AUX", "COM3", "LPT1"} {
		if plans.ReadNegotiation([]byte(s)).Matches("accept-language") {
			t.Fatal("independent veto omitted")
		}
	}
	var views vecplan.LabelViews
	v := views.Observe([]byte("abc$Z"), false, false)
	if !v.Dollar() || views.Observe([]byte("$"), false, false) != v || views.Observe([]byte("$"), true, false).Dollar() {
		t.Fatal("ownership")
	}
	views.Reset()
	if views.Observe([]byte("$"), false, false).Dollar() {
		t.Fatal("retained label")
	}
}
