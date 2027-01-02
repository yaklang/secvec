//go:build minirehs_regions

package secvec

import (
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"

	"github.com/yaklang/secvec/internal/fielddecision"
)

func cookieTokenAlphabet(n int, mask *[4]uint64) bool {
	return n >= 16 && mask[0]&nonCleanCookieTildeB64Mask0|mask[1]&(nonCleanCookieTildeB64Mask1&^(1<<('|'&63)))|mask[2]|mask[3] == 0
}

func cookieTokenShape(n int, mask *[4]uint64, flags uint16, allowSensor bool) bool {
	return (fielddecision.CookieToken{Length: n, Forms: cookieFormFacts(flags), ValidAlphabet: true, Pipe: maskHas(mask, '|'), Padding: maskHas(mask, '='), Separator: maskHas(mask, '~'), AllowSensor: allowSensor}).Accept()
}

var productForms = plans.ProductForms()
var hintForms = plans.ClientHintForms()

// The scheme spelling here is case sensitive. A header projected as
// a pair or a truncated span is independent of the exposed value.
const webTLS uint16 = 1 << 1

func webPrefix(raw []byte) uint16 {
	bits, _ := pageSchemes.LongestPrefix(raw)
	return uint16(bits)
}

// Only a complete source record can publish a page binding. Unfolded
// values have a separate identity from the physical header.
func (m *httpFieldMeta) referencePage() bool {
	return m.headerRef != 0 && !m.unfolded && m.wireForm&formChecked != 0 && m.wireForm&^formChecked != 0
}

// CookieValueFacts is the family-independent preselection for one
// committed spelling. Neither grammar nor alphabet alone grants admission.
type CookieValueFacts struct {
	Identifier, NumericMap bool
	Token, SensorToken     bool
	dollar                 bool
}

// DollarLabel is scoped to the value only. Pairs and fragments have their
// own key or separator characters and cannot reuse this observation.
func (v CookieValueFacts) DollarLabel(valueOnly bool) bool { return valueOnly && v.dollar }

func cookieLabel(n int, mask *[4]uint64, forms uint16, valueOnly bool) bool {
	return valueOnly && n >= 6 && n <= 96 && maskHas(mask, '$') && forms&cookieplan.FormLabelDollar != 0
}

// ProjectCookieValue consumes a completed spelling and never interprets
// a transformed spelling as evidence about the original value.
func ProjectCookieValue(v cookieplan.Spelling) (f CookieValueFacts) {
	if !v.Measured {
		return f
	}
	bits := uint16(v.Forms) | formChecked
	n := v.Width
	mask := vecplan.FoldedMask(v.Mask)
	result := fielddecision.CookieAdmission(n, cookieFormFacts(bits))
	f.Identifier = result == fielddecision.CookieIdentifier
	f.NumericMap = result == fielddecision.CookieMap
	f.dollar = cookieLabel(n, &mask, bits, true)
	if cookieTokenAlphabet(n, &mask) {
		f.Token = cookieTokenShape(n, &mask, bits, false)
		f.SensorToken = cookieTokenShape(n, &mask, bits, true)
	}
	return
}
