package secvec

import "github.com/yaklang/secvec/plans/cookie"

type cookieLeadFacts uint16

// transferExcluded is valid only on the exact, complete wire spelling.
// Assignment bodies may start at a different offset. A percent transfer
// has its own decoder and cannot be ruled out by the raw quartet.
func (f cookieLeadFacts) transferExcluded(n int, m *[4]uint64) bool {
	return f&cookieplan.HeadKnown != 0 && m != nil && m[0]&(1<<'='|1<<'%') == 0 &&
		(n < 8 || n > 384 || ((n&1 != 0 || f&cookieplan.HexOctet == 0) && (n > 344 || n%4 == 1 || f&cookieplan.Quartet == 0)))
}

// wireForm is local to one field in one message. A header and a cookie
// cannot share a field. Never use this memo for a transformed track.
const formChecked = cookieplan.FormComplete
