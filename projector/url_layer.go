package projector

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// PlainURLLayer accounts for every escape and the size of one entire
// transport layer. The normalized spelling may differ in letter case, so
// this permits only case-insensitive alphabet or delimiter exclusions.
func PlainURLLayer(n int, st *ragel.StreamStats) bool {
	if st == nil {
		return false
	}
	if st.SingleLayerURL && st.BytesTotal == n && st.NormLen > 0 &&
		!st.QueryPlusDecoded && st.HighBytes == 0 && st.NormHighBytes == 0 &&
		st.RawByteMask[0]&(1<<'+') == 0 && st.NormByteMask[0]&(1<<'%') == 0 {
		return true
	}
	if !st.HasDecoded || st.URLEncBytes == 0 || st.BytesTotal != n || st.NormLen <= 0 ||
		st.NestedLayers > 1 || st.QueryPlusDecoded || st.NullBytes != 0 ||
		st.HexUniEsc != 0 || st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HTMLEntCount != 0 ||
		st.HighBytes != 0 || st.NormHighBytes != 0 || st.RawByteMask[0]&(1<<'+') != 0 ||
		st.NormByteMask[0]&(1<<'%') != 0 {
		return false
	}
	escapes := int(st.Freq['%'])
	return 3*escapes == st.URLEncBytes && n-st.NormLen == 2*escapes
}

// NonTokenURLLayer also requires evidence outside the token alphabet.
func NonTokenURLLayer(n int, st *ragel.StreamStats) bool {
	return st != nil && st.URLEncBytes != 0 &&
		vecplan.OutsideEncodedASCII(&st.NormByteMask) &&
		PlainURLLayer(n, st)
}
