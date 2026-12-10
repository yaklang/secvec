package secvec

import "github.com/yaklang/minirehs/ragel"

// canonicalView mirrors encoding & normalization telemetry produced in a single pass
// by ragel.Scratch.ScanStream without duplicating decoding buffers.
type canonicalView struct {
	normLen            int
	hasDecoded         bool
	b64Len             int
	urlEncBytes        int
	htmlEntCount       int
	hexUniEsc          int
	evasionUnicodeHits int
	commentHits        int
	nullBytes          int
	nestedLayers       int
}

func (cv *canonicalView) reset() {
	*cv = canonicalView{}
}

func (cv *canonicalView) syncFromStats(st *ragel.StreamStats) {
	cv.normLen = st.NormLen
	cv.hasDecoded = st.HasDecoded
	cv.b64Len = st.B64Len
	cv.urlEncBytes = st.URLEncBytes
	cv.htmlEntCount = st.HTMLEntCount
	cv.hexUniEsc = st.HexUniEsc
	cv.evasionUnicodeHits = st.EvasionUnicodeHits
	cv.commentHits = st.CommentHits
	cv.nullBytes = st.NullBytes
	cv.nestedLayers = st.NestedLayers
}

func unhex(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b - 'a' + 10)
	case b >= 'A' && b <= 'F':
		return int(b - 'A' + 10)
	default:
		return -1
	}
}

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func isASCIIAlphaByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isB64Char(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') || b == '+' || b == '/' || b == '-' || b == '_' || b == '='
}

func hasHighByteSlice(b []byte) bool {
	for _, c := range b {
		if c >= 0x80 {
			return true
		}
	}
	return false
}
