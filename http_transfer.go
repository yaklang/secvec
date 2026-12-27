//go:build minirehs_regions

package secvec

import (
	"unicode/utf8"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
)

// User text and byte-oriented tokens have different permitted outputs.
// Both policies consume the same bounded lexical head. A positive hint
// never supplies either a complete spelling or a verdict.
var httpTextTransfer = compileTextTransfer(false)
var httpASCIITransfer = compileTextTransfer(true)

func compileTextTransfer(ascii bool) *ragel.TransferPlan {
	reject := percentControls
	if ascii {
		reject[2], reject[3] = ^uint64(0), ^uint64(0)
	}
	p, err := ragel.CompileTransferPlan(ragel.TransferSpec{MaxBase64: 2048, Reject: reject})
	if err != nil {
		panic(err)
	}
	return p
}

func httpTextPrefix(h *ragel.Base64Head) bool {
	return h.Digits() >= 11 && h.Padding() <= 2 && httpTextTransfer.UTF8Prefix(h)
}

func mayDecodePrintableUTF8B64Lead(tok []byte) bool {
	if len(tok) < 12 || len(tok) > 2048 {
		return false
	}
	h := ragel.Base64Lookahead(tok)
	return httpTextPrefix(&h)
}

func httpASCIIPrefix(h *ragel.Base64Head) bool {
	n := h.Digits()
	return n >= 8 && n%4 != 1 && httpASCIITransfer.Groups(h, min(n/4, 3))
}

func mayDecodePrintableBase64(raw []byte) bool {
	h := ragel.Base64Lookahead(raw)
	return httpASCIIPrefix(&h)
}

func mayHaveQueryBodyEncodedScalar(raw []byte) bool {
	n := len(raw)
	if n < 8 || n > max(2048, morpheme.MaxTransferToken) {
		return false
	}
	if mayBeHexTransferLead(n, raw[0]) {
		return true
	}
	h := ragel.Base64Lookahead(raw)
	if n <= 344 && n%4 != 1 && scalarTransfers.Groups(&h, 2) || n >= 12 && n <= 2048 && httpTextPrefix(&h) {
		return true
	}
	if hexTransferSize(n, raw[0]) && morpheme.MayHaveTextTransferASCII(raw) {
		return true
	}
	return n%4 == 0 && n <= morpheme.MaxTransferToken && httpASCIIPrefix(&h)
}

func mayBeHexTransferLead(n int, c byte) bool {
	return n >= 8 && n <= 384 && n&1 == 0 && (c == '2' || c == '3' || c == '6' || c == '7')
}

// cleanTransferHint consumes exactly the same two loose quartets as
// mayBeCleanEncodedScalar. No strict-token bit substitutes for this view.
func (m *httpFieldMeta) cleanTransferHint(raw []byte) bool {
	if m.cookieHead&cookieHeadKnown == 0 || m.truncated || m.component != httpValueOnly {
		return mayBeCleanEncodedScalar(raw)
	}
	n := len(raw)
	return n >= 8 && n <= 384 && (n&1 == 0 && m.cookieHead&cookieHexDigit != 0 || n <= 344 && n%4 != 1 && m.cookieHead&cookieTransferPreview != 0)
}

// transferExcluded is valid only on the exact, complete wire spelling.
// Assignment bodies may start at a different offset. A percent transfer
// has its own decoder and cannot be ruled out by the raw quartet.
func (f cookieLeadFacts) transferExcluded(n int, m *[4]uint64) bool {
	return f&cookieHeadKnown != 0 && m != nil && m[0]&(1<<'='|1<<'%') == 0 &&
		(n < 8 || n > 384 || ((n&1 != 0 || f&cookieHexOctet == 0) && (n > 344 || n%4 == 1 || f&cookieQuartet == 0)))
}

// The caller has ruled out assignment markers and escapes.
func mayBeCleanEncodedScalar(raw []byte) bool {
	n := len(raw)
	if n < 8 || n > 384 {
		return false
	}
	if mayBeHexTransferLead(n, raw[0]) {
		return true
	}
	if n > 344 || n%4 == 1 {
		return false
	}
	h := ragel.Base64Lookahead(raw[:8])
	return scalarTransfers.Groups(&h, 2)
}

func decodeHTTPBase64(dst, src []byte) int {
	if len(src) < 12 || len(src) > 2048 {
		return 0
	}
	h := ragel.Base64Lookahead(src)
	if h.Digits() < 11 || h.Padding() > 2 {
		return 0
	}
	n, status := httpTextTransfer.ContinueBase64(&h, dst)
	if status != 0 || n < 8 || !utf8.Valid(dst[:n]) {
		return 0
	}
	return n
}
