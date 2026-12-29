package secvec

import (
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

const (
	declaredCSGB18030 = iota
	declaredCSGBK
	declaredCSShiftJIS
)

var declaredCharsetPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{
			{ID: declaredCSGB18030, Text: "gb18030", FoldASCII: true},
			{ID: declaredCSGBK, Text: "gbk", FoldASCII: true},
			{ID: declaredCSShiftJIS, Text: "shift_jis", FoldASCII: true},
			{ID: declaredCSShiftJIS, Text: "shift-jis", FoldASCII: true},
			{ID: declaredCSShiftJIS, Text: "sjis", FoldASCII: true},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

// Decode an explicit text charset after content/transfer decoding and
// before any delimiter is interpreted. A trail byte in one of these
// encodings can itself look like punctuation. Never guess a charset
// from high bytes, filenames, or text in an unrelated MIME parameter.
func (pb *httpParamBatch) declaredText(body []byte, ct string, budget int) ([]byte, bool, HTTPScanIssue) {
	// parseMIMEParams only reads the input. Its subslices stay local to
	// this call, even for a header too long for a temporary stack buffer.
	p := plans.ParseMIMEParams(unsafe.Slice(unsafe.StringData(ct), len(ct)))
	var enc encoding.Encoding
	switch declaredCharsetPlan.MatchExact(p.Charset) {
	case 1 << declaredCSGB18030:
		enc = simplifiedchinese.GB18030
	case 1 << declaredCSGBK:
		enc = simplifiedchinese.GBK
	case 1 << declaredCSShiftJIS:
		enc = japanese.ShiftJIS
	default:
		if p.Malformed && p.Charset != nil {
			return body, false, HTTPCharsetError
		}
		return body, false, 0
	}
	if p.Malformed || len(body) >= 2 && (body[0] == 0xfe && body[1] == 0xff || body[0] == 0xff && body[1] == 0xfe) ||
		len(body) >= 3 && body[0] == 0xef && body[1] == 0xbb && body[2] == 0xbf {
		return body, false, HTTPCharsetError
	}
	// Three UTF-8 bytes per source byte covers single-byte kana, the
	// euro sign and decoder replacement. Bound the multiplication too.
	n := max(0, budget)
	if len(body) <= n/3 {
		n = len(body) * 3
	}
	out := pb.decodeSpace(n)
	written, read, err := enc.NewDecoder().Transform(out[:n], body, true)
	var issue HTTPScanIssue
	if err == transform.ErrShortDst {
		issue = HTTPBodyDecodeLimit
	} else if err != nil || read != len(body) {
		issue = HTTPCharsetError
	}
	// x/text substitutes U+FFFD without an error. This is ambiguous even
	// when that code point was intentional. Keep the wire evidence and
	// report incomplete coverage instead of trusting replacement text.
	if issue == HTTPCharsetError || ragel.HasUTF8Replacement(out[:written]) {
		return body, false, issue | HTTPCharsetError
	}
	return out[:written:written], true, issue
}
