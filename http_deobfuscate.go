package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/japanese"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"
)

const maxDeobfuscatedHTTPBodyBytes = 64 * 1024

// TranscodeHTTPText is the external encoding adapter for plans.CharsetOptions.
// The plan owns label recognition and the output limit. This adapter sees
// only an already resolved codec and the source and destination buffers.
func TranscodeHTTPText(codec plans.TextCodec, dst, src []byte) (int, ragel.GrammarStatus) {
	var enc encoding.Encoding
	switch codec {
	case plans.CodecGB18030:
		enc = simplifiedchinese.GB18030
	case plans.CodecGBK:
		enc = simplifiedchinese.GBK
	case plans.CodecShiftJIS:
		enc = japanese.ShiftJIS
	default:
		return 0, ragel.Invalid
	}
	n, read, err := enc.NewDecoder().Transform(dst, src, true)
	if err == transform.ErrShortDst {
		return n, ragel.Overflow
	}
	if err != nil || read != len(src) {
		return n, ragel.Invalid
	}
	return n, 0
}

// ProjectHTTPText maps syntax and capacity facts to the existing HTTP
// issue bits. A malformed observation may still retain a bounded prefix.
func ProjectHTTPText(v plans.CharsetResult) ([]byte, bool, HTTPScanIssue) {
	var issue HTTPScanIssue
	if v.Status&ragel.Invalid != 0 {
		issue |= HTTPCharsetError
	}
	if v.Status&ragel.Overflow != 0 {
		issue |= HTTPBodyDecodeLimit
	}
	return v.Body, v.Changed, issue
}

// ==================== gRPC-Web / Connect / Protobuf Frame Dissector ====================
