package secvec

import (
	"github.com/yaklang/minirehs/ragel"
)

// All one-layer transports use a compiled Minirehs byte action table.
// URI, form, cookie, and permissive container views have different
// contracts for plus, invalid triplets, controls and escaped NULs.
var (
	percentControls = [4]uint64{0xffffffff &^ (1<<'\t' | 1<<'\r' | 1<<'\n'), 1 << 63}
	uriTextPlan     = ragel.CompilePercentPlan(ragel.PercentOptions{RequireUTF8: true, Reject: percentControls})
	formTextPlan    = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, RequireUTF8: true, Reject: percentControls})
	uriProofPlan    = ragel.CompilePercentPlan(ragel.PercentOptions{PreserveEscapedNUL: true, Reject: percentControls})
	formProofPlan   = ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, PreserveEscapedNUL: true, Reject: percentControls})
	containerPlan   = ragel.CompilePercentPlan(ragel.PercentOptions{AllowMalformed: true})
)

// The current field must own sc. A raw subspan or a second transport
// layer must use singlePercentDecodeUTF8 instead.
func fieldPercentText(sc *ragel.Scratch, raw []byte, form bool, dst []byte) ([]byte, bool) {
	plan := uriTextPlan
	if form {
		plan = formTextPlan
	}
	if sc != nil && len(raw) == sc.Stats.BytesTotal && (len(raw) <= 16384 || cap(dst) >= len(raw)) {
		if v, ok := plan.Borrow(sc); ok {
			return v, true
		}
	}
	return singlePercentDecodeUTF8(raw, form, dst)
}

func maskHas(m *[4]uint64, c byte) bool {
	return m[c>>6]&(uint64(1)<<(c&63)) != 0
}

// Case-preserving views may contain either ASCII case. The mask is a
// necessary condition only. Exact matching still decides the outcome.
func maskLetter(m *[4]uint64, lower byte) bool {
	return m[1]&(uint64(0x100000001)<<(lower-'a'+1)) != 0
}

func decodeHexNibble(c byte) byte {
	v, _ := hexNibble(c)
	return v
}

func singlePercentDecodeUTF8(raw []byte, queryPlus bool, dst []byte) ([]byte, bool) {
	if cap(dst) < len(raw) {
		if len(raw) > 16384 {
			return nil, false
		}
		dst = make([]byte, 0, len(raw))
	}
	plan := uriTextPlan
	if queryPlus {
		plan = formTextPlan
	}
	out, ok := plan.Decode(dst, raw, nil)
	if !ok {
		return nil, false
	}
	return out, true
}

func isSafeJSONUnicodeCodepoint(cp uint16) bool {
	if cp < 0x80 {
		b := byte(cp)
		return b >= 0x20 && b < 0x7f && !isASCIIAlphaByte(b) && !jsonDigit(b) &&
			b != '_' && b != '"' && b != '\'' && b != '`' && b != '\\'
	}
	if cp < 0x00a0 || cp == 0x00ad || cp == 0x061c || cp == 0x180e ||
		(cp >= 0x2000 && cp <= 0x200f) || (cp >= 0x2028 && cp <= 0x206f) || cp >= 0xd800 {
		return false
	}
	return true
}

const (
	jsonNoExemption = 1 << iota
	jsonInvalidUnit
	jsonEscapedLF
)

// These are policy tags on escape events, not on literal unescaped bytes.
// A structural proof can use line and formatting code points. The stricter
// data-only interpretation rejects them and escaped identifier characters.
func jsonUnitTags(cp uint16) uint8 {
	if cp == '\n' {
		return jsonNoExemption | jsonEscapedLF
	}
	if isSafeJSONUnicodeCodepoint(cp) {
		return 0
	}
	if cp >= 0x20 && cp <= 0x7e || cp == '\r' || cp == '\n' || cp == '\b' || cp == '\f' ||
		cp == 0x85 || cp == 0x2028 || cp == 0x2029 || cp == 0x00ad ||
		cp >= 0x200b && cp <= 0x200f || cp >= 0x202a && cp <= 0x202e || cp >= 0x2060 && cp <= 0x2069 {
		return jsonNoExemption
	}
	return jsonNoExemption | jsonInvalidUnit
}

func compileFieldEscapes(o ragel.EscapeOptions) *ragel.EscapePlan {
	o.Codes = []ragel.EscapeCode{
		{Code: '"', Value: '"'}, {Code: '\\', Value: '\\'}, {Code: '/', Value: '/'},
		{Code: 'b', Value: '\b', Tags: jsonNoExemption}, {Code: 'f', Value: '\f', Tags: jsonNoExemption},
		{Code: 'n', Value: '\n', Tags: jsonEscapedLF}, {Code: 'r', Value: '\r'}, {Code: 't', Value: '\t'},
	}
	var p *ragel.EscapePlan
	var err error
	if o.ByteOnly {
		p, err = ragel.CompileEscapePlan(o)
	} else {
		// Both consumers use one emitted view. The strict projection rejects
		// every surrogate and escaped zero by tag before exposing the bytes.
		p, err = ragel.CompileUTF16Escapes(o, ragel.UTF16Emission{EscapedNUL: "%00", PreserveUnpaired: true})
	}
	if err != nil {
		panic(err)
	}
	return p
}

var (
	jsonFieldPlan     = compileFieldEscapes(ragel.EscapeOptions{Hex16: "u", Hex16Tags: jsonUnitTags})
	byteStringPlan    = compileFieldEscapes(ragel.EscapeOptions{Hex8: "xX", Hex16: "uU", ByteOnly: true, KeepUnknown: true})
	formContainerPlan = ragel.CompilePercentPlan(ragel.PercentOptions{AllowMalformed: true, PlusAsSpace: true})
)

func jsonFieldResult(data []byte, tags uint8, ok, benign bool) ([]byte, bool) {
	if !ok || tags&jsonInvalidUnit != 0 || benign && tags&jsonNoExemption != 0 {
		return nil, false
	}
	return data, true
}

func decodeJSONField(raw []byte, dst []byte, benign bool) ([]byte, bool) {
	b, tags, ok := decodeJSONSpelling(raw, dst)
	return jsonFieldResult(b, tags, ok, benign)
}

func decodeJSONSpelling(raw, dst []byte) ([]byte, uint8, bool) {
	if cap(dst)-len(dst) < len(raw) {
		if len(raw) > 16384 {
			return nil, 0, false
		}
		if cap(dst) < len(raw) {
			dst = make([]byte, 0, len(raw))
		} else {
			buf := make([]byte, len(dst), len(dst)+len(raw))
			copy(buf, dst)
			dst = buf
		}
	}
	return jsonFieldPlan.Decode(dst, raw, nil)
}
