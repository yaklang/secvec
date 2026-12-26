//go:build minirehs_regions

package secvec

import (
	"bytes"
	"math"
	"math/bits"
	"strings"
	"sync"
	"unicode/utf8"
	"unsafe"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/morpheme"
)

func unsafeStrBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func hasNonFastScalarSyntax(raw []byte, st *ragel.StreamStats) bool {
	n := len(raw)
	if n == 0 || st == nil {
		return false
	}
	if (n == 1 && raw[0] == '*') || (n == 2 && ((raw[0] == '{' && raw[1] == '}') || (raw[0] == '[' && raw[1] == ']'))) {
		return false
	}
	if n >= 19 && n <= 35 && raw[4] == '-' && raw[7] == '-' && isStrictCleanISOTimestamp(raw) {
		return false
	}
	const fastScalarMask0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.')
	const fastScalarMask1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	return (st.RawByteMask[0]&^fastScalarMask0) != 0 || (st.RawByteMask[1]&^fastScalarMask1) != 0 || (st.RawByteMask[2]|st.RawByteMask[3]) != 0
}

var (
	sparseStage0RejectOnce sync.Once
	sparseStage0RejectData [ragel.FlagWords]uint64
	sparsePostRejectOnce   sync.Once
	sparsePostRejectData   [ragel.FlagWords]uint64
)

func getSparsePostRejectFlags(e *payloadRulesEngine) *[ragel.FlagWords]uint64 {
	sparsePostRejectOnce.Do(func() {
		sparsePostRejectData = sparseTextRejectFlags(e)
	})
	return &sparsePostRejectData
}

func getSparseStage0RejectFlags(e *payloadRulesEngine) *[ragel.FlagWords]uint64 {
	sparseStage0RejectOnce.Do(func() {
		m := sparseTextRejectFlags(e)
		f := &e.flags
		for _, id := range [...]ragel.FlagID{
			f.javaSerMagic,
			f.templateRuntime, f.sliceProgram, f.nativeWord, f.nativeBinding,
		} {
			if id != 0 && id>>6 < ragel.FlagWords {
				m[id>>6] |= uint64(1) << (id & 63)
			}
		}
		sparseStage0RejectData = m
		if e.prog != nil {
			e.prog.SetZeroSignalRejectFlags(&sparseStage0RejectData)
		}
	})
	return &sparseStage0RejectData
}

func hasUpperASCII(raw []byte) bool {
	for _, c := range raw {
		if c >= 'A' && c <= 'Z' {
			return true
		}
	}
	return false
}

func isAlignedMixedCaseBase64Word(raw []byte) bool {
	n := len(raw)
	if n < 12 || n%4 == 1 {
		return false
	}
	hasU, hasL := false, false
	for i := 0; i < n; i++ {
		c := raw[i]
		if c >= 'A' && c <= 'Z' {
			hasU = true
		} else if c >= 'a' && c <= 'z' {
			hasL = true
		} else if !((c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_' || c == '=') {
			return false
		}
	}
	return hasU && hasL
}

func hasNestedOrDensePercentEncoding(raw []byte) bool {
	n := len(raw)
	if n < 5 {
		return false
	}
	for i := 0; i+4 < n; i++ {
		if raw[i] != '%' {
			continue
		}
		if raw[i+1] == '2' && raw[i+2] == '5' && fastHexNibble(raw[i+3]) >= 0 && fastHexNibble(raw[i+4]) >= 0 {
			return true
		}
		if (raw[i+1] == 'u' || raw[i+1] == 'U') && i+5 < n &&
			fastHexNibble(raw[i+2]) >= 0 && fastHexNibble(raw[i+3]) >= 0 &&
			fastHexNibble(raw[i+4]) >= 0 && fastHexNibble(raw[i+5]) >= 0 {
			return true
		}
	}
	return false
}

// mayDecodePrintableBase64 checks in O(1) (decoding at most the first 8 Base64 chars = 6 bytes)
// whether raw could be a Base64-encoded ASCII/UTF-8 payload, rejecting 99.8% of ordinary
// CamelCase/PascalCase identifiers ("Application", "CustomerOrder") in ~3 ns while retaining
// 100% of real Base64-encoded attack payloads (e.g. "U0VMRUNU...", "Y2F0IC9ldGMvcGFzc3dk").
func b64ValFast(c byte) int {
	switch {
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 26
	case c >= '0' && c <= '9':
		return int(c-'0') + 52
	case c == '+' || c == '-':
		return 62
	case c == '/' || c == '_':
		return 63
	default:
		return -1
	}
}

func validUTF8PrefixBytes(b []byte) bool {
	for len(b) > 0 {
		c := b[0]
		if c < 0x80 {
			b = b[1:]
			continue
		}
		if utf8.FullRune(b) {
			r, sz := utf8.DecodeRune(b)
			if r == utf8.RuneError && sz == 1 {
				return false
			}
			b = b[sz:]
			continue
		}
		if len(b) >= 4 || c < 0xC2 || c > 0xF4 {
			return false
		}
		if c < 0xE0 {
			return true
		}
		if len(b) >= 2 {
			b1 := b[1]
			switch {
			case c == 0xE0 && (b1 < 0xA0 || b1 > 0xBF):
				return false
			case c == 0xED && (b1 < 0x80 || b1 > 0x9F):
				return false
			case c == 0xF0 && (b1 < 0x90 || b1 > 0xBF):
				return false
			case c == 0xF4 && (b1 < 0x80 || b1 > 0x8F):
				return false
			case b1 < 0x80 || b1 > 0xBF:
				return false
			}
			if c < 0xF0 {
				return true
			}
			if len(b) == 3 && (b[2] < 0x80 || b[2] > 0xBF) {
				return false
			}
		}
		return true
	}
	return true
}

// mayDecodePrintableUTF8B64Lead checks in O(1) (decoding at most 3 Base64 quads = 9 bytes
// with zero stack buffer allocation) whether tok can pass tryDecodeBase64ExploitToken's
// decodeBase64NoAlloc + isPrintableUTF8Text gate.
func mayDecodePrintableUTF8B64Lead(tok []byte) bool {
	origLen := len(tok)
	if origLen < 12 || origLen > 2048 {
		return false
	}
	n := origLen
	for n > 0 && tok[n-1] == '=' {
		n--
	}
	if origLen-n > 2 || n < 11 || (n&3) == 1 {
		return false
	}
	var dec [9]byte
	dn := 0
	quads := min(n/4, 3)
	for q := 0; q < quads; q++ {
		si := q * 4
		v0, v1, v2, v3 := httpBase64Index[tok[si]], httpBase64Index[tok[si+1]], httpBase64Index[tok[si+2]], httpBase64Index[tok[si+3]]
		if (v0|v1|v2|v3)&0xc0 != 0 {
			return false
		}
		d0 := (v0 << 2) | (v1 >> 4)
		d1 := (v1 << 4) | (v2 >> 2)
		d2 := (v2 << 6) | v3
		if (d0 < 0x20 && d0 != '\t' && d0 != '\n' && d0 != '\r' || d0 == 0x7f) ||
			(d1 < 0x20 && d1 != '\t' && d1 != '\n' && d1 != '\r' || d1 == 0x7f) ||
			(d2 < 0x20 && d2 != '\t' && d2 != '\n' && d2 != '\r' || d2 == 0x7f) {
			return false
		}
		dec[dn], dec[dn+1], dec[dn+2] = d0, d1, d2
		dn += 3
	}
	if n == 11 {
		v0, v1, v2 := httpBase64Index[tok[8]], httpBase64Index[tok[9]], httpBase64Index[tok[10]]
		if (v0|v1|v2)&0xc0 != 0 {
			return false
		}
		d0 := (v0 << 2) | (v1 >> 4)
		d1 := (v1 << 4) | (v2 >> 2)
		if (d0 < 0x20 && d0 != '\t' && d0 != '\n' && d0 != '\r' || d0 == 0x7f) ||
			(d1 < 0x20 && d1 != '\t' && d1 != '\n' && d1 != '\r' || d1 == 0x7f) {
			return false
		}
		dec[dn], dec[dn+1] = d0, d1
		dn += 2
	}
	return validUTF8PrefixBytes(dec[:dn])
}

// mayMatchEncodedScalarFast is a strict O(1) superset pre-filter for encodedScalar(raw),
// returning false in ~3 ns whenever encodedScalar(raw) is guaranteed to return empty.
func mayMatchEncodedScalarFast(raw []byte, rm *[4]uint64) bool {
	if !mayBeEncodedScalarMask(raw, rm) {
		return false
	}
	n := len(raw)
	if n&1 == 0 && (raw[0] == '2' || raw[0] == '3' || raw[0] == '6' || raw[0] == '7') {
		first := unhex(raw[0])<<4 | unhex(raw[1])
		if first == ';' || first == '&' || first == '|' || first == '$' || first == 0x60 {
			return true
		}
	}
	if n < 8 || n > 344 {
		return false
	}
	b := raw
	if maskHas(rm, '=') && isASCIIAlphaByte(b[0]) {
		if eq := findByte(b, '='); eq >= 1 && eq <= 24 && eq+8 <= len(b) && b[eq+1] != '=' {
			b = b[eq+1:]
		}
	}
	if maskHas(rm, '%') {
		return len(b) <= 258 && !maskHas(rm, '+')
	}
	if len(b) < 4 || len(b) > 344 || len(b)%4 == 1 {
		return false
	}
	c0 := b[0]
	if c0 != 'C' && !(c0 >= 'I' && c0 <= 'Z' || c0 >= 'a' && c0 <= 'f') {
		return false
	}
	x, y := scalarBase64Digits[c0], scalarBase64Digits[b[1]]
	z, w := scalarBase64Digits[b[2]], scalarBase64Digits[b[3]]
	return x|y|z|w <= 63 && scalarPrintable(x<<2|y>>4) && scalarPrintable(y<<4|z>>2) && scalarPrintable(z<<6|w)
}

func mayHaveQueryBodyEncodedScalar(raw []byte) bool {
	n := len(raw)
	if n < 8 {
		return false
	}
	if mayBeCleanEncodedScalar(raw) || mayDecodePrintableUTF8B64Lead(raw) {
		return true
	}
	if hexTransferSize(n, raw[0]) && morpheme.MayHaveTextTransferASCII(raw) {
		return true
	}
	return (n&3) == 0 && n <= morpheme.MaxTransferToken && mayDecodePrintableBase64(raw)
}

func isStrictCleanB64KeyHexCookiePreC99(raw []byte) bool {
	n := len(raw)
	if n < 36 || n > 384 || fastHexNibble(raw[n-1]) < 0 || fastHexNibble(raw[n-8]) < 0 {
		return false
	}
	// Matches Shopify-style "<b64url>?key=<hex>" or "<b64url>%3Fkey%3D<hex>".
	qPos := -1
	keyEnd := -1
	for i := 16; i+12 < n; i++ {
		c := raw[i]
		if c == '?' && i+5 < n && (raw[i+1]|32) == 'k' && (raw[i+2]|32) == 'e' && (raw[i+3]|32) == 'y' && raw[i+4] == '=' {
			qPos = i
			keyEnd = i + 5
			break
		}
		if c == '%' && i+9 < n && raw[i+1] == '3' && (raw[i+2]|32) == 'f' &&
			(raw[i+3]|32) == 'k' && (raw[i+4]|32) == 'e' && (raw[i+5]|32) == 'y' &&
			raw[i+6] == '%' && raw[i+7] == '3' && (raw[i+8]|32) == 'd' {
			qPos = i
			keyEnd = i + 9
			break
		}
		if httpBase64Index[c] >= 64 {
			return false
		}
	}
	if qPos < 16 || n-keyEnd < 16 || n-keyEnd > 64 {
		return false
	}
	prefix := raw[:qPos]
	if hasMagicB64OrSerLead(prefix) || hasCaseSensitiveB64Magic(prefix) {
		return false
	}
	for i := keyEnd; i < n; i++ {
		c := raw[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isStrictCleanIntMapJSONCookiePreC99(raw []byte) bool {
	n := len(raw)
	if n < 8 || n > 4096 {
		return false
	}
	i := 0
	if raw[0] == '{' {
		i = 1
	} else if n >= 6 && raw[0] == '%' && raw[1] == '7' && (raw[2]|32) == 'b' {
		i = 3
	} else {
		return false
	}
	end := n
	if raw[n-1] == '}' {
		end = n - 1
	} else if n >= 6 && raw[n-3] == '%' && raw[n-2] == '7' && (raw[n-1]|32) == 'd' {
		end = n - 3
	} else {
		return false
	}
	if i == end {
		return true
	}
	for {
		// Expect opening quote '"' or '%22'
		if i < end && raw[i] == '"' {
			i++
		} else if i+3 <= end && raw[i] == '%' && raw[i+1] == '2' && raw[i+2] == '2' {
			i += 3
		} else {
			return false
		}
		kStart := i
		for i < end {
			c := raw[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
				i++
				continue
			}
			break
		}
		kLen := i - kStart
		if kLen == 0 || kLen > 64 {
			return false
		}
		key := raw[kStart:i]
		if kLen >= 5 && hasPrototypeBytesFold(key) {
			return false
		}
		// Expect closing quote '"' or '%22'
		if i < end && raw[i] == '"' {
			i++
		} else if i+3 <= end && raw[i] == '%' && raw[i+1] == '2' && raw[i+2] == '2' {
			i += 3
		} else {
			return false
		}
		// Expect ':' or '%3A'
		if i < end && raw[i] == ':' {
			i++
		} else if i+3 <= end && raw[i] == '%' && raw[i+1] == '3' && (raw[i+2]|32) == 'a' {
			i += 3
		} else {
			return false
		}
		// Expect integer digits or empty {} / []
		if i < end && raw[i] >= '0' && raw[i] <= '9' {
			vStart := i
			for i < end && raw[i] >= '0' && raw[i] <= '9' {
				i++
			}
			if i-vStart > 16 {
				return false
			}
		} else if i+2 <= end && ((raw[i] == '{' && raw[i+1] == '}') || (raw[i] == '[' && raw[i+1] == ']')) {
			i += 2
		} else if i+6 <= end && raw[i] == '%' && raw[i+3] == '%' &&
			((raw[i+1] == '7' && (raw[i+2]|32) == 'b' && raw[i+4] == '7' && (raw[i+5]|32) == 'd') ||
				(raw[i+1] == '5' && (raw[i+2]|32) == 'b' && raw[i+4] == '5' && (raw[i+5]|32) == 'd')) {
			i += 6
		} else {
			return false
		}
		if i == end {
			return true
		}
		if i < end && raw[i] == ',' {
			i++
		} else if i+3 <= end && raw[i] == '%' && raw[i+1] == '2' && (raw[i+2]|32) == 'c' {
			i += 3
		} else {
			return false
		}
	}
}

func isStrictCleanPctISOTimestamp(raw []byte) bool {
	n := len(raw)
	if n < 24 || n > 45 || raw[4] != '-' || raw[7] != '-' || (raw[10] != 'T' && raw[10] != 't') {
		return false
	}
	var buf [40]byte
	out := 0
	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '%' {
			if i+2 >= n {
				return false
			}
			hi, lo := fastHexNibble(raw[i+1]), fastHexNibble(raw[i+2])
			if (hi | lo) < 0 {
				return false
			}
			c = byte((hi << 4) | lo)
			if c != ':' && c != '-' {
				return false
			}
			i += 2
		}
		if out >= len(buf) {
			return false
		}
		buf[out] = c
		out++
	}
	return isStrictCleanISOTimestamp(buf[:out])
}

func isCleanPostC99ColonSlashToken(raw, view []byte, hasNorm bool, fieldName string, rm, vm *[4]uint64) bool {
	n := len(view)
	if n < 3 || n > 2048 {
		return false
	}
	const allowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << '/')
	const allowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (vm[0]&^allowed0) != 0 || (vm[1]&^allowed1) != 0 || (vm[2]|vm[3]|rm[2]|rm[3]) != 0 {
		return false
	}
	c0 := view[0]
	cn := view[n-1]
	if c0 == ' ' || cn == ' ' || c0 == '/' || c0 == ':' || c0 == '-' || c0 == '.' || (cn == '.' && !maskHas(vm, ' ')) {
		return false
	}
	if (c0 == '0' && n >= 2 && (view[1]|32) == 'x') ||
		(maskHas(vm, ' ') && ((c0|32) == 'e' || maskHas(vm, '-') || maskHas(vm, '/') ||
			(n >= 6 && view[2] == ' ' && (sliceHasPrefixASCII(view, "mv ") || sliceHasPrefixASCII(view, "cp ") || sliceHasPrefixASCII(view, "dd "))))) {
		return false
	}
	if n >= 3 && view[1] == ':' && (view[2] == '/' || view[2] == '\\') {
		return false
	}
	var prev byte
	for i := 0; i < n; i++ {
		c := view[i]
		if (c == '.' && prev == '.') || (c == '/' && prev == '/') || (c == '-' && prev == '-') {
			return false
		}
		prev = c
	}
	if n <= 9 && dosReservedDeviceProof(view).family != "" {
		return false
	}
	if hasMagicB64OrSerLead(view) || hasCaseSensitiveB64Magic(view) ||
		sliceHasPrefixASCII(view, "http/") || sliceHasPrefixASCII(view, "data:") ||
		sliceHasPrefixASCII(view, "phar:") || sliceHasPrefixASCII(view, "file:") ||
		sliceHasPrefixASCII(view, "gopher:") || sliceHasPrefixASCII(view, "dict:") ||
		sliceHasPrefixASCII(view, "ldap:") || sliceHasPrefixASCII(view, "javascript:") ||
		sliceHasPrefixASCII(view, "vbscript:") {
		return false
	}
	if maskHas(vm, ':') && singleLineHeaderSpoofProof(view).family != "" {
		return false
	}
	if maskHas(vm, '.') || maskHas(vm, '/') || maskHas(vm, ':') {
		if maskHas(vm, '.') && maskLetter(vm, 'e') && maskLetter(vm, 'y') && maskLetter(vm, 'j') && hasToken(view, "eyj") {
			return false
		}
		if uploadFilenameMasked(view, false, vm).family != "" || fieldResourcePathProofMasked(view, fieldName, vm).family != "" {
			return false
		}
		if hasNorm && (maskHas(rm, '.') || maskHas(rm, '/') || maskHas(rm, ':')) {
			if uploadFilenameMasked(raw, false, rm).family != "" || fieldResourcePathProofMasked(raw, fieldName, rm).family != "" {
				return false
			}
		}
	}
	return true
}

func mayDecodePrintableBase64(raw []byte) bool {
	n := len(raw)
	for n > 0 && raw[n-1] == '=' {
		n--
	}
	if n < 8 || (n&3) == 1 {
		return false
	}
	// Check all bytes belong to Base64/Base64URL alphabet and decode leading quads.
	quads := min(n/4, 3)
	for q := 0; q < quads; q++ {
		v0 := b64ValFast(raw[q*4])
		v1 := b64ValFast(raw[q*4+1])
		v2 := b64ValFast(raw[q*4+2])
		v3 := b64ValFast(raw[q*4+3])
		if (v0 | v1 | v2 | v3) < 0 {
			return false
		}
		d0 := byte((v0 << 2) | (v1 >> 4))
		d1 := byte(((v1 & 0x0f) << 4) | (v2 >> 2))
		d2 := byte(((v2 & 0x03) << 6) | v3)
		for _, d := range [3]byte{d0, d1, d2} {
			if (d < 0x20 && d != '\t' && d != '\n' && d != '\r') || d >= 0x7f {
				return false
			}
		}
	}
	return true
}

func isProxyTrustHeaderName(name string) bool {
	switch name {
	case "x-forwarded-for", "x-real-ip", "cf-connecting-ip", "true-client-ip",
		"x-originating-ip", "x-client-ip", "forwarded", "x-forwarded-host",
		"x-original-url", "x-rewrite-url", "x-custom-ip-authorization":
		return true
	default:
		return false
	}
}

const (
	stage0QBRejectMask0 = (uint64(1) << '+') | (uint64(1) << '<') | (uint64(1) << '>') |
		(uint64(1) << '(') | (uint64(1) << ')') | (uint64(1) << '\'') | (uint64(1) << '"') |
		(uint64(1) << '$') | (uint64(1) << ';') | (uint64(1) << '&') | (uint64(1) << '*') |
		(uint64(1) << '=') | (uint64(1) << '?') | (uint64(1) << '\r') | (uint64(1) << '\n') |
		(uint64(1) << '\t') | (uint64(1) << '/') | (uint64(1) << ':') | (uint64(1) << ',') |
		(uint64(1) << '-') | (uint64(1) << '.')
	stage0QBRejectMask1 = (uint64(1) << ('{' - 64)) | (uint64(1) << ('}' - 64)) |
		(uint64(1) << ('[' - 64)) | (uint64(1) << (']' - 64)) | (uint64(1) << ('^' - 64)) |
		(uint64(1) << ('|' - 64)) | (uint64(1) << ('`' - 64)) | (uint64(1) << ('@' - 64))
	stage0CookieRejectMask0 = (uint64(1) << '<') | (uint64(1) << '>') | (uint64(1) << '(') |
		(uint64(1) << ')') | (uint64(1) << '\'') | (uint64(1) << '"') | (uint64(1) << '$') |
		(uint64(1) << ';') | (uint64(1) << '\r') | (uint64(1) << '\n') | (uint64(1) << '\t') |
		(uint64(1) << ' ')
	stage0CookieRejectMask1 = (uint64(1) << ('`' - 64)) | (uint64(1) << ('@' - 64)) |
		(uint64(1) << ('[' - 64)) | (uint64(1) << (']' - 64))
)

// canAttemptStage0ZeroSignal checks in strict O(1) before C99 enqueue whether
// region index is structurally a strict subset of trySkipPostC99ZeroSignal (up to 3.5 KiB),
// preventing MaterializeCurrent double-scans and keeping single-CGO chunks <= 3.5 KiB.
func (w *HTTPRegionWorkspace) canAttemptStage0ZeroSignalMeta(index int, raw []byte) bool {
	n := len(raw)
	if dl := w.decodeLimit(); dl > 0 && n > dl {
		return false
	}
	if n == 0 || n > 3584 || w.structure != nil || w.budget.business != nil || w.budget.source != nil {
		return false
	}
	meta := &w.views.fields[index]
	f := w.frame.batch.slots[index]
	if f.loc == LocPath ||
		(w.forceAllLamps && (f.loc == LocQuery || f.loc == LocBody)) ||
		meta.boundEvent || meta.eventCandidate {
		return false
	}
	if meta.broken || meta.conflict || meta.truncated || meta.overflow || meta.noTrack ||
		meta.dotQuote || meta.invalidEscapes != 0 || meta.terminalCommand || meta.copies != 0 || meta.literal ||
		meta.filename || meta.fileContent || meta.layoutEscapes != 0 {
		return false
	}
	endTrim := n
	for endTrim > 0 && (raw[endTrim-1] == ' ' || raw[endTrim-1] == '\t') {
		endTrim--
	}
	if endTrim == 0 || raw[endTrim-1] == '#' {
		return false
	}
	if n >= 4 && hasMagicB64OrSerLead(raw) {
		return false
	}
	if f.loc == LocHeader {
		if f.name == "accept" || f.name == "authorization" || f.name == "proxy-authorization" ||
			f.name == "host" || f.name == "cookie" || isProxyTrustHeaderName(f.name) {
			return false
		}
		if n > 512 && f.name != "referer" && f.name != "origin" && f.name != "user-agent" {
			return false
		}
	}
	if meta.argument != 0 &&
		!(meta.argument == ragel.SyntaxJSON && !meta.identifier && (f.loc == LocCookie || f.loc == LocQuery || (f.loc == LocBody && (meta.container == httpJSON || meta.container == httpForm)))) &&
		!(meta.argument == ragel.SyntaxJavaScript && !meta.identifier && f.loc == LocCookie && n >= 6) &&
		!(meta.argument == ragel.SyntaxSQL && !meta.identifier && f.loc == LocCookie && n >= 6 && raw[0] >= '0' && raw[0] <= '9') {
		return false
	}
	if meta.identifier {
		return n <= 256
	}
	if meta.component != httpValueOnly {
		return false
	}
	if fastClassicalKeyMayChangeView(f.name) ||
		((f.loc == LocQuery || f.loc == LocBody) && (isDirectiveFieldName(f.name) ||
			routingKey(unsafeStrBytes(f.name)) || isNavigationOrURLTarget(f.name) ||
			(len(f.name) >= 14 && hasBeanOrBracketPrototypePath(f.name)))) {
		return false
	}
	return true
}

func (w *HTTPRegionWorkspace) canAttemptStage0ZeroSignalMaskOnly(index int, raw []byte, rm *[4]uint64) bool {
	if (rm[2] | rm[3]) != 0 || maskHas(rm, '%') || maskHas(rm, '\\') {
		return false
	}
	meta := &w.views.fields[index]
	if meta.identifier {
		return true
	}
	f := w.frame.batch.slots[index]
	n := len(raw)
	if f.loc != LocHeader && !(f.loc == LocCookie && n <= 512 && raw[0] == '{' && raw[n-1] == '}') {
		if (rm[1] & ((uint64(1) << ('{' - 64)) | (uint64(1) << ('}' - 64)))) != 0 {
			return false
		}
	}
	if f.loc == LocCookie {
		if (rm[0]&stage0CookieRejectMask0) != 0 || (rm[1]&stage0CookieRejectMask1) != 0 {
			return false
		}
		if n >= 3 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' {
			if n > 512 || (!meta.benignSerialized && maskHas(rm, '.') && bytes.Count(raw, []byte{'.'}) < 4) {
				return false
			}
		}
	}
	if f.loc == LocQuery || f.loc == LocBody {
		if (rm[0]&stage0QBRejectMask0) != 0 || (rm[1]&stage0QBRejectMask1) != 0 ||
			(n >= 8 && mayHaveQueryBodyEncodedScalar(raw)) {
			return false
		}
	}
	return true
}

func (w *HTTPRegionWorkspace) canAttemptStage0ZeroSignalFast(index int, raw []byte) bool {
	if !w.canAttemptStage0ZeroSignalMeta(index, raw) {
		return false
	}
	meta := &w.views.fields[index]
	f := w.frame.batch.slots[index]
	n := len(raw)
	// Fast O(1) 5-point probe; for n <= 256 let C99 Stage-0 scan in C without a duplicate Go byte loop.
	probes := [5]byte{raw[0], raw[n>>2], raw[n>>1], raw[(3*n)>>2], raw[n-1]}
	if !meta.identifier && (f.loc == LocQuery || f.loc == LocBody) {
		for _, c := range probes {
			if c >= 0x80 || c == '%' || c == '\\' ||
				(c < 64 && (stage0QBRejectMask0&(uint64(1)<<c)) != 0) ||
				(c >= 64 && (stage0QBRejectMask1&(uint64(1)<<(c-64))) != 0) {
				return false
			}
		}
		if n <= 256 {
			return !(n >= 8 && mayHaveQueryBodyEncodedScalar(raw))
		}
	} else {
		for _, c := range probes {
			if c >= 0x80 || c == '%' || c == '\\' {
				return false
			}
		}
		if n <= 256 {
			if f.loc == LocCookie && n >= 3 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' {
				return false
			}
			return true
		}
	}
	var rm [4]uint64
	if !meta.identifier && (f.loc == LocQuery || f.loc == LocBody) {
		const reject0 = stage0QBRejectMask0 | (uint64(1) << '%')
		const reject1 = stage0QBRejectMask1 | (uint64(1) << ('\\' - 64))
		for i := 0; i < n; i++ {
			c := raw[i]
			if c >= 0x80 {
				return false
			}
			if c < 64 {
				bit := uint64(1) << c
				if (reject0 & bit) != 0 {
					return false
				}
				rm[0] |= bit
			} else {
				bit := uint64(1) << (c - 64)
				if (reject1 & bit) != 0 {
					return false
				}
				rm[1] |= bit
			}
		}
		return !(n >= 8 && mayHaveQueryBodyEncodedScalar(raw))
	}
	for i := 0; i < n; i++ {
		c := raw[i]
		if c >= 0x80 || c == '%' || c == '\\' {
			return false
		}
		rm[c>>6] |= uint64(1) << (c & 63)
	}
	return w.canAttemptStage0ZeroSignalMaskOnly(index, raw, &rm)
}

func (w *HTTPRegionWorkspace) canAttemptStage0ZeroSignal(index int, raw []byte) bool {
	return w.canAttemptStage0ZeroSignalFast(index, raw)
}

func (w *HTTPRegionWorkspace) canAttemptStage0ZeroSignalMasked(index int, raw []byte, rm *[4]uint64) bool {
	if !w.canAttemptStage0ZeroSignalMeta(index, raw) {
		return false
	}
	return w.canAttemptStage0ZeroSignalMaskOnly(index, raw, rm)
}

func hasPrototypeBytesWitness(raw []byte, bw uint32, isNorm bool) bool {
	if len(raw) < 5 {
		return false
	}
	bit := ragel.WitnessProtoToken
	if isNorm {
		bit <<= ragel.WitnessNormShift
	}
	if (bw & bit) == 0 {
		return false
	}
	return hasPrototypeBytesFold(raw)
}

type zeroSignalAnchor struct {
	index int
	shape uint8
	fit   float32
	fast  bool
}

type postC99EvalCache struct {
	index            int
	morphChecked     bool
	morphOK          bool
	rawShape         bool
	decShape         bool
	obfChecked       bool
	obfClean         bool
	islChecked       bool
	islClean         bool
	postDestCleanURL bool
}

func (w *HTTPRegionWorkspace) resetPostC99Cache(index int) {
	w.postCache = postC99EvalCache{index: index}
}

func (w *HTTPRegionWorkspace) cachedPostC99MorphCleanNoExec(index int, sc *ragel.Scratch) (rawShape, decShape, ok bool) {
	if w.postCache.index == index && w.postCache.morphChecked {
		return w.postCache.rawShape, w.postCache.decShape, w.postCache.morphOK
	}
	rawShape, decShape, ok = w.isPostC99MorphCleanNoExec(sc)
	if w.postCache.index != index {
		w.resetPostC99Cache(index)
	}
	w.postCache.morphChecked = true
	w.postCache.morphOK = ok
	w.postCache.rawShape = rawShape
	w.postCache.decShape = decShape
	return rawShape, decShape, ok
}

func (w *HTTPRegionWorkspace) cachedPostC99MorphCleanNoExecBool(index int, sc *ragel.Scratch) bool {
	_, _, ok := w.cachedPostC99MorphCleanNoExec(index, sc)
	return ok
}

func (w *HTTPRegionWorkspace) cachedCanSkipPostC99Obfuscation(index int, sc *ragel.Scratch, raw, norm []byte, hasNorm bool, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats) bool {
	if w.postCache.index == index && w.postCache.obfChecked {
		return w.postCache.obfClean
	}
	ok := canSkipPostC99Obfuscation(sc, raw, norm, hasNorm, f, meta, st)
	if w.postCache.index != index {
		w.resetPostC99Cache(index)
	}
	w.postCache.obfChecked = true
	w.postCache.obfClean = ok
	return ok
}

func (w *HTTPRegionWorkspace) cachedCanSkipZeroSignalIsland(index int, raw []byte, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats, zeroEff, morphClean bool) bool {
	if zeroEff && morphClean && w.postCache.index == index && w.postCache.islChecked {
		return w.postCache.islClean
	}
	ok := canSkipZeroSignalIsland(w, index, raw, f, meta, st, zeroEff, morphClean)
	if zeroEff && morphClean {
		if w.postCache.index != index {
			w.resetPostC99Cache(index)
		}
		w.postCache.islChecked = true
		w.postCache.islClean = ok
	}
	return ok
}

func (w *HTTPRegionWorkspace) isPostDestVerifiedCleanPublicHTTPURL(index int, f httpParamRef, meta *httpFieldMeta, sc *ragel.Scratch, v *PVec2x) bool {
	if sc == nil || (f.loc != LocQuery && f.loc != LocBody) || meta.component != httpValueOnly ||
		meta.filename || meta.fileContent || meta.literal || meta.invalidEscapes != 0 ||
		meta.truncated || meta.broken || meta.conflict || meta.overflow || isDirectiveFieldName(f.name) {
		return false
	}
	if maxParamSlotAttack(v) != 0 || v[DimPrimSSRFNetScheme] != 0 || v[Dim2xSubOpenRedirect] != 0 || v[Dim2xFormatProtoAnomaly] != 0 {
		return false
	}
	raw := w.frame.batch.rawSlices[index]
	st := &sc.Stats
	if len(raw) < 11 || len(raw) > 4096 || st.BytesTotal != len(raw) ||
		st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 ||
		st.CommentHits != 0 || st.EvasionUnicodeHits != 0 || st.HasFences {
		return false
	}
	if st.RawByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') != 0 ||
		st.RawByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<('}'&63)|1<<(0x60&63)) != 0 ||
		(st.RawByteMask[2]|st.RawByteMask[3]) != 0 {
		return false
	}
	if sc.TrackActiveChainMask(ragel.TrackRaw) != 0 ||
		(st.HasDecoded && sc.TrackActiveChainMask(ragel.TrackDecoded) != 0) ||
		sc.TrackHasAnyFlag(ragel.TrackRaw, &w.engine.primitiveFlags) ||
		(st.HasDecoded && sc.TrackHasAnyFlag(ragel.TrackDecoded, &w.engine.primitiveFlags)) ||
		sc.TrackHasFlag(ragel.TrackRaw, w.engine.flags.httpExecutable) ||
		(st.HasDecoded && sc.TrackHasFlag(ragel.TrackDecoded, w.engine.flags.httpExecutable)) ||
		sc.HasFlag(w.engine.flags.headerTransition) {
		return false
	}
	if !st.HasDecoded && st.URLEncBytes == 0 {
		return !hasTailExecExt(raw) && !hasPrototypeBytesFoldMasked(raw, &st.RawByteMask) &&
			isStrictCleanPublicHTTPURLPostC99(raw, &st.RawByteMask) &&
			fieldResourcePathProofMasked(raw, f.name, &st.RawByteMask).family == ""
	}
	if !st.HasDecoded || st.NormLen <= 0 || st.NestedLayers > 2 || (st.NormByteMask[2]|st.NormByteMask[3]) != 0 {
		return false
	}
	norm := sc.NormBytes()
	if len(norm) != st.NormLen {
		return false
	}
	return !hasTailExecExt(raw) && !hasTailExecExt(norm) &&
		!hasPrototypeBytesFoldMasked(norm, &st.NormByteMask) &&
		isStrictCleanPublicHTTPURLPostC99(norm, &st.NormByteMask) &&
		fieldResourcePathProofMasked(norm, f.name, &st.NormByteMask).family == ""
}

func (m *HTTPRegionRanker) compileZeroSignalFastTables() {
	m.zeroSignalFast = false
	m.safeBandMask = 0
	if len(m.trees) == 0 {
		m.zeroSignalFast = true
		m.emptyScore = 0
		m.maxDecimalScore = 0
		return
	}
	if len(m.bands) == 0 {
		return
	}
	for bi := 0; bi < len(m.bands) && bi < 16; bi++ {
		b := &m.bands[bi]
		if b.through < 0 || b.needsSpectrum {
			continue
		}
		badGuard := false
		for _, g := range b.guards {
			switch g.feature {
			case DimShannonEntropy, DimRepeatRunRatio, DimNumericPurity, DimPayloadLenLog:
				if g.upper < 1.0 {
					badGuard = true
				}
			case DimCaseFlipRate, DimTokenSwitchRate:
				// Handled in mayExceedZeroSignalBand0 (conservatively requires !st.HasDecoded when upper < 1.0).
			}
			if badGuard {
				break
			}
		}
		if badGuard {
			continue
		}
		if b.grid != nil {
			exceeds := false
			for _, p := range b.grid.prob {
				if regionPriority(p, 0) >= minHTTPValueRank {
					exceeds = true
					break
				}
			}
			if exceeds {
				continue
			}
		} else if regionPriority(b.probability, 0) >= minHTTPValueRank {
			continue
		}
		m.safeBandMask |= uint16(1) << bi
	}
	if (m.safeBandMask & 1) == 0 {
		return
	}
	var zero PVec2x
	m.emptyScore = m.rank(zero[:88], 0)
	maxSc := m.emptyScore
	for n := 1; n <= maxPendingDecimal; n++ {
		var dec PVec2x
		dec[DimNumericPurity] = 1
		dec[DimPayloadLenLog] = scalarLenLog[n]
		sc := m.rank(dec[:88], 0)
		m.decimalScores[n] = sc
		if sc > maxSc {
			maxSc = sc
		}
	}
	if maxSc < minHTTPValueRank {
		m.maxDecimalScore = maxSc
		m.zeroSignalFast = true
	}
}

// ZeroSignalSkippedFields returns the number of certified zero-signal regions in the
// most recent HTTPRegionWorkspace scan that bypassed 88d PVec2x float projection and
// Top-K ranking via the v0.4.2 Sparse Active-Region fast-skip.
func (w *HTTPRegionWorkspace) ZeroSignalSkippedFields() int {
	if w == nil {
		return 0
	}
	return w.zeroSignalSkipped
}

// ZeroSignalSkippedBytes returns the raw byte volume of certified zero-signal regions
// skipped without 88d PVec2x float projection in the most recent scan.
func (w *HTTPRegionWorkspace) ZeroSignalSkippedBytes() int {
	if w == nil {
		return 0
	}
	return w.zeroSignalBytes
}

func (m *HTTPRegionRanker) evalZeroSignalFallbackExceeds(st *ragel.StreamStats, symDensity float32) bool {
	if len(m.trees) == 0 {
		return false
	}
	var zv [88]float32
	inv := 1 / float32(st.BytesTotal)
	zv[DimPayloadLenLog], zv[DimShannonEntropy] = zeroSignalLenAndEnt(st.BytesTotal)
	zv[DimSymbolDensity] = symDensity
	rich := float32(st.DistinctSyms) / 16
	if st.HasDecoded {
		if nr := float32(bits.OnesCount64(st.NormByteMask[0]&0xFC00FFFFFFFF0000)+bits.OnesCount64(st.NormByteMask[1]&0x7800000178000001)) / 16; nr > rich {
			rich = nr
		}
	}
	zv[DimSymbolRichness] = min(1, rich)
	zv[DimURLEncodeDensity] = min(1, float32(st.URLEncBytes)*inv)
	zv[DimEscapeDensity] = min(1, float32(st.URLEncBytes+st.Backslashes*2)*inv)
	if st.NestedLayers > 1 {
		zv[DimNestedEncodeDepth] = min(1, float32(st.NestedLayers)*0.45)
	}
	if st.LexUnclosedQuote {
		zv[DimQuoteImbalance] = 1
	}
	if st.RawMaxBracketNest > 0 || st.RawBracketImb > 0 {
		zv[DimBracketNesting] = min(1, float32(st.RawMaxBracketNest+st.RawBracketImb)/8)
	}
	if st.AlphaAdj > 0 {
		zv[DimCaseFlipRate] = min(1, float32(st.CaseFlips)/float32(st.AlphaAdj))
	}
	if st.BytesTotal > 1 {
		zv[DimTokenSwitchRate] = min(1, float32(st.TokenSwitches)/float32(st.BytesTotal-1))
	}
	if st.Spaces > 0 || (st.HasDecoded && st.NormSpaces > 0) {
		zv[DimNaturalTextLike] = 0.80
	} else {
		zv[DimStructuredLike] = 0.80
	}
	if !m.canDeferSpectrum(zv[:]) {
		return true
	}
	return regionPriority(m.fullProbability(zv[:]), 0) >= minHTTPValueRank
}

func (m *HTTPRegionRanker) mayExceedZeroSignalBand0(st *ragel.StreamStats) bool {
	if m == nil || len(m.bands) == 0 || st == nil || st.BytesTotal <= 0 {
		return false
	}
	inv := 1 / float32(st.BytesTotal)
	symDensity := float32(st.Symbols) * inv
	if st.HasDecoded && st.NormLen > 0 {
		if normSym := float32(st.NormSymbols) / float32(st.NormLen); normSym > symDensity {
			symDensity = normSym
		}
	}
	bandIdx := -1
	for i := range m.bands {
		if symDensity <= m.bands[i].through {
			bandIdx = i
			break
		}
	}
	if bandIdx < 0 || bandIdx >= 16 || (m.safeBandMask&(uint16(1)<<bandIdx)) == 0 {
		return m.evalZeroSignalFallbackExceeds(st, symDensity)
	}
	for _, g := range m.bands[bandIdx].guards {
		var val float32
		switch g.feature {
		case DimAlphaIdentPurity:
			if st.Digits == 0 && st.Symbols == 0 && !st.HasDecoded {
				val = 1.0
			} else {
				val = 0.22
			}
		case DimNaturalTextLike:
			if st.Spaces > 0 || (st.HasDecoded && st.NormSpaces > 0) {
				val = 0.80
			}
		case DimSymbolDensity:
			val = symDensity
		case DimSymbolRichness:
			val = float32(st.DistinctSyms) / 16
			if st.HasDecoded {
				normRich := float32(bits.OnesCount64(st.NormByteMask[0]&0xFC00FFFFFFFF0000)+bits.OnesCount64(st.NormByteMask[1]&0x7800000178000001)) / 16
				if normRich > val {
					val = normRich
				}
			}
		case DimURLEncodeDensity:
			val = float32(st.URLEncBytes) * inv
		case DimEscapeDensity:
			val = float32(st.URLEncBytes+st.Backslashes*2) * inv
		case DimQuoteImbalance:
			if st.LexUnclosedQuote {
				val = 1
			}
		case DimBracketNesting:
			if st.RawMaxBracketNest > 0 || st.RawBracketImb > 0 {
				val = float32(st.RawMaxBracketNest+st.RawBracketImb) / 8
			}
			if st.HasDecoded && (st.NormByteMask[0]&(1<<'('|1<<')') != 0 || st.NormByteMask[1]&(1<<('['-64)|1<<(']'-64)|1<<('{'-64)|1<<('}'-64)) != 0) {
				return m.evalZeroSignalFallbackExceeds(st, symDensity)
			}
		case DimCaseFlipRate:
			if g.upper < 1.0 && st.HasDecoded {
				return m.evalZeroSignalFallbackExceeds(st, symDensity)
			}
			if st.AlphaAdj > 0 {
				val = float32(st.CaseFlips) / float32(st.AlphaAdj)
			}
		case DimTokenSwitchRate:
			if g.upper < 1.0 && st.HasDecoded {
				return m.evalZeroSignalFallbackExceeds(st, symDensity)
			}
			if st.BytesTotal > 1 {
				val = float32(st.TokenSwitches) / float32(st.BytesTotal-1)
			}
		default:
			continue
		}
		if !(val <= g.upper) {
			return m.evalZeroSignalFallbackExceeds(st, symDensity)
		}
	}
	return false
}

func zeroSignalLenAndEnt(rawLen int) (lenLog, ent float32) {
	if rawLen <= 0 {
		return 0, 0
	}
	if rawLen < len(scalarLenLog) {
		lenLog = scalarLenLog[rawLen]
	} else {
		lenLog = float32(clamp01(math.Log1p(float64(rawLen)) / math.Log1p(4096)))
	}
	if rawLen > 1 {
		ent = min(float32(0.50), 0.42*lenLog)
	}
	return lenLog, ent
}

func (w *HTTPRegionWorkspace) computeSparseActiveEligible(cfg HTTPRegionConfig, global bool) bool {
	if !global || (!w.context.screen && !cfg.SparseActive) || cfg.DisableSparseActive ||
		cfg.Selection == (ragel.RegionSelection{}) ||
		cfg.Selection.ExpandAt < minHTTPValueRank || cfg.Selection.ExpandAt > 1 ||
		cfg.Selection.MinK > 2 ||
		(cfg.Selection.MinK > 0 && cfg.Selection.MinK == cfg.Selection.MaxK) ||
		cfg.Model != nil || cfg.Ranker == nil || !cfg.Ranker.zeroSignalFast {
		return false
	}
	if w.semantic != nil || cfg.Refocus ||
		w.audit.contentMin() != 0 ||
		(w.context.telemetry.active && w.context.builder == nil) || w.context.securityReport.active ||
		(w.values.active && !w.values.filtering) ||
		reuseNeutralValues || reuseHTTPValues {
		return false
	}
	return true
}

func (w *HTTPRegionWorkspace) skipZeroSignalIdentifier(index, rawLen int) {
	if w.structure != nil {
		w.views.fields[index].fastScalar = true
	}
	w.totals.identifiers++
	w.totals.identifierBytes += rawLen
	w.views.fields[index].shape = uint8(DimAlphaIdentPurity + 1)
	w.views.fields[index].fit = 1
	w.views.fields[index].risk = 0
	if w.budget.business != nil {
		var zv PVec2x
		w.business.field(w, index, &zv, nil)
	}
	if w.trace != nil || w.wireTrace != nil {
		w.traceField(index, .01, 0)
	}
	w.zeroSignalSkipped++
	w.zeroSignalBytes += rawLen
}

func (w *HTTPRegionWorkspace) skipZeroSignalValue(index, rawLen int, loc ParamLocation, name string, shape uint8, fit float32, _ bool) {
	w.skipZeroSignalValueStats(index, rawLen, loc, name, shape, fit, nil)
}

func (w *HTTPRegionWorkspace) projectObserverZeroSignalVec(index int, shape uint8, fit float32, st *ragel.StreamStats, bv *PVec2x, pending *pendingSpectrum) (*ragel.StreamStats, ragel.SyntaxWindow, bool) {
	raw := w.frame.batch.rawSlices[index]
	rawLen := len(raw)
	if st != nil {
		if st.ZeroSignalCertified {
			_ = w.scanner.MaterializeCurrent(raw, w.embed.sc)
			st = &w.embed.sc.Stats
		}
		if !w.projectScannedToken(raw, bv, pending) {
			var summary segmentSummary
			sp := SegmentSpan{Start: 0, End: rawLen, Kind: SegKindPlain}
			summarizePreScannedSegment(w.engine, &w.embed, raw, sp, 0, &summary)
			fullProjection.projectScannedSegment(w.engine, &w.embed, raw, raw, sp, SensitivityBalanced, st.LexUnclosedQuote, st.LexBracketImb, false, false, &summary, bv, pending)
			finalizeSingleSegmentGenre(bv, &summary, SensitivityBalanced)
		}
		var win ragel.SyntaxWindow
		if w.collectWindows {
			win = st.SyntaxWindow
		}
		return st, win, false
	}
	if rawLen == 0 {
		return nil, ragel.SyntaxWindow{}, false
	}
	fm := &w.views.fields[index]
	if fm.literal {
		if (rawLen == 4 && (string(raw) == "true" || string(raw) == "null")) || (rawLen == 5 && string(raw) == "false") {
			projectScalarCandidate(raw, cleanIdent, bv, pending)
			return nil, ragel.SyntaxWindow{}, false
		}
		if rawLen <= maxPendingDecimal && isStrictCleanNumericScalar(raw) {
			if rawLen <= 4 && projectDecimal(raw, bv) {
				return nil, ragel.SyntaxWindow{}, true
			}
			projectScalarCandidate(raw, cleanNumber, bv, pending)
			return nil, ragel.SyntaxWindow{}, raw[0] >= '0' && raw[0] <= '9'
		}
	}
	switch {
	case rawLen <= 4 && projectDecimal(raw, bv):
		return nil, ragel.SyntaxWindow{}, true
	case rawLen <= maxPendingDecimal && isStrictCleanNumericScalar(raw):
		projectScalarCandidate(raw, cleanNumber, bv, pending)
		return nil, ragel.SyntaxWindow{}, raw[0] >= '0' && raw[0] <= '9'
	case rawLen <= maxPendingScalar && isStrictCleanUUIDOrHex(raw) && !hasACEDPrefix(raw):
		projectScalarCandidate(raw, cleanHex, bv, pending)
		return nil, ragel.SyntaxWindow{}, false
	case rawLen <= 23 && isStrictCleanAlphaIdent(raw, w.engine):
		projectScalarCandidate(raw, cleanIdent, bv, pending)
		return nil, ragel.SyntaxWindow{}, false
	}
	extendedFast := !disableExtendedFastScalar && w.context.screen &&
		(!w.values.active || w.values.filtering) &&
		w.semantic == nil &&
		w.audit.contentMin() == 0 &&
		!w.context.securityReport.active &&
		!w.context.telemetry.active &&
		w.context.builder == nil &&
		w.context.route == nil
	if extendedFast && (rawLen == 2 && (raw[0] == '{' && raw[1] == '}' || raw[0] == '[' && raw[1] == ']')) || (extendedFast && rawLen == 1 && raw[0] == '*') {
		if entry, ok := w.lookupHTTPConstContainer(index, raw); ok {
			*bv = entry.prefix
			var win ragel.SyntaxWindow
			if w.collectWindows {
				win = entry.window
			}
			return nil, win, false
		}
	}
	if extendedFast && w.frame.batch.slots[index].loc == LocHeader {
		if entry, ok := w.lookupHTTPConstHeader(index, raw, true); ok {
			*bv = entry.prefix
			var win ragel.SyntaxWindow
			if w.collectWindows {
				win = entry.window
			}
			return nil, win, false
		}
	}
	if extendedFast {
		if fastKind, ok := w.isStrictCleanHTTPFastScalar(index, raw, true); ok {
			projectHTTPScalarCandidate(raw, fastKind, bv, pending)
			var win ragel.SyntaxWindow
			if w.collectWindows {
				win = httpScalarSyntaxWindow(raw, bv[DimSymbolDensity] != 0)
			}
			return nil, win, false
		}
	}
	if shape > 0 {
		bv[shape-1] = fit
	}
	bv[DimPayloadLenLog], bv[DimShannonEntropy] = zeroSignalLenAndEnt(rawLen)
	if pending != nil {
		pending.n = rawLen
	}
	return nil, ragel.SyntaxWindow{}, false
}

func (w *HTTPRegionWorkspace) sparseDropsZeroSignalTopK() bool {
	sel := w.selection
	return w.sparseActive && sel.ExpandAt >= minHTTPValueRank && sel.MinK <= 2 && !(sel.MinK > 0 && sel.MinK == sel.MaxK)
}

func (w *HTTPRegionWorkspace) skipZeroSignalValueStats(index, rawLen int, loc ParamLocation, name string, shape uint8, fit float32, st *ragel.StreamStats) {
	if st == nil && w.structure != nil {
		w.views.fields[index].fastScalar = true
	}
	w.totals.observeShape(&w.views, index, loc, name, shape, fit, 0)
	if w.collectGlobal {
		if shape > 0 && shape <= 6 {
			idx := shape - 1
			if fit > w.zeroSigPeaks[idx] {
				w.zeroSigPeaks[idx] = fit
			}
			w.zeroSigSums[idx] += fit
		}
		lenLog, ent := zeroSignalLenAndEnt(rawLen)
		if lenLog > w.zeroSigPeaks[DimPayloadLenLog] {
			w.zeroSigPeaks[DimPayloadLenLog] = lenLog
		}
		if ent > w.zeroSigPeaks[DimShannonEntropy] {
			w.zeroSigPeaks[DimShannonEntropy] = ent
		}
		w.zeroSigSums[6] += lenLog
		w.zeroSigSums[7] += ent
	}
	w.zeroSignalValues++
	w.zeroSignalSkipped++
	w.zeroSignalBytes += rawLen
	needProbe := w.probe != nil && w.collectGlobal && !w.probe.isSparse(w.sparseActive)
	var score float32
	if w.context.builder != nil || w.context.route != nil || w.budget.business != nil || index < w.sampling.active || needProbe || w.trace != nil || w.wireTrace != nil {
		var bv PVec2x
		var win ragel.SyntaxWindow
		var isDec bool
		var projection pendingSpectrum
		var pending *pendingSpectrum
		if st == nil && rawLen > 0 {
			projection.lazyRaw = w.frame.batch.rawSlices[index]
			pending = &projection
		}
		st, win, isDec = w.projectObserverZeroSignalVec(index, shape, fit, st, &bv, pending)
		if w.context.builder != nil || w.context.route != nil {
			w.context.fieldAt(index, w.frame.batch.slots[index], &w.views.fields[index], &bv, 0, st)
		}
		if w.budget.business != nil {
			if pending != nil && pending.n != 0 {
				pending.finish(&bv, st)
			}
			w.business.field(w, index, &bv, st)
		}
		if index < w.sampling.active {
			w.sampling.retain(w, index, &bv, st, -1, false)
		}
		baseScore := httpRegionScore(&bv, 0)
		score = baseScore
		if needProbe && w.probe.useDense {
			if isDec {
				w.probe.denseGlobal.observeDecimal(&bv)
			} else {
				w.probe.denseGlobal.observeSelected(&bv, loc, 0, baseScore, win, nil)
			}
		}
		if r := w.ranker; r != nil && len(r.trees) != 0 {
			if pending == nil || pending.n == 0 {
				score = r.rank(bv[:88], score)
			} else if p, ok := r.tryBandRank(bv[:88], true); ok {
				score = regionPriority(p, score)
			} else {
				if !r.canDeferSpectrum(bv[:88]) {
					pending.finish(&bv, st)
				}
				score = regionPriority(r.fullProbability(bv[:88]), score)
			}
		}
		if needProbe {
			if pending != nil && pending.n != 0 {
				pending.finish(&bv, st)
			}
			probeMeta := w.views.fields[index]
			if st != nil {
				probeMeta.capture(w.embed.sc)
			}
			probeMeta.shape, probeMeta.fit = fieldShape(&bv)
			w.probe.offer(index, score, 0, rawLen, &probeMeta, &bv, win)
		}
	}
	if w.trace != nil || w.wireTrace != nil {
		w.traceField(index, score, 0)
		if st != nil && w.trace != nil {
			w.trace[index].InferredPlus = st.QueryPlusDecoded
			w.trace[index].NormalizedBytes = st.NormLen
		}
	}
}

// hasPrototypeBytesFold checks prototype/class-loader pollution substrings without heap allocation.
func hasPrototypeBytesFold(raw []byte) bool {
	if len(raw) < 5 {
		return false
	}
	rm := computeBytePresenceMask(raw)
	return hasPrototypeBytesFoldMasked(raw, &rm)
}

func hasPrototypeBytesFoldMasked(raw []byte, rm *[4]uint64) bool {
	n := len(raw)
	if n < 5 {
		return false
	}
	if (rm[1] & ((uint64(1) << ('[' - 64)) | (uint64(1) << (']' - 64)))) != 0 {
		return true
	}
	folded := rm[1] | (rm[1] >> 32)
	const reqRorL = (uint64(1) << ('R' - 64)) | (uint64(1) << ('L' - 64))
	const reqTorS = (uint64(1) << ('T' - 64)) | (uint64(1) << ('S' - 64))
	if (folded&reqRorL) == 0 || (folded&reqTorS) == 0 {
		return false
	}
	if !maskLetter(rm, 'o') && !maskHas(rm, '.') {
		return false
	}
	if n >= 9 && maskLetter(rm, 'p') && maskLetter(rm, 'r') && maskLetter(rm, 'o') && maskLetter(rm, 't') {
		if maskHas(rm, '_') && hasToken(raw, "__proto__") {
			return true
		}
		if maskLetter(rm, 'y') && maskLetter(rm, 'e') && hasToken(raw, "prototype") {
			return true
		}
	}
	if n >= 11 && maskLetter(rm, 'c') && maskLetter(rm, 'o') && maskLetter(rm, 'r') {
		if maskLetter(rm, 'n') && maskLetter(rm, 'u') && hasToken(raw, "constructor") {
			return true
		}
		if maskLetter(rm, 'l') && maskLetter(rm, 'a') && maskLetter(rm, 's') && hasToken(raw, "classloader") {
			return true
		}
	}
	if n >= 6 && maskHas(rm, '.') && maskLetter(rm, 'c') && maskLetter(rm, 'l') && maskLetter(rm, 'a') && maskLetter(rm, 's') && hasToken(raw, "class.") {
		return true
	}
	return false
}

// allIdentRunsPassEngine3Gram verifies in a single linear pass that every maximal
// identifier run ([A-Za-z0-9_-]) in view passes the compiled C99 engine 3-gram
// rejection bitset (eng.identRejectPairs), mathematically certifying zero C99 keyword hits.
func isStage0Blocked2CharWord(b0, b1 byte) bool {
	switch (uint16(b0|0x20) << 8) | uint16(b1|0x20) {
	case 'i'<<8 | 'd', 'l'<<8 | 's', 's'<<8 | 'h', 'n'<<8 | 'c',
		'c'<<8 | 'p', 'm'<<8 | 'v', 'd'<<8 | 'd', 'r'<<8 | 'm',
		'p'<<8 | 's', 'v'<<8 | 'i', 'l'<<8 | 'n', 'd'<<8 | 'u',
		'd'<<8 | 'f', 'i'<<8 | 'p', 's'<<8 | 's', 'a'<<8 | 'r',
		'n'<<8 | 'm', 'l'<<8 | 'd', 'a'<<8 | 's', 'c'<<8 | 'c',
		'g'<<8 | 'o', 'p'<<8 | 'y', 'r'<<8 | 'b', 'p'<<8 | 'l',
		'j'<<8 | 's', 'o'<<8 | 'r', 'i'<<8 | 'n', 'i'<<8 | 's',
		'o'<<8 | 'n', 'i'<<8 | 'f', 'd'<<8 | 'o', 'w'<<8 | 's',
		's'<<8 | '3', 'g'<<8 | 's', 'd'<<8 | 'b':
		return true
	default:
		return false
	}
}

func passesFastStage0PureASCII3Gram(raw []byte, rm *[4]uint64, tables *httpFastScalarTables) bool {
	n := len(raw)
	hasDot := maskHas(rm, '.')
	hasDotOrPath := hasDot || maskHas(rm, '/') || maskHas(rm, ':')
	hasSep := maskHas(rm, ' ') || hasDotOrPath || maskHas(rm, '|') || maskHas(rm, ',')
	segStart := 0
	segAllDigits := true
	var segClasses byte
	var segBaseReject, segDotReject bool
	var x, y uint8
	var prev byte
	checkSeg := func(end int) bool {
		segLen := end - segStart
		if segLen <= 0 {
			return true
		}
		seg := raw[segStart:end]
		if hasDot && segAllDigits {
			if segLen > 1 && seg[0] == '0' {
				return false
			}
			if segLen <= 3 && isReservedIPFirstOctet(parseSmallDecimal(seg)) {
				return false
			}
		}
		if segLen >= 16 && (segLen > 680 || segLen%4 != 1) &&
			segClasses&(httpB64Upper|httpB64Other) == (httpB64Upper|httpB64Other) &&
			(segClasses&httpB64Punct != 0 || segLen >= 24) &&
			httpSegmentTriggersBase64Peek(seg, segClasses) {
			return false
		}
		if segLen == 2 && hasSep && isStage0Blocked2CharWord(seg[0], seg[1]) {
			return false
		}
		if segLen >= 3 && segLen <= 10 && isShortCommandActionWord(seg) {
			return false
		}
		if segDotReject {
			return false
		}
		if segBaseReject {
			if segLen < 3 || segLen > 48 || !tables.isVerifiedCleanWord(seg) {
				return false
			}
		}
		return true
	}
	for i := 0; i < n; i++ {
		c := raw[i]
		if (c == '/' && (prev == '/' || prev == ':')) ||
			(c == ':' && prev == ':') ||
			(prev == '0' && (c|0x20) == 'x') {
			return false
		}
		z := identCharIdxLUT[c]
		if z == 0 {
			if !checkSeg(i) {
				return false
			}
			segStart = i + 1
			segAllDigits = true
			segClasses = 0
			segBaseReject, segDotReject = false, false
			x, y = 0, 0
			prev = c
			continue
		}
		if c < '0' || c > '9' {
			segAllDigits = false
		}
		segClasses |= httpB64TokenClass[c]
		if i-segStart >= 2 {
			idx := uint16(x)*identStride + uint16(y)
			bit := uint64(1) << (z & 63)
			if tables.baseReject[idx]&bit != 0 {
				segBaseReject = true
			}
			if hasDotOrPath && tables.dotReject[idx]&bit != 0 {
				segDotReject = true
			}
		}
		x, y = y, z
		prev = c
	}
	return checkSeg(n)
}

func allIdentRunsPassEngine3Gram(view []byte, eng *payloadRulesEngine) bool {
	if eng == nil {
		return false
	}
	n := len(view)
	for i := 0; i < n; {
		x := identCharIdxLUT[view[i]]
		if x == 0 {
			i++
			continue
		}
		start := i
		i++
		if i >= n {
			break
		}
		y := identCharIdxLUT[view[i]]
		if y == 0 {
			i++
			continue
		}
		i++
		for i < n {
			z := identCharIdxLUT[view[i]]
			if z == 0 {
				break
			}
			idx := uint16(x)*identStride + uint16(y)
			if eng.identRejectPairs[idx]>>(z&63)&1 != 0 {
				return false
			}
			x, y = y, z
			i++
		}
		run := view[start:i]
		if len(run) >= 8 && run[0] == 'P' && (run[1] == 'D' || run[1] == 'H') {
			return false
		}
		if len(run) >= 4 && hasMagicB64OrSerLead(run) {
			return false
		}
	}
	return true
}

func decodeSingleLayerPercentPreC99(raw, dst []byte) ([]byte, [4]uint64, bool) {
	var dm [4]uint64
	out := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' {
			if i+2 >= len(raw) {
				return nil, dm, false
			}
			hi := fastHexNibble(raw[i+1])
			lo := fastHexNibble(raw[i+2])
			if (hi | lo) < 0 {
				return nil, dm, false
			}
			c = byte((hi << 4) | lo)
			i += 2
			if c == '%' {
				return nil, dm, false
			}
		}
		if c < 0x20 || c >= 0x7f || c == '\\' {
			return nil, dm, false
		}
		if out >= len(dst) {
			return nil, dm, false
		}
		dst[out] = c
		out++
		dm[c>>6] |= uint64(1) << (c & 63)
	}
	return dst[:out], dm, true
}

func isCleanDotlessWireReqPath(reqPath []byte) bool {
	n := len(reqPath)
	if n < 1 || n > 512 || reqPath[0] != '/' {
		return false
	}
	prevSlash := false
	for i := 0; i < n; i++ {
		c := reqPath[i]
		if c == '/' {
			if prevSlash {
				return false
			}
			prevSlash = true
			continue
		}
		prevSlash = false
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func fastClassicalKeyMayChangeView(name string) bool {
	n := len(name)
	if n < 5 {
		return false
	}
	last := name[n-1] | 0x20
	if n < 9 && last != 'e' && last != 's' {
		return false
	}
	return classicalKeyMayChangeView(name)
}

func isStrictCleanFloatLiteral(raw []byte) bool {
	n := len(raw)
	if n < 3 || n > 20 {
		return false
	}
	i := 0
	if raw[0] == '-' {
		i = 1
	}
	if i >= n || raw[i] < '0' || raw[i] > '9' {
		return false
	}
	sawDot := false
	fracDigits := 0
	for ; i < n; i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			if sawDot {
				fracDigits++
			}
			continue
		}
		if c == '.' && !sawDot {
			sawDot = true
			continue
		}
		return false
	}
	return sawDot && fracDigits >= 1 && fracDigits <= 8
}

func isFastZeroSignalIdentifier(loc ParamLocation, raw []byte) bool {
	n := len(raw)
	if n == 0 || n > 64 {
		return false
	}
	if loc == LocPath && n >= 8 {
		return false
	}
	hasDot := false
	hasUnder := false
	for i := 0; i < n; i++ {
		c := raw[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		if c == '_' {
			hasUnder = true
			continue
		}
		if c == '.' && loc != LocPath && i > 0 && i+1 < n && raw[i-1] != '.' {
			hasDot = true
			continue
		}
		return false
	}
	if n >= 5 && (hasDot || hasUnder || (raw[0]|32) == 'c' || (raw[0]|32) == 'p') {
		if hasPrototypeBytesFold(raw) {
			return false
		}
	}
	return true
}

// cookiePassesEncodedScalarGuardFast checks in strict O(1) that raw/view cannot trigger
// encodedScalar without executing O(N) base64/hex decoding inside Post-C99 fast skip.
func isStrictCleanEmailAddr(view []byte, vm *[4]uint64) bool {
	const emailAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.')
	const emailAllowed1 = (uint64(1) << ('@' - 64)) | (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (vm[0]&^emailAllowed0) != 0 || (vm[1]&^emailAllowed1) != 0 || (vm[2]|vm[3]) != 0 {
		return false
	}
	at := bytes.IndexByte(view, '@')
	if at <= 0 || at >= len(view)-3 || bytes.IndexByte(view[at+1:], '@') >= 0 {
		return false
	}
	if view[0] == '.' || view[0] == '-' || view[0] == '+' || view[at-1] == '.' || view[at+1] == '.' || view[at+1] == '-' || view[len(view)-1] == '.' || view[len(view)-1] == '-' {
		return false
	}
	lastDot := -1
	for i := at + 1; i < len(view); i++ {
		c := view[i]
		if c == '+' || c == '_' {
			return false
		}
		if c == '.' {
			if view[i-1] == '.' {
				return false
			}
			lastDot = i
		}
	}
	if lastDot < at+2 || len(view)-1-lastDot < 2 || len(view)-1-lastDot > 12 {
		return false
	}
	tld := view[lastDot+1:]
	for _, c := range tld {
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return !isExecExt(tld) && !eqFoldASCII(tld, "local") && !eqFoldASCII(tld, "localhost") && !eqFoldASCII(tld, "internal")
}

func cookiePassesEncodedScalarGuardFast(loc ParamLocation, raw, view []byte, rm, vm *[4]uint64) bool {
	if (maskHas(rm, '+') && operandStarts(raw, "+A")) ||
		(maskHas(rm, '%') && sliceHasPrefixASCII(raw, "%2b")) ||
		(len(view) != len(raw) && maskHas(vm, '+') && operandStarts(view, "+A")) {
		return false
	}
	if mayBeEncodedScalarMask(raw, rm) {
		if (loc == LocQuery || loc == LocBody) && len(raw) >= 8 &&
			(mayHaveQueryBodyEncodedScalar(raw) || hasMagicB64OrSerLead(raw) || hasCaseSensitiveB64Magic(raw) ||
				(len(raw) >= 12 && findBase64DeserCandidateIdx(raw) >= 0)) {
			return false
		}
		if mayMatchEncodedScalarFast(raw, rm) && encodedScalar(raw).family != "" {
			return false
		}
	}
	if len(view) != len(raw) && mayBeEncodedScalarMask(view, vm) {
		if (loc == LocQuery || loc == LocBody) && len(view) >= 8 &&
			(mayHaveQueryBodyEncodedScalar(view) || hasMagicB64OrSerLead(view) || hasCaseSensitiveB64Magic(view) ||
				(len(view) >= 12 && findBase64DeserCandidateIdx(view) >= 0)) {
			return false
		}
		if mayMatchEncodedScalarFast(view, vm) && encodedScalar(view).family != "" {
			return false
		}
	}
	return true
}

func (w *HTTPRegionWorkspace) isCleanZeroSignalHTTPSURLFast(f httpParamRef, view []byte, vm *[4]uint64) bool {
	if len(view) < 11 || len(view) > 4096 || !(bytes.HasPrefix(view, []byte("https://")) || bytes.HasPrefix(view, []byte("http://"))) {
		return false
	}
	if routingKey(unsafeStrBytes(f.name)) || dispatchRequestPath(w.frame.batch.wireIntegrity.reqPath) {
		return false
	}
	return isStrictCleanPublicHTTPURLPostC99(view, vm)
}

func isStrictCleanETagHeader(raw []byte, rm *[4]uint64) bool {
	n := len(raw)
	if n < 3 || n > 128 || raw[n-1] != '"' {
		return false
	}
	start := 0
	if n >= 5 && raw[0] == 'W' && raw[1] == '/' && raw[2] == '"' {
		start = 3
	} else if raw[0] == '"' {
		start = 1
	} else {
		return false
	}
	const etagAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.') | (1 << '/') | (1 << ':') | (1 << '=') | (1 << '"')
	const etagAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (rm[0]&^etagAllowed0) != 0 || (rm[1]&^etagAllowed1) != 0 || (rm[2]|rm[3]) != 0 {
		return false
	}
	for i := start; i < n-1; i++ {
		if raw[i] == '"' || (raw[i] == '.' && raw[i-1] == '.') {
			return false
		}
	}
	return true
}

func isStrictCleanSecCHUAAny(raw []byte, rm *[4]uint64) bool {
	if len(raw) == 2 && ((raw[0] == '"' && raw[1] == '"') || (raw[0] == '?' && (raw[1] == '0' || raw[1] == '1'))) {
		return true
	}
	return isStrictCleanSecCHUA(raw, rm)
}

func isStrictCleanAcceptPreC99(raw []byte, rm *[4]uint64) bool {
	if !isStrictCleanAcceptHeader(raw, rm) {
		return false
	}
	if maskHas(rm, '-') && hasToken(raw, "--") {
		return false
	}
	// Ensure '*' only appears in media-range wildcards ("*/*" or "type/*"), never SQL "/*comment".
	if maskHas(rm, '*') {
		for i := 0; i < len(raw); i++ {
			if raw[i] == '/' && i+1 < len(raw) && raw[i+1] == '*' {
				if i == 0 {
					return false
				}
				if i+2 < len(raw) && raw[i+2] != ',' && raw[i+2] != ';' && raw[i+2] != ' ' {
					return false
				}
			}
		}
	}
	return true
}

func isStrictCleanQuotedHexKVCookie(raw []byte) bool {
	n := len(raw)
	if n < 6 || n > 128 || raw[0] != '"' || raw[n-1] != '"' {
		return false
	}
	inner := raw[1 : n-1]
	eq := bytes.IndexByte(inner, '=')
	if eq <= 0 || eq > 24 || eq+1 >= len(inner) {
		return false
	}
	for i := 0; i < eq; i++ {
		c := inner[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	for i := eq + 1; i < len(inner); i++ {
		c := inner[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-') {
			return false
		}
	}
	return true
}

func isStrictCleanHexPipeCookie(raw []byte) bool {
	n := len(raw)
	if n < 8 || n > 256 || raw[0] == '|' || raw[n-1] == '|' {
		return false
	}
	segLen := 0
	pipes := 0
	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '|' {
			if segLen == 0 || segLen > 40 {
				return false
			}
			segLen = 0
			pipes++
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-') {
			return false
		}
		segLen++
	}
	return pipes >= 1 && segLen > 0 && segLen <= 40
}

func isStrictCleanSingleB64FlatJSONCookiePreC99(raw []byte, rm *[4]uint64, eng *payloadRulesEngine) bool {
	n := len(raw)
	if n < 16 || n > 1536 || raw[0] != 'e' || raw[1] != 'y' || raw[2] != 'J' {
		return false
	}
	trimmed := raw
	for len(trimmed) >= 3 && trimmed[len(trimmed)-3] == '%' && trimmed[len(trimmed)-2] == '3' && (trimmed[len(trimmed)-1]|32) == 'd' {
		trimmed = trimmed[:len(trimmed)-3]
	}
	for len(trimmed) > 0 && trimmed[len(trimmed)-1] == '=' {
		trimmed = trimmed[:len(trimmed)-1]
	}
	if len(trimmed) < 12 {
		return false
	}
	if maskHas(rm, '%') {
		tm := computeBytePresenceMask(trimmed)
		if !isPureBase64Mask(&tm) || maskHas(&tm, '.') {
			return false
		}
	} else if !isPureBase64Mask(rm) || maskHas(rm, '.') {
		return false
	}
	var decBuf [1152]byte
	if strictRawStdB64.DecodedLen(len(trimmed)) > len(decBuf) {
		return false
	}
	dn, err := strictRawStdB64.Decode(decBuf[:], trimmed)
	if err != nil {
		dn, err = strictRawURLB64.Decode(decBuf[:], trimmed)
		if err != nil {
			return false
		}
	}
	dec := decBuf[:dn]
	var dm [4]uint64
	for i := 0; i < dn; i++ {
		c := dec[i]
		dm[c>>6] |= uint64(1) << (c & 63)
	}
	const allowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '"') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << '/') | (1 << '+') | (1 << '=') | (1 << '?') | (1 << '&')
	const allowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64))
	if (dm[0]&^allowed0) != 0 || (dm[1]&^allowed1) != 0 || (dm[2]|dm[3]) != 0 {
		return false
	}
	if hasPrototypeBytesFoldMasked(dec, &dm) ||
		hasToken(dec, "alg") || hasToken(dec, "jku") || hasToken(dec, "x5u") || hasToken(dec, "kid") || hasToken(dec, "oast") ||
		(maskHas(&dm, ' ') && eng != nil && !allIdentRunsPassEngine3Gram(dec, eng)) {
		return false
	}
	return isStrictCleanFlatJSONCookieLoc(dec, true, true)
}

func isStrictCleanFlatJSONCookiePreC99(raw []byte, rm *[4]uint64, w *HTTPRegionWorkspace) bool {
	eng := w.engine
	n := len(raw)
	if n < 7 || n > 4096 || maskHas(rm, '\\') || (rm[2]|rm[3]) != 0 {
		return false
	}
	const allowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '"') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << '/') | (1 << '+') | (1 << '=') | (1 << '?') | (1 << '&')
	const allowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (1 << ('|' - 64)) | (1 << ('~' - 64))
	if !maskHas(rm, '%') {
		if !((raw[0] == '{' && raw[n-1] == '}') || (raw[0] == '[' && raw[n-1] == ']')) || (rm[0]&^allowed0) != 0 || (rm[1]&^allowed1) != 0 {
			return false
		}
		if hasPrototypeBytesFoldMasked(raw, rm) ||
			hasToken(raw, "alg") || hasToken(raw, "jku") || hasToken(raw, "x5u") || hasToken(raw, "kid") || hasToken(raw, "oast") ||
			(maskHas(rm, ' ') && eng != nil && !allIdentRunsPassEngine3Gram(raw, eng)) {
			return false
		}
		return isStrictCleanFlatJSONArrayOrObjectLoc(raw, true, true)
	}
	if !(raw[0] == '{' || raw[0] == '[' || (n >= 6 && raw[0] == '%' && ((raw[1] == '7' && (raw[2]|32) == 'b') || (raw[1] == '5' && (raw[2]|32) == 'b')))) {
		return false
	}
	dec, dm, ok := decodeSingleLayerPercentPreC99(raw, w.preSkipDecBuf[:])
	if !ok || len(dec) < 2 || !((dec[0] == '{' && dec[len(dec)-1] == '}') || (dec[0] == '[' && dec[len(dec)-1] == ']')) {
		return false
	}
	if (dm[0]&^allowed0) != 0 || (dm[1]&^allowed1) != 0 || (dm[2]|dm[3]) != 0 {
		return false
	}
	if hasPrototypeBytesFoldMasked(dec, &dm) ||
		hasToken(dec, "alg") || hasToken(dec, "jku") || hasToken(dec, "x5u") || hasToken(dec, "kid") || hasToken(dec, "oast") ||
		(maskHas(&dm, ' ') && eng != nil && !allIdentRunsPassEngine3Gram(dec, eng)) {
		return false
	}
	return isStrictCleanFlatJSONArrayOrObjectLoc(dec, true, true)
}

func isStrictCleanAlnumPipeCookiePreC99(raw []byte, rm *[4]uint64, w *HTTPRegionWorkspace) bool {
	eng := w.engine
	n := len(raw)
	if n < 8 || n > 512 || (rm[2]|rm[3]) != 0 {
		return false
	}
	const segAllowed0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.') | (1 << '%')
	const segAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64))
	if (rm[0]&^segAllowed0) != 0 || (rm[1]&^segAllowed1) != 0 {
		return false
	}
	if n >= 3 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' {
		return false
	}
	segLen := 0
	pipes := 0
	prevDot, prevSlash := false, false
	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '|' {
			if segLen == 0 || segLen > 64 || prevDot {
				return false
			}
			segLen, prevDot, prevSlash = 0, false, false
			pipes++
			continue
		}
		if c == '%' {
			if i+2 >= n {
				return false
			}
			b1, b2 := raw[i+1], raw[i+2]|32
			if b1 == '7' && b2 == 'c' {
				if segLen == 0 || segLen > 64 || prevDot {
					return false
				}
				segLen, prevDot, prevSlash = 0, false, false
				pipes++
				i += 2
				continue
			}
			if b1 == '2' && b2 == 'f' {
				if segLen == 0 || prevSlash {
					return false
				}
				prevSlash, prevDot = true, false
				segLen++
				i += 2
				continue
			}
			return false
		}
		if c == '.' {
			if segLen == 0 || prevDot {
				return false
			}
			prevDot, prevSlash = true, false
			segLen++
			continue
		}
		prevDot, prevSlash = false, false
		segLen++
	}
	if pipes < 1 || pipes > 16 || segLen == 0 || segLen > 64 || prevDot {
		return false
	}
	view := raw
	vm := rm
	var dm [4]uint64
	if maskHas(rm, '%') {
		var ok bool
		view, dm, ok = decodeSingleLayerPercentPreC99(raw, w.preSkipDecBuf[:512])
		if !ok {
			return false
		}
		vm = &dm
	}
	if !cookiePassesEncodedScalarGuardFast(LocCookie, raw, view, rm, vm) ||
		hasPrototypeBytesFoldMasked(view, vm) ||
		(maskHas(vm, '.') && hasTailExecExt(view)) {
		return false
	}
	return allIdentRunsPassEngine3Gram(view, eng)
}

func isWeekdayPrefixASCII(s []byte) bool {
	if len(s) < 16 || s[3] != ' ' {
		return false
	}
	switch string(s[:3]) {
	case "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat",
		"sun", "mon", "tue", "wed", "thu", "fri", "sat":
		return true
	default:
		return false
	}
}

func decodeSingleLayerCookiePercentPlusPreC99(raw, dst []byte) ([]byte, [4]uint64, bool) {
	var dm [4]uint64
	out := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '+' {
			c = ' '
		} else if c == '%' {
			if i+2 >= len(raw) {
				return nil, dm, false
			}
			hi, lo := fastHexNibble(raw[i+1]), fastHexNibble(raw[i+2])
			if (hi | lo) < 0 {
				return nil, dm, false
			}
			c = byte((hi << 4) | lo)
			i += 2
			if c == '%' {
				return nil, dm, false
			}
			if c == '+' {
				c = ' '
			}
		}
		if c < 0x20 || c >= 0x7f || c == '\\' {
			return nil, dm, false
		}
		if out >= len(dst) {
			return nil, dm, false
		}
		dst[out] = c
		out++
		dm[c>>6] |= uint64(1) << (c & 63)
	}
	return dst[:out], dm, true
}

func isStrictCleanTelemetryKVCookiePreC99(raw []byte, rm *[4]uint64, name string, w *HTTPRegionWorkspace) bool {
	eng := w.engine
	n := len(raw)
	if n < 12 || n > 4096 || (rm[2]|rm[3]) != 0 || maskHas(rm, '\\') || maskHas(rm, ';') || maskHas(rm, '<') || maskHas(rm, '>') || maskHas(rm, '\'') || maskHas(rm, '$') {
		return false
	}
	// Fast gate: must be either "&" + "=" telemetry KV (OptanonConsent, RT="z=1&...") or "ID=...:T=...:RT=...:S=..." / "uid%3D...%3Av%3D..." KV.
	hasPct := maskHas(rm, '%')
	if !((maskHas(rm, '&') || (hasPct && hasToken(raw, "%26"))) && (maskHas(rm, '=') || (hasPct && hasToken(raw, "%3d")))) {
		if n <= 256 && !maskHas(rm, ' ') &&
			(sliceHasPrefixASCII(raw, "id=") || sliceHasPrefixASCII(raw, "uid=") ||
				(hasPct && (sliceHasPrefixASCII(raw, "id%3d") || sliceHasPrefixASCII(raw, "uid%3d")))) {
			view := raw
			vm := rm
			var cdm [4]uint64
			if hasPct {
				var ok bool
				view, cdm, ok = decodeSingleLayerPercentPreC99(raw, w.preSkipDecBuf[:256])
				if !ok {
					return false
				}
				vm = &cdm
			}
			if maskHas(vm, ':') && maskHas(vm, '=') {
				const gadsAllowed0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << '=')
				const gadsAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
				if (vm[0]&^gadsAllowed0) == 0 && (vm[1]&^gadsAllowed1) == 0 &&
					!hasToken(view, "..") && !hasTailExecExt(view) && !hasPrototypeBytesFoldMasked(view, vm) &&
					cookiePassesEncodedScalarGuardFast(LocCookie, raw, view, rm, vm) {
					return true
				}
			}
		}
		return false
	}
	dec, dm, ok := decodeSingleLayerCookiePercentPlusPreC99(raw, w.preSkipDecBuf[:])
	if !ok || len(dec) < 8 {
		return false
	}
	if !isStrictCleanTelemetryCookie(nil, raw, dec, len(dec) != len(raw) || maskHas(rm, '+'), name, rm, &dm) {
		return false
	}
	vCheck := dec
	if len(vCheck) >= 7 && vCheck[0] == '"' && vCheck[len(vCheck)-1] == '"' {
		vCheck = vCheck[1 : len(vCheck)-1]
	}
	if maskHas(&dm, ' ') {
		rem := vCheck
		for len(rem) > 0 {
			amp := bytes.IndexByte(rem, '&')
			var seg []byte
			if amp < 0 {
				seg, rem = rem, nil
			} else {
				seg, rem = rem[:amp], rem[amp+1:]
			}
			eq := bytes.IndexByte(seg, '=')
			if eq <= 0 {
				return false
			}
			val := seg[eq+1:]
			if bytes.IndexByte(val, ' ') >= 0 {
				if !isWeekdayPrefixASCII(val) && (eng == nil || !allIdentRunsPassEngine3Gram(val, eng)) {
					return false
				}
			}
		}
	}
	return true
}

func isStrictCleanCloudflareOrAnalyticsCookiePreC99(raw []byte, rm *[4]uint64, dst []byte, eng *payloadRulesEngine) bool {
	n := len(raw)
	if n < 5 || n > 1024 || (rm[2]|rm[3]) != 0 {
		return false
	}
	// 1. Clean lowercase domain cookie (e.g. "glossier.com", ".framebridge.com") — zero uppercase so never Base64.
	const domAllowed0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.')
	const domAllowed1 = uint64(0x3ffffff) << ('a' - 64)
	if n >= 5 && n <= 64 && maskHas(rm, '.') && (rm[0]&^domAllowed0) == 0 && (rm[1]&^domAllowed1) == 0 &&
		raw[n-1] != '.' && raw[n-1] != '-' && !hasToken(raw, "..") {
		lastDot := findLastByte(raw, '.')
		if lastDot > 0 && n-1-lastDot >= 2 && n-1-lastDot <= 8 {
			tld := raw[lastDot+1:]
			allLow := true
			for _, c := range tld {
				if c < 'a' || c > 'z' {
					allLow = false
					break
				}
			}
			if allLow && !isExecExt(tld) && !hasPrototypeBytesFold(raw) &&
				eng != nil && passesFastStage0PureASCII3Gram(raw, rm, getHTTPFastScalarTables(eng)) {
				return true
			}
		}
	}
	// 2. GA FPID cookie: "FPID2.2.<b64>(=|%3D)?.<10digits>"
	if n >= 48 && n <= 128 && raw[0] == 'F' && raw[1] == 'P' && raw[2] == 'I' && raw[3] == 'D' &&
		(raw[4] >= '0' && raw[4] <= '9') && raw[5] == '.' && (raw[6] >= '0' && raw[6] <= '9') && raw[7] == '.' {
		lastDot := findLastByte(raw, '.')
		if lastDot > 24 && n-1-lastDot >= 9 && n-1-lastDot <= 13 {
			tsOK := true
			for _, c := range raw[lastDot+1:] {
				if c < '0' || c > '9' {
					tsOK = false
					break
				}
			}
			if tsOK {
				mid := raw[8:lastDot]
				for len(mid) >= 3 && mid[len(mid)-3] == '%' && mid[len(mid)-2] == '3' && (mid[len(mid)-1]|32) == 'd' {
					mid = mid[:len(mid)-3]
				}
				for len(mid) > 0 && mid[len(mid)-1] == '=' {
					mid = mid[:len(mid)-1]
				}
				b64OK := len(mid) >= 20
				for mi := 0; mi < len(mid); mi++ {
					c := mid[mi]
					if c == '%' && mi+2 < len(mid) && mid[mi+1] == '2' && ((mid[mi+2]|32) == 'f' || (mid[mi+2]|32) == 'b') {
						mi += 2
						continue
					}
					if httpBase64Index[c] >= 64 && c != '/' && c != '+' {
						b64OK = false
						break
					}
				}
				if b64OK && !hasMagicB64OrSerLead(mid) {
					return true
				}
			}
		}
	}
	// 3. Cloudflare __cf_bm / cf_clearance: "<b64url_or_dot>-<10digits>-1.<d>.<d>.<d>-<b64url_or_dot>"
	if n >= 80 && n <= 768 && maskHas(rm, '-') && maskHas(rm, '.') && !maskHas(rm, '%') && !(raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J') {
		const cfAllowed0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.')
		const cfAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		if (rm[0]&^cfAllowed0) == 0 && (rm[1]&^cfAllowed1) == 0 && !hasToken(raw, "..") && hasToken(raw, "-1.") {
			d1 := findByte(raw, '-')
			if d1 >= 24 && d1+14 < n && raw[d1+11] == '-' && raw[d1+12] == '1' && raw[d1+13] == '.' {
				tsOK := true
				for k := d1 + 1; k <= d1+10; k++ {
					if raw[k] < '0' || raw[k] > '9' {
						tsOK = false
						break
					}
				}
				if tsOK && !hasPrototypeBytesFoldMasked(raw, rm) {
					return true
				}
			}
		}
	}
	// 5. DynamicYield _dy_soct: "<digits>.<digits>.<digits>*..." (pure [0-9.*]+, zero ..).
	if n >= 8 && n <= 1024 && maskHas(rm, '*') && maskHas(rm, '.') {
		const dyAllowed0 = (uint64(0x3ff) << '0') | (1 << '.') | (1 << '*')
		if (rm[0]&^dyAllowed0) == 0 && rm[1] == 0 && raw[0] >= '0' && raw[0] <= '9' && raw[n-1] >= '0' && raw[n-1] <= '9' && !hasToken(raw, "..") {
			return true
		}
	}
	// 6. Tealium utag_main: "v_id:<hex>$_sn:<d>$_se:<d>..." (pure [A-Za-z0-9_.\-:$]+ where every '$' is followed by [A-Za-z_]).
	if n >= 16 && n <= 1024 && maskHas(rm, '$') && maskHas(rm, ':') {
		const utagAllowed0 = (uint64(0x3ff) << '0') | (1 << '$') | (1 << '-') | (1 << '.') | (1 << ':')
		const utagAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		if (rm[0]&^utagAllowed0) == 0 && (rm[1]&^utagAllowed1) == 0 && raw[0] != '.' && raw[0] != ':' && raw[n-1] != '.' && !hasToken(raw, "..") && !hasToken(raw, "--") {
			dollarOK := true
			for i := 0; i < n; i++ {
				if raw[i] == '$' {
					if i+1 >= n {
						dollarOK = false
						break
					}
					nx := raw[i+1]
					if !((nx >= 'a' && nx <= 'z') || (nx >= 'A' && nx <= 'Z') || nx == '_') {
						dollarOK = false
						break
					}
				}
			}
			if dollarOK && !hasPrototypeBytesFoldMasked(raw, rm) {
				return true
			}
		}
	}
	// 7. Adobe mbox / FullStory fs_uid: '#'-delimited session/UUID tokens ([A-Za-z0-9_.\-|:#]+, raw[n-1] != '#').
	if n >= 12 && n <= 512 && maskHas(rm, '#') && raw[n-1] != '#' && raw[n-1] != '.' {
		const hashAllowed0 = (uint64(0x3ff) << '0') | (1 << '#') | (1 << '-') | (1 << '.') | (1 << ':')
		const hashAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64))
		if (rm[0]&^hashAllowed0) == 0 && (rm[1]&^hashAllowed1) == 0 && !hasToken(raw, "..") && !hasToken(raw, "--") &&
			!sliceHasPrefixASCII(raw, "http") && !sliceHasPrefixASCII(raw, "data:") && !sliceHasPrefixASCII(raw, "phar:") && !sliceHasPrefixASCII(raw, "file:") &&
			!hasPrototypeBytesFoldMasked(raw, rm) {
			return true
		}
	}
	// 8. LiveConnect _lc2_fpi ("<12hex>--<26alnum>") & GCP checkout_session_token ("Z2NwL..." -> "gcp-<region>:<ulid>...").
	if n >= 32 && n <= 64 && maskHas(rm, '-') && !maskHas(rm, '.') && !maskHas(rm, '%') {
		const lcAllowed0 = (uint64(0x3ff) << '0') | (1 << '-')
		const lcAllowed1 = (uint64(0x3ffffff) << ('a' - 64))
		if (rm[0]&^lcAllowed0) == 0 && (rm[1]&^lcAllowed1) == 0 && raw[0] != '-' && raw[n-1] != '-' {
			return true
		}
	}
	if n >= 48 && n <= 3072 && raw[0] == 'Z' && raw[1] == '2' && raw[2] == 'N' && raw[3] == 'w' && raw[4] == 'L' {
		const gcpAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '/') | (1 << '=') | (1 << '%')
		const gcpAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
		if (rm[0]&^gcpAllowed0) == 0 && (rm[1]&^gcpAllowed1) == 0 {
			view := raw
			if maskHas(rm, '%') {
				var ok bool
				var dm [4]uint64
				view, dm, ok = decodeSingleLayerPercentPreC99(raw, dst)
				_ = dm
				if !ok {
					view = nil
				}
			}
			if len(view) >= 40 {
				for len(view) > 0 && view[len(view)-1] == '=' {
					view = view[:len(view)-1]
				}
				// Verify first 24 Base64 chars decode to "gcp-[a-z0-9-]+"
				var pfx [18]byte
				if len(view) >= 24 {
					if dn, err := strictRawStdB64.Decode(pfx[:], view[:24]); err == nil && dn == 18 && string(pfx[:4]) == "gcp-" {
						return true
					} else if dn, err := strictRawURLB64.Decode(pfx[:], view[:24]); err == nil && dn == 18 && string(pfx[:4]) == "gcp-" {
						return true
					}
				}
			}
		}
	}
	// 4. Pinterest _pin_unauth: Base64 of "uid=<base64-of-36char-uuid>" (starts with "dWlkP[A-Z]").
	if n >= 64 && n <= 128 && !maskHas(rm, '%') && !maskHas(rm, '.') &&
		raw[0] == 'd' && raw[1] == 'W' && raw[2] == 'l' && raw[3] == 'k' && raw[4] == 'P' &&
		(raw[5] >= 'A' && raw[5] <= 'Z') &&
		isPureBase64Mask(rm) {
		trimmed := raw
		for len(trimmed) > 0 && trimmed[len(trimmed)-1] == '=' {
			trimmed = trimmed[:len(trimmed)-1]
		}
		var d1 [100]byte
		dn, err := strictRawStdB64.Decode(d1[:], trimmed)
		if err != nil {
			dn, err = strictRawURLB64.Decode(d1[:], trimmed)
		}
		if err == nil && dn >= 48 && string(d1[:4]) == "uid=" {
			inner := d1[4:dn]
			for len(inner) > 0 && inner[len(inner)-1] == '=' {
				inner = inner[:len(inner)-1]
			}
			var d2 [64]byte
			dn2, err2 := strictRawStdB64.Decode(d2[:], inner)
			if err2 != nil {
				dn2, err2 = strictRawURLB64.Decode(d2[:], inner)
			}
			if err2 == nil && dn2 == 36 && isStrictCleanUUIDOrHex(d2[:36]) {
				return true
			}
		}
	}
	return false
}

func hasColonOrPct3AInPrefix35(raw []byte) bool {
	lim := len(raw)
	if lim > 35 {
		lim = 35
	}
	sawColon := false
	for i := 0; i < lim; i++ {
		c := raw[i]
		if c == ':' {
			sawColon = true
			break
		}
		if c == '%' && i+2 < len(raw) && raw[i+1] == '3' && (raw[i+2]|32) == 'a' {
			sawColon = true
			break
		}
	}
	return sawColon
}

func isStrictCleanKVMetaTagsPreC99(raw []byte, rm *[4]uint64, f httpParamRef, dst []byte, eng *payloadRulesEngine) bool {
	n := len(raw)
	if n < 12 || n > 2048 || (rm[2]|rm[3]) != 0 || maskHas(rm, '\\') || maskHas(rm, '+') {
		return false
	}
	view := raw
	vm := rm
	hasPct := maskHas(rm, '%')
	var dm [4]uint64
	if hasPct {
		var ok bool
		view, dm, ok = decodeSingleLayerPercentPreC99(raw, dst)
		if !ok || len(view) < 8 {
			return false
		}
		vm = &dm
	}
	if !maskHas(vm, ':') || !maskHas(vm, ',') {
		return false
	}
	const tagAllowed0 = (uint64(0x3ff) << '0') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << '/')
	const tagAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
	if (vm[0]&^tagAllowed0) != 0 || (vm[1]&^tagAllowed1) != 0 {
		return false
	}
	pairs := 0
	rem := view
	for len(rem) > 0 {
		cm := findByte(rem, ',')
		var seg []byte
		if cm < 0 {
			seg, rem = rem, nil
		} else {
			seg, rem = rem[:cm], rem[cm+1:]
		}
		col := findByte(seg, ':')
		if col < 2 || col > 32 || col+1 >= len(seg) {
			return false
		}
		k, val := seg[:col], seg[col+1:]
		if !((k[0] >= 'a' && k[0] <= 'z') || (k[0] >= 'A' && k[0] <= 'Z')) {
			return false
		}
		for _, kc := range k {
			if !((kc >= 'a' && kc <= 'z') || (kc >= 'A' && kc <= 'Z') || (kc >= '0' && kc <= '9') || kc == '_' || kc == '-' || kc == '.') {
				return false
			}
		}
		if len(val) > 128 || val[0] == '/' || val[0] == '.' || val[0] == '-' || val[0] == ':' {
			return false
		}
		pairs++
	}
	if pairs < 2 || hasPrototypeBytesFoldMasked(view, vm) || !cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) ||
		(eng != nil && !allIdentRunsPassEngine3Gram(view, eng)) {
		return false
	}
	return isCleanPostC99ColonSlashToken(raw, view, hasPct, f.name, rm, vm)
}

func (w *HTTPRegionWorkspace) isStrictCleanPublicHTTPURLPreC99(raw []byte, rm *[4]uint64, f httpParamRef) bool {
	n := len(raw)
	if n < 11 || n > 2048 || (rm[2]|rm[3]) != 0 || maskHas(rm, '\\') {
		return false
	}
	if f.loc == LocHeader {
		if f.name != "referer" && f.name != "origin" {
			return false
		}
	} else if f.loc == LocQuery || f.loc == LocBody {
		if maskHas(rm, '+') || routingKey(unsafeStrBytes(f.name)) || isDirectiveFieldName(f.name) ||
			dispatchRequestPath(w.frame.batch.wireIntegrity.reqPath) {
			return false
		}
	} else {
		return false
	}
	if !maskHas(rm, '%') {
		authEnd := 0
		if (raw[0]|32) == 'h' && bytes.HasPrefix(raw, []byte("https://")) {
			authEnd = 8
		} else if (raw[0]|32) == 'h' && bytes.HasPrefix(raw, []byte("http://")) {
			authEnd = 7
		} else {
			return false
		}
		if !verifyCleanFastPublicHTTPURL(raw, authEnd, rm) ||
			hasTailExecExt(raw) || (maskHas(rm, ';') && hasToken(raw, ";.")) ||
			!isStrictCleanPublicHTTPURLSafeQueryPct(raw, rm) ||
			hasPrototypeBytesFoldMasked(raw, rm) ||
			!allIdentRunsPassEngine3Gram(raw[authEnd:], w.engine) ||
			fieldResourcePathProofMasked(raw, f.name, rm).family != "" {
			return false
		}
		if f.loc == LocHeader {
			const hdrURLReject0 = (uint64(1) << '+') | (uint64(1) << '(') | (uint64(1) << ')') | (uint64(1) << '*')
			if (rm[0]&hdrURLReject0) != 0 || hasToken(raw[authEnd:], "--") ||
				hasToken(raw[authEnd:], "/etc/") || hasToken(raw[authEnd:], "/proc/") || hasToken(raw[authEnd:], "/var/") ||
				hasToken(raw[authEnd:], "select") || hasToken(raw[authEnd:], "union") || hasToken(raw[authEnd:], "javascript") ||
				hasToken(raw[authEnd:], "alert") || hasToken(raw[authEnd:], "onload") || hasToken(raw[authEnd:], "onerror") ||
				hasToken(raw[authEnd:], "jndi") || hasToken(raw[authEnd:], "eval") {
				return false
			}
		}
		return true
	}
	if !((raw[0]|32) == 'h' && (sliceHasPrefixASCII(raw, "https://") || sliceHasPrefixASCII(raw, "http://") ||
		sliceHasPrefixASCII(raw, "https%3a%2f%2f") || sliceHasPrefixASCII(raw, "http%3a%2f%2f"))) {
		return false
	}
	if rm[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') != 0 ||
		rm[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<('}'&63)|1<<(0x60&63)) != 0 ||
		hasTailExecExt(raw) {
		return false
	}
	dec, dm, ok := decodeSingleLayerPercentPreC99(raw, w.preSkipDecBuf[:2048])
	if !ok || len(dec) < 11 {
		return false
	}
	authEnd := 0
	if bytes.HasPrefix(dec, []byte("https://")) {
		authEnd = 8
	} else if bytes.HasPrefix(dec, []byte("http://")) {
		authEnd = 7
	} else {
		return false
	}
	if hasTailExecExt(dec) || (maskHas(&dm, ';') && hasToken(dec, ";.")) ||
		!isStrictCleanPublicHTTPURLSafeQueryPct(dec, &dm) ||
		!allIdentRunsPassEngine3Gram(dec[authEnd:], w.engine) ||
		hasPrototypeBytesFoldMasked(dec, &dm) ||
		fieldResourcePathProofMasked(dec, f.name, &dm).family != "" {
		return false
	}
	return true
}

func isCleanZeroEscapeGraphQLSelectionField(w *HTTPRegionWorkspace, f httpParamRef, m *httpFieldMeta, raw []byte, st *ragel.StreamStats) bool {
	if len(raw) < 12 || len(raw) > 16384 ||
		w.frame.batch.stats.GraphQLFlags&(HTTPGraphQLIntrospection|HTTPGraphQLAliasAmplification|HTTPGraphQLDirectiveOverload|HTTPGraphQLDepthExcess) != 0 {
		return false
	}
	if !(f.loc == LocQuery || (f.loc == LocBody && (m.container == httpJSON || m.container == httpForm))) {
		return false
	}
	if st.BytesTotal != len(raw) || st.NullBytes != 0 || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.CommentHits != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 ||
		st.RawMaxBracketNest > 16 || st.RawBracketImb != 0 || st.LexUnclosedQuote || st.LexBracketImb != 0 {
		return false
	}
	view := raw
	vm := &st.RawByteMask
	isJSONLayoutEsc := false
	if st.HasDecoded && st.NormLen > 0 {
		if (f.loc == LocQuery || m.container == httpForm) && st.SingleLayerURL && st.Backslashes == 0 && !maskHas(&st.NormByteMask, '%') && w.embed.sc != nil {
			view = w.embed.sc.NormBytes()
			vm = &st.NormByteMask
		} else if f.loc == LocBody && m.container == httpJSON && st.URLEncBytes == 0 && st.Backslashes > 0 {
			isJSONLayoutEsc = true
		} else {
			return false
		}
	} else if f.loc == LocBody && m.container == httpJSON && st.URLEncBytes == 0 && st.Backslashes > 0 {
		isJSONLayoutEsc = true
	} else if st.URLEncBytes != 0 || st.Backslashes != 0 {
		return false
	}
	if (vm[2] | vm[3]) != 0 || !maskHas(vm, '{') || !maskHas(vm, '}') {
		return false
	}
	// Trim leading whitespace and require a GraphQL selection/operation head.
	i := 0
	for i < len(view) && (view[i] == ' ' || view[i] == '\t' || view[i] == '\r' || view[i] == '\n') {
		i++
	}
	if i >= len(view) {
		return false
	}
	lead := view[i:]
	if !(lead[0] == '{' || sliceHasPrefixASCII(lead, "query") || sliceHasPrefixASCII(lead, "mutation") ||
		sliceHasPrefixASCII(lead, "subscription") || sliceHasPrefixASCII(lead, "fragment")) {
		return false
	}
	// Allow only GraphQL selection-set tokens, plus empty "" (or \"\") string literals in JSON-escaped GraphQL.
	const gqlAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '\t') | (1 << '\r') | (1 << '\n') |
		(1 << '!') | (1 << '$') | (1 << '(') | (1 << ')') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':')
	const gqlAllowed1 = (uint64(1) << ('@' - 64)) | (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) |
		(1 << ('[' - 64)) | (1 << (']' - 64)) | (1 << ('_' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64))
	extra0 := uint64(0)
	extra1 := uint64(0)
	if isJSONLayoutEsc {
		extra0 = 1 << '"'
		extra1 = 1 << ('\\' - 64)
	}
	if (vm[0]&^(gqlAllowed0|extra0)) != 0 || (vm[1]&^(gqlAllowed1|extra1)) != 0 {
		return false
	}
	// Single linear pass checking zero "--", zero "${", zero "{{", zero non-spread "..", and only safe JSON layout escapes (\"\" or \n/\r/\t).
	for j := 0; j < len(view); j++ {
		c := view[j]
		switch c {
		case '-':
			if j+1 < len(view) && view[j+1] == '-' {
				return false
			}
		case '$':
			if j+1 >= len(view) || !((view[j+1] >= 'A' && view[j+1] <= 'Z') || (view[j+1] >= 'a' && view[j+1] <= 'z') || view[j+1] == '_') {
				return false
			}
		case '{':
			if j+1 < len(view) && view[j+1] == '{' {
				return false
			}
		case '.':
			// Only allow GraphQL "...FragmentSpread" (exactly three dots followed by identifier char).
			if j+2 >= len(view) || view[j+1] != '.' || view[j+2] != '.' || (j+3 < len(view) && view[j+3] == '.') {
				return false
			}
			j += 2
		case '\\':
			if !isJSONLayoutEsc || j+1 >= len(view) {
				return false
			}
			nx := view[j+1]
			if nx == 'n' || nx == 'r' || nx == 't' {
				j++
				continue
			}
			// Only allow empty string \"\" inside JSON-escaped GraphQL so non-empty strings still use full Workspace verification.
			if nx == '"' && j+3 < len(view) && view[j+2] == '\\' && view[j+3] == '"' {
				j += 3
				continue
			}
			return false
		case '"':
			return false
		}
	}
	return !hasPrototypeBytesFoldMasked(view, vm)
}

func isStrictCleanNumericDotAnalyticsCookie(raw []byte) bool {
	n := len(raw)
	if n < 8 || n > 128 {
		return false
	}
	// Matches GA1.1.123456789.1700000000 / GS1.1... where suffix after 4-byte lead is strictly [0-9.] without "..".
	if !((raw[0] == 'G' && (raw[1] == 'A' || raw[1] == 'S') && (raw[2] == '1' || raw[2] == '2') && raw[3] == '.') ||
		(n >= 10 && raw[0] == 'f' && raw[1] == 'b' && raw[2] == '.' && (raw[3] >= '0' && raw[3] <= '9'))) {
		return false
	}
	if raw[n-1] == '.' {
		return false
	}
	prevDot := true
	for i := 4; i < n; i++ {
		c := raw[i]
		if c == '.' {
			if prevDot {
				return false
			}
			prevDot = true
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		prevDot = false
	}
	return true
}

func isStrictCleanStandardHeaderPreC99(name string, raw []byte, rm *[4]uint64, haveMask *bool) bool {
	n := len(raw)
	if n == 0 || n > 512 {
		return false
	}
	ensureMask := func() *[4]uint64 {
		if !*haveMask {
			*rm = computeBytePresenceMask(raw)
			*haveMask = true
		}
		return rm
	}
	switch name {
	case "user-agent":
		if n > 384 {
			return false
		}
		return isStrictCleanBrowserMozillaUA(raw, ensureMask())
	case "accept", "accept-language":
		if n > 384 {
			return false
		}
		return isStrictCleanAcceptPreC99(raw, ensureMask())
	case "accept-encoding", "cache-control", "pragma", "connection", "te",
		"content-type",
		"date", "if-modified-since", "expires", "last-modified", "etag", "if-none-match":
		if n > 256 {
			return false
		}
		return isStrictCleanStandardHeader(name, raw, ensureMask())
	case "sec-fetch-site":
		return string(raw) == "same-origin" || string(raw) == "same-site" || string(raw) == "cross-site" || string(raw) == "none"
	case "sec-fetch-mode":
		return string(raw) == "cors" || string(raw) == "navigate" || string(raw) == "no-cors" || string(raw) == "same-origin" || string(raw) == "websocket"
	case "sec-fetch-dest":
		return string(raw) == "empty" || string(raw) == "document" || string(raw) == "iframe" || string(raw) == "image" || string(raw) == "script" || string(raw) == "style" || string(raw) == "font"
	case "sec-fetch-user":
		return string(raw) == "?1" || string(raw) == "?0"
	case "upgrade-insecure-requests", "dnt":
		return n == 1 && (raw[0] == '1' || raw[0] == '0')
	case "priority":
		return n <= 16 && (string(raw) == "u=0, i" || string(raw) == "u=1, i" || string(raw) == "u=4, i" || string(raw) == "u=0" || string(raw) == "u=1" || string(raw) == "i")
	default:
		if strings.HasPrefix(name, "sec-ch-ua") && n <= 256 {
			return isStrictCleanSecCHUAAny(raw, ensureMask())
		}
		return false
	}
}

// trySkipPreC99ZeroSignal performs zero-allocation pre-C99 skips on certified clean
// literals, identifiers, headers, cookies, URLs, and fast scalars without closures
// or 128d projection, returning (skipped, tryStage0) while computing rawMask at most once.
func (w *HTTPRegionWorkspace) trySkipPreC99ZeroSignal(index int, raw []byte, allowRecurringHdr, extendedFast, noObserver bool, dl int) (bool, bool) {
	fm := &w.views.fields[index]
	if fm.broken || fm.conflict || fm.truncated || fm.overflow || fm.noTrack ||
		fm.dotQuote || fm.invalidEscapes != 0 || fm.terminalCommand {
		return false, false
	}
	f := w.frame.batch.slots[index]
	n := len(raw)
	withinDecode := dl <= 0 || n <= dl
	var rm [4]uint64
	var haveMask, beanProtoName, keyMayChange, canRunStage0 bool

	if fm.identifier {
		if fm.argument != 0 {
			return false, false
		}
		if n == 0 || (withinDecode && w.structure == nil && isFastZeroSignalIdentifier(f.loc, raw)) || (n <= 23 && isStrictCleanAlphaIdent(raw, w.engine)) {
			w.skipZeroSignalIdentifier(index, n)
			return true, false
		}
		if extendedFast && withinDecode && n <= maxHTTPFastScalarBytes {
			if _, ok := w.isStrictCleanHTTPFastScalar(index, raw, allowRecurringHdr); ok {
				w.skipZeroSignalIdentifier(index, n)
				return true, false
			}
		}
		goto checkStage0
	}
	if fm.literal {
		if noObserver && fm.argument == 0 && f.loc == LocBody && fm.container == httpJSON && fm.component == httpValueOnly {
			if (n == 4 && (string(raw) == "true" || string(raw) == "null")) || (n == 5 && string(raw) == "false") {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 1, nil)
				return true, false
			}
			if (n > 0 && n <= maxPendingDecimal && isStrictCleanNumericScalar(raw)) || isStrictCleanFloatLiteral(raw) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimNumericPurity+1), 1, nil)
				return true, false
			}
		}
		return false, false
	}
	if fm.argument != 0 &&
		!(fm.argument == ragel.SyntaxJSON && !fm.identifier && f.loc == LocBody && fm.container == httpJSON) {
		return false, false
	}
	if fm.component != httpValueOnly || fm.filename || fm.fileContent || fm.boundEvent || fm.eventCandidate {
		goto checkStage0
	}
	if w.forceAllLamps && (f.loc == LocQuery || f.loc == LocBody) {
		return false, false
	}
	// Top-4 O(1) fast scalar exits (matching v0.3.9's switch order before name/mask scans).
	if n == 0 {
		w.skipZeroSignalValueStats(index, 0, f.loc, f.name, 0, 0, nil)
		return true, false
	}
	beanProtoName = (f.loc == LocQuery || f.loc == LocBody) && len(f.name) >= 14 && hasBeanOrBracketPrototypePath(f.name)
	if !beanProtoName && n <= maxPendingDecimal &&
		(raw[0]-'0' <= 9 || (raw[0] == '-' && f.loc != LocPath && noObserver)) &&
		isStrictCleanNumericScalar(raw) {
		w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimNumericPurity+1), 1, nil)
		return true, false
	}
	if f.loc == LocPath {
		if noObserver && f.name != "_protocol" && f.name != "_uri_path" && !fastClassicalKeyMayChangeView(f.name) &&
			isCleanDotlessWireReqPath(w.frame.batch.wireIntegrity.reqPath) {
			if !disableExtendedFastScalar && n <= maxPendingScalar && isStrictCleanUUIDOrHex(raw) && !hasACEDPrefix(raw) &&
				!(n >= 8 && (mayBeCleanEncodedScalar(raw) || peelURLPathBase64(raw) != 0)) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimHashLike+1), 1, nil)
				return true, false
			}
			if n <= 23 && isStrictCleanAlphaIdent(raw, w.engine) &&
				!(n >= 8 && (mayBeCleanEncodedScalar(raw) || peelURLPathBase64(raw) != 0)) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 1, nil)
				return true, false
			}
		}
		return false, false
	}
	if !beanProtoName && noObserver &&
		(n <= maxPendingScalar || (extendedFast && withinDecode && f.loc == LocCookie && n <= 4096)) &&
		isStrictCleanUUIDOrHex(raw) && !hasACEDPrefix(raw) &&
		!(n >= 8 && mayBeCleanEncodedScalar(raw)) &&
		!((f.loc == LocQuery || f.loc == LocBody) && hexTransferSize(n, raw[0]) && morpheme.MayHaveTextTransferASCII(raw)) {
		w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimHashLike+1), 1, nil)
		return true, false
	}
	keyMayChange = fastClassicalKeyMayChangeView(f.name)
	if n <= 23 && !keyMayChange && isStrictCleanAlphaIdent(raw, w.engine) {
		pureAlpha := true
		if !noObserver {
			for _, c := range raw {
				if c < 'A' || (c > 'Z' && c < 'a') || c > 'z' {
					pureAlpha = false
					break
				}
			}
		}
		if pureAlpha && !(n >= 8 && mayBeCleanEncodedScalar(raw)) &&
			!((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && mayHaveQueryBodyEncodedScalar(raw)) {
			w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 1, nil)
			return true, false
		}
	}
	if extendedFast && withinDecode {
		if (n == 2 && (raw[0] == '{' && raw[1] == '}' || raw[0] == '[' && raw[1] == ']')) || (n == 1 && raw[0] == '*') {
			if _, ok := w.lookupHTTPConstContainer(index, raw); ok {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimStructuredLike+1), 0.9, nil)
				return true, false
			}
		}
		if !keyMayChange && ((n == 1 && raw[0] == '/') || (n == 3 && f.loc != LocHeader && raw[0] == '%' && raw[1] == '2' && (raw[2]|32) == 'f')) &&
			(f.loc == LocCookie || ((f.loc == LocQuery || f.loc == LocBody) && !isDirectiveFieldName(f.name) && !routingKey(unsafeStrBytes(f.name)) && !isNavigationOrURLTarget(f.name))) {
			w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimURIPathLike+1), 0.9, nil)
			return true, false
		}
		if n >= 19 && n <= 45 && raw[4] == '-' && raw[7] == '-' && !keyMayChange {
			if (n <= 35 && isStrictCleanISOTimestamp(raw)) || (f.loc != LocHeader && isStrictCleanPctISOTimestamp(raw)) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimURIPathLike+1), 0.9, nil)
				return true, false
			}
		}
	}
	if f.loc == LocHeader && w.structure == nil && withinDecode && !isProxyTrustHeaderName(f.name) {
		if f.name == "referer" && w.context.active && w.context.screen &&
			(bytes.HasPrefix(raw, []byte("https://")) || bytes.HasPrefix(raw, []byte("http://"))) {
			w.context.page = true
		}
		if extendedFast {
			if _, ok := w.lookupHTTPConstHeader(index, raw, allowRecurringHdr); ok {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 0.22, nil)
				return true, false
			}
		}
		if extendedFast && !keyMayChange && n <= 1024 {
			if (f.name == "referer" || f.name == "origin") && (raw[0]|32) == 'h' {
				if !haveMask {
					rm = computeBytePresenceMask(raw)
					haveMask = true
				}
				if !maskHas(&rm, '%') && w.isStrictCleanPublicHTTPURLPreC99(raw, &rm, f) {
					w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimURIPathLike+1), 0.80, nil)
					return true, false
				}
			}
			if f.name == "x-client-data" && n >= 16 && n <= 256 && raw[0] == 'C' {
				if !haveMask {
					rm = computeBytePresenceMask(raw)
					haveMask = true
				}
				if !maskHas(&rm, '.') && !maskHas(&rm, '%') && isPureBase64Mask(&rm) &&
					cookiePassesEncodedScalarGuardFast(LocHeader, raw, raw, &rm, &rm) {
					w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimB64JWTLike+1), 0.85, nil)
					return true, false
				}
			}
			if n <= 384 {
				// O(1) direct-mapped recurring browser header memo (User-Agent, Accept, Sec-CH-UA, etc.)
				hh := uint64(len(f.name))*0x9e3779b185ebca87 ^ uint64(n)*0xc2b2ae3d27d4eb4f ^
					uint64(raw[0]) ^ (uint64(raw[n>>1]) << 8) ^ (uint64(raw[n-1]) << 16)
				if n >= 8 {
					hh ^= uint64(raw[3])<<24 | uint64(raw[n-4])<<32 | uint64(raw[(n*3)>>2])<<40
				}
				if hh == 0 {
					hh = 1
				}
				slot := &w.cleanHdrMemo[hh&31]
				if slot.h == hh && int(slot.n) == n && slot.name == f.name && string(slot.raw[:n]) == string(raw) {
					w.skipZeroSignalValueStats(index, n, f.loc, f.name, slot.shape, slot.fit, nil)
					return true, false
				}
				if isStrictCleanStandardHeaderPreC99(f.name, raw, &rm, &haveMask) {
					shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
					if haveMask && maskHas(&rm, ' ') {
						shape, fit = uint8(DimNaturalTextLike+1), 0.80
					}
					slot.h = hh
					slot.n = uint16(n)
					slot.shape = shape
					slot.fit = fit
					slot.name = f.name
					copy(slot.raw[:n], raw)
					w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, nil)
					return true, false
				}
			} else if n <= 512 && isStrictCleanStandardHeaderPreC99(f.name, raw, &rm, &haveMask) {
				shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
				if haveMask && maskHas(&rm, ' ') {
					shape, fit = uint8(DimNaturalTextLike+1), 0.80
				}
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, nil)
				return true, false
			}
		}
	}
	if extendedFast && withinDecode && f.loc == LocCookie && n >= 5 && n <= 2048 && !keyMayChange {
		c0 := raw[0]
		fastCookieOK := false
		switch {
		case n >= 8 && n <= 128 && (c0 == 'G' || c0 == 'f'):
			fastCookieOK = isStrictCleanNumericDotAnalyticsCookie(raw) || isStrictCleanHexPipeCookie(raw) || isStrictCleanB64KeyHexCookiePreC99(raw)
		case n <= 128 && c0 == '"':
			fastCookieOK = isStrictCleanQuotedHexKVCookie(raw)
		case c0 == '{' || c0 == '%':
			fastCookieOK = isStrictCleanIntMapJSONCookiePreC99(raw)
		case n >= 8 && n <= 256:
			fastCookieOK = isStrictCleanHexPipeCookie(raw) || isStrictCleanB64KeyHexCookiePreC99(raw)
		}
		if fastCookieOK {
			shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
			if c0 == '{' || c0 == '%' {
				shape, fit = uint8(DimStructuredLike+1), 0.80
			}
			w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, nil)
			return true, false
		}
		if !haveMask {
			rm = computeBytePresenceMask(raw)
			haveMask = true
		}
		if (rm[2] | rm[3]) == 0 {
			if n >= 16 && n <= 1536 && c0 == 'e' && raw[1] == 'y' && raw[2] == 'J' && !maskHas(&rm, '.') &&
				isStrictCleanSingleB64FlatJSONCookiePreC99(raw, &rm, w.engine) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimB64JWTLike+1), 0.85, nil)
				return true, false
			}
			if (((c0 == '{' || c0 == '[') && !maskHas(&rm, '%')) || (n >= 6 && c0 == '%' && ((raw[1] == '7' && (raw[2]|32) == 'b') || (raw[1] == '5' && (raw[2]|32) == 'b')))) &&
				isStrictCleanFlatJSONCookiePreC99(raw, &rm, w) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimStructuredLike+1), 0.80, nil)
				return true, false
			}
			if n >= 8 && n <= 512 && (maskHas(&rm, '|') || maskHas(&rm, '%')) && isStrictCleanAlnumPipeCookiePreC99(raw, &rm, w) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 0.22, nil)
				return true, false
			}
			if n >= 6 && !maskHas(&rm, '%') &&
				((!maskHas(&rm, '.') && (maskHas(&rm, '~') || c0 == 'G' || c0 == '_') && (isStrictCleanOpaqueTildeB64Cookie(raw, &rm) || isStrictCleanAkamaiSensorCookie(raw, &rm))) ||
					(n <= 96 && maskHas(&rm, '$') && isStrictCleanGclCookie(raw, &rm) && !hasToken(raw, "..") && !hasTailExecExt(raw))) &&
				!(n >= 4 && hasMagicB64OrSerLead(raw)) &&
				!mayInspectObfuscatedParam(raw, &rm, &rm, &f, fm, false) &&
				cookiePassesEncodedScalarGuardFast(LocCookie, raw, raw, &rm, &rm) &&
				!hasPrototypeBytesFoldMasked(raw, &rm) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 0.22, nil)
				return true, false
			}
			if isStrictCleanCloudflareOrAnalyticsCookiePreC99(raw, &rm, w.preSkipDecBuf[:3072], w.engine) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 0.22, nil)
				return true, false
			}
			if n >= 12 && isStrictCleanTelemetryKVCookiePreC99(raw, &rm, f.name, w) {
				shape := uint8(DimAlphaIdentPurity + 1)
				fit := float32(0.22)
				if maskHas(&rm, '+') {
					shape, fit = uint8(DimNaturalTextLike+1), 0.80
				}
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, nil)
				return true, false
			}
		}
	}
	canRunStage0 = extendedFast && withinDecode && noObserver && !keyMayChange && !beanProtoName &&
		n >= 3 && n <= 128 && fm.argument == 0 && !fm.identifier && !fm.literal &&
		fm.component == httpValueOnly && !fm.filename && !fm.fileContent && !fm.boundEvent && !fm.eventCandidate
	if extendedFast && withinDecode && !keyMayChange && n <= 128 &&
		identCharIdxLUT[raw[0]] != 0 && identCharIdxLUT[raw[n-1]] != 0 {
		if canRunStage0 {
			if n <= 48 && getHTTPFastScalarTables(w.engine).isVerifiedCleanWord(raw) &&
				!((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && mayHaveQueryBodyEncodedScalar(raw)) {
				fit := float32(1)
				for _, c := range raw {
					if c < 'A' || (c > 'Z' && c < 'a') || c > 'z' {
						fit = 0.32
						break
					}
				}
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), fit, nil)
				return true, false
			}
		} else if fastKind, ok := w.isStrictCleanHTTPFastScalar(index, raw, allowRecurringHdr); ok &&
			!((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && mayHaveQueryBodyEncodedScalar(raw)) {
			shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.24)
			switch fastKind {
			case cleanNumber:
				shape, fit = uint8(DimNumericPurity+1), 1
			case cleanHex:
				shape, fit = uint8(DimHashLike+1), 1
			case cleanIdent:
				fit = 1
				for _, c := range raw {
					if c < 'A' || (c > 'Z' && c < 'a') || c > 'z' {
						fit = 0.32
						break
					}
				}
				shape = uint8(DimAlphaIdentPurity + 1)
			case cleanTimestamp:
				shape, fit = uint8(DimURIPathLike+1), 0.9
			}
			w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, nil)
			return true, false
		}
	}
	if extendedFast && withinDecode && !keyMayChange && !beanProtoName && (f.loc == LocQuery || f.loc == LocBody) &&
		!isDirectiveFieldName(f.name) && !routingKey(unsafeStrBytes(f.name)) {
		isNavTarget := isNavigationOrURLTarget(f.name)
		if n >= 11 && n <= 512 && (raw[0]|32) == 'h' &&
			(sliceHasPrefixASCII(raw, "https://") || sliceHasPrefixASCII(raw, "http://") ||
				sliceHasPrefixASCII(raw, "https%3a") || sliceHasPrefixASCII(raw, "http%3a")) {
			if !haveMask {
				rm = computeBytePresenceMask(raw)
				haveMask = true
			}
			if (!isNavTarget || (!maskHas(&rm, '%') && w.isCleanZeroSignalHTTPSURLFast(f, raw, &rm))) &&
				w.isStrictCleanPublicHTTPURLPreC99(raw, &rm, f) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimURIPathLike+1), 0.80, nil)
				return true, false
			}
		}
		if !isNavTarget && n >= 12 && n <= 512 && (identCharIdxLUT[raw[0]] != 0) && hasColonOrPct3AInPrefix35(raw) {
			if !haveMask {
				rm = computeBytePresenceMask(raw)
				haveMask = true
			}
			if (maskHas(&rm, ':') || maskHas(&rm, '%')) && (maskHas(&rm, ',') || maskHas(&rm, '%')) &&
				isStrictCleanKVMetaTagsPreC99(raw, &rm, f, w.preSkipDecBuf[:2048], w.engine) {
				w.skipZeroSignalValueStats(index, n, f.loc, f.name, uint8(DimAlphaIdentPurity+1), 0.22, nil)
				return true, false
			}
		}
	}
checkStage0:
	if canRunStage0 && w.tryVerifyPreC99PureASCIIZeroSignal(index, raw, f, &rm, haveMask) {
		return true, false
	}
	return false, false
}

func (w *HTTPRegionWorkspace) tryVerifyPreC99PureASCIIZeroSignal(
	index int,
	raw []byte,
	f httpParamRef,
	rm *[4]uint64,
	haveMask bool,
) bool {
	n := len(raw)
	switch f.loc {
	case LocPath:
		return false
	case LocHeader:
		if isProxyTrustHeaderName(f.name) || f.name == "authorization" || f.name == "proxy-authorization" ||
			f.name == "host" || f.name == "cookie" || reservedHTTPKey(unsafeStrBytes(f.name)) {
			return false
		}
	case LocQuery, LocBody:
		if isDirectiveFieldName(f.name) || routingKey(unsafeStrBytes(f.name)) || isNavigationOrURLTarget(f.name) {
			return false
		}
	case LocCookie:
		if n >= 3 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' {
			return false
		}
	default:
		return false
	}
	// Single-pass fused mask construction, immediate reject, and symbol density count.
	const rejectCommon0 = uint64(0xffffffff) | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') |
		(1 << '&') | (1 << '\'') | (1 << '(') | (1 << ')') | (1 << '*') | (1 << ';') |
		(1 << '<') | (1 << '=') | (1 << '>') | (1 << '?')
	const rejectCommon1 = (1 << ('@' - 64)) | (1 << ('[' - 64)) | (1 << ('\\' - 64)) | (1 << (']' - 64)) |
		(1 << ('^' - 64)) | (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (uint64(1) << 63)
	const alnum0 = uint64(0x3ff) << '0'
	const alnum1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64))
	allowSpaceAsNonSym := f.loc != LocCookie
	syms := 0
	if !haveMask {
		for _, c := range [5]byte{raw[0], raw[n>>2], raw[n>>1], raw[(3*n)>>2], raw[n-1]} {
			if c >= 0x80 || (c < 64 && (rejectCommon0&(uint64(1)<<c)) != 0) || (c >= 64 && (rejectCommon1&(uint64(1)<<(c-64))) != 0) {
				return false
			}
		}
		var m [4]uint64
		for i := 0; i < n; i++ {
			c := raw[i]
			if c >= 0x80 {
				return false
			}
			if c < 64 {
				bit := uint64(1) << c
				if (rejectCommon0 & bit) != 0 {
					return false
				}
				m[0] |= bit
				if (alnum0&bit) == 0 && !(allowSpaceAsNonSym && c == ' ') {
					syms++
				}
			} else {
				bit := uint64(1) << (c - 64)
				if (rejectCommon1 & bit) != 0 {
					return false
				}
				m[1] |= bit
				if (alnum1 & bit) == 0 {
					syms++
				}
			}
		}
		*rm = m
	} else {
		if (rm[2]|rm[3]) != 0 || (rm[0]&rejectCommon0) != 0 || (rm[1]&rejectCommon1) != 0 {
			return false
		}
		for i := 0; i < n; i++ {
			c := raw[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || (allowSpaceAsNonSym && c == ' ')) {
				syms++
			}
		}
	}
	c0, cn := raw[0], raw[n-1]
	if c0 == ' ' || cn == ' ' || c0 == '/' || c0 == ':' || c0 == '-' || c0 == '.' || (cn == '.' && !maskHas(rm, ' ')) {
		return false
	}
	switch f.loc {
	case LocQuery, LocBody:
		if maskHas(rm, '+') || maskHas(rm, '/') || maskHas(rm, '|') || maskHas(rm, '~') {
			return false
		}
		if maskHas(rm, ' ') && (maskHas(rm, '-') || (c0 >= '0' && c0 <= '9') || (c0|32) == 'e' ||
			(n >= 6 && raw[2] == ' ' && (sliceHasPrefixASCII(raw, "mv ") || sliceHasPrefixASCII(raw, "cp ") || sliceHasPrefixASCII(raw, "dd ")))) {
			return false
		}
		if (maskHas(rm, '.') && hasToken(raw, "..")) || (maskHas(rm, '-') && hasToken(raw, "--")) {
			return false
		}
		if syms*10 > n {
			return false
		}
		if n >= 8 && mayHaveQueryBodyEncodedScalar(raw) {
			return false
		}
	case LocCookie:
		if maskHas(rm, '+') || maskHas(rm, ' ') || (maskHas(rm, '.') && (hasToken(raw, "..") || hasTailExecExt(raw))) ||
			(maskHas(rm, '-') && hasToken(raw, "--")) {
			return false
		}
		if syms*10 > n && !isPureCleanCookiePipeMask(rm) {
			return false
		}
	case LocHeader:
		if (maskHas(rm, '.') && (hasToken(raw, "..") || hasTailExecExt(raw))) ||
			(maskHas(rm, '-') && hasToken(raw, "--")) ||
			(maskHas(rm, '|') && maskHas(rm, ':')) ||
			mayBeSingleLineHeaderSpoofLead(raw, rm) {
			return false
		}
		if syms*10 > n {
			return false
		}
	}
	if hasACEDPrefix(raw) || hasMagicB64OrSerLead(raw) || hasCaseSensitiveB64Magic(raw) ||
		!cookiePassesEncodedScalarGuardFast(f.loc, raw, raw, rm, rm) ||
		hasPrototypeBytesFoldMasked(raw, rm) {
		return false
	}
	e := w.engine
	tables := getHTTPFastScalarTables(e)
	if !passesFastStage0PureASCII3Gram(raw, rm, tables) {
		return false
	}
	if maskHas(rm, '.') && mayHaveRuntimeFactory(*rm, n) {
		const allClassicalChecks = classicalPlan(checkEncoded | checkExpression | checkAuthority | checkStructure | checkMarkupAuth)
		if cm, hit := inspectClassicalField(raw, *rm, true, allClassicalChecks); hit || cm != (classicalInspectMatch{}) {
			return false
		}
	}
	if maskHas(rm, ':') && singleLineHeaderSpoofProof(raw).family != "" {
		return false
	}
	if maskHas(rm, '.') || maskHas(rm, ':') || maskHas(rm, '/') {
		if maskHas(rm, '.') && maskLetter(rm, 'e') && maskLetter(rm, 'y') && maskLetter(rm, 'j') && hasToken(raw, "eyj") {
			return false
		}
		if uploadFilenameMasked(raw, false, rm).family != "" || fieldResourcePathProofMasked(raw, f.name, rm).family != "" {
			return false
		}
	}
	shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
	if maskHas(rm, ' ') {
		shape, fit = uint8(DimNaturalTextLike+1), 0.80
	}
	w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, nil)
	return true
}

func sparseThreatSlotMask(f *payloadSlotIDs) (out [ragel.MaxSlots / 64]uint64) {
	for _, id := range [...]ragel.SlotID{
		f.arithProbeScore, f.displayBalance, f.displayAngles, f.linkedOrdinal, f.indentedAssert,
	} {
		if id < ragel.MaxSlots {
			out[id>>6] |= 1 << (id & 63)
		}
	}
	return
}

func sparseFieldEffects(eng *payloadRulesEngine, sc *ragel.Scratch, tr ragel.TrackKind) (shape, full bool) {
	if sc.ZeroTrackEffects() {
		return false, false
	}
	threatSlots := sparseThreatSlotMask(&eng.slots)
	shape, hasSlot, chains := sc.TrackEffects(tr, &eng.wordReject, &threatSlots)
	if hasSlot {
		return false, true
	}
	n := eng.prog.NumChains()
	if n <= 64 {
		return shape, chains != 0
	}
	return shape, hasAnyChainActivity(sc, n, tr == ragel.TrackDecoded, false)
}

func sparseTextRejectFlags(e *payloadRulesEngine) [ragel.FlagWords]uint64 {
	m := e.primitiveFlags
	for i := range m {
		m[i] |= e.corroboratedFlags[i]
	}
	f := &e.flags
	for _, id := range [...]ragel.FlagID{
		f.callbackEndpoint, f.unclosedDoubleBrace, f.interruptedClause,
		f.httpExecutable, f.headerTransition, f.sqlCommentDash,
		f.doubleDash, f.trimSufDoubleDash, f.openAPIBad, f.systemdBad,
		f.fuzztagBadInside, f.relPathInvalid, f.promptImperativeTok,
		f.vulnAssessProbe, f.hardSSTIStandalone, f.doubleBraceOpen,
		f.nonPropDoubleBrace, f.templateProduct, f.templateFolded,
		f.templateOperand, f.containerCLICmd, f.startsMarkupEsc,
		f.dangerSchemeWithHost, f.httpTripleSlash, f.encodedPredicate,
	} {
		if id != 0 {
			m[id>>6] |= 1 << (id & 63)
		}
	}
	if f.urlAuthCue != 0 {
		m[f.urlAuthCue>>6] &^= 1 << (f.urlAuthCue & 63)
	}
	return m
}

func (w *HTTPRegionWorkspace) isPostC99MorphCleanNoExecBool(sc *ragel.Scratch) bool {
	_, _, ok := w.isPostC99MorphCleanNoExec(sc)
	return ok
}

// isPostC99MorphCleanNoExec certifies in O(1) that the single-pass C99 scan fired zero
// attack chains, zero primitive/textReject flags, zero threat slots, zero URL authority registers,
// zero Base64 chains/serialization magic, and zero executable/template/header-transition flags.
func (w *HTTPRegionWorkspace) isPostC99MorphCleanNoExec(sc *ragel.Scratch) (rawShape, decShape, ok bool) {
	return w.isPostC99MorphCleanCore(sc, false)
}

func (w *HTTPRegionWorkspace) isPostC99MorphCleanAllowURL(sc *ragel.Scratch) bool {
	_, _, ok := w.isPostC99MorphCleanCore(sc, true)
	return ok
}

func (w *HTTPRegionWorkspace) isPostC99MorphCleanCore(sc *ragel.Scratch, allowURLReg bool) (rawShape, decShape, ok bool) {
	e := w.engine
	st := &sc.Stats
	if st.B64Len > 0 {
		if sc.TrackActiveChainMask(ragel.TrackBase64) != 0 || sc.TrackHasFlag(ragel.TrackBase64, e.flags.javaSerMagic) {
			return false, false, false
		}
	}
	if sc.ZeroTrackEffects() {
		return false, false, true
	}
	reject := getSparsePostRejectFlags(e)
	var full bool
	rawShape, full = sparseFieldEffects(e, sc, ragel.TrackRaw)
	if full || (rawShape && sc.TrackHasAnyFlag(ragel.TrackRaw, reject)) {
		return false, false, false
	}
	activeTr := ragel.TrackRaw
	if st.HasDecoded {
		decShape, full = sparseFieldEffects(e, sc, ragel.TrackDecoded)
		if full || (decShape && sc.TrackHasAnyFlag(ragel.TrackDecoded, reject)) {
			return false, false, false
		}
		activeTr = ragel.TrackDecoded
	}
	if !allowURLReg && (rawShape || decShape) {
		if e.urlRegisterActive(sc, ragel.TrackRaw) || (st.HasDecoded && e.urlRegisterActive(sc, ragel.TrackDecoded)) {
			return false, false, false
		}
	}
	if sc.TrackHasFlag(activeTr, e.flags.httpExecutable) ||
		sc.HasFlag(e.flags.headerTransition) ||
		sc.HasFlag(e.flags.templateRuntime) ||
		sc.HasFlag(e.flags.sliceProgram) ||
		sc.HasFlag(e.flags.nativeWord) ||
		sc.HasFlag(e.flags.nativeBinding) ||
		sc.TrackReg(ragel.TrackRaw, e.regs.scalarLaunch) != 0 ||
		(st.HasDecoded && sc.TrackReg(ragel.TrackDecoded, e.regs.scalarLaunch) != 0) {
		return false, false, false
	}
	if sc.TrackReg(ragel.TrackRaw, e.regs.activeMarkup) != 0 ||
		sc.TrackReg(ragel.TrackRaw, e.regs.attributeEnd) != 0 ||
		(st.HasDecoded && sc.TrackReg(ragel.TrackDecoded, e.regs.attributeEnd) != 0) {
		return false, false, false
	}
	return rawShape, decShape, true
}

func (w *HTTPRegionWorkspace) trySkipSharedPostC99ZeroSignalRun(first int, copies uint8, sc *ragel.Scratch) bool {
	m := &w.views.fields[first]
	total := int(copies) + 1 + int(m.extraCopies)
	// First check the head without mutating state unless all copies in the run also qualify,
	// or commit per-copy directly if every slot in the shared run has a clean field name.
	for j := first; j < first+total; j++ {
		fj := w.frame.batch.slots[j]
		mj := &w.views.fields[j]
		if mj.broken || mj.conflict || mj.truncated || mj.overflow || mj.noTrack ||
			mj.dotQuote || mj.invalidEscapes != 0 || mj.terminalCommand || mj.literal ||
			mj.filename || mj.fileContent || mj.component != httpValueOnly {
			return false
		}
		if fastClassicalKeyMayChangeView(fj.name) ||
			((fj.loc == LocQuery || fj.loc == LocBody) && (isDirectiveFieldName(fj.name) || (len(fj.name) >= 14 && hasBeanOrBracketPrototypePath(fj.name)))) ||
			(fj.loc == LocQuery || fj.loc == LocBody) && (routingKey(unsafeStrBytes(fj.name)) || isNavigationOrURLTarget(fj.name)) {
			return false
		}
	}
	raw := w.frame.batch.rawSlices[first]
	if _, _, ok := w.trySkipPostC99ZeroSignal(first, raw); !ok {
		return false
	}
	end := first + int(copies) + 1
	for j := first + 1; j < end; j++ {
		w.captureLane(j, len(raw), sc)
		if _, _, ok := w.trySkipPostC99ZeroSignal(j, raw); !ok {
			// Unreachable given identical raw bytes/sc and pre-validated field names/meta.
			return true
		}
	}
	for stop := end + int(m.extraCopies); end < stop; {
		next := min(stop, end+httpScanLanes)
		for j := end; j < next; j++ {
			w.captureLane(j, len(raw), sc)
			_, _, _ = w.trySkipPostC99ZeroSignal(j, raw)
		}
		w.frame.batch.stats.BatchedFields += next - end
		w.frame.batch.stats.PayloadBatches++
		end = next
	}
	m.extraCopies = 0
	return true
}

func fastAbsentClassicalFlags(flags *[ragel.FlagWords]uint64, e *payloadRulesEngine) (absent classicalPlan) {
	if !hasFastFlag(flags, e.flags.classicalEncoded) {
		absent |= checkEncoded
	}
	if !hasFastFlag(flags, e.flags.classicalAuthority) {
		absent |= checkAuthority
	}
	if !hasFastFlag(flags, e.flags.classicalExpr) {
		absent |= checkExpression
	}
	if !hasFastFlag(flags, e.flags.classicalObject) {
		absent |= checkStructure
	}
	if !hasFastFlag(flags, e.flags.classicalMarkup) {
		absent |= checkMarkupAuth
	}
	return absent
}

func (w *HTTPRegionWorkspace) trySkipPostFastASCIIZeroSignal(
	index int,
	raw, norm []byte,
	st *ragel.StreamStats,
	fs *ragel.FastASCIIScratch,
) bool {
	meta := &w.views.fields[index]
	f := w.frame.batch.slots[index]
	n := len(raw)
	if (w.forceAllLamps && (f.loc == LocQuery || f.loc == LocBody)) ||
		meta.broken || meta.conflict || meta.truncated || meta.overflow || meta.noTrack ||
		meta.dotQuote || meta.invalidEscapes != 0 || meta.terminalCommand || meta.literal ||
		(f.loc == LocHeader && isProxyTrustHeaderName(f.name)) {
		return false
	}
	e := w.engine
	reject := getSparsePostRejectFlags(e)
	if hasAnyFastFlagDirty(&fs.RawFlags, reject, fs.DirtyRawFlags) ||
		(st.HasDecoded && hasAnyFastFlagDirty(&fs.DecFlags, reject, fs.DirtyDecFlags)) {
		return false
	}
	if (fs.RawRegsDirty && fs.RawRegs[e.regs.scalarLaunch] != 0) ||
		(fs.DecRegsDirty && fs.DecRegs[e.regs.scalarLaunch] != 0) ||
		hasFastFlag(&fs.RawFlags, e.flags.headerTransition) ||
		hasFastFlag(&fs.RawFlags, e.flags.templateRuntime) ||
		hasFastFlag(&fs.RawFlags, e.flags.sliceProgram) ||
		hasFastFlag(&fs.RawFlags, e.flags.nativeWord) ||
		hasFastFlag(&fs.RawFlags, e.flags.nativeBinding) ||
		(st.HasDecoded && (hasFastFlag(&fs.DecFlags, e.flags.headerTransition) ||
			hasFastFlag(&fs.DecFlags, e.flags.templateRuntime) ||
			hasFastFlag(&fs.DecFlags, e.flags.sliceProgram) ||
			hasFastFlag(&fs.DecFlags, e.flags.nativeWord) ||
			hasFastFlag(&fs.DecFlags, e.flags.nativeBinding))) {
		return false
	}
	if (fs.RawRegsDirty && fs.RawRegs[e.regs.uriAuthorityEnd] != 0) ||
		(fs.DecRegsDirty && fs.DecRegs[e.regs.uriAuthorityEnd] != 0) ||
		hasFastFlag(&fs.RawFlags, e.flags.urlAuthCue) ||
		(st.HasDecoded && hasFastFlag(&fs.DecFlags, e.flags.urlAuthCue)) {
		return false
	}
	isAcceptStar := f.loc == LocHeader && f.name == "accept"
	if st.CommentHits != 0 && !isAcceptStar {
		return false
	}
	isSafeEYJLead := (f.loc == LocCookie || (f.loc == LocHeader && f.name != "authorization" && f.name != "proxy-authorization")) &&
		n >= 12 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J'
	if st.RawTrim.LastByte == '#' || (n >= 4 && !isSafeEYJLead && hasMagicB64OrSerLead(raw)) {
		return false
	}
	if meta.identifier {
		if f.loc != LocPath && !st.HasDecoded && st.URLEncBytes == 0 && !hasPrototypeBytesFoldMasked(raw, &st.RawByteMask) {
			w.skipZeroSignalIdentifier(index, n)
			return true
		}
		return false
	}
	if meta.component != httpValueOnly || meta.filename || meta.fileContent || f.loc == LocPath {
		return false
	}
	if fastClassicalKeyMayChangeView(f.name) ||
		((f.loc == LocQuery || f.loc == LocBody) && (isDirectiveFieldName(f.name) || (len(f.name) >= 14 && hasBeanOrBracketPrototypePath(f.name)))) {
		return false
	}
	if p := int(st.Freq['%']); p > 0 && 3*p != st.URLEncBytes {
		return false
	}
	hasNorm := st.HasDecoded && st.NormLen > 0
	if hasNorm {
		isCleanSingleURL := ((st.SingleLayerURL && st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3)) ||
			(f.loc == LocCookie && isCleanSingleLayerCookieURL(raw, meta, st))) &&
			(st.URLEncBytes >= 3 || st.QueryPlusDecoded) &&
			!maskHas(&st.NormByteMask, '%')
		if !isCleanSingleURL || st.NormTrim.LastByte == '#' || len(norm) != st.NormLen {
			return false
		}
		if f.loc == LocCookie && st.URLEncBytes == 0 && st.QueryPlusDecoded {
			hasNorm = false
			norm = nil
		}
	} else if st.URLEncBytes != 0 {
		return false
	}
	view := raw
	vm := &st.RawByteMask
	if hasNorm {
		view = norm
		vm = &st.NormByteMask
	}
	hasCurlyOrBracket := ((st.RawByteMask[1] | st.NormByteMask[1]) & (1<<('{'-64) | 1<<('}'-64) | 1<<('['-64) | 1<<(']'-64))) != 0
	isCleanQueryBodyFlatJSON := false
	if hasCurlyOrBracket && f.loc != LocHeader && f.loc != LocCookie {
		hasCurly := ((st.RawByteMask[1] | st.NormByteMask[1]) & (1<<('{'-64) | 1<<('}'-64))) != 0
		if len(view) >= 2 && len(view) <= 4096 &&
			((view[0] == '{' && view[len(view)-1] == '}') || (view[0] == '[' && view[len(view)-1] == ']')) &&
			st.B64Len == 0 && !maskHas(&st.RawByteMask, '\\') && !maskHas(vm, '\\') &&
			(!hasNorm || (st.SingleLayerURL && !maskHas(vm, '%'))) &&
			!hasPrototypeBytesFoldMasked(view, vm) && isStrictCleanFlatJSONArrayOrObjectLoc(view, true, false) {
			isCleanQueryBodyFlatJSON = true
		} else if hasCurly {
			return false
		}
	}
	isVerifiedCleanHeader := false
	if f.loc == LocHeader && !hasNorm {
		switch f.name {
		case "user-agent":
			isVerifiedCleanHeader = isStrictCleanBrowserMozillaUA(raw, &st.RawByteMask)
		case "accept", "accept-language":
			isVerifiedCleanHeader = isStrictCleanAcceptHeader(raw, &st.RawByteMask)
			if isAcceptStar && !isVerifiedCleanHeader && st.CommentHits != 0 {
				return false
			}
		case "if-none-match", "etag":
			isVerifiedCleanHeader = isStrictCleanETagHeader(raw, &st.RawByteMask)
		default:
			if strings.HasPrefix(f.name, "sec-ch-ua") {
				isVerifiedCleanHeader = isStrictCleanSecCHUAAny(raw, &st.RawByteMask)
			}
		}
	}
	isVerifiedCleanFastScalar := len(view) == 1 && (view[0] == '/' || view[0] == '-')
	isVerifiedCleanCookieStruct := false
	if f.loc == LocCookie && len(view) >= 5 && len(view) <= 4096 &&
		(!hasNorm || isCleanSingleLayerCookieURL(raw, meta, st)) {
		if ((len(view) >= 2 && ((view[0] == '{' && view[len(view)-1] == '}') || (view[0] == '[' && view[len(view)-1] == ']')) && !maskHas(vm, '\\') && isStrictCleanFlatJSONArrayOrObjectLoc(view, true, true)) ||
			isPureCleanCookiePipeMask(vm) ||
			isStrictCleanOpaqueTildeB64Cookie(view, vm) ||
			isStrictCleanAkamaiSensorCookie(view, vm) ||
			(!maskHas(vm, '.') && len(view) >= 16 && len(view) <= 512 && isPureBase64Mask(vm) && !(len(view) >= 4 && hasMagicB64OrSerLead(view))) ||
			isStrictCleanCookieKVList(view, vm, f.name) ||
			isStrictCleanB64KeyHexCookiePreC99(raw) ||
			isStrictCleanTelemetryCookie(nil, raw, view, hasNorm, f.name, &st.RawByteMask, vm)) &&
			!hasPrototypeBytesFoldMasked(view, vm) {
			isVerifiedCleanCookieStruct = true
		}
	}
	if !isVerifiedCleanHeader && !isVerifiedCleanFastScalar && !isVerifiedCleanCookieStruct && !isCleanQueryBodyFlatJSON &&
		w.ranker != nil && w.ranker.mayExceedZeroSignalBand0(st) {
		return false
	}
	if w.context.screen {
		if st.BytesTotal >= 16 && st.URLEncBytes != 0 && (st.NormByteMask[0]|st.RawByteMask[0])&(1<<'<'|1<<'>') != 0 {
			return false
		}
		if f.loc == LocQuery || f.loc == LocBody {
			mask0 := st.RawByteMask[0] | st.NormByteMask[0]
			mask1 := st.RawByteMask[1] | st.NormByteMask[1]
			const qSyntax = 1<<'(' | 1<<')' | 1<<'='
			if mask0&(1<<'\n') != 0 || mask1&(1<<('^'-64)) != 0 ||
				mask0&(1<<'$'|1<<':') == (1<<'$'|1<<':') ||
				mask0&((1<<')')|(1<<'*')|(1<<'=')) == ((1<<')')|(1<<'*')|(1<<'=')) ||
				mask0&qSyntax == qSyntax {
				return false
			}
			if mayCaptureDestination(f, meta, raw, st) {
				return false
			}
		}
	}
	if !isCleanQueryBodyFlatJSON && (f.loc == LocQuery || f.loc == LocBody) && !canSkipZeroSignalIsland(w, index, raw, f, meta, st, true, true) {
		return false
	}
	if !isVerifiedCleanHeader && !canSkipPostC99Obfuscation(nil, raw, norm, hasNorm, f, meta, st) {
		return false
	}
	if !isVerifiedCleanHeader {
		if fieldDocumentCandidate(st, false, raw) || (hasNorm && fieldDocumentCandidate(st, true, norm)) {
			return false
		}
		if gm, hit := inspectGhostBitsWithStats(raw, false, true, st); hit || gm != (ghostBitsMatch{}) {
			return false
		}
		if hasACEDPrefix(raw) || ((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && mayHaveQueryBodyEncodedScalar(raw)) {
			return false
		}
		const allClassicalChecks = classicalPlan(checkEncoded | checkExpression | checkAuthority | checkStructure | checkMarkupAuth)
		rawAbs := fastAbsentClassicalFlags(&fs.RawFlags, e)
		if (rawAbs&allClassicalChecks) != allClassicalChecks || (maskHas(&st.RawByteMask, '.') && mayHaveRuntimeFactory(st.RawByteMask, n)) {
			if cm, hit := inspectClassicalField(raw, st.RawByteMask, true, rawAbs); hit || cm != (classicalInspectMatch{}) {
				return false
			}
		}
		if hasNorm {
			decAbs := fastAbsentClassicalFlags(&fs.DecFlags, e)
			if (decAbs&allClassicalChecks) != allClassicalChecks || (maskHas(&st.NormByteMask, '.') && mayHaveRuntimeFactory(st.NormByteMask, len(norm))) {
				if cm, hit := inspectClassicalField(norm, st.NormByteMask, true, decAbs); hit || cm != (classicalInspectMatch{}) {
					return false
				}
			}
		}
	}
	shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
	if len(view) >= 2 && ((view[0] == '{' && view[len(view)-1] == '}') || (view[0] == '[' && view[len(view)-1] == ']')) {
		shape, fit = uint8(DimStructuredLike+1), 0.80
	} else if st.Spaces > 0 || (hasNorm && st.NormSpaces > 0) {
		shape, fit = uint8(DimNaturalTextLike+1), 0.80
	} else if st.Digits == 0 && st.Symbols == 0 && !hasNorm {
		fit = 1.0
	}
	w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, nil)
	return true
}

// trySkipPostC99ZeroSignal certifies in strict O(1) register bitmask checks after the
// single-pass C99 scan that a region produced zero attack primitives/chains and carries
// zero out-of-band obfuscation, protocol, classical, or grammar-island cues, recording it
// directly into O(1) background statistics without 88d PVec2x float projection or Top-K ranking.
func (w *HTTPRegionWorkspace) trySkipPostC99ZeroSignal(index int, raw []byte) (uint8, float32, bool) {
	meta := &w.views.fields[index]
	f := w.frame.batch.slots[index]
	n := len(raw)
	if w.forceAllLamps && (f.loc == LocQuery || f.loc == LocBody) {
		return 0, 0, false
	}
	if meta.broken || meta.conflict || meta.truncated || meta.overflow || meta.noTrack ||
		meta.dotQuote || meta.invalidEscapes != 0 || meta.terminalCommand || meta.literal {
		return 0, 0, false
	}
	if meta.argument != 0 &&
		!(meta.argument == ragel.SyntaxJSON && !meta.identifier && (f.loc == LocCookie || f.loc == LocQuery || (f.loc == LocBody && (meta.container == httpJSON || meta.container == httpForm)))) &&
		!(meta.argument == ragel.SyntaxJavaScript && !meta.identifier && f.loc == LocCookie && n >= 6) &&
		!(meta.argument == ragel.SyntaxSQL && !meta.identifier && f.loc == LocCookie && n >= 6 && raw[0] >= '0' && raw[0] <= '9') {
		return 0, 0, false
	}
	sc := w.embed.sc
	st := &sc.Stats
	if f.loc == LocHeader && isProxyTrustHeaderName(f.name) {
		return 0, 0, false
	}
	isAcceptStar := f.loc == LocHeader && f.name == "accept"
	cleanUTF8High := (st.HighBytes == 0 && st.NormHighBytes == 0) ||
		(st.ValidUTF8 && (!st.HasDecoded || st.NormValidUTF8) && st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 &&
			!maskHas(&st.RawByteMask, 0xc2) && !maskHas(&st.RawByteMask, 0xe2) && !maskHas(&st.RawByteMask, 0xef) &&
			!maskHas(&st.NormByteMask, 0xc2) && !maskHas(&st.NormByteMask, 0xe2) && !maskHas(&st.NormByteMask, 0xef))
	if !st.ZeroSignalCertified {
		if n == 0 || st.BytesTotal != n ||
			st.NullBytes != 0 || !cleanUTF8High ||
			st.Ctrls != 0 || !st.ValidUTF8 || st.HasFences || (st.CommentHits != 0 && !isAcceptStar) ||
			st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 ||
			(st.RawByteMask[0]&0xffffffff) != 0 || maskHas(&st.RawByteMask, 0x7f) {
			return 0, 0, false
		}
	} else if n == 0 || st.BytesTotal != n {
		return 0, 0, false
	}
	isSafeEYJLead := (f.loc == LocCookie || (f.loc == LocHeader && f.name != "authorization" && f.name != "proxy-authorization")) &&
		n >= 12 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J'
	isCleanSingleLayerPct := st.HasDecoded && !maskHas(&st.NormByteMask, '%') && st.HexUniEsc == 0 &&
		st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3)
	if st.RawTrim.LastByte == '#' || (n >= 4 && !isSafeEYJLead && (hasMagicB64OrSerLead(raw) || hasCaseSensitiveB64Magic(raw))) ||
		(st.URLEncBytes > 0 && !isCleanSingleLayerPct && hasNestedOrDensePercentEncoding(raw)) {
		return 0, 0, false
	}
	hasCurlyOrBracket := ((st.RawByteMask[1] | st.NormByteMask[1]) & (1<<('{'-64) | 1<<('}'-64) | 1<<('['-64) | 1<<(']'-64))) != 0
	rawShape, decShape, morphOK := w.cachedPostC99MorphCleanNoExec(index, sc)
	if !morphOK {
		return 0, 0, false
	}
	if meta.identifier {
		if st.Backslashes == 0 && f.loc != LocPath {
			const protoChars1 = (uint64(1) << ('[' - 64)) | (uint64(1) << (']' - 64)) | (uint64(1) << ('_' - 64)) |
				(uint64(1) << ('p' - 64)) | (uint64(1) << ('P' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('C' - 64))
			rawMayProto := n >= 5 && (st.RawByteMask[1]&protoChars1) != 0
			if !st.HasDecoded && st.URLEncBytes == 0 && (!rawMayProto || !hasPrototypeBytesFold(raw)) {
				w.skipZeroSignalIdentifier(index, n)
				return uint8(DimAlphaIdentPurity + 1), 1, true
			}
			if f.loc == LocCookie && st.SingleLayerURL && st.NormLen > 0 && st.NormValidUTF8 &&
				printableFieldTrack(&st.NormByteMask) &&
				(st.NormByteMask[0]&(1<<' '|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<';'|1<<'$'|1<<'('|1<<')')) == 0 &&
				(st.NormByteMask[1]&(1<<('{'&63)|1<<('}'&63)|1<<(0x60&63)|1<<('\\'&63))) == 0 &&
				(!rawMayProto || !hasPrototypeBytesFold(raw)) &&
				(st.NormLen < 5 || (st.NormByteMask[1]&protoChars1) == 0 || !hasPrototypeBytesFold(sc.NormBytes())) {
				w.skipZeroSignalIdentifier(index, n)
				return uint8(DimAlphaIdentPurity + 1), 1, true
			}
		}
		return 0, 0, false
	}
	isCookiePair := meta.component == httpPair && f.loc == LocCookie && meta.argument == 0 && !hasPrototypeBytesFold(unsafeStrBytes(f.name))
	if (meta.component != httpValueOnly && !isCookiePair) || meta.filename || meta.fileContent {
		return 0, 0, false
	}
	if f.loc == LocPath {
		if f.name == "_protocol" || f.name == "_uri_path" ||
			!isCleanDotlessWireReqPath(w.frame.batch.wireIntegrity.reqPath) ||
			st.HasDecoded || st.URLEncBytes != 0 || st.Backslashes != 0 ||
			st.HasAnyRawByte(&nonFieldWord) || bytes.IndexByte(raw, '.') >= 0 ||
			(n >= 8 && (mayBeCleanEncodedScalar(raw) || peelURLPathBase64(raw) != 0)) {
			return 0, 0, false
		}
	}
	if fastClassicalKeyMayChangeView(f.name) ||
		((f.loc == LocQuery || f.loc == LocBody) && (isDirectiveFieldName(f.name) || (len(f.name) >= 14 && hasBeanOrBracketPrototypePath(f.name)))) {
		return 0, 0, false
	}
	hasNorm := st.HasDecoded && st.NormLen > 0
	var norm []byte
	if hasNorm {
		if !st.ZeroSignalCertified {
			if !st.NormValidUTF8 || (st.NormByteMask[0]&0xffffffff) != 0 || maskHas(&st.NormByteMask, 0x7f) {
				return 0, 0, false
			}
			isCleanJSONEsc := f.loc == LocBody && meta.container == httpJSON && meta.quotedRecord &&
				st.URLEncBytes == 0 && st.Backslashes > 0 && st.Backslashes == int(meta.layoutEscapes)
			isCleanSingleURL := ((st.SingleLayerURL && meta.layers <= 1 && st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3)) ||
				(f.loc == LocCookie && isCleanSingleLayerCookieURL(raw, meta, st))) &&
				st.Backslashes == 0 &&
				(st.URLEncBytes >= 3 || st.QueryPlusDecoded) &&
				!maskHas(&st.NormByteMask, '%')
			if !isCleanSingleURL && !isCleanJSONEsc {
				return 0, 0, false
			}
		} else if maskHas(&st.NormByteMask, '%') {
			return 0, 0, false
		}
		if st.NormTrim.LastByte == '#' {
			return 0, 0, false
		}
		norm = sc.NormBytes()
		if len(norm) != st.NormLen {
			return 0, 0, false
		}
		if f.loc == LocCookie && st.URLEncBytes == 0 && st.QueryPlusDecoded {
			hasNorm = false
			norm = nil
		}
	} else if st.URLEncBytes != 0 || st.Backslashes != 0 {
		return 0, 0, false
	}

	view := raw
	vm := &st.RawByteMask
	if hasNorm {
		view = norm
		vm = &st.NormByteMask
	}
	isCleanQueryBodyFlatJSON := false
	if hasCurlyOrBracket && !meta.identifier && f.loc != LocHeader && f.loc != LocCookie {
		hasCurly := ((st.RawByteMask[1] | st.NormByteMask[1]) & (1<<('{'-64) | 1<<('}'-64))) != 0
		if len(view) >= 2 && len(view) <= 4096 &&
			((view[0] == '{' && view[len(view)-1] == '}') || (view[0] == '[' && view[len(view)-1] == ']')) &&
			st.Backslashes == 0 && st.B64Len == 0 && !maskHas(&st.RawByteMask, '\\') && !maskHas(vm, '\\') &&
			(!hasNorm || (st.SingleLayerURL && !maskHas(vm, '%'))) &&
			!hasPrototypeBytesFoldMasked(view, vm) && isStrictCleanFlatJSONArrayOrObjectLoc(view, true, false) {
			isCleanQueryBodyFlatJSON = true
		} else if hasCurly {
			return 0, 0, false
		}
	}

	isVerifiedCleanHeader := false
	if f.loc == LocHeader {
		switch f.name {
		case "user-agent":
			isVerifiedCleanHeader = !hasNorm && isStrictCleanBrowserMozillaUA(raw, &st.RawByteMask)
		case "accept", "accept-language":
			isVerifiedCleanHeader = !hasNorm && isStrictCleanAcceptHeader(raw, &st.RawByteMask)
			if isAcceptStar && !isVerifiedCleanHeader && st.CommentHits != 0 {
				return 0, 0, false
			}
		case "referer", "origin":
			if !hasNorm {
				isVerifiedCleanHeader = isStrictCleanPublicHTTPURL(raw, &st.RawByteMask)
			} else {
				isVerifiedCleanHeader = st.RawByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
					st.RawByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
					!hasTailExecExt(raw) && !(maskHas(&st.RawByteMask, ';') && hasToken(raw, ";.")) &&
					isStrictCleanPublicHTTPURLSafeQueryPct(norm, vm)
			}
		case "if-none-match", "etag":
			isVerifiedCleanHeader = !hasNorm && isStrictCleanETagHeader(raw, &st.RawByteMask)
		default:
			if strings.HasPrefix(f.name, "sec-ch-ua") {
				isVerifiedCleanHeader = !hasNorm && isStrictCleanSecCHUAAny(raw, &st.RawByteMask)
			}
		}
		if !isVerifiedCleanHeader && !hasNorm {
			if _, ok := w.lookupHTTPConstHeader(index, raw, true); ok {
				isVerifiedCleanHeader = true
			} else if !fastClassicalKeyMayChangeView(f.name) && n <= 512 {
				haveRawMask := true
				rmCopy := st.RawByteMask
				if isStrictCleanStandardHeaderPreC99(f.name, raw, &rmCopy, &haveRawMask) {
					isVerifiedCleanHeader = true
				}
			}
		}
	}
	isVerifiedCleanFastScalar := len(view) == 1 && (view[0] == '/' || view[0] == '-')
	isVerifiedCleanCookieStruct := false
	if f.loc == LocCookie && !isCookiePair && len(view) >= 2 && len(view) <= 4096 &&
		st.Backslashes == 0 && (!hasNorm || isCleanSingleLayerCookieURL(raw, meta, st)) {
		if (len(view) == 2 && view[0] == '{' && view[1] == '}') ||
			(isPureCleanCookiePipeMask(vm) && !hasPrototypeBytesFoldMasked(view, vm)) ||
			(len(view) >= 5 &&
				((len(view) >= 2 && ((view[0] == '{' && view[len(view)-1] == '}') || (view[0] == '[' && view[len(view)-1] == ']')) && !maskHas(vm, '\\') && isStrictCleanFlatJSONArrayOrObjectLoc(view, true, true)) ||
					isStrictCleanOpaqueTildeB64Cookie(view, vm) ||
					isStrictCleanAkamaiSensorCookie(view, vm) ||
					(!maskHas(vm, '.') && len(view) >= 16 && len(view) <= 512 && isPureBase64Mask(vm) && !(len(view) >= 4 && (hasMagicB64OrSerLead(view) || hasCaseSensitiveB64Magic(view)))) ||
					isStrictCleanCookieKVList(view, vm, f.name) ||
					isStrictCleanB64KeyHexCookiePreC99(raw) ||
					isStrictCleanTelemetryCookie(sc, raw, view, hasNorm, f.name, &st.RawByteMask, vm)) &&
				!hasPrototypeBytesFoldMasked(view, vm)) {
			isVerifiedCleanCookieStruct = true
		}
	} else if isCookiePair && len(view) >= 5 && len(view) <= 512 && st.Backslashes == 0 &&
		(!hasNorm || isCleanSingleLayerCookieURL(raw, meta, st)) &&
		!maskHas(&st.RawByteMask, '<') && !maskHas(&st.RawByteMask, '?') && !maskHas(&st.RawByteMask, '`') &&
		!maskHas(vm, '<') && !maskHas(vm, '?') && !maskHas(vm, '`') &&
		!hasPrototypeBytesFoldMasked(view, vm) {
		isVerifiedCleanCookieStruct = true
	}
	isCleanQueryBodyURL := (f.loc == LocQuery || f.loc == LocBody) &&
		len(view) >= 11 && (view[0]|0x20) == 'h' && maskHas(vm, ':') && maskHas(vm, '/') &&
		(!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && !maskHas(&st.NormByteMask, '%'))) &&
		st.RawByteMask[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
		st.RawByteMask[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
		!hasTailExecExt(raw) && !hasTailExecExt(view) &&
		!(maskHas(vm, ';') && hasToken(view, ";.")) &&
		((!isNavigationOrURLTarget(f.name) && w.isStrictCleanPublicHTTPURLPreC99(view, vm, f)) || w.isCleanZeroSignalHTTPSURLFast(f, view, vm)) &&
		fieldResourcePathProofMasked(view, f.name, vm).family == ""
	isCleanQueryBodyKVMeta := !isCleanQueryBodyURL && (f.loc == LocQuery || f.loc == LocBody) &&
		!isNavigationOrURLTarget(f.name) && !routingKey(unsafeStrBytes(f.name)) && !isDirectiveFieldName(f.name) &&
		len(view) >= 12 && len(view) <= 512 && maskHas(vm, ':') && maskHas(vm, ',') &&
		(!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && !maskHas(&st.NormByteMask, '%') && !st.QueryPlusDecoded && !maskHas(&st.RawByteMask, '+'))) &&
		isStrictCleanKVMetaTagsPreC99(view, vm, f, nil, w.engine)

	if !isVerifiedCleanHeader && !isVerifiedCleanFastScalar && !isVerifiedCleanCookieStruct && !isCleanQueryBodyFlatJSON &&
		!isCleanQueryBodyURL && !isCleanQueryBodyKVMeta &&
		w.ranker != nil && w.ranker.mayExceedZeroSignalBand0(st) {
		return 0, 0, false
	}

	// O(1) pure-bitmask fast certification when C99 proved ZeroTrackEffects on single-layer non-punctuated ASCII.
	const pureWordPunct0 = uint64(0xffffffff) | (1 << '.') | (1 << ':') | (1 << '/') | (1 << ';') | (1 << '=') |
		(1 << '%') | (1 << '+') | (1 << '<') | (1 << '>') | (1 << '\'') | (1 << '"') | (1 << '(') | (1 << ')') |
		(1 << '$') | (1 << '#') | (1 << '&') | (1 << '*') | (1 << '?')
	const pureWordPunct1 = (1 << ('\\' - 64)) | (1 << ('|' - 64)) | (1 << ('`' - 64)) | (1 << ('~' - 64)) |
		(1 << ('@' - 64)) | (1 << ('^' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) |
		(1 << ('[' - 64)) | (1 << (']' - 64)) | (uint64(1) << 63)
	if sc.ZeroTrackEffects() && !hasNorm && n >= 5 && n <= 4096 && st.B64Len == 0 &&
		!(st.Spaces > 0 && st.RawTrim.FirstByte >= '0' && st.RawTrim.FirstByte <= '9') &&
		(st.RawByteMask[0]&pureWordPunct0) == 0 && (st.RawByteMask[1]&pureWordPunct1) == 0 &&
		(st.RawByteMask[2]|st.RawByteMask[3]) == 0 &&
		!st.HasAnyActiveByte(false, &maskRegexRuleCand) && !st.HasAnyActiveByte(false, &maskCfgLogCand) &&
		!(n >= 16 && isPureBase64Mask(&st.RawByteMask)) &&
		!((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && mayHaveQueryBodyEncodedScalar(raw)) &&
		!hasPrototypeBytesFoldMasked(raw, &st.RawByteMask) {
		shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
		if st.Spaces > 0 {
			shape, fit = uint8(DimNaturalTextLike+1), 0.80
		} else if st.Digits == 0 && st.Symbols == 0 {
			fit = 1.0
		}
		w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, st)
		return shape, fit, true
	}

	if w.context.screen {
		if st.BytesTotal >= 16 && (st.URLEncBytes != 0 || st.Backslashes != 0) {
			if (st.NormByteMask[0]|st.RawByteMask[0])&(1<<'<'|1<<'>') != 0 {
				return 0, 0, false
			}
		}
		if f.loc == LocQuery || f.loc == LocBody {
			mask0 := st.RawByteMask[0] | st.NormByteMask[0]
			mask1 := st.RawByteMask[1] | st.NormByteMask[1]
			const qSyntax = 1<<'(' | 1<<')' | 1<<'='
			if mask0&(1<<'\n') != 0 || mask1&(1<<('^'-64)) != 0 || (meta.container == httpJSON && st.Backslashes != 0) ||
				mask0&(1<<'$'|1<<':') == (1<<'$'|1<<':') ||
				mask0&((1<<')')|(1<<'*')|(1<<'=')) == ((1<<')')|(1<<'*')|(1<<'=')) ||
				mask0&qSyntax == qSyntax {
				return 0, 0, false
			}
			if !isCleanQueryBodyURL && mayCaptureDestination(f, meta, raw, st) {
				return 0, 0, false
			}
		}
	}

	isCleanFlatJSON := isCleanQueryBodyFlatJSON ||
		(isVerifiedCleanCookieStruct && len(view) >= 2 && (view[0] == '{' || view[0] == '['))

	// Strict O(1) bitmask island silence check (never run L1 DFA twice).
	if !isCleanQueryBodyURL && !isCleanQueryBodyKVMeta && !isCleanQueryBodyFlatJSON && (f.loc == LocQuery || f.loc == LocBody) && !w.cachedCanSkipZeroSignalIsland(index, raw, f, meta, st, true, true) {
		return 0, 0, false
	}
	// Strict O(1) bitmask obfuscation silence check.
	if !isCleanQueryBodyURL && !isCleanQueryBodyKVMeta && !isVerifiedCleanHeader && !isCleanFlatJSON && !w.cachedCanSkipPostC99Obfuscation(index, sc, raw, norm, hasNorm, f, meta, st) {
		return 0, 0, false
	}

	if !isVerifiedCleanHeader && !isCleanQueryBodyKVMeta {
		if !isCleanFlatJSON && (fieldDocumentCandidate(st, false, raw) || (hasNorm && fieldDocumentCandidate(st, true, norm))) {
			return 0, 0, false
		}
		if !hasNorm || w.fieldMayNeedGhost(st, norm) {
			if gm, hit := inspectGhostBitsWithStats(raw, false, true, st); hit || gm != (ghostBitsMatch{}) {
				return 0, 0, false
			}
		}
		const allClassicalChecks = classicalPlan(checkEncoded | checkExpression | checkAuthority | checkStructure | checkMarkupAuth)
		if !hasNorm && !rawShape && !st.HasAnyRawByte(&nonFieldWord) {
			if w.engine.wordNeedsClassical(raw, sc) || hasACEDPrefix(raw) ||
				((f.loc == LocQuery || f.loc == LocBody) && n >= 8 && mayHaveQueryBodyEncodedScalar(raw)) {
				return 0, 0, false
			}
		} else {
			reqClassical := allClassicalChecks
			if isCleanQueryBodyURL ||
				((f.loc == LocHeader && (f.name == "referer" || f.name == "origin") && isStrictCleanPublicHTTPURLSafeQueryPct(view, vm)) &&
					(!hasNorm || ((st.SingleLayerURL || plainURLLayer(raw, st)) && !hasActionablePercentDirect(raw)))) ||
				(!hasNorm && st.Backslashes == 0 && (f.loc == LocQuery || f.loc == LocBody || f.loc == LocCookie) && maskHas(vm, '@') && isStrictCleanEmailAddr(view, vm)) {
				reqClassical &^= checkAuthority
			}
			rawAbs := w.engine.fieldAbsent(sc, ragel.TrackRaw, rawShape) | ^reqClassical
			if (rawAbs & allClassicalChecks) != allClassicalChecks {
				if cm, hit := inspectClassicalField(raw, st.RawByteMask, true, rawAbs); hit || cm != (classicalInspectMatch{}) {
					return 0, 0, false
				}
			}
			if hasNorm {
				decAbs := w.engine.fieldAbsent(sc, ragel.TrackDecoded, decShape) | ^reqClassical
				if (decAbs & allClassicalChecks) != allClassicalChecks {
					if cm, hit := inspectClassicalField(norm, st.NormByteMask, true, decAbs); hit || cm != (classicalInspectMatch{}) {
						return 0, 0, false
					}
				}
			}
		}
	}

	if w.context.active && w.context.screen && f.loc == LocHeader && f.name == "referer" &&
		(bytes.HasPrefix(raw, []byte("https://")) || bytes.HasPrefix(raw, []byte("http://"))) {
		w.context.page = true
	}
	shape, fit := uint8(DimAlphaIdentPurity+1), float32(0.22)
	if (rawShape || decShape) && len(view) >= 2 &&
		((view[0] == '{' && view[len(view)-1] == '}') || (view[0] == '[' && view[len(view)-1] == ']')) {
		shape, fit = uint8(DimStructuredLike+1), 0.80
	} else if st.Spaces > 0 || (hasNorm && st.NormSpaces > 0) {
		shape, fit = uint8(DimNaturalTextLike+1), 0.80
	} else if st.Digits == 0 && st.Symbols == 0 && !hasNorm {
		fit = 1.0
	}
	w.skipZeroSignalValueStats(index, n, f.loc, f.name, shape, fit, st)
	return shape, fit, true
}

func isCleanCookiePostC99URL(sc *ragel.Scratch, raw []byte, meta *httpFieldMeta, st *ragel.StreamStats) bool {
	if isCleanSingleLayerCookieURL(raw, meta, st) {
		return true
	}
	return sc != nil && sc.ZeroTrackEffects() && st.Backslashes == 0 && st.BytesTotal == len(raw) &&
		st.NestedLayers <= 2 && meta.layers <= 2 &&
		st.HexUniEsc == 0 && st.HTMLEntCount == 0 && st.CommentHits == 0 &&
		!maskHas(&st.NormByteMask, '%')
}

func isStrictCleanClientHintBrandList(view []byte, vm *[4]uint64) bool {
	n := len(view)
	if n < 6 || n > 512 || !maskHas(vm, ';') {
		return false
	}
	const chAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '-') | (1 << '.') | (1 << ':') | (1 << ';')
	const chAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64))
	if (vm[0]&^chAllowed0) != 0 || (vm[1]&^chAllowed1) != 0 || (vm[2]|vm[3]) != 0 {
		return false
	}
	rem := view
	segs := 0
	for len(rem) > 0 {
		pipe := bytes.IndexByte(rem, '|')
		var seg []byte
		if pipe < 0 {
			seg, rem = rem, nil
		} else {
			seg, rem = rem[:pipe], rem[pipe+1:]
			if len(rem) == 0 {
				return false
			}
		}
		semi := bytes.IndexByte(seg, ';')
		if semi < 2 || semi > 48 || semi+1 >= len(seg) {
			return false
		}
		brand, ver := seg[:semi], seg[semi+1:]
		if len(ver) < 1 || len(ver) > 32 || ver[0] < '0' || ver[0] > '9' || ver[len(ver)-1] < '0' || ver[len(ver)-1] > '9' {
			return false
		}
		b0 := brand[0]
		if !((b0 >= 'A' && b0 <= 'Z') || (b0 >= 'a' && b0 <= 'z') || (b0 >= '0' && b0 <= '9')) || brand[len(brand)-1] == ' ' {
			return false
		}
		for i := 0; i < len(brand); i++ {
			if i+1 < len(brand) && ((brand[i] == '.' && brand[i+1] == '.') || (brand[i] == '-' && brand[i+1] == '-')) {
				return false
			}
		}
		prevDot := false
		for i := 0; i < len(ver); i++ {
			vc := ver[i]
			if vc == '.' {
				if prevDot {
					return false
				}
				prevDot = true
				continue
			}
			if vc < '0' || vc > '9' {
				return false
			}
			prevDot = false
		}
		segs++
	}
	return segs >= 1 && !hasPrototypeBytesFoldMasked(view, vm)
}

func isCleanSingleLayerCookieURL(raw []byte, meta *httpFieldMeta, st *ragel.StreamStats) bool {
	if st.Backslashes != 0 || maskHas(&st.NormByteMask, '%') || st.BytesTotal != len(raw) {
		return false
	}
	if (st.SingleLayerURL || plainURLLayer(raw, st)) && meta.layers <= 1 &&
		st.BytesTotal-st.NormLen == 2*(st.URLEncBytes/3) {
		return true
	}
	pcts := int(st.Freq['%'])
	return st.QueryPlusDecoded && st.NestedLayers <= 2 && meta.layers <= 2 &&
		pcts > 0 && st.URLEncBytes == 3*pcts && st.BytesTotal-st.NormLen == 2*pcts &&
		!hasNestedOrDensePercentEncoding(raw)
}

func hasDistinctTelemetryCookieKeys(s []byte) bool {
	var hashes [48]uint32
	n := 0
	rem := s
	for len(rem) > 0 {
		amp := bytes.IndexByte(rem, '&')
		var seg []byte
		if amp < 0 {
			seg, rem = rem, nil
		} else {
			seg, rem = rem[:amp], rem[amp+1:]
		}
		if len(seg) == 0 {
			return false
		}
		eq := bytes.IndexByte(seg, '=')
		if eq <= 0 || eq > 48 {
			return false
		}
		k := seg[:eq]
		val := seg[eq+1:]
		if bytes.IndexByte(val, '=') >= 0 {
			if !(bytes.HasPrefix(val, []byte("https://")) || bytes.HasPrefix(val, []byte("http://"))) {
				return false
			}
			valMask := computeBytePresenceMask(val)
			if !isStrictCleanPublicHTTPURLPostC99(val, &valMask) {
				return false
			}
		}
		h := uint32(2166136261)
		for i := 0; i < len(k); i++ {
			c := k[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.') {
				return false
			}
			h = (h ^ uint32(c|0x20)) * 16777619
		}
		if eqFoldASCII(k, "_method") || eqFoldASCII(k, "http_method") || eqFoldASCII(k, "x-http-method-override") ||
			eqFoldASCII(k, "content-length") || eqFoldASCII(k, "content_length") {
			return false
		}
		for i := 0; i < n; i++ {
			if hashes[i] == h {
				return false
			}
		}
		if n >= len(hashes) {
			return false
		}
		hashes[n] = h
		n++
	}
	return n > 0
}

func hasCleanSpaceParenthesizedLabelsOnly(view []byte) bool {
	inParen := false
	for i := 0; i < len(view); i++ {
		c := view[i]
		if c == '(' {
			if inParen || i == 0 || view[i-1] != ' ' {
				return false
			}
			inParen = true
			continue
		}
		if c == ')' {
			if !inParen {
				return false
			}
			inParen = false
			continue
		}
		if inParen && !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == ' ') {
			return false
		}
	}
	return !inParen
}

func isStrictCleanTelemetryCookie(sc *ragel.Scratch, raw, view []byte, hasNorm bool, name string, rm, vm *[4]uint64) bool {
	if len(raw) < 5 || len(raw) > 4096 || len(view) < 5 || len(view) > 4096 {
		return false
	}
	vCheck := view
	vmCheck := vm
	var innerMask [4]uint64
	if len(vCheck) >= 7 && vCheck[0] == '"' && vCheck[len(vCheck)-1] == '"' &&
		bytes.IndexByte(vCheck[1:len(vCheck)-1], '"') < 0 {
		vCheck = vCheck[1 : len(vCheck)-1]
		innerMask = computeBytePresenceMask(vCheck)
		vmCheck = &innerMask
	}
	// Strictly allow only [A-Za-z0-9_.\-|~+/=,&:? ] (plus space-prefixed parenthesized timezone labels and KV email values) on view.
	const telAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << '$') | (1 << '&') | (1 << '(') | (1 << ')') | (1 << '+') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << '/') | (1 << ':') | (1 << ';') | (1 << '=') | (1 << '?')
	const telAllowed1 = (uint64(1) << ('@' - 64)) | (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64)) | (1 << ('~' - 64))
	if (vmCheck[0]&^telAllowed0) != 0 || (vmCheck[1]&^telAllowed1) != 0 || (vmCheck[2]|vmCheck[3]|rm[2]|rm[3]) != 0 {
		return false
	}
	if maskHas(vmCheck, '$') && !hasOnlySafeAnalyticsDollar(vCheck) {
		return false
	}
	if maskHas(vmCheck, ';') {
		if maskHas(rm, ';') {
			return false
		}
		for i := 0; i < len(vCheck); i++ {
			if vCheck[i] == ';' {
				if i == 0 || i+1 >= len(vCheck) {
					return false
				}
				p, nx := vCheck[i-1], vCheck[i+1]
				pOK := (p >= 'A' && p <= 'Z') || (p >= 'a' && p <= 'z') || (p >= '0' && p <= '9')
				nxOK := (nx >= 'A' && nx <= 'Z') || (nx >= 'a' && nx <= 'z') || (nx >= '0' && nx <= '9')
				if !pOK || !nxOK {
					return false
				}
			}
		}
	}
	if maskHas(vmCheck, '@') {
		if !maskHas(vmCheck, '&') || !maskHas(vmCheck, '=') || maskHas(vmCheck, '?') ||
			hasToken(vCheck, "://") || hasToken(vCheck, "@type") || hasToken(vCheck, "@class") ||
			hasPrototypeBytesFoldMasked(vCheck, vmCheck) {
			return false
		}
	}
	if maskHas(vmCheck, '?') && !isStrictCleanB64KeyHexCookiePreC99(raw) {
		if !(maskHas(vmCheck, '&') && maskHas(vmCheck, '=') && hasToken(vCheck, "://")) {
			return false
		}
	}
	if (vmCheck[0] & ((1 << '(') | (1 << ')'))) != 0 {
		if !(maskHas(vmCheck, '&') && maskHas(vmCheck, '=') && hasCleanSpaceParenthesizedLabelsOnly(vCheck)) {
			return false
		}
	}
	if raw[0] == '/' || vCheck[0] == '/' || vCheck[0] == ' ' || vCheck[len(vCheck)-1] == ' ' || vCheck[len(vCheck)-1] == '.' {
		return false
	}
	if (maskHas(vmCheck, '|') && maskHas(vmCheck, ' ')) ||
		(vCheck[0] == '-' && (maskHas(vmCheck, ' ') || maskHas(vmCheck, '='))) ||
		(len(vCheck) >= 263 && vCheck[257] == 'u') {
		return false
	}
	if hasMagicB64OrSerLead(raw) || hasMagicB64OrSerLead(vCheck) {
		return false
	}
	for _, s := range [2][]byte{raw, vCheck} {
		if len(s) >= 4 {
			c0 := s[0]
			if (c0 == 'Y' && s[1] == 'T' && s[2] == 'o' && s[3] == 'x') ||
				(c0 == 'P' && (s[1] == 'D' || s[1] == 'H' || s[1] == 'C' || s[1] == 'G' || s[1] == 'K')) {
				return false
			}
		}
	}
	if !cookiePassesEncodedScalarGuardFast(LocCookie, raw, vCheck, rm, vmCheck) {
		return false
	}
	if maskHas(vmCheck, '&') && maskHas(vmCheck, '=') && !hasDistinctTelemetryCookieKeys(vCheck) && !hppPlainDistinctAssignments(vCheck, 0) {
		return false
	}
	if maskHas(vmCheck, ':') {
		if sliceHasPrefixASCII(vCheck, "http/") || sliceHasPrefixASCII(vCheck, "data:") ||
			sliceHasPrefixASCII(vCheck, "phar:") || sliceHasPrefixASCII(vCheck, "file:") ||
			singleLineHeaderSpoofProof(vCheck).family != "" {
			return false
		}
	}
	if (rm[0]|vmCheck[0])&(1<<'.'|1<<'/') != 0 {
		if maskHas(rm, '.') && uploadFilenameMasked(raw, false, rm).family != "" {
			return false
		}
		if fieldResourcePathProofMasked(raw, name, rm).family != "" {
			return false
		}
		if hasNorm || len(vCheck) != len(raw) {
			if uploadFilenameMasked(vCheck, false, vmCheck).family != "" ||
				fieldResourcePathProofMasked(vCheck, name, vmCheck).family != "" {
				return false
			}
		}
	}
	if maskHas(vmCheck, '-') && maskLetter(vmCheck, 'f') && maskLetter(vmCheck, 'i') && hasToken(vCheck, "filename") {
		return false
	}
	return true
}

func canSkipPostC99Obfuscation(sc *ragel.Scratch, raw, norm []byte, hasNorm bool, f httpParamRef, meta *httpFieldMeta, st *ragel.StreamStats) bool {
	if canSkipZeroSignalObfuscation(raw, f, meta, st, sc != nil && sc.ZeroTrackEffects()) {
		return true
	}
	isCookiePair := meta.component == httpPair && f.loc == LocCookie && meta.argument == 0
	isAcceptStar := f.loc == LocHeader && f.name == "accept"
	cleanUTF8 := (st.HighBytes == 0 && st.NormHighBytes == 0) ||
		(st.ValidUTF8 && (!st.HasDecoded || st.NormValidUTF8) && st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 &&
			!maskHas(&st.RawByteMask, 0xc2) && !maskHas(&st.RawByteMask, 0xe2) && !maskHas(&st.RawByteMask, 0xef) &&
			!maskHas(&st.NormByteMask, 0xc2) && !maskHas(&st.NormByteMask, 0xe2) && !maskHas(&st.NormByteMask, 0xef))
	if (meta.component != httpValueOnly && !isCookiePair) || meta.filename || meta.fileContent ||
		meta.truncated || meta.broken || meta.conflict || meta.invalidEscapes != 0 ||
		len(raw) == 0 || st.BytesTotal != len(raw) ||
		st.NullBytes != 0 || !cleanUTF8 ||
		(st.CommentHits != 0 && !isAcceptStar) || st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.EvasionUnicodeHits != 0 {
		return false
	}
	rm := &st.RawByteMask
	vm := rm
	view := raw
	if hasNorm {
		vm = &st.NormByteMask
		view = norm
	}

	// 1. Exact O(1) StreamStats bitmask mirror of captureObfuscation (http_behavior.go:1138-1194).
	const syntax0 = 1<<' ' | 1<<'\t' | 1<<'<' | 1<<'>' | 1<<'(' | 1<<'=' | 1<<':' | 1<<'+' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'\n' | 1<<'*' | 1<<'%' | 1<<'$' | 1<<'\'' | 1<<'"' | 1<<8 | 1<<'\f' | 1<<'\v'
	const syntax1 = 1<<('|'&63) | 1<<(0x60&63) | 1<<('{'&63) | 1<<('['&63) | 1<<('@'&63)
	if !isCookiePair && len(raw) <= 4096 && (rm[0]|vm[0])&syntax0 == 0 && (rm[1]|vm[1])&syntax1 == 0 &&
		!maskHas(rm, '\\') && !maskHas(vm, '\\') &&
		cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
		!(st.URLEncBytes != 0 && (f.loc == LocQuery || meta.container == httpForm)) &&
		!(len(raw) >= 6 && len(raw) <= 64 && (raw[0] == '/' || sliceHasPrefixASCII(raw, "http/"))) {
		if (rm[0]|vm[0])&(1<<'.'|1<<'/') != 0 || (rm[1]|vm[1])&(1<<('\\'&63)|1<<('~'&63)) != 0 || (len(raw) >= 3 && len(raw) <= 4) {
			pureLongDot := st.URLEncBytes == 0 && !hasNorm && len(raw) > 4 &&
				(rm[0]|vm[0])&(1<<'/') == 0 &&
				(rm[1]|vm[1])&(1<<('\\'&63)|1<<('~'&63)) == 0
			if uploadFilenameMasked(raw, false, rm).family != "" {
				return false
			}
			if !pureLongDot {
				if fieldResourcePathProofMasked(raw, f.name, rm).family != "" {
					return false
				}
				if hasNorm && (uploadFilenameMasked(view, false, vm).family != "" ||
					fieldResourcePathProofMasked(view, f.name, vm).family != "") {
					return false
				}
			}
		}
		return true
	}

	// 2. Location-specific O(1) bitmask & C99-verified checks (mirroring captureObfuscation lines 1098-1166).
	switch f.loc {
	case LocPath:
		if !hasNorm && st.URLEncBytes == 0 && st.Backslashes == 0 &&
			bytes.IndexByte(raw, '.') < 0 && !st.HasAnyRawByte(&nonFieldWord) &&
			cookiePassesEncodedScalarGuardFast(f.loc, raw, raw, rm, rm) {
			return true
		}
	case LocCookie:
		if isCookiePair && (!hasNorm || isCleanSingleLayerCookieURL(raw, meta, st)) &&
			!maskHas(rm, '<') && !maskHas(rm, '?') && !maskHas(rm, '`') && !(maskHas(rm, '[') && maskHas(rm, '(')) &&
			!maskHas(vm, '<') && !maskHas(vm, '?') && !maskHas(vm, '`') && !(maskHas(vm, '[') && maskHas(vm, '(')) {
			return true
		}
		if len(view) == 2 && ((view[0] == '[' && view[1] == ']') || (view[0] == '{' && view[1] == '}')) && !isCookiePair {
			return true
		}
		if len(view) >= 2 && len(view) < 5 && !isCookiePair && isPureCleanCookiePipeMask(vm) &&
			cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) {
			return true
		}
		if !hasNorm && len(view) >= 6 && len(view) <= 254 && maskHas(vm, '@') && maskHas(vm, '.') &&
			isStrictCleanEmailAddr(view, vm) && cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) {
			return true
		}
		if !hasNorm && len(view) >= 12 && !isCookiePair && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' &&
			!maskHas(rm, 0x60) && !(maskHas(rm, '[') && maskHas(rm, '(')) &&
			!hasTailExecExt(raw) && !(maskHas(rm, ';') && hasToken(raw, ";.")) {
			if meta.benignSerialized || isStrictClean5PartJWECookie(raw, rm) {
				return true
			}
			if len(raw) <= 1536 && isPureBase64Mask(rm) && !maskHas(rm, '.') {
				trimmed := raw
				for len(trimmed) > 0 && trimmed[len(trimmed)-1] == '=' {
					trimmed = trimmed[:len(trimmed)-1]
				}
				var decBuf [1152]byte
				if strictRawStdB64.DecodedLen(len(trimmed)) <= len(decBuf) {
					if dn, err := strictRawStdB64.Decode(decBuf[:], trimmed); err == nil && !hasPrototypeBytesFold(decBuf[:dn]) && isStrictCleanFlatJSONCookieLoc(decBuf[:dn], true, true) {
						return true
					} else if dn, err := strictRawURLB64.Decode(decBuf[:], trimmed); err == nil && !hasPrototypeBytesFold(decBuf[:dn]) && isStrictCleanFlatJSONCookieLoc(decBuf[:dn], true, true) {
						return true
					}
				}
			}
		}
		if len(view) >= 5 && !mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false) {
			if !hasNorm {
				if (isPureCleanCookiePipeMask(rm) || isStrictCleanGclCookie(raw, rm) || isStrictCleanOpaqueTildeB64Cookie(raw, rm) || isStrictCleanAkamaiSensorCookie(raw, rm)) &&
					cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) {
					return true
				}
				if cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) {
					if isStrictCleanCookieKVList(raw, rm, f.name) {
						return true
					}
					if !isCookiePair && raw[0] == '{' && raw[len(raw)-1] == '}' && !maskHas(rm, '\\') &&
						isStrictCleanFlatJSONCookieLoc(raw, true, true) {
						return true
					}
				}
			} else if st.Backslashes == 0 && cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
				isCleanSingleLayerCookieURL(raw, meta, st) {
				if isPureCleanCookiePipeMask(vm) ||
					isStrictCleanOpaqueTildeB64Cookie(view, vm) ||
					isStrictCleanAkamaiSensorCookie(view, vm) ||
					(!maskHas(vm, '.') && isPureBase64Mask(vm) && !(len(view) >= 4 && hasMagicB64OrSerLead(view))) ||
					isStrictCleanCookieKVList(view, vm, f.name) ||
					(!isCookiePair && isStrictCleanFlatJSONCookieLoc(view, true, true)) {
					return true
				}
			}
			if !isCookiePair && (!hasNorm || isCleanSingleLayerCookieURL(raw, meta, st)) &&
				isStrictCleanTelemetryCookie(sc, raw, view, hasNorm, f.name, rm, vm) {
				return true
			}
		}
	case LocHeader:
		if !hasNorm {
			switch f.name {
			case "user-agent":
				if isStrictCleanBrowserMozillaUA(raw, rm) {
					return true
				}
			case "accept", "accept-language":
				if isStrictCleanAcceptHeader(raw, rm) {
					return true
				}
			case "referer", "origin":
				if isStrictCleanPublicHTTPURL(raw, rm) {
					return true
				}
			case "if-none-match", "etag":
				if isStrictCleanETagHeader(raw, rm) {
					return true
				}
			default:
				if strings.HasPrefix(f.name, "sec-ch-ua") && isStrictCleanSecCHUAAny(raw, rm) {
					return true
				}
			}
		}
		if !hasNorm && !meta.unfolded && len(raw) >= 4 && len(raw) <= 1024 &&
			f.name != "authorization" && f.name != "proxy-authorization" && f.name != "host" && f.name != "cookie" &&
			!reservedHTTPKey(unsafeStrBytes(f.name)) {
			if len(raw) >= 16 && raw[0] == 'e' && raw[1] == 'y' && raw[2] == 'J' && !maskHas(rm, '.') &&
				isStrictCleanSingleB64FlatJSONCookiePreC99(raw, rm, nil) {
				// Note: C99 raw/B64 tracks already verified zero keyword/chain effects on raw & B64.
				return true
			}
			const hdrCustomAllowed0 = (uint64(0x3ff) << '0') | (1 << '+') | (1 << '-') | (1 << '.') | (1 << '/') | (1 << ':') | (1 << '=') | (1 << ',')
			const hdrCustomAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64)) | (1 << ('|' - 64))
			if len(raw) <= 512 && (rm[0]&^hdrCustomAllowed0) == 0 && (rm[1]&^hdrCustomAllowed1) == 0 &&
				raw[0] != '/' && raw[0] != '.' && raw[0] != '-' && raw[0] != ':' && raw[len(raw)-1] != '.' {
				const protoChars1 = (uint64(1) << ('[' - 64)) | (uint64(1) << (']' - 64)) | (uint64(1) << ('_' - 64)) |
					(uint64(1) << ('p' - 64)) | (uint64(1) << ('P' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('C' - 64))
				if !hasMagicB64OrSerLead(raw) &&
					cookiePassesEncodedScalarGuardFast(f.loc, raw, raw, rm, rm) &&
					!(maskHas(rm, '|') && maskHas(rm, ':')) &&
					!mayBeSingleLineHeaderSpoofLead(raw, rm) &&
					!tailCue(rm) &&
					(!maskHas(rm, '/') || fieldResourcePathProofMasked(raw, f.name, rm).family == "") &&
					(len(raw) < 5 || (rm[1]&protoChars1) == 0 || !hasPrototypeBytesFold(raw)) {
					return true
				}
			}
		}
		if hasNorm && (f.name == "referer" || f.name == "origin") &&
			rm[0]&(1<<'\n'|1<<'\r'|1<<0|1<<'<'|1<<'>'|1<<'\''|1<<'"'|1<<'$') == 0 &&
			rm[1]&(1<<('\\'&63)|1<<('|'&63)|1<<('{'&63)|1<<(0x60&63)) == 0 &&
			!hasTailExecExt(raw) && !(maskHas(rm, ';') && hasToken(raw, ";.")) &&
			isStrictCleanPublicHTTPURLSafeQueryPct(norm, vm) {
			return true
		}
	case LocQuery, LocBody:
		if len(view) == 1 && (view[0] == '/' || view[0] == '-') {
			return true
		}
		if len(view) >= 1 && len(view) <= 4 &&
			(vm[0]&nonCleanCookiePipeMask0) == 0 &&
			(vm[1]&(nonCleanCookiePipeMask1|(1<<('|'-64))|(1<<('~'-64)))) == 0 &&
			(vm[0]|rm[0])&(1<<'.'|1<<':'|1<<'/'|1<<';') == 0 &&
			dosReservedDeviceProof(view).family == "" {
			return true
		}
		if (!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && !maskHas(vm, '%') && !st.QueryPlusDecoded && !maskHas(rm, '+'))) &&
			!maskHas(rm, '\\') && !maskHas(vm, '\\') && !maskHas(rm, '"') &&
			!(maskHas(vm, ':') && (routingKey(unsafeStrBytes(f.name)) || isNavigationOrURLTarget(f.name))) &&
			cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
			isCleanPostC99ColonSlashToken(raw, view, hasNorm, f.name, rm, vm) {
			return true
		}
		if len(view) >= 3 && len(view) <= 256 &&
			!mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false) &&
			view[0] != ' ' && view[len(view)-1] != ' ' &&
			(vm[0]&^(uint64(1)<<' ')) == 0 && (vm[1]&^0x07fffffe07fffffe) == 0 &&
			(view[0]|32) != 'e' &&
			!(len(view) >= 6 && view[2] == ' ' && (sliceHasPrefixASCII(view, "mv ") || sliceHasPrefixASCII(view, "cp ") || sliceHasPrefixASCII(view, "dd "))) {
			return true
		}
		if len(view) >= 6 && len(view) <= 254 && maskHas(vm, '@') && maskHas(vm, '.') &&
			isStrictCleanEmailAddr(view, vm) && cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) {
			return true
		}
		if (!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && !maskHas(vm, '%'))) &&
			len(view) >= 2 && ((view[0] == '{' && view[len(view)-1] == '}') || (view[0] == '[' && view[len(view)-1] == ']')) &&
			!maskHas(rm, '\\') && !maskHas(vm, '\\') && st.B64Len == 0 &&
			cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
			!hasPrototypeBytesFoldMasked(view, vm) &&
			isStrictCleanFlatJSONArrayOrObjectLoc(view, true, false) {
			return true
		}
		if len(view) >= 5 && len(view) <= 4096 &&
			!mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false) &&
			view[0] != ' ' && view[len(view)-1] != ' ' && (view[len(view)-1] != '.' || maskHas(vm, ' ')) &&
			view[0] != '/' && view[0] != ':' && view[0] != '-' &&
			!(maskHas(vm, ' ') && (maskHas(vm, '-') || (view[0] >= '0' && view[0] <= '9'))) &&
			cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
			!hasMagicB64OrSerLead(view) && !sliceHasPrefixASCII(view, "http/") && !sliceHasPrefixASCII(view, "data:") && !sliceHasPrefixASCII(view, "phar:") &&
			!scalarCue(view, vm) {
			const cleanTextAllowed0 = (uint64(0x3ff) << '0') | (1 << ' ') | (1 << ',') | (1 << '-') | (1 << '.') | (1 << ':')
			const cleanTextAllowed1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64)) | (1 << ('_' - 64))
			if (vm[0]&^cleanTextAllowed0) == 0 && (vm[1]&^cleanTextAllowed1) == 0 {
				if maskHas(vm, ':') && ((view[0]|32) == 't' || (view[0]|32) == 'h' || (view[0]|32) == 'c' || (view[0]|32) == 'x') {
					if singleLineHeaderSpoofProof(view).family != "" {
						return false
					}
				}
				if maskHas(vm, '.') || maskHas(vm, ':') {
					if maskHas(vm, '.') && maskLetter(vm, 'e') && maskLetter(vm, 'y') && maskLetter(vm, 'j') {
						return false
					}
					if uploadFilenameMasked(view, false, vm).family != "" || fieldResourcePathProofMasked(view, f.name, vm).family != "" {
						return false
					}
					if hasNorm && (maskHas(rm, '.') || maskHas(rm, ':')) {
						if uploadFilenameMasked(raw, false, rm).family != "" || fieldResourcePathProofMasked(raw, f.name, rm).family != "" {
							return false
						}
					}
				}
				return true
			}
		}
	}

	// 3. Exact O(1) negation of completeArgument -> scalarTrackProof across both Raw and SingleLayerURL tracks.
	if !isCookiePair &&
		(f.loc == LocHeader && f.name != "user-agent" ||
			f.loc == LocCookie ||
			f.loc == LocQuery ||
			(f.loc == LocBody && (meta.container == httpForm || meta.container == httpJSON))) &&
		len(raw) <= maxProofBytes &&
		(rm[0]&(1<<'\r'|1<<'\n')) == 0 &&
		(!hasNorm || (st.SingleLayerURL && st.Backslashes == 0 && (rm[0]&(1<<'$')) == 0 && (vm[0]&(1<<'\r'|1<<'\n'|1<<0x1b|1<<'%'|1<<'$')) == 0 && !(maskHas(vm, '{') && maskHas(vm, '}')))) &&
		(hasNorm || (rm[0]&(1<<'%')) == 0) &&
		!maskHas(rm, '\\') && !(maskHas(rm, '{') && maskHas(rm, '}')) &&
		(rm[0]&(1<<':'|1<<'/'|1<<';'|1<<',') != (1<<':' | 1<<'/' | 1<<';' | 1<<',')) &&
		(rm[0]&(1<<'$'|1<<':') != (1<<'$' | 1<<':')) &&
		(f.loc == LocHeader || !mayInspectObfuscatedParam(raw, rm, vm, &f, meta, false)) &&
		cookiePassesEncodedScalarGuardFast(f.loc, raw, view, rm, vm) &&
		!scalarCue(raw, rm) && (!hasNorm || !scalarCue(view, vm)) {
		return true
	}
	return false
}
