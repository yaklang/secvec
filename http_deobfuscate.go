package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const maxDeobfuscatedHTTPBodyBytes = 64 * 1024

// normalizeBodyCharsetEvasion converts UTF-16LE/BE (with or without BOM) and RFC 2152 UTF-7
// modified-Base64 evasion payloads into standard UTF-8. Fast-exits in O(1) on normal ASCII/UTF-8.
func normalizeBodyCharsetEvasion(body []byte, contentType string, maxBytes int) ([]byte, bool, HTTPScanIssue) {
	return normalizeHTTPCharset(body, contentType, maxBytes, false)
}

func normalizeHTTPCharset(body []byte, contentType string, maxBytes int, screen bool) ([]byte, bool, HTTPScanIssue) {
	return (*httpParamBatch)(nil).normalizeCharset(body, contentType, maxBytes, screen)
}

func (pb *httpParamBatch) normalizeCharset(body []byte, contentType string, maxBytes int, screen bool) ([]byte, bool, HTTPScanIssue) {
	if len(body) == 0 {
		return body, false, 0
	}
	if screen && strings.HasPrefix(contentType, "text/") && strings.Contains(contentType, "charset") {
		if b, changed, issue := pb.declaredText(body, contentType, maxBytes); changed || issue != 0 {
			return b, changed, issue
		}
	}
	if mode := detectUTF16Mode(body, contentType); mode != 0 {
		if len(body) >= 2 && (body[0] == 0xff && body[1] == 0xfe || body[0] == 0xfe && body[1] == 0xff) {
			body = body[2:]
		}
		n := min(len(body)/2, maxBytes)
		// UTF-16 may need three UTF-8 bytes per input word.
		if pb != nil && n <= (len(pb.arena)-pb.arenaUsed)/3 {
			n = min(n*3, maxBytes)
		}
		out := pb.decodeSpace(n)
		dec, issue := appendUTF16(out, body, mode == 2, maxBytes)
		return dec, true, issue
	}
	if looksLikeUTF7Evasion(body, contentType) {
		out := pb.decodeSpace(min(len(body), maxBytes))
		dec, changed, issue := decodeUTF7BoundedInto(body, maxBytes, screen && !strings.Contains(contentType, "utf-7"), out)
		if !strings.Contains(contentType, "utf-7") {
			issue &^= HTTPCharsetError
		}
		if changed {
			return dec, true, issue
		}
		return body, false, issue & HTTPCharsetError
	}
	if len(body) <= maxBytes && hasMathAlphanumericPair(body) {
		out := pb.decodeSpace(len(body))
		trace := pb != nil && pb.regions != nil && pb.regions.fold.enabled && pb.regions.fold.base > 0
		dec, offsets, folds := foldMathAlphanumericSlice(body, out[:0], nil, trace)
		if folds >= 2 {
			if trace {
				pb.regions.fold.entity, pb.regions.fold.offsets = dec, offsets
				pb.regions.fold.original = body
			}
			return dec, true, 0
		}
	}
	return body, false, 0
}

// foldMathAlphanumericRune maps Unicode Mathematical Alphanumeric Symbols
// (U+1D400..U+1D6A3 Latin styles and U+1D7CE..U+1D7FF digit styles) to their
// base ASCII letter or digit.
func foldMathAlphanumericRune(r rune) (byte, bool) {
	if r >= 0x1D400 && r <= 0x1D6A3 {
		off := int(r-0x1D400) % 52
		if off < 26 {
			return byte('A' + off), true
		}
		return byte('a' + off - 26), true
	}
	if r >= 0x1D7CE && r <= 0x1D7FF {
		return byte('0' + int(r-0x1D7CE)%10), true
	}
	return 0, false
}

// hasMathAlphanumericPair fast-checks in O(1) SIMD IndexByte whether src
// contains at least two Unicode Mathematical Alphanumeric Symbols (0xF0 0x9D ...).
func hasMathAlphanumericPair(src []byte) bool {
	i := bytes.IndexByte(src, 0xf0)
	if i < 0 || i+3 >= len(src) {
		return false
	}
	count := 0
	for i < len(src) {
		rel := bytes.IndexByte(src[i:], 0xf0)
		if rel < 0 {
			break
		}
		i += rel
		if i+3 >= len(src) {
			break
		}
		if src[i+1] == 0x9d {
			r, w := utf8.DecodeRune(src[i : i+4])
			if w == 4 {
				if _, ok := foldMathAlphanumericRune(r); ok {
					count++
					if count >= 2 {
						return true
					}
					i += 4
					continue
				}
			}
		}
		i++
	}
	return false
}

// foldMathAlphanumericSlice normalizes Unicode Mathematical Alphanumeric Symbols
// (U+1D400..U+1D7FF) into ASCII letters/digits while optionally recording an
// exact byte-offset back-map (offMap[foldedIdx] == rawIdx, with sentinel len(src)
// at offMap[len(folded)]). Returns src untouched when fewer than 2 math symbols exist.
func foldMathAlphanumericSlice(src []byte, dst []byte, offMap []int32, trackOffsets bool) ([]byte, []int32, int) {
	if !hasMathAlphanumericPair(src) {
		return src, nil, 0
	}
	if cap(dst) < len(src) {
		dst = make([]byte, 0, len(src))
	} else {
		dst = dst[:0]
	}
	if trackOffsets {
		if cap(offMap) < len(src)+1 {
			offMap = make([]int32, 0, len(src)+1)
		} else {
			offMap = offMap[:0]
		}
	}
	folds := 0
	for i := 0; i < len(src); {
		if src[i] == 0xf0 && i+3 < len(src) && src[i+1] == 0x9d {
			r, w := utf8.DecodeRune(src[i : i+4])
			if w == 4 {
				if ascii, ok := foldMathAlphanumericRune(r); ok {
					if trackOffsets {
						offMap = append(offMap, int32(i))
					}
					dst = append(dst, ascii)
					folds++
					i += 4
					continue
				}
			}
		}
		if trackOffsets {
			offMap = append(offMap, int32(i))
		}
		dst = append(dst, src[i])
		i++
	}
	if folds < 2 {
		return src, nil, 0
	}
	if trackOffsets {
		offMap = append(offMap, int32(len(src)))
	}
	return dst, offMap, folds
}

// detectUTF16Mode returns 1 for UTF-16LE, 2 for UTF-16BE, or 0 for non-UTF-16.
func detectUTF16Mode(b []byte, contentType string) int {
	if len(b) >= 2 {
		if b[0] == 0xff && b[1] == 0xfe {
			return 1
		}
		if b[0] == 0xfe && b[1] == 0xff {
			return 2
		}
	}
	if strings.Contains(contentType, "utf-16be") {
		return 2
	}
	if strings.Contains(contentType, "utf-16") {
		return 1
	}
	// Fast check on first 32 bytes for BOM-less null-interleaved ASCII (IIS / Java UTF-16 WAF bypass).
	if len(b) < 4 || b[0] != 0 && b[1] != 0 && b[2] != 0 && b[3] != 0 {
		return 0
	}
	sampleLen := len(b)
	if sampleLen > 64 {
		sampleLen = 64
	}
	pairs := sampleLen / 2
	if pairs < 3 {
		return 0
	}
	evenZeroOddASCII := 0
	oddZeroEvenASCII := 0
	for i := 0; i < pairs; i++ {
		e, o := b[2*i], b[2*i+1]
		if e == 0 && ((o >= 0x20 && o <= 0x7e) || o == '\r' || o == '\n' || o == '\t') {
			evenZeroOddASCII++
		} else if o == 0 && ((e >= 0x20 && e <= 0x7e) || e == '\r' || e == '\n' || e == '\t') {
			oddZeroEvenASCII++
		}
	}
	if oddZeroEvenASCII*10 >= pairs*6 && evenZeroOddASCII == 0 {
		return 1 // UTF-16LE
	}
	if evenZeroOddASCII*10 >= pairs*6 && oddZeroEvenASCII == 0 {
		return 2 // UTF-16BE
	}
	return 0
}

// Share a single output budget across all shifted UTF-7 runs. Never cut
// through a surrogate pair or a multibyte UTF-8 character.
func appendUTF16(out, b []byte, bigEndian bool, maxBytes int) ([]byte, HTTPScanIssue) {
	word := func(b []byte) uint16 {
		if bigEndian {
			return binary.BigEndian.Uint16(b)
		}
		return binary.LittleEndian.Uint16(b)
	}
	var issue HTTPScanIssue
	for len(b) >= 2 {
		r := rune(word(b))
		b = b[2:]
		if utf16.IsSurrogate(r) {
			dec := utf8.RuneError
			if len(b) >= 2 {
				dec = utf16.DecodeRune(r, rune(word(b)))
			}
			if dec != utf8.RuneError {
				b = b[2:]
			} else {
				issue |= HTTPCharsetError
			}
			r = dec
		}
		if utf8.RuneLen(r) > maxBytes-len(out) {
			return out, issue | HTTPBodyDecodeLimit
		}
		out = utf8.AppendRune(out, r)
	}
	if len(b) != 0 {
		issue |= HTTPCharsetError
	}
	return out, issue
}

// Reuse the search key. Converting the literal to []byte at this
// call site can allocate on every body after profile-guided inlining.
var utf7ASCIIPrefix = [...]byte{'+', 'A'}

func looksLikeUTF7Evasion(b []byte, contentType string) bool {
	if strings.Contains(contentType, "utf-7") {
		return bytes.IndexByte(b, '+') >= 0
	}
	sample := b
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	idx := bytes.Index(sample, utf7ASCIIPrefix[:])
	if idx < 0 || idx+4 >= len(sample) {
		return false
	}
	// UTF-7 ASCII metacharacters (<, >, ', ", ;, $, {, }, (, ), /) encode to +AC... / +AD... / +AF... / +AH...
	c2 := sample[idx+2]
	return c2 == 'C' || c2 == 'D' || c2 == 'E' || c2 == 'F' || c2 == 'G' || c2 == 'H'
}

func isUTF7Base64Byte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/'
}

func decodeUTF7Bounded(b []byte, maxBytes int, implicit bool) ([]byte, bool, HTTPScanIssue) {
	return decodeUTF7BoundedInto(b, maxBytes, implicit, make([]byte, 0, min(len(b), maxBytes)))
}

func decodeUTF7BoundedInto(b []byte, maxBytes int, implicit bool, out []byte) ([]byte, bool, HTTPScanIssue) {
	limit := min(len(b), maxBytes*2)
	out = out[:0]
	changed := false
	var issue HTTPScanIssue
	i := 0
	for i < limit && len(out) < maxBytes {
		if b[i] != '+' {
			out = append(out, b[i])
			i++
			continue
		}
		if implicit && (limit-i < 5 || b[i+1] != 'A' || b[i+2] < 'C' || b[i+2] > 'H') {
			out = append(out, '+')
			i++
			continue
		}
		if i+1 < limit && b[i+1] == '-' {
			out = append(out, '+')
			i += 2
			changed = true
			continue
		}
		start, j := i+1, i+1
		for j < limit && (!implicit || j-start <= 64) && isUTF7Base64Byte(b[j]) {
			j++
		}
		if implicit && (j-start > 64 || j == limit || b[j] != '-') {
			out = append(out, '+')
			i++
			continue
		}
		span := b[start:j]
		var stack [96]byte
		raw16 := stack[:]
		if n := base64.RawStdEncoding.DecodedLen(len(span)); n > len(raw16) {
			raw16 = make([]byte, n)
		}
		encoding := base64.RawStdEncoding
		if implicit {
			encoding = strictUTF7Encoding
		}
		n, err := encoding.Decode(raw16, span)
		if err != nil || n < 2 || implicit && !implicitUTF7(raw16[:n]) {
			issue |= HTTPCharsetError
			out = append(out, '+')
			i++
			continue
		}
		var bad HTTPScanIssue
		out, bad = appendUTF16(out, raw16[:n], true, maxBytes)
		issue |= bad
		changed = true
		if bad&HTTPBodyDecodeLimit != 0 {
			break
		}
		if j < limit && b[j] == '-' {
			j++
		}
		i = j
	}
	if i < len(b) {
		issue |= HTTPBodyDecodeLimit
	}
	return out, changed, issue
}

var strictUTF7Encoding = base64.RawStdEncoding.Strict()

// Without an explicit charset, a plus in a Base64 string or an ordinary
// form is not a shift. Require a terminated, canonical encoding of a
// structural character. Leave unrelated spans in the same body intact.
func implicitUTF7(tmp []byte) bool {
	n := len(tmp)
	// A heuristic must never introduce JSON string delimiters, escapes
	// or form separators ahead of framing. Explicit UTF-7 is handled
	// separately and may of course contain them.
	if n < 2 || n%2 != 0 || tmp[0] != 0 || strings.IndexByte("<>'$()|", tmp[1]) < 0 {
		return false
	}
	for i := 2; i < n; i += 2 {
		if tmp[i] == 0 && (tmp[i+1] < ' ' || strings.IndexByte("\"\\&=,{}[]", tmp[i+1]) >= 0) {
			return false
		}
	}
	return true
}

// ==================== Hardened Multipart/Form-Data Dissector ====================

func (pb *httpParamBatch) isPureBinaryMediaWithoutPolyglot(partBody []byte) bool {
	if len(partBody) < 8 {
		return false
	}
	isBinaryMagic := (len(partBody) >= 8 && bytes.Equal(partBody[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})) ||
		(len(partBody) >= 3 && partBody[0] == 0xff && partBody[1] == 0xd8 && partBody[2] == 0xff) ||
		(len(partBody) >= 6 && (bytes.Equal(partBody[:6], []byte("GIF87a")) || bytes.Equal(partBody[:6], []byte("GIF89a")))) ||
		(len(partBody) >= 12 && bytes.Equal(partBody[:4], []byte("RIFF")) && bytes.Equal(partBody[8:12], []byte("WEBP")))
	if !isBinaryMagic {
		return false
	}
	// Scan up to first 4 KB + last 512 B for polyglot WebShell / XSS / XXE / JNDI payloads embedded in image comments!
	head := partBody
	if len(head) > 4096 {
		head = head[:4096]
	}
	if pb.hasPolyglotScriptMarker(head) {
		return false
	}
	if len(partBody) > 4096 {
		tail := partBody[len(partBody)-minInt(512, len(partBody)-4096):]
		if pb.hasPolyglotScriptMarker(tail) {
			return false
		}
	}
	return true
}

func (pb *httpParamBatch) hasPolyglotScriptMarker(b []byte) bool {
	hr := getRulesEngine().http()
	return pb.wire.scanWire(hr.httpWireProg, b, &pb.stats).HasFlag(hr.httpWireFlags.polyglotMagic)
}

// ==================== gRPC-Web / Connect / Protobuf Frame Dissector ====================

func isGRPCOrProtobufContentType(ct string) bool {
	return strings.Contains(ct, "grpc") || strings.Contains(ct, "protobuf") ||
		strings.Contains(ct, "x-protobuf") || strings.Contains(ct, "connect+proto")
}

func dissectGRPCWebBody2x(body []byte, contentType string, pb *httpParamBatch, sketch *httpTokenSketch, limit int) (int, bool) {
	if len(body) < 5 {
		return 0, false
	}
	raw := body
	if strings.Contains(contentType, "grpc-web-text") {
		cleanB64 := bytes.TrimSpace(raw)
		if len(cleanB64) > maxDeobfuscatedHTTPBodyBytes {
			cleanB64 = cleanB64[:maxDeobfuscatedHTTPBodyBytes]
		}
		dec := make([]byte, base64.StdEncoding.DecodedLen(len(cleanB64)))
		if n, err := base64.StdEncoding.Decode(dec, cleanB64); err == nil && n >= 5 {
			raw = dec[:n]
		}
	}

	added := 0
	frames := 0
	rem := raw
	for len(rem) >= 5 && frames < 16 && added < limit {
		flag := rem[0]
		// Standard gRPC / gRPC-Web frame flags use bit 0 (compressed) and bit 7 (trailer); other bits must be 0.
		if (flag &^ 0x81) != 0 {
			break
		}
		fLen := int(binary.BigEndian.Uint32(rem[1:5]))
		if fLen < 0 || fLen > maxDeobfuscatedHTTPBodyBytes*4 || 5+fLen > len(rem) {
			break
		}
		frame := rem[5 : 5+fLen]
		rem = rem[5+fLen:]
		frames++
		if fLen == 0 {
			continue
		}
		if (flag & 0x01) != 0 {
			if dec, ok := readGzipBounded(frame, maxDeobfuscatedHTTPBodyBytes); ok {
				frame = dec
			} else if dec, ok := readDeflateBounded(frame, maxDeobfuscatedHTTPBodyBytes); ok {
				frame = dec
			}
		}
		if (flag & 0x80) != 0 {
			// Trailer frame (HTTP-like key: value lines)
			if bytes.IndexAny(frame, "<>'\"`${}();|\\") >= 0 && added < limit {
				pb.addBytes(LocBody, "grpc_trailer", pb.fieldString(frame[:minInt(len(frame), 256)]), frame)
				added++
			}
			continue
		}
		fTrim := trimASCIISpaceBytes(frame)
		if len(fTrim) > 0 && (fTrim[0] == '{' || fTrim[0] == '[' || strings.Contains(contentType, "+json")) {
			c, _ := scanJSONLeaves2x(fTrim, nil, "", pb, sketch, limit-added, jsonSingle)
			added += c
			continue
		}
		added += extractProtobufStrings2x(frame, 0, pb, limit-added)
	}

	// Raw unframed application/x-protobuf body without 5-byte gRPC prefix.
	if frames == 0 && (strings.Contains(contentType, "protobuf") || strings.Contains(contentType, "proto")) {
		c := extractProtobufStrings2x(raw, 0, pb, limit)
		return c, c > 0
	}
	if frames > 0 && len(rem) > 0 {
		pb.stats.mark(HTTPRPCFraming)
	}
	return added, frames > 0
}

func readProtoVarint(b []byte) (val uint64, n int) {
	for i := 0; i < len(b) && i < 10; i++ {
		c := b[i]
		val |= uint64(c&0x7f) << uint(7*i)
		if c < 0x80 {
			return val, i + 1
		}
	}
	return 0, 0
}

func isPrintableUTF8Payload(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	ctrl := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c < 0x20 && c != '\t' && c != '\n' && c != '\r' {
			ctrl++
		}
	}
	return ctrl*20 <= len(b)
}

func extractProtobufStrings2x(b []byte, depth int, pb *httpParamBatch, limit int) int {
	if len(b) == 0 || limit <= 0 || depth > 4 {
		return 0
	}
	added := 0
	pos := 0
	validWire := true
	for pos < len(b) && added < limit {
		tag, nTag := readProtoVarint(b[pos:])
		if nTag == 0 || tag == 0 {
			validWire = false
			break
		}
		pos += nTag
		fieldNum := int(tag >> 3)
		wireType := int(tag & 0x07)
		if fieldNum <= 0 || fieldNum > 536870911 {
			validWire = false
			break
		}
		switch wireType {
		case 0: // Varint
			_, nV := readProtoVarint(b[pos:])
			if nV == 0 {
				validWire = false
			}
			pos += nV
		case 1: // 64-bit
			if pos+8 > len(b) {
				validWire = false
			}
			pos += 8
		case 5: // 32-bit
			if pos+4 > len(b) {
				validWire = false
			}
			pos += 4
		case 2: // Length-delimited (string, bytes, nested message)
			lVal, nL := readProtoVarint(b[pos:])
			if nL == 0 || lVal > uint64(len(b)-pos-nL) {
				validWire = false
				break
			}
			pos += nL
			seg := b[pos : pos+int(lVal)]
			pos += int(lVal)
			if len(seg) == 0 {
				continue
			}
			if isPrintableUTF8Payload(seg) {
				name := "grpc." + strconv.Itoa(fieldNum)
				pb.addBytes(LocBody, name, pb.fieldString(seg[:minInt(len(seg), 512)]), seg)
				added++
			} else if depth < 3 && len(seg) >= 3 {
				added += extractProtobufStrings2x(seg, depth+1, pb, limit-added)
			}
		default:
			validWire = false
		}
		if !validWire {
			break
		}
	}
	if added > 0 {
		return added
	}
	// Fallback: extract printable ASCII/UTF-8 runs >= 4 bytes from partially truncated binary frame.
	start := -1
	for i := 0; i <= len(b) && added < limit; i++ {
		isPrint := i < len(b) && ((b[i] >= 0x20 && b[i] <= 0x7e) || b[i] == '\t' || b[i] == '\n' || b[i] == '\r')
		if isPrint {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			if i-start >= 4 {
				seg := b[start:i]
				pb.addBytes(LocBody, "grpc_span", pb.fieldString(seg[:minInt(len(seg), 512)]), seg)
				added++
			}
			start = -1
		}
	}
	return added
}

func containsMIMEFoldASCII(buf []byte, sub string) bool {
	m := len(sub)
	if m == 0 || len(buf) < m {
		return false
	}
	for j := 0; j < m; j++ {
		if sub[j] >= 'A' && sub[j] <= 'Z' {
			return false
		}
	}
	c0 := sub[0]
	if m == 1 {
		if c0 >= 'a' && c0 <= 'z' {
			return bytes.IndexByte(buf, c0) >= 0 || bytes.IndexByte(buf, c0-('a'-'A')) >= 0
		}
		return bytes.IndexByte(buf, c0) >= 0
	}
	c1 := sub[1]
	cm1 := sub[m-1]
	// Whenever sub contains any case-invariant byte (punctuation, delimiter, or digit),
	// use SIMD bytes.IndexByte on the highest-selectivity anchor byte instead of
	// scanning every letter word.
	anchorIdx := -1
	bestScore := 0
	for j := m - 1; j >= 0; j-- {
		ch := sub[j]
		if ch >= 'a' && ch <= 'z' {
			continue
		}
		score := 1
		if ch < '0' || ch > '9' {
			score = 2
			switch ch {
			case ';', '=', '<', '>', '$', ':', '@', '[', ']', '{', '}', '\\', '|', '^', '`', '~', '*', '?':
				score = 3
			}
		}
		if score > bestScore {
			bestScore = score
			anchorIdx = j
			if score == 3 {
				break
			}
		}
	}
	if anchorIdx >= 0 {
		anchor := sub[anchorIdx]
		for len(buf) >= m {
			end := len(buf) - m + anchorIdx + 1
			idx := bytes.IndexByte(buf[anchorIdx:end], anchor)
			if idx < 0 {
				return false
			}
			if toLowerASCII(buf[idx]) == c0 && toLowerASCII(buf[idx+m-1]) == cm1 {
				ok := true
				for j := 1; j < m-1; j++ {
					if j != anchorIdx && toLowerASCII(buf[idx+j]) != sub[j] {
						ok = false
						break
					}
				}
				if ok {
					return true
				}
			}
			buf = buf[idx+1:]
		}
		return false
	}
	// Test eight possible starts at once on long inputs and jump directly to matching lanes.
	if len(buf) >= 64 {
		const ones uint64 = 0x0101010101010101
		const high = ones * 0x80
		const lower = ones * 0x20
		key := uint64(c0) * ones
		for len(buf) >= m+7 {
			x := (binary.LittleEndian.Uint64(buf) | lower) ^ key
			hits := (x - ones) &^ x & high
			for hits != 0 {
				off := bits.TrailingZeros64(hits) >> 3
				hits &= hits - 1
				if toLowerASCII(buf[off]) == c0 && toLowerASCII(buf[off+1]) == c1 && toLowerASCII(buf[off+m-1]) == cm1 {
					ok := true
					for j := 2; j < m-1; j++ {
						if toLowerASCII(buf[off+j]) != sub[j] {
							ok = false
							break
						}
					}
					if ok {
						return true
					}
				}
			}
			buf = buf[8:]
		}
	}
	return containsScalarFold(buf, sub)
}

// sub is an ASCII literal with letters already in lower case. Accept
// immutable keys directly to avoid copying long field names into []byte.
func containsScalarFold[T ~string | ~[]byte](buf T, sub string) bool {
	m := len(sub)
	if m == 0 {
		return false
	}
	c0 := sub[0]
	for i := 0; i <= len(buf)-m; i++ {
		if toLowerASCII(buf[i]) != c0 {
			continue
		}
		ok := true
		for j := 1; j < m; j++ {
			if toLowerASCII(buf[i+j]) != sub[j] {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}
