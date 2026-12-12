package secvec

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const maxDeobfuscatedHTTPBodyBytes = 64 * 1024

// normalizeBodyCharsetEvasion converts UTF-16LE/BE (with or without BOM) and RFC 2152 UTF-7
// modified-Base64 evasion payloads into standard UTF-8. Fast-exits in O(1) on normal ASCII/UTF-8.
func normalizeBodyCharsetEvasion(body []byte, contentType string, maxBytes int) ([]byte, bool, HTTPScanIssue) {
	if len(body) == 0 {
		return body, false, 0
	}
	if mode := detectUTF16Mode(body, contentType); mode != 0 {
		if len(body) >= 2 && (body[0] == 0xff && body[1] == 0xfe || body[0] == 0xfe && body[1] == 0xff) {
			body = body[2:]
		}
		out := make([]byte, 0, min(len(body)/2, maxBytes))
		dec, issue := appendUTF16(out, body, mode == 2, maxBytes)
		return dec, true, issue
	}
	if looksLikeUTF7Evasion(body, contentType) {
		dec, changed, issue := decodeUTF7Bounded(body, maxBytes)
		if !strings.Contains(contentType, "utf-7") {
			issue &^= HTTPCharsetError
		}
		if changed {
			return dec, true, issue
		}
		return body, false, issue & HTTPCharsetError
	}
	return body, false, 0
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

func looksLikeUTF7Evasion(b []byte, contentType string) bool {
	if strings.Contains(contentType, "utf-7") {
		return bytes.IndexByte(b, '+') >= 0
	}
	sample := b
	if len(sample) > 4096 {
		sample = sample[:4096]
	}
	idx := bytes.Index(sample, []byte("+A"))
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

func decodeUTF7Bounded(b []byte, maxBytes int) ([]byte, bool, HTTPScanIssue) {
	limit := min(len(b), maxBytes*2)
	out := make([]byte, 0, min(len(b), maxBytes))
	changed := false
	var issue HTTPScanIssue
	i := 0
	for i < limit && len(out) < maxBytes {
		if b[i] != '+' {
			out = append(out, b[i])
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
		for j < limit && isUTF7Base64Byte(b[j]) {
			j++
		}
		span := b[start:j]
		var stack [96]byte
		raw16 := stack[:]
		if n := base64.RawStdEncoding.DecodedLen(len(span)); n > len(raw16) {
			raw16 = make([]byte, n)
		}
		n, err := base64.RawStdEncoding.Decode(raw16, span)
		if err != nil || n < 2 {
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

// ==================== Hardened Multipart/Form-Data Dissector ====================

func extractMultipartBoundary(contentType string, body []byte) []byte {
	if idx := strings.Index(contentType, "boundary"); idx >= 0 {
		rest := strings.TrimSpace(contentType[idx+len("boundary"):])
		if len(rest) > 0 && rest[0] == '=' {
			rest = strings.TrimSpace(rest[1:])
			if len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
				q := rest[0]
				rest = rest[1:]
				if end := strings.IndexByte(rest, q); end >= 0 {
					rest = rest[:end]
				}
			} else if semi := strings.IndexAny(rest, "; \t\r\n"); semi >= 0 {
				rest = rest[:semi]
			}
			if len(rest) > 0 && len(rest) <= 128 {
				var delim [130]byte
				cand := append(append(delim[:0], '-', '-'), rest...)
				if at := bytes.Index(body[:minInt(len(body), 4096)], cand); at >= 0 {
					return body[at : at+len(cand)]
				}
			}
		}
	}
	// Fallback: detect leading "--<boundary>\r?\n" directly from body when Content-Type boundary is obfuscated.
	if len(body) > 6 && body[0] == '-' && body[1] == '-' {
		line, _ := nextHTTPLine(body)
		line = trimASCIISpaceBytes(line)
		if bytes.HasSuffix(line, []byte("--")) && len(line) > 6 {
			return nil
		}
		if len(line) >= 4 && len(line) <= 130 {
			return line
		}
	}
	return nil
}

func parseMIMEParamValue(hdr []byte, key string) []byte {
	n := len(hdr)
	kLen := len(key)
	for i := 0; i+kLen < n; i++ {
		if !httpHasPrefixFold(hdr[i:], key) {
			continue
		}
		if i > 0 {
			prev := hdr[i-1]
			if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') || (prev >= '0' && prev <= '9') || prev == '-' || prev == '_' {
				continue
			}
		}
		j := i + kLen
		for j < n && (hdr[j] == ' ' || hdr[j] == '\t') {
			j++
		}
		if j >= n || hdr[j] != '=' {
			continue
		}
		j++
		for j < n && (hdr[j] == ' ' || hdr[j] == '\t') {
			j++
		}
		if j >= n {
			return nil
		}
		if hdr[j] == '"' || hdr[j] == '\'' {
			q := hdr[j]
			j++
			start := j
			for j < n && hdr[j] != q {
				if hdr[j] == '\\' && j+1 < n {
					j += 2
					continue
				}
				j++
			}
			return hdr[start:j]
		}
		start := j
		for j < n && hdr[j] != ';' && hdr[j] != '\r' && hdr[j] != '\n' {
			j++
		}
		return trimASCIISpaceBytes(hdr[start:j])
	}
	return nil
}

func (pb *httpParamBatch) isPureBinaryMediaWithoutPolyglot(partBody []byte, partCT []byte) bool {
	if len(partBody) < 8 {
		return false
	}
	isBinaryMagic := (len(partBody) >= 8 && bytes.Equal(partBody[:8], []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})) ||
		(len(partBody) >= 3 && partBody[0] == 0xff && partBody[1] == 0xd8 && partBody[2] == 0xff) ||
		(len(partBody) >= 6 && (bytes.Equal(partBody[:6], []byte("GIF87a")) || bytes.Equal(partBody[:6], []byte("GIF89a")))) ||
		(len(partBody) >= 12 && bytes.Equal(partBody[:4], []byte("RIFF")) && bytes.Equal(partBody[8:12], []byte("WEBP")))
	if !isBinaryMagic {
		if len(partCT) == 0 {
			return false
		}
		if !containsMIMEFoldASCII(partCT, "image/") && !containsMIMEFoldASCII(partCT, "video/") &&
			!containsMIMEFoldASCII(partCT, "audio/") && !containsMIMEFoldASCII(partCT, "font/") {
			return false
		}
		if containsMIMEFoldASCII(partCT, "svg") || containsMIMEFoldASCII(partCT, "xml") || containsMIMEFoldASCII(partCT, "html") {
			return false
		}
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
	eng := getRulesEngine()
	return pb.wire.scan(eng.httpWireProg, b, &pb.stats).HasFlag(eng.httpWireFlags.polyglotMagic)
}

func dissectMultipartBody2x(body []byte, contentType string, pb *httpParamBatch, sketch *httpTokenSketch, limit int) (int, bool) {
	delim := extractMultipartBoundary(contentType, body)
	if len(delim) < 4 {
		return 0, false
	}
	first := bytes.Index(body, delim)
	if first < 0 {
		return 0, false
	}
	rem := body[first+len(delim):]
	added := 0
	partsParsed := 0

	for len(rem) > 0 && added < limit && partsParsed < 64 {
		if len(rem) >= 2 && rem[0] == '-' && rem[1] == '-' {
			break // Closing "--boundary--"
		}
		if len(rem) > 0 && rem[0] == '\r' {
			rem = rem[1:]
		}
		if len(rem) > 0 && rem[0] == '\n' {
			rem = rem[1:]
		}
		nextIdx := bytes.Index(rem, delim)
		var part []byte
		if nextIdx < 0 {
			part = rem
			pb.stats.mark(HTTPMultipartFraming)
			rem = nil
		} else {
			part = rem[:nextIdx]
			rem = rem[nextIdx+len(delim):]
		}
		if len(part) >= 2 && part[len(part)-2] == '\r' && part[len(part)-1] == '\n' {
			part = part[:len(part)-2]
		} else if len(part) >= 1 && part[len(part)-1] == '\n' {
			part = part[:len(part)-1]
		}
		if len(part) == 0 {
			continue
		}
		partsParsed++
		pHead, pBody := splitHTTPHeadBody(part)
		var fieldName, fileName, partCT, partCTE []byte
		hLines := pHead
		for len(hLines) > 0 {
			var ln []byte
			ln, hLines = nextHTTPLine(hLines)
			colon := bytes.IndexByte(ln, ':')
			if colon <= 0 {
				continue
			}
			hk := trimASCIISpaceBytes(ln[:colon])
			hv := trimASCIISpaceBytes(ln[colon+1:])
			switch {
			case httpHasPrefixFold(hk, "content-disposition"):
				fieldName = parseMIMEParamValue(hv, "name")
				fileName = parseMIMEParamValue(hv, "filename")
				if len(fileName) == 0 {
					fileName = parseMIMEParamValue(hv, "filename*")
				}
			case httpHasPrefixFold(hk, "content-type"):
				partCT = hv
				if bytes.IndexAny(hv, "<>'\"`${}();|\\") >= 0 && added < limit {
					pb.addBytes(LocBody, "multipart@content-type", pb.fieldString(hv[:minInt(len(hv), 256)]), hv)
					added++
				}
			case httpHasPrefixFold(hk, "content-transfer-encoding"):
				partCTE = hv
			}
		}

		nameStr := pb.fieldString(fieldName)
		if nameStr == "" {
			nameStr = "part_" + strconv.Itoa(partsParsed-1)
		} else {
			sketch.addPrefixLowerBytes("MP:", fieldName)
		}

		// Always inspect filename for Path Traversal, double extensions (.php.jpg), null bytes, XSS, or CMDi!
		if len(fileName) > 0 && added < limit {
			pb.addBytes(LocBody, nameStr+"@filename", pb.fieldString(fileName[:minInt(len(fileName), 256)]), fileName)
			added++
		}

		if len(pBody) == 0 || added >= limit {
			if len(pBody) > 0 {
				pb.stats.mark(HTTPFieldLimit)
			}
			continue
		}
		if len(partCTE) > 0 && containsMIMEFoldASCII(partCTE, "base64") {
			trimmedB64 := bytes.Map(func(r rune) rune {
				if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
					return -1
				}
				return r
			}, pBody[:minInt(len(pBody), maxDeobfuscatedHTTPBodyBytes)])
			decBuf := make([]byte, base64.StdEncoding.DecodedLen(len(trimmedB64)))
			if nDec, err := base64.StdEncoding.Decode(decBuf, trimmedB64); err == nil && nDec > 0 {
				pBody = decBuf[:nDec]
			}
		}
		if pb.isPureBinaryMediaWithoutPolyglot(pBody, partCT) {
			continue
		}
		pTrim := trimASCIISpaceBytes(pBody)
		if len(pTrim) == 0 {
			continue
		}
		if (pTrim[0] == '{' || pTrim[0] == '[') || (len(partCT) > 0 && containsMIMEFoldASCII(partCT, "json")) {
			c, _ := scanJSONLeaves2x(pTrim, nil, "", pb, sketch, limit-added)
			added += c
			continue
		}
		sliceForEmbed := pBody
		if len(sliceForEmbed) > maxDeobfuscatedHTTPBodyBytes {
			pb.stats.mark(HTTPBodyDecodeLimit)
			sliceForEmbed = sliceForEmbed[:maxDeobfuscatedHTTPBodyBytes]
		}
		pb.addBytes(LocBody, nameStr, pb.fieldString(sliceForEmbed[:minInt(len(sliceForEmbed), 512)]), sliceForEmbed)
		added++
	}
	if len(rem) > 0 && !bytes.HasPrefix(rem, []byte("--")) {
		pb.stats.mark(HTTPMultipartFraming)
	}
	return added, partsParsed > 0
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
			c, _ := scanJSONLeaves2x(fTrim, nil, "", pb, sketch, limit-added)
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
