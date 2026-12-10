package secvec

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"io"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

const maxDeobfuscatedHTTPBodyBytes = 64 * 1024

var gzipReaderPool = sync.Pool{
	New: func() any {
		return new(gzip.Reader)
	},
}

// decodeChunkedHTTPBody strips RFC 9112 Transfer-Encoding: chunked framing (including ";ext=..."
// chunk extensions), capping output strictly at maxBytes and counting 1..3 byte micro-chunks
// used in chunk-split WAF evasion.
func decodeChunkedHTTPBody(raw []byte, maxBytes int) (decoded []byte, microChunks int, ok bool) {
	if len(raw) == 0 {
		return nil, 0, false
	}
	if maxBytes <= 0 {
		maxBytes = maxDeobfuscatedHTTPBodyBytes
	}
	rem := raw
	for len(rem) > 0 && (rem[0] == '\r' || rem[0] == '\n' || rem[0] == ' ' || rem[0] == '\t') {
		rem = rem[1:]
	}
	var out []byte
	chunksParsed := 0
	for len(rem) > 0 && len(out) < maxBytes {
		nl := bytes.IndexByte(rem, '\n')
		var sizeLine []byte
		if nl < 0 {
			sizeLine = rem
			rem = nil
		} else {
			sizeLine = rem[:nl]
			rem = rem[nl+1:]
		}
		if len(sizeLine) > 0 && sizeLine[len(sizeLine)-1] == '\r' {
			sizeLine = sizeLine[:len(sizeLine)-1]
		}
		if semi := bytes.IndexByte(sizeLine, ';'); semi >= 0 {
			sizeLine = sizeLine[:semi]
		}
		sizeLine = trimASCIISpaceBytes(sizeLine)
		if len(sizeLine) == 0 || len(sizeLine) > 8 {
			break
		}
		chunkLen := 0
		validHex := true
		for i := 0; i < len(sizeLine); i++ {
			c := sizeLine[i]
			var v int
			switch {
			case c >= '0' && c <= '9':
				v = int(c - '0')
			case c >= 'a' && c <= 'f':
				v = int(c-'a') + 10
			case c >= 'A' && c <= 'F':
				v = int(c-'A') + 10
			default:
				validHex = false
			}
			if !validHex {
				break
			}
			chunkLen = (chunkLen << 4) | v
		}
		if !validHex {
			break
		}
		chunksParsed++
		if chunkLen == 0 {
			return out, microChunks, true
		}
		if chunkLen >= 1 && chunkLen <= 3 {
			microChunks++
		}
		if out == nil {
			initCap := chunkLen
			if initCap > maxBytes {
				initCap = maxBytes
			}
			if initCap < 256 && len(rem) > initCap {
				initCap = minInt(len(rem), 4096)
			}
			out = make([]byte, 0, initCap)
		}
		avail := chunkLen
		if avail > len(rem) {
			avail = len(rem)
		}
		take := avail
		if len(out)+take > maxBytes {
			take = maxBytes - len(out)
		}
		out = append(out, rem[:take]...)
		if avail < chunkLen {
			break
		}
		rem = rem[chunkLen:]
		if len(rem) > 0 && rem[0] == '\r' {
			rem = rem[1:]
		}
		if len(rem) > 0 && rem[0] == '\n' {
			rem = rem[1:]
		}
	}
	if chunksParsed == 0 {
		return nil, 0, false
	}
	return out, microChunks, true
}

// decompressHTTPBodyBounded safely decompresses gzip / x-gzip / deflate HTTP bodies with a hard
// output ceiling (maxBytes, default 64 KB) for strict Zip-Bomb / OOM immunity.
func decompressHTTPBodyBounded(raw, contentEncoding []byte, maxBytes int) ([]byte, bool) {
	if len(raw) < 2 {
		return raw, false
	}
	if maxBytes <= 0 {
		maxBytes = maxDeobfuscatedHTTPBodyBytes
	}
	isGzipMagic := len(raw) >= 3 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 0x08
	isZlibMagic := len(raw) >= 2 && raw[0] == 0x78 && (raw[1] == 0x01 || raw[1] == 0x5e || raw[1] == 0x9c || raw[1] == 0xda)
	hasCE := len(contentEncoding) > 0
	if !hasCE && !isGzipMagic && !isZlibMagic {
		return raw, false
	}
	if isGzipMagic || (hasCE && containsMIMEFoldASCII(contentEncoding, "gzip")) {
		if dec, ok := readGzipBounded(raw, maxBytes); ok {
			return dec, true
		}
	}
	if isZlibMagic || (hasCE && containsMIMEFoldASCII(contentEncoding, "deflate")) {
		if dec, ok := readDeflateBounded(raw, maxBytes); ok {
			return dec, true
		}
	}
	return raw, false
}

func readGzipBounded(raw []byte, maxBytes int) ([]byte, bool) {
	zr := gzipReaderPool.Get().(*gzip.Reader)
	defer gzipReaderPool.Put(zr)
	if err := zr.Reset(bytes.NewReader(raw)); err != nil {
		return nil, false
	}
	zr.Multistream(false)
	out, ok := readAllBounded(zr, maxBytes)
	_ = zr.Close()
	return out, ok
}

func readDeflateBounded(raw []byte, maxBytes int) ([]byte, bool) {
	// RFC 1950 zlib wrapper check (CMF/FLG mod 31 == 0 and CM == 8).
	if len(raw) >= 2 && (raw[0]&0x0f) == 8 && ((int(raw[0])<<8)|int(raw[1]))%31 == 0 {
		if zr, err := zlib.NewReader(bytes.NewReader(raw)); err == nil {
			out, ok := readAllBounded(zr, maxBytes)
			_ = zr.Close()
			if ok {
				return out, true
			}
		}
	}
	// Fallback to raw RFC 1951 deflate stream.
	fr := flate.NewReader(bytes.NewReader(raw))
	out, ok := readAllBounded(fr, maxBytes)
	_ = fr.Close()
	return out, ok
}

func readAllBounded(r io.Reader, maxBytes int) ([]byte, bool) {
	var buf [4096]byte
	var out []byte
	for len(out) < maxBytes {
		want := len(buf)
		if rem := maxBytes - len(out); rem < want {
			want = rem
		}
		n, err := r.Read(buf[:want])
		if n > 0 {
			if out == nil {
				out = make([]byte, 0, minInt(maxBytes, maxInt(n*2, 512)))
			}
			out = append(out, buf[:n]...)
		}
		if err != nil {
			if err == io.EOF || len(out) > 0 {
				return out, len(out) > 0
			}
			return nil, false
		}
	}
	return out, len(out) > 0
}

// normalizeBodyCharsetEvasion converts UTF-16LE/BE (with or without BOM) and RFC 2152 UTF-7
// modified-Base64 evasion payloads into standard UTF-8. Fast-exits in O(1) on normal ASCII/UTF-8.
func normalizeBodyCharsetEvasion(body []byte, contentType string, maxBytes int) ([]byte, bool) {
	if len(body) < 4 {
		return body, false
	}
	if maxBytes <= 0 {
		maxBytes = maxDeobfuscatedHTTPBodyBytes
	}
	if mode := detectUTF16Mode(body, contentType); mode != 0 {
		return decodeUTF16Bounded(body, mode == 2, maxBytes), true
	}
	if looksLikeUTF7Evasion(body, contentType) {
		if dec, changed := decodeUTF7Bounded(body, maxBytes); changed {
			return dec, true
		}
	}
	return body, false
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
	if b[0] != 0 && b[1] != 0 && (len(b) < 4 || (b[2] != 0 && b[3] != 0)) {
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

func decodeUTF16Bounded(b []byte, bigEndian bool, maxBytes int) []byte {
	if len(b) >= 2 && ((b[0] == 0xff && b[1] == 0xfe) || (b[0] == 0xfe && b[1] == 0xff)) {
		b = b[2:]
	}
	pairs := len(b) / 2
	if pairs > maxBytes {
		pairs = maxBytes
	}
	out := make([]byte, 0, minInt(pairs, maxBytes))
	var rBuf [4]byte
	for i := 0; i < pairs && len(out) < maxBytes; i++ {
		var u uint16
		if bigEndian {
			u = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		r := rune(u)
		if utf16.IsSurrogate(r) && i+1 < pairs {
			var u2 uint16
			if bigEndian {
				u2 = uint16(b[2*(i+1)])<<8 | uint16(b[2*(i+1)+1])
			} else {
				u2 = uint16(b[2*(i+1)]) | uint16(b[2*(i+1)+1])<<8
			}
			if dec := utf16.DecodeRune(r, rune(u2)); dec != utf8.RuneError {
				r = dec
				i++
			}
		}
		if r < 0x80 {
			out = append(out, byte(r))
		} else {
			n := utf8.EncodeRune(rBuf[:], r)
			if len(out)+n > maxBytes {
				break
			}
			out = append(out, rBuf[:n]...)
		}
	}
	return out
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

func decodeUTF7Bounded(b []byte, maxBytes int) ([]byte, bool) {
	limit := len(b)
	if limit > maxBytes*2 {
		limit = maxBytes * 2
	}
	out := make([]byte, 0, minInt(len(b), maxBytes))
	changed := false
	var rBuf [4]byte
	for i := 0; i < limit && len(out) < maxBytes; {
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
		start := i + 1
		j := start
		for j < limit && isUTF7Base64Byte(b[j]) {
			j++
		}
		span := b[start:j]
		if len(span) < 2 {
			out = append(out, '+')
			i++
			continue
		}
		// Pad modified Base64 to multiple of 4 with '='.
		padLen := (4 - (len(span) % 4)) % 4
		var sStack [128]byte
		var padded []byte
		if len(span)+padLen <= len(sStack) {
			padded = sStack[:len(span)+padLen]
		} else {
			padded = make([]byte, len(span)+padLen)
		}
		copy(padded, span)
		for p := len(span); p < len(padded); p++ {
			padded[p] = '='
		}
		var dStack [96]byte
		var raw16 []byte
		maxDec := base64.StdEncoding.DecodedLen(len(padded))
		if maxDec <= len(dStack) {
			raw16 = dStack[:maxDec]
		} else {
			raw16 = make([]byte, maxDec)
		}
		nDec, err := base64.StdEncoding.Decode(raw16, padded)
		if err != nil || nDec < 2 {
			out = append(out, '+')
			i++
			continue
		}
		raw16 = raw16[:nDec-(nDec%2)]
		pairs := len(raw16) / 2
		for k := 0; k < pairs && len(out) < maxBytes; k++ {
			u := uint16(raw16[2*k])<<8 | uint16(raw16[2*k+1])
			r := rune(u)
			if utf16.IsSurrogate(r) && k+1 < pairs {
				u2 := uint16(raw16[2*(k+1)])<<8 | uint16(raw16[2*(k+1)+1])
				if dec := utf16.DecodeRune(r, rune(u2)); dec != utf8.RuneError {
					r = dec
					k++
				}
			}
			if r < 0x80 {
				out = append(out, byte(r))
			} else {
				nr := utf8.EncodeRune(rBuf[:], r)
				if len(out)+nr > maxBytes {
					break
				}
				out = append(out, rBuf[:nr]...)
			}
		}
		changed = true
		if j < limit && b[j] == '-' {
			j++
		}
		i = j
	}
	return out, changed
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
				cand := []byte("--" + rest)
				if bytes.Contains(body[:minInt(len(body), 4096)], cand) {
					return cand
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

func isPureBinaryMediaWithoutPolyglot(partBody []byte, partCT []byte) bool {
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
	if hasPolyglotScriptMarker(head) {
		return false
	}
	if len(partBody) > 4096 {
		tail := partBody[len(partBody)-minInt(512, len(partBody)-4096):]
		if hasPolyglotScriptMarker(tail) {
			return false
		}
	}
	return true
}

func hasPolyglotScriptMarker(b []byte) bool {
	eng := getRulesEngine()
	sc := eng.scanHTTPWireFlags(b)
	hit := sc.HasFlag(eng.httpWireFlags.polyglotMagic)
	eng.releaseHTTPWireScratch(sc)
	return hit
}

func dissectMultipartBody2x(body []byte, contentType string, out *[]ParamSlot, sketch *httpTokenSketch, limit int) (int, bool) {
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
					p2 := EmbedPayload2x(hv)
					*out = append(*out, ParamSlot{
						Location: LocBody,
						Name:     "multipart@content-type",
						Value:    string(hv[:minInt(len(hv), 256)]),
						Vec:      p2.ToPVec(),
						Vec2x:    p2,
					})
					added++
				}
			case httpHasPrefixFold(hk, "content-transfer-encoding"):
				partCTE = hv
			}
		}

		nameStr := string(fieldName)
		if nameStr == "" {
			nameStr = "part_" + strconv.Itoa(partsParsed-1)
		} else {
			sketch.addPrefixLowerBytes("MP:", fieldName)
		}

		// Always inspect filename for Path Traversal, double extensions (.php.jpg), null bytes, XSS, or CMDi!
		if len(fileName) > 0 && added < limit {
			p2 := EmbedPayload2x(fileName)
			*out = append(*out, ParamSlot{
				Location: LocBody,
				Name:     nameStr + "@filename",
				Value:    string(fileName[:minInt(len(fileName), 256)]),
				Vec:      p2.ToPVec(),
				Vec2x:    p2,
			})
			added++
		}

		if len(pBody) == 0 || added >= limit {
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
		if isPureBinaryMediaWithoutPolyglot(pBody, partCT) {
			continue
		}
		pTrim := trimASCIISpaceBytes(pBody)
		if len(pTrim) == 0 {
			continue
		}
		if (pTrim[0] == '{' || pTrim[0] == '[') || (len(partCT) > 0 && containsMIMEFoldASCII(partCT, "json")) {
			c, _ := scanJSONLeaves2x(pTrim, nil, "", out, sketch, limit-added)
			added += c
			continue
		}
		sliceForEmbed := pBody
		if len(sliceForEmbed) > maxDeobfuscatedHTTPBodyBytes {
			sliceForEmbed = sliceForEmbed[:maxDeobfuscatedHTTPBodyBytes]
		}
		p2 := EmbedPayload2x(sliceForEmbed)
		*out = append(*out, ParamSlot{
			Location: LocBody,
			Name:     nameStr,
			Value:    string(sliceForEmbed[:minInt(len(sliceForEmbed), 512)]),
			Vec:      p2.ToPVec(),
			Vec2x:    p2,
		})
		added++
	}
	return added, partsParsed > 0
}

// ==================== gRPC-Web / Connect / Protobuf Frame Dissector ====================

func isGRPCOrProtobufContentType(ct string) bool {
	return strings.Contains(ct, "grpc") || strings.Contains(ct, "protobuf") ||
		strings.Contains(ct, "x-protobuf") || strings.Contains(ct, "connect+proto")
}

func dissectGRPCWebBody2x(body []byte, contentType string, out *[]ParamSlot, sketch *httpTokenSketch, limit int) (int, bool) {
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
				p2 := EmbedPayload2x(frame)
				*out = append(*out, ParamSlot{
					Location: LocBody,
					Name:     "grpc_trailer",
					Value:    string(frame[:minInt(len(frame), 256)]),
					Vec:      p2.ToPVec(),
					Vec2x:    p2,
				})
				added++
			}
			continue
		}
		fTrim := trimASCIISpaceBytes(frame)
		if len(fTrim) > 0 && (fTrim[0] == '{' || fTrim[0] == '[' || strings.Contains(contentType, "+json")) {
			c, _ := scanJSONLeaves2x(fTrim, nil, "", out, sketch, limit-added)
			added += c
			continue
		}
		added += extractProtobufStrings2x(frame, 0, out, limit-added)
	}

	// Raw unframed application/x-protobuf body without 5-byte gRPC prefix.
	if frames == 0 && (strings.Contains(contentType, "protobuf") || strings.Contains(contentType, "proto")) {
		c := extractProtobufStrings2x(raw, 0, out, limit)
		return c, c > 0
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

func extractProtobufStrings2x(b []byte, depth int, out *[]ParamSlot, limit int) int {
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
				p2 := EmbedPayload2x(seg)
				*out = append(*out, ParamSlot{
					Location: LocBody,
					Name:     name,
					Value:    string(seg[:minInt(len(seg), 512)]),
					Vec:      p2.ToPVec(),
					Vec2x:    p2,
				})
				added++
			} else if depth < 3 && len(seg) >= 3 {
				added += extractProtobufStrings2x(seg, depth+1, out, limit-added)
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
				p2 := EmbedPayload2x(seg)
				*out = append(*out, ParamSlot{
					Location: LocBody,
					Name:     "grpc_span",
					Value:    string(seg[:minInt(len(seg), 512)]),
					Vec:      p2.ToPVec(),
					Vec2x:    p2,
				})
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
