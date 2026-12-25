package secvec

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strconv"
	"sync"
)

// decodeChunkedHTTPBody preserves the best-effort legacy prefix API.
func decodeChunkedHTTPBody(raw []byte, maxBytes int) ([]byte, int, bool) {
	return readHTTPChunks(raw, maxBytes, nil)
}

// readHTTPChunks consumes the final zero chunk even at the exact output
// limit. In screening mode, a prefix can contribute evidence but cannot
// establish complete coverage. The input contains one HTTP message.
func readHTTPChunks(raw []byte, maxBytes int, screen *httpParamBatch) ([]byte, int, bool) {
	if maxBytes <= 0 {
		maxBytes = maxDeobfuscatedHTTPBodyBytes
	}
	rem := bytes.TrimLeft(raw, "\r\n \t")
	if screen != nil && len(rem) != len(raw) {
		screen.stats.mark(HTTPChunkFraming)
		screen.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
		screen.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
	}
	var out []byte
	micro := 0
	for len(rem) > 0 {
		nl := bytes.IndexByte(rem, '\n')
		if nl < 0 {
			break
		}
		line := rem[:nl]
		rem = rem[nl+1:]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		} else if screen != nil {
			screen.stats.mark(HTTPChunkFraming)
			screen.wireIntegrity.smuggling |= HTTPSmuggleBareLF
			screen.wireIntegrity.recordFallback(wireAlertSmuggling, -1)
		}
		size, ext, hasExt := bytes.Cut(line, []byte(";"))
		hex := bytes.Trim(size, " \t")
		if screen != nil {
			// Optional whitespace may precede an extension delimiter.
			badSize := len(hex) != len(size) && (!hasExt || size[0] == ' ' || size[0] == '\t')
			badExt := hasExt && !validChunkExtensions(ext)
			if badSize || badExt {
				screen.stats.mark(HTTPChunkFraming)
			}
			badChunkSyntax := badSize || len(hex) == 0 || !isHexSlice(hex) || hex[0] == '-' || hex[0] == '+' ||
				httpHasPrefixFold(hex, "0x") || len(hex) >= 8 || (len(hex) >= 2 && hex[0] == '0' && hex[1] == '0')
			if badChunkSyntax || badExt {
				screen.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
				screen.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
			}
		}
		n, err := strconv.ParseUint(string(hex), 16, 63)
		if err != nil {
			break
		}
		if n == 0 {
			if screen != nil {
				if hasExt {
					screen.wireIntegrity.recordFallback(wireAlertSmuggling, -1)
				}
				screen.chunkTrailers(rem)
			}
			return out, micro, true
		}
		if screen != nil && hasExt {
			screen.wireIntegrity.recordFallback(wireAlertSmuggling, -1)
		}
		if n <= 3 {
			micro++
		}
		take := int(min(n, uint64(len(rem)), uint64(maxBytes-len(out))))
		if out == nil {
			out = screen.decodeSpace(min(len(rem), maxBytes, max(take, 4096)))
		}
		if screen != nil && screen.regions != nil && screen.regions.source != nil {
			t := screen.regions.source
			t.chunk(t.BodyStart+(len(raw)-len(rem)), len(out), take)
		}
		out = append(out, rem[:take]...)
		if uint64(take) < n {
			if screen != nil {
				if uint64(len(rem)) < n {
					screen.stats.mark(HTTPChunkFraming)
					if idx0 := bytes.Index(rem, []byte("\r\n0\r\n")); idx0 >= 0 {
						trPart := rem[idx0+5:]
						if bytes.Equal(trPart, []byte("\r\n")) || hasForbiddenTrailerLineInSlice(trPart) || hasEmbeddedHTTPRequestLine(rem) {
							screen.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
							screen.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
						}
					}
				}
				if len(out) == maxBytes {
					screen.stats.mark(HTTPBodyDecodeLimit)
				}
			}
			return out, micro, true
		}
		rem = rem[take:]
		if bytes.HasPrefix(rem, []byte("\r\n")) {
			rem = rem[2:]
		} else {
			if screen != nil {
				screen.stats.mark(HTTPChunkFraming)
			}
			if len(rem) > 0 && rem[0] == '\r' {
				rem = rem[1:]
			}
			if len(rem) > 0 && rem[0] == '\n' {
				rem = rem[1:]
			}
		}
	}
	if screen != nil {
		screen.stats.mark(HTTPChunkFraming)
	}
	return out, micro, len(out) != 0
}

// Trailer fields are independent header regions. They cannot override the
// framing and decoding decisions already taken for this request.
func (pb *httpParamBatch) chunkTrailers(rem []byte) {
	for len(rem) > 0 {
		line, rest, ok := bytes.Cut(rem, []byte("\r\n"))
		if !ok {
			break
		}
		rem = rest
		if len(line) == 0 {
			if len(rem) != 0 {
				pb.stats.mark(HTTPChunkFraming)
				if hasEmbeddedHTTPRequestLine(rem) || httpHasPrefixFold(trimASCIISpaceBytes(rem), "<script") {
					pb.wireIntegrity.smuggling |= HTTPSmuggleEmbeddedRequest
					surplus := rem[:min(len(rem), 1024)]
					if pb.regions == nil || (len(surplus) <= pb.regions.decodeBytes && !pb.skipRegion(LocBody, len(surplus))) {
						prev := len(pb.slots)
						pb.addBytes(LocBody, "_smuggled", pb.fieldString(surplus), surplus)
						if len(pb.slots) > prev {
							pb.wireIntegrity.recordEmbeddedSmuggle(len(pb.slots)-1, LocBody)
						}
					}
				}
			}
			return
		}
		key, value, found := bytes.Cut(line, []byte(":"))
		if !found || !httpFieldName(key) {
			pb.stats.mark(HTTPMalformedHeader)
			pb.addBytes(LocHeader, "_raw", pb.fieldString(line), line)
			if !found && isSimpleRecordHeaderName(trimScalar(line)) {
				pb.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
				pb.wireIntegrity.recordAlert(wireAlertSmuggling, len(pb.slots)-1, LocHeader)
			}
			continue
		}
		forbiddenTrailer := isForbiddenChunkTrailerKey(key)
		switch {
		case httpEqualFold(key, "content-length"), httpEqualFold(key, "transfer-encoding"),
			httpEqualFold(key, "host"), httpEqualFold(key, "content-type"), httpEqualFold(key, "content-encoding"):
			pb.stats.mark(HTTPFramingConflict)
		}
		value = bytes.Trim(value, " \t")
		prev := len(pb.slots)
		pb.addBytes(LocHeader, pb.fieldString(key), pb.fieldString(value), value)
		if forbiddenTrailer {
			pb.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
			if len(pb.slots) > prev {
				pb.wireIntegrity.recordAlert(wireAlertSmuggling, len(pb.slots)-1, LocHeader)
			}
		} else {
			declared := false
			for i := 0; i < pb.wireIntegrity.nDeclaredTr; i++ {
				if httpEqualFold(key, string(pb.wireIntegrity.declaredTr[i])) {
					declared = true
					break
				}
			}
			if !declared && len(pb.slots) > prev {
				pb.wireIntegrity.recordFallback(wireAlertSmuggling, len(pb.slots)-1)
			}
		}
	}
	pb.stats.mark(HTTPChunkFraming)
}

func httpEqualFold(b []byte, token string) bool {
	return len(b) == len(token) && httpHasPrefixFold(b, token)
}

func hasForbiddenTrailerLineInSlice(b []byte) bool {
	rem := b
	for i := 0; i < 8 && len(rem) > 0; i++ {
		ln, rest, ok := bytes.Cut(rem, []byte("\r\n"))
		if len(ln) == 0 {
			break
		}
		if k, _, found := bytes.Cut(ln, []byte(":")); found && isForbiddenChunkTrailerKey(trimASCIISpaceBytes(k)) {
			return true
		}
		if !ok {
			break
		}
		rem = rest
	}
	return false
}

func httpFieldName(key []byte) bool {
	return len(key) != 0 && httpTokenLength(key) == len(key)
}

func httpTokenLength(key []byte) int {
	for i, b := range key {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_' {
			continue
		}
		switch b {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '.', '^', 0x60, '|', '~':
		default:
			return i
		}
	}
	return len(key)
}

// validChunkExtensions starts after the first semicolon. RFC 9112
// section 7.1.1 permits token or quoted values. A quoted semicolon
// belongs to the value. Never expand or retain the value.
func validChunkExtensions(ext []byte) bool {
	for {
		ext = skipHTTPWhitespace(ext)
		n := httpTokenLength(ext)
		if n == 0 {
			return false
		}
		ext = ext[n:]
		if len(ext) == 0 {
			return true
		}
		ext = skipHTTPWhitespace(ext)
		if len(ext) != 0 && ext[0] == '=' {
			ext = skipHTTPWhitespace(ext[1:])
			if len(ext) == 0 {
				return false
			}
			if ext[0] == '"' {
				n = httpQuotedLength(ext)
			} else {
				n = httpTokenLength(ext)
			}
			if n == 0 {
				return false
			}
			ext = ext[n:]
			if len(ext) == 0 {
				return true
			}
			ext = skipHTTPWhitespace(ext)
		}
		if len(ext) == 0 || ext[0] != ';' {
			return false
		}
		ext = ext[1:]
	}
}

func skipHTTPWhitespace(s []byte) []byte {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	return s
}

// The opening quote is known. Both quoted-pair and plain text allow
// horizontal tabs and obs-text (RFC 9110 section 5.6.4).
func httpQuotedLength(b []byte) int {
	for i := 1; i < len(b); i++ {
		switch b[i] {
		case '"':
			return i + 1
		case '\\':
			i++
			if i == len(b) {
				return 0
			}
		}
		if b[i] < 32 && b[i] != '\t' || b[i] == 127 {
			return 0
		}
	}
	return 0
}

// Decode status is independent of prefix availability. A partial member
// remains useful for detection, but a decoder error is never a clean EOF.
type httpDecoded struct {
	data  []byte
	issue HTTPScanIssue
}

func (d httpDecoded) usable() bool { return len(d.data) > 0 || d.issue == 0 }

func hasGzipHeader(raw []byte) bool {
	return len(raw) >= 3 && raw[0] == 0x1f && raw[1] == 0x8b && raw[2] == 8
}
func hasZlibHeader(raw []byte) bool {
	return len(raw) >= 2 && raw[0] == 0x78 && (raw[1] == 1 || raw[1] == 0x5e || raw[1] == 0x9c || raw[1] == 0xda)
}

// decodeContent handles a declared coding, or an undeclared but recognizable
// stream. Never infer prior decompression from text that looks plausible.
func (pb *httpParamBatch) decodeContent(raw, coding []byte) ([]byte, bool) {
	opts := pb.regions
	if opts.contentDecoded || (opts.rpc != 0 && len(coding) == 0) {
		return raw, false
	}
	var result httpDecoded
	switch {
	case len(coding) == 0:
		switch {
		case hasGzipHeader(raw):
			result = pb.readHTTPGzip(raw, opts.decodeBytes, true)
		case hasZlibHeader(raw):
			result = pb.readHTTPDeflate(raw, opts.decodeBytes)
		default:
			return raw, false
		}
		// Magic alone does not prove a coding. Preserve ordinary text
		// that shares two leading bytes with zlib.
		if !result.usable() && !hasGzipHeader(raw) {
			return raw, false
		}
	case httpEqualFold(coding, "identity"):
		return raw, false
	case httpEqualFold(coding, "gzip"), httpEqualFold(coding, "x-gzip"),
		httpEqualFold(coding, "identity, gzip"), httpEqualFold(coding, "gzip, identity"):
		if opts.framing.RecoverPlaintextCoding && !hasGzipHeader(raw) && isRecognizablePlaintextContainer(raw, opts.declaredCT) {
			pb.stats.DeclaredCodingMismatches++
			return raw, false
		}
		// A record exporter can transcode the gzip header and payload
		// together. Validate the entire stream, including CRC and size,
		// through the same bounded inflater as the original wire path.
		if opts.framing.RestoreLatin1Binary && !opts.framing.WireMessage && pb.stats.Issues == 0 &&
			len(raw) >= 4 && len(raw) <= opts.decodeBytes && raw[0] == 0x1f && raw[1] == 0xc2 && raw[2] == 0x8b && raw[3] == 8 {
			if restored := pb.restoreLatin1(raw); restored != nil {
				result = pb.readHTTPGzip(restored, opts.decodeBytes, true)
				if result.issue != 0 {
					// This is a speculative record interpretation. Without a
					// verified trailer the original bytes remain authoritative.
					pb.stats.mark(HTTPContentCoding | result.issue)
					return raw, false
				}
				pb.stats.RestoredBinaryBytes = len(raw)
				break
			}
		}
		result = pb.readHTTPGzip(raw, opts.decodeBytes, true)
	case httpEqualFold(coding, "deflate"), httpEqualFold(coding, "x-deflate"),
		httpEqualFold(coding, "identity, deflate"), httpEqualFold(coding, "deflate, identity"):
		if opts.framing.RecoverPlaintextCoding && !hasZlibHeader(raw) && isRecognizablePlaintextContainer(raw, opts.declaredCT) {
			pb.stats.DeclaredCodingMismatches++
			return raw, false
		}
		result = pb.readHTTPDeflate(raw, opts.decodeBytes)
	default:
		if opts.framing.RecoverPlaintextCoding && (httpEqualFold(coding, "br") || httpEqualFold(coding, "zstd")) &&
			isRecognizablePlaintextContainer(raw, opts.declaredCT) {
			pb.stats.DeclaredCodingMismatches++
			return raw, false
		}
		pb.stats.mark(HTTPContentCoding | HTTPUnsupportedCoding)
		return raw, false
	}
	if result.issue != 0 {
		pb.stats.mark(result.issue)
	}
	if !result.usable() {
		return raw, false
	}
	return result.data, true
}

// Keep legacy prefix semantics for owned dissections and responses.
func decompressHTTPBodyBounded(raw, contentEncoding []byte, maxBytes int) ([]byte, bool) {
	if len(raw) < 2 {
		return raw, false
	}
	if maxBytes <= 0 {
		maxBytes = maxDeobfuscatedHTTPBodyBytes
	}
	if hasGzipHeader(raw) || containsMIMEFoldASCII(contentEncoding, "gzip") {
		if dec, ok := readGzipBounded(raw, maxBytes); ok {
			return dec, true
		}
	}
	if hasZlibHeader(raw) || containsMIMEFoldASCII(contentEncoding, "deflate") {
		if dec, ok := readDeflateBounded(raw, maxBytes); ok {
			return dec, true
		}
	}
	return raw, false
}

func readGzipBounded(raw []byte, maxBytes int) ([]byte, bool) {
	d := (*httpParamBatch)(nil).readHTTPGzip(raw, maxBytes, false)
	return d.data, len(d.data) > 0
}
func readDeflateBounded(raw []byte, maxBytes int) ([]byte, bool) {
	d := (*httpParamBatch)(nil).readHTTPDeflate(raw, maxBytes)
	return d.data, len(d.data) > 0
}

type httpGzipReader struct {
	src bytes.Reader
	zr  gzip.Reader
	buf [4096]byte
}

var gzipReaderPool = sync.Pool{New: func() any { return new(httpGzipReader) }}

func (pb *httpParamBatch) readHTTPGzip(raw []byte, maxBytes int, multi bool) httpDecoded {
	g := gzipReaderPool.Get().(*httpGzipReader)
	g.src.Reset(raw)
	defer func() {
		g.src.Reset(nil) // The pooled decoder must not pin the request.
		gzipReaderPool.Put(g)
	}()
	if err := g.zr.Reset(&g.src); err != nil {
		return httpDecoded{issue: HTTPContentCoding}
	}
	g.zr.Multistream(multi)
	result := pb.readBounded(&g.zr, maxBytes, g.buf[:])
	_ = g.zr.Close()
	return result
}

// Readers own the inflater window and a temporary read buffer only.
// Reset on every checkout. Output must outlive release to the pool.
type httpDeflateReader struct {
	src       bytes.Reader
	zlib, raw io.ReadCloser
	buf       [4096]byte
}

var deflateReaderPool = sync.Pool{New: func() any { return new(httpDeflateReader) }}

func (pb *httpParamBatch) readHTTPDeflate(raw []byte, maxBytes int) httpDecoded {
	d := deflateReaderPool.Get().(*httpDeflateReader)
	d.src.Reset(raw)
	defer func() {
		d.src.Reset(nil)
		deflateReaderPool.Put(d)
	}()
	var reader io.ReadCloser
	if len(raw) >= 2 && raw[0]&15 == 8 && ((int(raw[0])<<8)|int(raw[1]))%31 == 0 {
		if d.zlib == nil {
			d.zlib, _ = zlib.NewReader(&d.src)
			reader = d.zlib
		} else if d.zlib.(zlib.Resetter).Reset(&d.src, nil) == nil {
			reader = d.zlib
		}
	}
	if reader == nil {
		d.src.Reset(raw)
		if d.raw == nil {
			d.raw = flate.NewReader(&d.src)
		} else if err := d.raw.(flate.Resetter).Reset(&d.src, nil); err != nil {
			return httpDecoded{issue: HTTPContentCoding}
		}
		reader = d.raw
	}
	result := pb.readBounded(reader, maxBytes, d.buf[:])
	_ = reader.Close()
	if result.issue == 0 && d.src.Len() != 0 {
		result.issue = HTTPContentCoding
	}
	return result
}

// Read one byte past the limit to distinguish exact fits from truncated
// prefixes, and to force the reader to verify its checksum at EOF.
func readAllBounded(r io.Reader, maxBytes int) httpDecoded {
	var buf [4096]byte
	return (*httpParamBatch)(nil).readBounded(r, maxBytes, buf[:])
}

func (pb *httpParamBatch) readBounded(r io.Reader, maxBytes int, buf []byte) httpDecoded {
	var out []byte
	for {
		remaining := maxBytes - len(out)
		n, err := r.Read(buf[:min(len(buf), remaining+1)])
		if n > 0 {
			if out == nil {
				out = pb.decodeSpace(min(maxBytes, max(n*2, 512)))
			}
			out = append(out, buf[:min(n, remaining)]...)
		}
		switch {
		case n > remaining:
			return httpDecoded{out, HTTPBodyDecodeLimit}
		case err == io.EOF:
			return httpDecoded{data: out}
		case err != nil || n == 0:
			return httpDecoded{out, HTTPContentCoding}
		}
	}
}
