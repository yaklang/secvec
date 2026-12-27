package secvec

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/httpplan"
)

// decodeChunkedHTTPBody preserves the best-effort legacy prefix API.
func decodeChunkedHTTPBody(raw []byte, maxBytes int) ([]byte, int, bool) {
	return readHTTPChunks(raw, maxBytes, nil)
}

var transferChunks = func() *ragel.ChunkPlan {
	// This is an event limit, not a retained table. Keep the existing
	// request field budget authoritative for ordinary traffic.
	p, err := ragel.CompileChunkPlan(ragel.ChunkSpec{Trailers: httpplan.RequestHeaderPlan(), MaxTrailers: 1 << 20})
	if err != nil {
		panic(err)
	}
	return p
}()

// readHTTPChunks projects the de-framer's events into the existing prefix
// API. Only the screening path consumes the trailer block. A complete
// payload prefix does not imply a complete message.
func readHTTPChunks(raw []byte, maxBytes int, screen *httpParamBatch) ([]byte, int, bool) {
	if maxBytes <= 0 {
		maxBytes = maxDeobfuscatedHTTPBodyBytes
	}
	var r ragel.ChunkReader
	if err := r.Reset(transferChunks, 0, maxBytes); err != nil {
		if screen != nil {
			screen.stats.mark(HTTPChunkFraming)
		}
		return nil, 0, false
	}
	var out []byte
	micro, off := 0, 0
	partial := false
	for !r.Done() {
		var e ragel.ChunkEvent
		n, ok, err := r.Next(raw[off:], true, &e)
		if screen != nil && off == 0 && r.Facts().LeadingSpace {
			screen.stats.mark(HTTPChunkFraming)
			screen.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
			screen.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
		}
		off += n
		if err != nil {
			break
		}
		if !ok {
			continue
		}
		switch e.Kind {
		case ragel.ChunkSize:
			line := e.Line
			if screen != nil {
				screen.observeChunkLine(line)
			}
			if line.BadSize {
				break
			}
			if line.Size == 0 {
				if screen == nil {
					return out, micro, true
				}
				continue
			}
			if line.Size <= 3 {
				micro++
			}
			remaining, space := len(raw)-off, maxBytes-len(out)
			if out == nil {
				take := int(min(line.Size, uint64(remaining), uint64(space)))
				out = screen.decodeSpace(min(remaining, maxBytes, max(take, 4096)))
			}
			partial = line.Size > uint64(min(remaining, space))
			if partial {
				if screen != nil {
					if r.Facts().BadSeparator {
						screen.stats.mark(HTTPChunkFraming)
					}
					if line.Size > uint64(remaining) {
						screen.shortChunk(raw[off:])
					}
					if remaining >= space {
						screen.stats.mark(HTTPBodyDecodeLimit)
					}
				}
				if remaining == 0 || space == 0 {
					return out, micro, true
				}
			}
		case ragel.ChunkData:
			d := e.Data
			if screen != nil && screen.regions != nil && screen.regions.source != nil {
				t := screen.regions.source
				t.chunk(t.BodyStart+d.RawStart, d.Start, d.End-d.Start)
			}
			out = append(out, raw[d.RawStart:d.RawEnd]...)
			if partial {
				return out, micro, true
			}
		case ragel.ChunkTrailer:
			screen.chunkTrailer(raw, e.Trailer)
		}
	}
	f := r.Facts()
	if screen != nil {
		if f.BadSeparator || !f.Complete {
			screen.stats.mark(HTTPChunkFraming)
		}
		if f.TrailerLimited {
			screen.stats.mark(HTTPFieldLimit)
		}
		if f.Complete && off < len(raw) {
			screen.chunkSurplus(raw[off:])
		}
	}
	return out, micro, f.Last || len(out) != 0
}

func (pb *httpParamBatch) observeChunkLine(l ragel.ChunkLine) {
	if l.BareLF {
		pb.stats.mark(HTTPChunkFraming)
		pb.wireIntegrity.smuggling |= HTTPSmuggleBareLF
		pb.wireIntegrity.recordFallback(wireAlertSmuggling, -1)
	}
	if l.Padded || l.BadExtension {
		pb.stats.mark(HTTPChunkFraming)
	}
	if l.Padded || l.BadExtension || l.BadSize || l.Digits >= 8 || l.Zeroes >= 2 {
		pb.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
		pb.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
	}
	if l.Extension && !l.BadSize {
		pb.wireIntegrity.recordFallback(wireAlertSmuggling, -1)
	}
}

// An opaque short chunk can have a tentative tail. Its fields never
// participate in the committed trailer set or in transfer decoding.
func (pb *httpParamBatch) shortChunk(fragment []byte) {
	pb.stats.mark(HTTPChunkFraming)
	var fields [8]ragel.HeaderEvent
	t, err := transferChunks.InspectTail(fragment, 0, fields[:])
	if err != nil || !t.Found {
		return
	}
	conflict := t.Empty
	for _, h := range fields[:t.Fields] {
		if forbiddenTrailer(h.ID) {
			conflict = true
			break
		}
	}
	if conflict || hasEmbeddedHTTPRequestLine(fragment) {
		pb.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
		pb.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
	}
}

func (pb *httpParamBatch) chunkSurplus(rem []byte) {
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

// Both declared and actual trailer fields use the request grammar's
// IDs. Resolve the policy with that grammar, including at package init.
var forbiddenTrailerKeys = func() (set [257]bool) {
	for _, name := range []string{
		"content-length", "transfer-encoding", "host",
		"content-type", "content-encoding", "authorization",
		"proxy-authorization", "cookie", "te",
		"trailer", "x-forwarded-for", "x-real-ip",
		"forwarded", "x-original-url", "x-rewrite-url",
		"x-override-url", "set-cookie", "x-admin",
		"x-role", "x-user", "x-http-method-override",
		"x-forwarded-host",
	} {
		id := httpplan.RequestHeaderPlan().Identify([]byte(name)).ID
		if id == 0 || set[id] {
			panic("secvec: undeclared or duplicate trailer role " + name)
		}
		set[id] = true
	}
	return
}()

func forbiddenTrailer(id uint16) bool { return forbiddenTrailerKeys[id] }

// Trailer fields are independent header regions. They cannot override the
// framing and decoding decisions already taken for this request.
func (pb *httpParamBatch) chunkTrailer(raw []byte, h ragel.HeaderEvent) {
	if !h.Valid {
		line := raw[h.Start:h.End]
		pb.stats.mark(HTTPMalformedHeader)
		pb.addBytes(LocHeader, "_raw", pb.fieldString(line), line)
		if h.Delimiter < 0 && isSimpleRecordHeaderName(trimScalar(line)) {
			pb.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
			pb.wireIntegrity.recordAlert(wireAlertSmuggling, len(pb.slots)-1, LocHeader)
		}
		return
	}
	switch h.Role {
	case httpplan.HeaderContentLength, httpplan.HeaderTransferEncoding, httpplan.HeaderHost, httpplan.HeaderContentType, httpplan.HeaderContentEncoding:
		pb.stats.mark(HTTPFramingConflict)
	}
	key, value := raw[h.NameStart:h.NameEnd], raw[h.ValueStart:h.ValueEnd]
	prev := len(pb.slots)
	pb.addBytes(LocHeader, pb.fieldString(key), pb.fieldString(value), value)
	if forbiddenTrailer(h.ID) {
		pb.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
		if len(pb.slots) > prev {
			pb.wireIntegrity.recordAlert(wireAlertSmuggling, len(pb.slots)-1, LocHeader)
		}
		return
	}
	for i := 0; i < pb.wireIntegrity.nDeclaredTr; i++ {
		if httpEqualFold(key, string(pb.wireIntegrity.declaredTr[i])) {
			return
		}
	}
	if len(pb.slots) > prev {
		pb.wireIntegrity.recordFallback(wireAlertSmuggling, len(pb.slots)-1)
	}
}

func httpEqualFold(b []byte, token string) bool {
	return len(b) == len(token) && httpHasPrefixFold(b, token)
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

func validChunkExtensions(ext []byte) bool { return ragel.ValidChunkExtensions(ext) }

func skipHTTPWhitespace(s []byte) []byte {
	for len(s) > 0 && (s[0] == ' ' || s[0] == '\t') {
		s = s[1:]
	}
	return s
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
