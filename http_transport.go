package secvec

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// HTTPChunkObservation includes the protocol outcome and the screening
// issues. An available prefix alone cannot prove that the frame ended.
type HTTPChunkObservation struct {
	plans.ChunkProjection
	Stats HTTPScanStats
}

// ObserveHTTPChunks runs a single independent transfer observation. A
// positive field limit enables the bounded region accounting for trailers.
// Live requests subscribe inside the transport path, without replay.
func ObserveHTTPChunks(raw []byte, maxBytes, fields int) HTTPChunkObservation {
	var pb httpParamBatch
	if maxBytes <= 0 {
		maxBytes = maxDeobfuscatedHTTPBodyBytes
	}
	if fields > 0 {
		pb.regions = &httpRegionBudget{screen: true, maxFields: fields, maxBytes: maxBytes, decodeBytes: maxBytes}
	}
	pb.init()
	v := projectHTTPChunks(raw, maxBytes, &pb)
	return HTTPChunkObservation{ChunkProjection: v, Stats: pb.stats}
}

func readHTTPChunks(raw []byte, maxBytes int, screen *httpParamBatch) ([]byte, int, bool) {
	v := projectHTTPChunks(raw, maxBytes, screen)
	return v.Prefix, v.Micro, v.Available
}

func projectHTTPChunks(raw []byte, maxBytes int, screen *httpParamBatch) plans.ChunkProjection {
	if screen == nil {
		return plans.ReadChunks(raw, maxBytes, nil)
	}
	hooks := plans.ChunkObserver{
		Reserve: screen.decodeSpace,
		Size:    screen.observeChunkLine,
		Leading: func() {
			screen.stats.mark(HTTPChunkFraming)
			screen.wireIntegrity.smuggling |= HTTPSmuggleTEObfuscated
			screen.wireIntegrity.recordAlert(wireAlertSmuggling, -1, LocBody)
		},
		Short:   func(at int) { screen.shortChunk(raw[at:]) },
		Trailer: func(h ragel.PropertyEvent) { screen.chunkTrailer(raw, h) },
	}
	if screen.regions != nil && screen.regions.source != nil {
		t := screen.regions.source
		hooks.Data = func(d ragel.GrammarSpan) { t.chunk(t.BodyStart+d.RawStart, d.Start, d.End-d.Start) }
	}
	v := plans.ReadChunks(raw, maxBytes, &hooks)
	f := v.Facts
	if f.BadSeparator || (!f.Complete && !v.Partial) {
		screen.stats.mark(HTTPChunkFraming)
	}
	if v.Limited {
		screen.stats.mark(HTTPBodyDecodeLimit)
	}
	if f.TrailerLimited {
		screen.stats.mark(HTTPFieldLimit)
	}
	if f.Complete && v.Consumed < len(raw) {
		screen.chunkSurplus(raw[v.Consumed:])
	}
	return v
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
	var fields [8]ragel.PropertyEvent
	t, err := plans.RequestChunks().InspectTail(fragment, 0, fields[:])
	if err != nil || !t.Found {
		return
	}
	conflict := t.Empty
	for _, h := range fields[:t.Fields] {
		if plans.ForbiddenTrailer(h.ID) {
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
			pb.addWholeValue(LocBody, "_smuggled", pb.fieldString(surplus), surplus)
			if len(pb.slots) > prev {
				pb.wireIntegrity.recordEmbeddedSmuggle(len(pb.slots)-1, LocBody)
			}
		}
	}
}

// Trailer fields are independent header regions. They cannot override the
// framing and decoding decisions already taken for this request.
func (pb *httpParamBatch) chunkTrailer(raw []byte, h ragel.PropertyEvent) {
	if !h.Valid {
		line := raw[h.Start:h.End]
		pb.stats.mark(HTTPMalformedHeader)
		pb.addWholeValue(LocHeader, "_raw", pb.fieldString(line), line)
		if h.Delimiter < 0 && isSimpleRecordHeaderName(trimScalar(line)) {
			pb.wireIntegrity.smuggling |= HTTPSmuggleTrailerFraming
			pb.wireIntegrity.recordAlert(wireAlertSmuggling, len(pb.slots)-1, LocHeader)
		}
		return
	}
	switch h.Role {
	case plans.HeaderContentLength, plans.HeaderTransferEncoding, plans.HeaderHost, plans.HeaderContentType, plans.HeaderContentEncoding:
		pb.stats.mark(HTTPFramingConflict)
	}
	key, value := raw[h.NameStart:h.NameEnd], raw[h.ValueStart:h.ValueEnd]
	prev := len(pb.slots)
	pb.addWholeValue(LocHeader, pb.fieldString(key), pb.fieldString(value), value)
	if plans.ForbiddenTrailer(h.ID) {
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

func hasGzipHeader(raw []byte) bool { return plans.BodyPrefix(raw) == plans.CodingGzip }

// decodeContent handles a declared coding, or an undeclared but recognizable
// stream. Never infer prior decompression from text that looks plausible.
func (pb *httpParamBatch) decodeContent(raw, coding []byte) ([]byte, bool) {
	opts := pb.regions
	if opts.contentDecoded || (opts.rpc != 0 && len(coding) == 0) {
		return raw, false
	}
	var result httpDecoded
	hints := plans.BodyCoding(raw, coding, true)
	switch {
	case len(coding) == 0:
		switch {
		case hints.Prefix == plans.CodingGzip:
			result = pb.readHTTPGzip(raw, opts.decodeBytes, true)
		case hints.Prefix == plans.CodingDeflate:
			result = pb.readHTTPDeflate(raw, opts.decodeBytes)
		default:
			return raw, false
		}
		// Magic alone does not prove a coding. Preserve ordinary text
		// that shares two leading bytes with zlib.
		if !result.usable() && hints.Prefix != plans.CodingGzip {
			return raw, false
		}
	case hints.Declared == plans.CodingIdentity:
		return raw, false
	case hints.Declared == plans.CodingGzip:
		if opts.framing.RecoverPlaintextCoding && hints.Prefix != plans.CodingGzip && isRecognizablePlaintextContainer(raw, opts.declaredCT) {
			pb.stats.DeclaredCodingMismatches++
			return raw, false
		}
		// A record exporter can transcode the gzip header and payload
		// together. Validate the entire stream, including CRC and size,
		// through the same bounded inflater as the original wire path.
		if opts.framing.RestoreLatin1Binary && !opts.framing.WireMessage && pb.stats.Issues == 0 &&
			len(raw) <= opts.decodeBytes && hints.Prefix == plans.CodingRestoredGzip {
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
	case hints.Declared == plans.CodingDeflate:
		if opts.framing.RecoverPlaintextCoding && hints.Prefix != plans.CodingDeflate && isRecognizablePlaintextContainer(raw, opts.declaredCT) {
			pb.stats.DeclaredCodingMismatches++
			return raw, false
		}
		result = pb.readHTTPDeflate(raw, opts.decodeBytes)
	default:
		if opts.framing.RecoverPlaintextCoding && hints.Declared == plans.CodingOther &&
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

// HTTPBodyPrefix reports the available bytes independently of decoding
// completeness. Data aliases the original input when no prefix was decoded.
type HTTPBodyPrefix struct {
	Data    []byte
	Decoded bool
	Issue   HTTPScanIssue
}

// ReadHTTPBodyPrefix decodes a bounded prefix of an isolated body. A
// nonpositive budget selects the default dissection budget. Callers that
// require a complete value must check Issue as well as Decoded.
func ReadHTTPBodyPrefix(raw, encoding []byte, limit int) HTTPBodyPrefix {
	return readBodyPrefix(raw, encoding, limit, false)
}
func readBodyPrefix(raw, encoding []byte, limit int, response bool) (v HTTPBodyPrefix) {
	v.Data = raw
	if len(raw) < 2 {
		return
	}
	if limit <= 0 {
		limit = maxDeobfuscatedHTTPBodyBytes
	}
	hints := plans.BodyCoding(raw, encoding, false)
	if response && len(encoding) == 0 && hints.Prefix != plans.CodingGzip {
		return
	}
	kinds := hints.Prefix | hints.Declared
	if kinds&plans.CodingGzip != 0 {
		d := (*httpParamBatch)(nil).readHTTPGzip(raw, limit, false)
		if len(d.data) > 0 {
			return HTTPBodyPrefix{Data: d.data, Decoded: true, Issue: d.issue}
		}
		v.Issue |= d.issue
	}
	if kinds&plans.CodingDeflate != 0 {
		d := (*httpParamBatch)(nil).readHTTPDeflate(raw, limit)
		if len(d.data) > 0 {
			return HTTPBodyPrefix{Data: d.data, Decoded: true, Issue: v.Issue | d.issue}
		}
		v.Issue |= d.issue
	}
	return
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
		n, err := r.Read(buf[:min(len(buf)-1, remaining)+1])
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
