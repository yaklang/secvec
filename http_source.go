package secvec

import (
	"sort"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPFieldSpan is a half-open byte interval. A zero-length span means
// unavailable. No bytes are retained.
type HTTPFieldSpan struct {
	Start, End int
}

// HTTPFieldOffsets locates a field without looking up its text. Wire
// refers to the supplied request. Entity refers to the body after transfer,
// content, charset and JSON envelope decoding, before trimming or field
// parsing. Offsets survive positional '+' substitution. A generated value or a further
// transformation inside a MIME part or RPC message may have neither.
type HTTPFieldOffsets struct {
	Wire, Entity HTTPFieldSpan
	// When an argument proof required field decoding, record the
	// transformation separately from the coordinate system of the
	// resulting HTTPBehaviorEvidence. Zero values do not imply that
	// no other decoder was active.
	ArgumentEncoding ragel.FieldEncoding
	ArgumentChanges  uint32
}

// HTTPChunkSpan maps the payload bytes of a chunk into the supplied
// request, before any content or charset decoding. Size lines, chunk
// extensions, separators and trailers are excluded.
type HTTPChunkSpan struct {
	WireStart, TransferStart, Bytes int
}

// HTTPSourceMap is optional caller-owned trace storage. Treat its fields
// as read-only until the next use. A mapping describes visited bytes,
// never completeness. Check the detector's coverage issues separately.
type HTTPSourceMap struct {
	Fields []HTTPFieldOffsets // indexed by HTTPRegion.Index
	Chunks []HTTPChunkSpan
	// BodyStart is -1 if the boundary was unavailable. EntityBytes can
	// describe a decoded prefix when an input or work limit was reached.
	BodyStart, EntityBytes          int
	Dechunked, Inflated, Transcoded bool
	// Base64JSONBytes counts bytes before decoding a Base64 JSON
	// envelope. Entity offsets point into the decoded document.
	Base64JSONBytes int
	// TrustedContent records the caller's assertion about upstream
	// decoding. The wire coordinate system always starts at the bytes
	// actually supplied to the detector.
	TrustedContent bool
	// A long sequence of small chunks cannot grow metadata indefinitely.
	// Earlier mapped ranges stay valid. Later offsets remain unavailable.
	ChunkMapLimited bool
}

// MaxHTTPChunkSpans bounds the retained entity-to-wire chunk map.
const MaxHTTPChunkSpans = 256

// The entity is borrowed only while the batch is being visited.
type httpBodySource struct {
	*HTTPSourceMap
	entity []byte
}

func (t *httpBodySource) chunk(wire, transfer, n int) {
	if n <= 0 {
		return
	}
	if len(t.Chunks) == MaxHTTPChunkSpans {
		t.ChunkMapLimited = true
		return
	}
	t.Chunks = append(t.Chunks, HTTPChunkSpan{wire, transfer, n})
}

// WireRangesInto appends exact request intervals for a nonempty range
// relative to the scanned field. A field can cross chunk boundaries.
// On failure dst is returned unchanged. Inflated and transcoded bodies
// have no bytewise inverse here. Use the entity offsets in that case.
// For Base64 JSON, ranges cover the sextets contributing to these bytes.
// Adjacent ranges can share a sextet and exclude terminal padding.
func (m *HTTPSourceMap) WireRangesInto(index int, within HTTPFieldSpan, dst []HTTPFieldSpan) ([]HTTPFieldSpan, bool) {
	if m == nil || uint(index) >= uint(len(m.Fields)) || within.Start < 0 || within.End <= within.Start {
		return dst, false
	}
	f := m.Fields[index]
	if s := f.Wire; s.Start >= 0 && within.End <= s.End-s.Start {
		return append(dst, HTTPFieldSpan{s.Start + within.Start, s.Start + within.End}), true
	}
	s := f.Entity
	if m.Inflated || m.Transcoded || s.Start < 0 || s.End <= s.Start || s.End > m.EntityBytes || within.End > s.End-s.Start {
		return dst, false
	}
	start, end := s.Start+within.Start, s.Start+within.End
	if n := m.Base64JSONBytes; n != 0 {
		if n < 4 || n%4 != 0 || m.EntityBytes > n/4*3 || m.EntityBytes <= n/4*3-3 {
			return dst, false
		}
		// floor(8*start/6), ceil(8*end/6) without overflowing int.
		start, end = start+start/3, end+(end+2)/3
		if !m.Dechunked {
			if m.BodyStart < 0 || m.BodyStart > int(^uint(0)>>1)-n {
				return dst, false
			}
			return append(dst, HTTPFieldSpan{m.BodyStart + start, m.BodyStart + end}), true
		}
	} else if !m.Dechunked {
		return dst, false
	}
	chunks := m.Chunks
	if len(chunks) == 0 {
		return dst, false
	}
	last := chunks[len(chunks)-1]
	if end > last.TransferStart+last.Bytes {
		return dst, false
	}
	i := sort.Search(len(chunks), func(i int) bool {
		c := chunks[i]
		return c.TransferStart+c.Bytes > start
	})
	out := dst
	for ; i < len(chunks) && start < end; i++ {
		c := chunks[i]
		if start < c.TransferStart || c.Bytes <= 0 {
			return dst, false
		}
		stop := min(end, c.TransferStart+c.Bytes)
		base := c.WireStart + (start - c.TransferStart)
		out = append(out, HTTPFieldSpan{base, base + (stop - start)})
		start = stop
	}
	if start != end {
		return dst, false
	}
	return out, true
}
