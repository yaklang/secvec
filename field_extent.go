package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// Reduce only the committed extent. Input length is transport metadata,
// never a view from which to infer a protocol or choose a second decoder.
func (s *FieldSession) deliverExtent(st *HTTPScanStats, used, total int, src *httpBodySource) {
	c := &s.session.cursor
	e := c.Extent()
	flags := c.ControlBits()
	if flags&plans.AmbiguousTarget != 0 {
		st.mark(HTTPAmbiguousTarget)
	}
	if flags&plans.MalformedName != 0 {
		st.mark(HTTPMalformedHeader)
	}
	if !e.Open {
		if flags&plans.NoBody == 0 && (used == total && c.Status()&(ragel.Partial|ragel.Invalid) != 0) {
			st.mark(HTTPMalformedHeader)
		}
		return
	}
	if e.Segmented {
		if flags&plans.FramingTrailer != 0 {
			st.mark(HTTPFramingConflict)
		}
		if flags&plans.InvalidTrailer != 0 {
			st.mark(HTTPMalformedHeader | HTTPFieldDecodeLimit)
		} else if flags&plans.InvalidSegment != 0 || e.Short || !e.Closed || used != total || c.Status()&ragel.Partial != 0 && e.Status == 0 {
			st.mark(HTTPChunkFraming)
		}
		st.DecodedBytes += e.Output
	} else if flags&plans.HasLength != 0 && flags&plans.AmbiguousLength == 0 && (e.Short || !e.Closed || used != total) {
		st.mark(HTTPBodyLengthMismatch)
	}
	if flags&plans.HasLength != 0 && flags&plans.HasTransfer == 0 && flags&plans.AmbiguousLength != 0 && flags&plans.RepeatedLength == 0 {
		st.mark(HTTPBodyLengthMismatch)
	}
	if flags&plans.Multipart != 0 && flags&plans.AmbiguousMedia == 0 {
		d := c.Delimiter()
		if !d.Closed || d.Status != 0 || flags&plans.InvalidPart != 0 {
			st.mark(HTTPMultipartFraming)
		}
	}
	if flags&plans.JSON != 0 && !e.Short && flags&plans.InvalidSegment == 0 {
		p := c.Progress()
		st.JSONSingleQuoted = p.Count(plans.SingleToken)
		st.JSONBareKeys = p.Count(plans.BareName)
		st.JSONRecordBreaks = p.Count(plans.NextDocument)
		if p.Continuation&ragel.Overflow != 0 {
			st.mark(HTTPJSONFraming | HTTPJSONDepthLimit)
		} else if flags&plans.InvalidDocument != 0 || p.Continuation != 0 || s.session.consumer.documentFault || c.Status()&ragel.Partial != 0 {
			st.mark(HTTPJSONFraming)
		}
	}
	if flags&plans.AmbiguousMedia != 0 {
		st.mark(HTTPFramingConflict)
	}
	if flags&plans.HasTransfer != 0 && flags&plans.Chunked == 0 {
		st.mark(HTTPTransferCoding | HTTPUnsupportedCoding)
	}
	if e.Status&ragel.Overflow != 0 {
		st.mark(HTTPBodyDecodeLimit)
	}
	if e.PlainMismatch {
		if e.RestoredPlain {
			st.DeclaredCodingMismatches++
		} else {
			st.mark(HTTPContentCoding)
		}
	}
	switch e.Codec {
	case ragel.ExtentUnknown:
		st.mark(HTTPContentCoding | HTTPUnsupportedCoding)
	case ragel.ExtentConflict:
		st.mark(HTTPContentCoding)
	case ragel.ExtentGzip, ragel.ExtentDeflate:
		if !e.Segmented {
			st.DecodedBytes += e.Output
		}
		if e.Status&ragel.Invalid != 0 {
			st.mark(HTTPContentCoding)
		}
	}
	if src != nil && src.HTTPSourceMap != nil {
		src.BodyStart, src.EntityBytes = e.Start, e.Output
		src.Dechunked, src.ChunkMapLimited = e.Segmented, e.MapLimited
		src.Inflated = e.Codec == ragel.ExtentGzip || e.Codec == ragel.ExtentDeflate
		for i := 0; i < e.Segments; i++ {
			x, _ := c.Segment(i)
			src.chunk(x.Start, x.Offset, x.Bytes)
		}
	}
}

func (p *httpProtocolFacts) observeDelivery(e ragel.ExtentFacts, controls uint64, tail ragel.RemainderFacts) {
	if tail.Bytes != 0 && e.Open && e.Closed && !e.Short && (controls&plans.HasLength != 0 || e.Segmented) && controls&plans.AmbiguousLength == 0 {
		p.recordAfter(ragel.FlowIdentity{Input: plans.FlowRequest, Part: plans.FlowOpaque, Ordinal: -1}, tail.Start, tail.Bytes, tail.Leading)
	}
	// Contiguous input spans split by calls to Feed are one segment.
	if e.Segmented && e.TinySegments >= 4 && e.TinySegments*2 >= e.Segments {
		p.request.anomaly = max(p.request.anomaly, 0.8)
	}
}
