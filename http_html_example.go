//go:build minirehs_regions

package secvec

import (
	"bytes"
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

var htmlExampleBuffer = sync.Pool{New: func() any { return new([3 * maxHTMLExampleBytes]byte) }}

// Some unkeyed fragments contain a literal '='. Only accept one
// contiguous pair in its original frame, never a reconstructed string.
func completeFormPair(raw []byte, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	return m.component == httpPair && !m.unfolded && (f.loc == LocQuery || f.loc == LocBody && m.container == httpForm) &&
		len(raw) == st.BytesTotal && len(raw) == len(f.name)+1+len(f.value) &&
		len(f.name) > 0 && len(f.value) > 0 && raw[len(f.name)] == '='
}

// Reconstruct one complete application value. The normalized search
// track can remove syntax and must never be used to prove a benign field.
func verifiedHTMLExample(raw []byte, f httpParamRef, m *httpFieldMeta, sc *ragel.Scratch) bool {
	st := &sc.Stats
	// Exclude unrelated markup before acquiring a transport buffer.
	// A normalized prefix can only select the verifier, never prove the value.
	if !htmlExamplePrefix(raw) && !(st.HasDecoded && htmlExamplePrefix(sc.NormBytes())) {
		return false
	}
	form := f.loc == LocQuery || f.loc == LocBody && m.container == httpForm
	full := m.component == httpValueOnly && isFullFieldScan(raw, f, m, st) || completeFormPair(raw, f, m, st)
	if m.pagePart {
		return f.loc == LocBody && m.container == httpMultipart && m.fileContent && full &&
			m.semanticValue() && !m.filename && !m.literal && !m.unstable && !m.residual && m.layers == 0 &&
			m.invalidEscapes == 0 && !st.HasDecoded && st.ValidUTF8 && !st.HasFences &&
			len(raw) <= maxHTMLExampleBytes && plainHTML(raw) == "page"
	}
	if !form && !(f.loc == LocBody && m.container == httpJSON) ||
		!full || m.filename || m.identifier || m.noTrack || m.broken || m.conflict || m.truncated || m.overflow ||
		m.invalidEscapes != 0 || len(raw) > 3*maxHTMLExampleBytes ||
		!st.ValidUTF8 || st.HTMLEntCount != 0 || st.HasFences || st.CommentHits != 0 || st.NullBytes != 0 || st.BidiMarkHits != 0 ||
		st.HexUniEsc != 0 && (form || st.HexUniEsc != st.JSONASCIIEscapes) {
		return false
	}
	if form && bytes.IndexAny(raw, "%+") < 0 || !form && bytes.IndexByte(raw, '\\') < 0 {
		if len(raw) > maxHTMLExampleBytes {
			return false
		}
		return plainHTML(raw) != ""
	}
	buf := htmlExampleBuffer.Get().(*[3 * maxHTMLExampleBytes]byte)
	var view []byte
	var ok bool
	if form {
		view, ok = singlePercentDecodeUTF8(raw, true, buf[:0])
	} else {
		view, ok = unescapeJSONFieldView(raw, buf[:0])
	}

	if ok && len(view) <= maxHTMLExampleBytes {
		// A JSON encoder may escape all angle brackets in a complete
		// page. Require a uniform spelling and reject any other Unicode
		// unit. The strict decoder has already checked identifiers.
		if st.HexUniEsc != 0 && pagePrefix(view) {
			ok = st.RawByteMask[0]&(1<<'<'|1<<'>') == 0 && plainHTMLRecord(view, st.HexUniEsc) != ""
		} else {
			kind := plainHTML(view)
			ok = kind != "" && (st.HexUniEsc == 0 || kind == "component")
		}
	}
	clear(buf[:len(raw)])
	htmlExampleBuffer.Put(buf)
	return ok && len(view) <= maxHTMLExampleBytes
}
