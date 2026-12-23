//go:build minirehs_regions

package secvec

import (
	"bytes"
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

const maxHTMLExampleBytes = 512

var htmlExampleBuffer = sync.Pool{New: func() any { return new([3 * maxHTMLExampleBytes]byte) }}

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
	if !form && !(f.loc == LocBody && m.container == httpJSON) ||
		m.component != httpValueOnly || m.filename || m.identifier || m.noTrack || m.broken || m.conflict || m.truncated || m.overflow ||
		m.invalidEscapes != 0 || len(raw) > 3*maxHTMLExampleBytes || !isFullFieldScan(raw, f, m, st) ||
		!st.ValidUTF8 || st.HTMLEntCount != 0 || st.HasFences || st.CommentHits != 0 || st.NullBytes != 0 || st.HexUniEsc != 0 || st.BidiMarkHits != 0 {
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
		ok = plainHTML(view) != ""
	}
	clear(buf[:len(raw)])
	htmlExampleBuffer.Put(buf)
	return ok && len(view) <= maxHTMLExampleBytes
}
