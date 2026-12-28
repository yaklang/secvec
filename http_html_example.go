//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// Some unkeyed fragments contain a literal '='. Only accept one
// contiguous pair in its original frame, never a reconstructed string.
func completeFormPair(raw []byte, f httpParamRef, m *httpFieldMeta, st *ragel.StreamStats) bool {
	return m.component == httpPair && !m.unfolded && (f.loc == LocQuery || f.loc == LocBody && m.container == httpForm) &&
		len(raw) == st.BytesTotal && len(raw) == len(f.name)+1+len(f.value) &&
		len(f.name) > 0 && len(f.value) > 0 && raw[len(f.name)] == '='
}

// Reconstruct one complete application value. The normalized search
// track can remove syntax and must never be used to prove a benign field.
var httpHTMLExampleRejectMask = func() *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask([]ragel.LiteralBit{
		{Bit: 0, Text: "<svg"}, {Bit: 0, Text: "<iframe"}, {Bit: 0, Text: "<img"},
		{Bit: 0, Text: "<embed"}, {Bit: 0, Text: "<object"}, {Bit: 0, Text: "<applet"},
		{Bit: 0, Text: "<style"}, {Bit: 0, Text: "<video"}, {Bit: 0, Text: "<audio"},
		{Bit: 0, Text: "<math"}, {Bit: 0, Text: "<details"}, {Bit: 0, Text: "<marquee"},
		{Bit: 0, Text: "<base"}, {Bit: 0, Text: "<!entity"}, {Bit: 0, Text: "<![cdata["},
		{Bit: 0, Text: "javascript:"}, {Bit: 0, Text: "vbscript:"}, {Bit: 0, Text: "data:text/html"},
	})
	if err != nil {
		panic(err)
	}
	return m
}()

func (w *HTTPRegionWorkspace) verifiedHTMLExample(out ragel.RegionOutput, st *ragel.StreamStats, acts ragel.ActionFacts, f httpParamRef, m *httpFieldMeta) bool {
	rawWidth := out.Width()
	if rawWidth < 24 || rawWidth > 3*maxHTMLExampleBytes {
		return false
	}
	form := f.loc == LocQuery || f.loc == LocBody && m.container == httpForm
	full := m.component == httpValueOnly && isFullFieldScanMeta(rawWidth, f, m, st) || completeFormPairMeta(rawWidth, f, m, st)
	if m.pagePart {
		if !(f.loc == LocBody && m.container == httpMultipart && m.fileContent && full &&
			m.semanticValue() && !m.filename && !m.literal && !m.unstable && !m.residual && m.layers == 0 &&
			m.invalidEscapes == 0 && !st.HasDecoded && st.ValidUTF8 && !st.HasFences && rawWidth <= maxHTMLExampleBytes) {
			return false
		}
		mf, ok := out.EvalTagMarkupDoc(ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxHTMLExampleBytes}, httpMarkupDocPlan)
		return ok && mf.ClosedHTMLDoc && !mf.HasBodyTagAttr
	}
	if !form && !(f.loc == LocBody && m.container == httpJSON) ||
		!full || m.filename || m.identifier || m.noTrack || m.broken || m.conflict || m.truncated || m.overflow ||
		m.invalidEscapes != 0 ||
		!st.ValidUTF8 || st.HTMLEntCount != 0 || st.HasFences || st.CommentHits != 0 || st.NullBytes != 0 || st.BidiMarkHits != 0 ||
		st.HexUniEsc != 0 && (form || st.HexUniEsc != st.JSONASCIIEscapes) {
		return false
	}
	vs := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxHTMLExampleBytes}
	if form && st.RawByteMask[0]&(1<<'%'|1<<'+') != 0 {
		vs = ragel.ViewSpec{Kind: ragel.ViewPercent, Percent: viewPctFormUTF8, MaxBytes: 3 * maxHTMLExampleBytes}
	} else if !form && maskHas(&st.RawByteMask, '\\') {
		vs = ragel.ViewSpec{Kind: ragel.ViewJSON, JSONStrict: true, MaxBytes: 3 * maxHTMLExampleBytes}
	} else if rawWidth > maxHTMLExampleBytes {
		return false
	}
	mf, ok := out.EvalTagMarkupDoc(vs, httpMarkupDocPlan)
	if !ok {
		return false
	}
	if rej, okR := out.MatchViewMask(vs, httpHTMLExampleRejectMask); okR && (rej[0]|rej[1]) != 0 {
		return false
	}
	validDoc := mf.ClosedHTMLDoc && !mf.HasBodyTagAttr
	validComp := mf.ClosedComponent && !mf.HasJSXCallNoArrow && mf.JSXEventCount <= 1 && !(mf.HasJSXEventAttr && mf.HasPlainClassAttr)
	if !(validDoc || mf.ClosedHTMLForm || mf.ClosedSchemaJSON || validComp) {
		return false
	}
	if st.HexUniEsc != 0 {
		if validDoc {
			return st.RawByteMask[0]&(1<<'<'|1<<'>') == 0
		}
		return validComp
	}
	return true
}
