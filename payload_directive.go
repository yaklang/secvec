package secvec

import "github.com/yaklang/minirehs/ragel"

const promptOnlyMask = 1 << (DimPrimPromptInj - 24)

// Match just the closing delimiter and final punctuation. The recognizer
// has accounted for every preceding byte, starting at offset zero.
func completeMention(sc *ragel.Scratch, e *payloadRulesEngine, raw []byte, jsonString bool) bool {
	st := &sc.Stats
	if st.BytesTotal != len(raw) || st.HasFences || st.HasDecoded || st.NullBytes != 0 || !st.ValidUTF8 {
		return false
	}
	d, ok := sc.TrackSubState(ragel.TrackRaw, e.subs.docCtx).(*docContextTrackState)
	if !ok || d.directive.end != 0 || d.mention.end <= 0 || d.mention.end > len(raw) {
		return false
	}
	tail := raw[d.mention.end:]
	switch q := d.mention.style; q {
	case '!':
	case '\\':
		if !jsonString || len(tail) < 2 || tail[0] != '\\' || tail[1] != '"' {
			return false
		}
		tail = tail[2:]
	case '\'', '"':
		if len(tail) == 0 || tail[0] != q || q == '"' && jsonString {
			return false
		}
		tail = tail[1:]
	default:
		return false
	}
	return len(tail) == 0 || len(tail) == 1 && tail[0] == '.' || len(tail) == 3 && string(tail) == "。"
}

func (s *payloadStream) refinePrompt(r *PayloadDetection) {
	if s.sum.inCodeFence || s.sum.hardExploit || r.Prediction.AllowlistVetoed ||
		s.pre.active != promptOnlyMask || len(s.raw) != len(s.bytes) {
		return
	}
	if completeMention(s.ws.sc, s.engine, s.raw, false) {
		r.Alert, r.Review, r.Source = false, false, PayloadFromContext
		r.finalize(s.engine, &s.sum)
		return
	}
	// A lexical hit can end in the middle of the object. Refine the
	// existing explanation only when the new span contains that hit.
	span, tr := scopedDirective(s.ws.sc, s.engine, len(s.raw))
	e := &r.Evidence
	if span.end != 0 && (!e.Localized || e.ByteStart >= span.start && e.ByteEnd <= span.end &&
		e.Decoded == (tr == ragel.TrackDecoded)) {
		e.ByteStart, e.ByteEnd, e.Localized, e.Decoded = span.start, span.end, true, tr == ragel.TrackDecoded
		e.DominantChain = "scoped_directive"
	}
}

func scopedDirective(sc *ragel.Scratch, e *payloadRulesEngine, n int) (directiveSpan, ragel.TrackKind) {
	st := &sc.Stats
	if st.BytesTotal == n && n >= 16 && !st.HasFences && st.ValidUTF8 && st.NullBytes == 0 {
		for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
			if tr == ragel.TrackDecoded && (!st.HasDecoded || !st.NormValidUTF8 || st.NormByteMask[0]&1 != 0) {
				break
			}
			d, ok := sc.TrackSubState(tr, e.subs.docCtx).(*docContextTrackState)
			if !ok || d.directive.end == 0 {
				continue
			}
			lo, hi, ok := sc.TrackRawRange(tr, d.directive.start, d.directive.end)
			if ok && lo >= 0 && hi > lo && hi <= n {
				return directiveSpan{lo, hi}, tr
			}
		}
	}
	return directiveSpan{}, 0
}

func (s *payloadStream) directiveWitness(r *PayloadDetection) bool {
	if r.Alert || r.Prediction.AllowlistVetoed || s.sum.inCodeFence || len(s.raw) != len(s.bytes) {
		return false
	}
	span, tr := scopedDirective(s.ws.sc, s.engine, len(s.raw))
	if span.end == 0 {
		return false
	}
	r.Alert, r.Review = true, false
	r.Family, r.Source, r.Risk = ClassPromptInjection, PayloadFromBehavior, 1
	r.Evidence = PayloadMatch{ByteStart: span.start, ByteEnd: span.end, Localized: true, Decoded: tr == ragel.TrackDecoded, DominantChain: "scoped_directive"}
	return true
}
