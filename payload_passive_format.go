package secvec

import (
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// These grammars explain shape-only predictions. The model's own high
// score is not independent lexical support. Preserve the prediction and
// veto this interpretation on any primitive or partial chain.
var passiveFormatClassifier = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		// Bit 0: slotPattern
		`(?i:(?:[a-z][a-z0-9_.-]{1,18} +)?(?:format|pattern|template): +\{\}(?: +[-:/,] +\{\}){1,15})`,
		// Bit 1: logRecord
		`<[0-9]{1,3}>[0-9]{4}-[01][0-9]-[0-3][0-9][ T][0-2][0-9]:[0-5][0-9]:[0-5][0-9] [a-zA-Z0-9_.-]+ [a-zA-Z0-9_-]+: (?:[a-zA-Z]+ ){1,5}[a-zA-Z_]+=[a-zA-Z0-9_-]+`,
	}, 512)
	if err != nil {
		panic(err)
	}
	return c
}()

var fieldPatternTailClassifier = func() *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier([]string{
		` *\^\[[a-zA-Z0-9_-]{1,48}\](?:[+*?]|\{[0-9]{1,3}(?:,[0-9]{1,3})?\})?\$`,
	}, 512)
	if err != nil {
		panic(err)
	}
	return c
}()

func matchFieldPattern(b []byte) bool {
	// ^(?:[\p{L}0-9 _-]{2,24}[:：] *)\^\[[a-zA-Z0-9_-]{1,48}\](?:[+*?]|\{[0-9]{1,3}(?:,[0-9]{1,3})?\})?\$$
	runes := 0
	i := 0
	for i < len(b) {
		r, sz := utf8.DecodeRune(b[i:])
		if r == ':' || r == '：' {
			if runes < 2 || runes > 24 {
				return false
			}
			return fieldPatternTailClassifier.Classify(b[i+sz:]) != 0
		}
		if runes >= 24 {
			return false
		}
		if !(r == ' ' || r == '_' || r == '-' || (r >= '0' && r <= '9') || unicode.IsLetter(r)) {
			return false
		}
		runes++
		i += sz
	}
	return false
}

func (s *payloadStream) passiveFormat(family string) bool {
	if family != ClassCMDi && family != ClassCodeWebShell && family != ClassSuspiciousObfusc {
		return false
	}
	sc := s.ws.sc
	st := &sc.Stats
	if s.pre.peak != 0 || s.pre.active != 0 || s.sum.hardExploit || s.sum.inCodeFence ||
		s.sum.dominantChainID >= 0 || !s.sum.zeroChainHits || len(s.raw) != len(s.bytes) ||
		st.BytesTotal != len(s.raw) || st.BytesTotal < 5 || st.BytesTotal > maxNumericView ||
		!st.ValidUTF8 || st.Ctrls != 0 || st.NullBytes != 0 || st.HasFences || st.CommentHits != 0 ||
		st.B64Len != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 || st.BidiMarkHits != 0 ||
		st.EvasionUnicodeHits != 0 || st.LatinFoldHits != 0 || s.ws.mathFoldCount != 0 ||
		sc.TrackActiveChainWords(ragel.TrackRaw) != [ragel.DirtyChainWords]uint64{} {
		return false
	}
	b := s.raw
	if st.HasDecoded {
		if st.NestedLayers != 1 || st.URLEncBytes == 0 || st.QueryPlusDecoded ||
			st.BytesTotal-st.NormLen != 2*int(st.Freq['%']) ||
			sc.TrackActiveChainWords(ragel.TrackDecoded) != [ragel.DirtyChainWords]uint64{} {
			return false
		}
		var buf [maxNumericView]byte
		v, ok := singlePercentDecodeUTF8(b, false, buf[:0])
		if !ok || len(v) != st.NormLen {
			return false
		}
		// Distinguish references to DOM roots from invoking a method,
		// and a pair of initials from two executable words.
		return family == ClassCodeWebShell && (string(v) == "$(document)" || string(v) == "$(window)" || string(v) == "$(this)") ||
			family == ClassSuspiciousObfusc && len(v) == 5 && string(v[1:4]) == " & " && isASCIIAlphaByte(v[0]) && isASCIIAlphaByte(v[4])
	}
	return family == ClassCMDi && (st.Backslashes == 0 && sc.TrackReg(ragel.TrackRaw, s.engine.regs.graphVariable) == graphSelectionOnly ||
		b[len(b)-1] == '$' && matchFieldPattern(b) ||
		b[len(b)-1] == '}' && passiveFormatClassifier.Classify(b)&1 != 0 ||
		b[0] == '<' && passiveFormatClassifier.Classify(b)&2 != 0)
}
