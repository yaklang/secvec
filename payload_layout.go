package secvec

import "github.com/yaklang/minirehs/ragel"

// Select the optional observation before scanning. Only whole records with
// viable endpoints qualify. The endpoints alone never affect a decision.
func indexLiteral(b []byte) bool {
	if len(b) < 8 || len(b) > ragel.MaxLayoutBytes || !isASCIIAlphaByte(b[0]) {
		return false
	}
	z := b[len(b)-1]
	return isASCIIAlphaByte(z) || jsonDigit(z) || z == ')'
}

// Resolve a classifier-only collision. Require the entire punctuation
// layout and the roles on both sides, with no primitive even below the
// activation threshold. A partial chain or a second view is a veto.
// Preserve the underlying prediction and any evidence for callers.
func (s *payloadStream) structuredLiteral(label string) bool {
	sc, f := s.ws.sc, &s.engine.flags
	l := sc.RawLayout()
	if l == nil || l.Count < 2 || s.pre.peak != 0 || s.pre.active != 0 {
		return false
	}
	st := &sc.Stats
	n := st.BytesTotal
	if n != len(s.raw) || n != len(s.bytes) || s.sum.dominantChainID >= 0 || !s.sum.zeroChainHits || s.sum.inCodeFence || s.sum.hasEnc || s.sum.hardExploit ||
		st.B64Len != 0 || st.HasDecoded || st.HighBytes != 0 || st.NullBytes != 0 || st.Ctrls != 0 || st.HasFences || st.CommentHits != 0 || st.RawBracketImb != 0 || st.LexUnclosedQuote ||
		sc.TrackActiveChainMask(ragel.TrackRaw) != 0 || s.vector[DimReconScannerSignal] != 0 || s.vector[DimEvasionUnicodeSplit] != 0 ||
		sc.HasFlag(f.commandAction) || sc.HasFlag(f.promptImperativeTok) || sc.HasFlag(f.hardCmdWin) || sc.HasFlag(f.hardCmdUnix) || sc.HasFlag(f.hardUnixShellTok) ||
		sc.HasFlag(f.hardSQLCore) || sc.HasFlag(f.hardSQLConfirm) || sc.HasFlag(f.doubleDash) || sc.HasFlag(f.hardXSS) || sc.HasFlag(f.highRiskSSRF) ||
		sc.HasFlag(f.oastCanaryHost) || sc.HasFlag(f.phpOpenTag) || sc.HasFlag(f.highRiskFile) || sc.HasFlag(f.computedOutput) || sc.HasFlag(f.nosqlActivePunct) ||
		sc.HasFlag(f.tmplDelims) || sc.HasFlag(f.pipeCommand) || sc.HasFlag(f.shellDelay) || sc.HasFlag(f.trailingBareShellCmd) {
		return false
	}

	t := literalLayout{s.bytes, l}
	h := &st.Freq
	if label == ClassReconScanner && n >= 24 && st.Alphas >= 10 && st.Lowers >= 3 && st.Uppers >= 2 && st.CaseFlips >= 2 && st.Digits >= 4 && h['_'] > 0 && h['-'] > 0 && t.segmentedID() {
		return true
	}
	if label == ClassSuspiciousObfusc && n >= 24 && st.Alphas >= 12 && sc.HasFlag(f.morphFormKV) && h['='] >= 2 && t.arrayPairs() {
		return true
	}
	if (label == ClassCMDi || label == ClassReconScanner) && n >= 24 && st.Alphas >= 12 && st.Digits >= 3 && h['|'] >= 2 && t.typedRecord() {
		return true
	}
	switch label {
	case ClassCMDi, ClassCodeWebShell, ClassSSRF, ClassOpenRedirect:
		return h['('] > 0 && h['['] == 1 && h[']'] == 1 && st.Alphas >= 4 && t.rangeCall()
	}
	return false
}

// Iterate at most 16 recorded boundaries, independent of token lengths.
// Punctuation comes from the raw offsets. Token contents are only probed
// at an endpoint or compared with bounded grammar terminals.
type literalLayout struct {
	raw []byte
	l   *ragel.RawLayout
}
type literalRun struct {
	text   []byte
	digits int
	after  byte // zero at EOF (NUL input was rejected above)
}

func (r literalRun) number() bool { return r.digits > 0 && r.digits == len(r.text) }
func (r literalRun) name() bool   { return len(r.text) > 0 && isASCIIAlphaByte(r.text[0]) }

func (t literalLayout) at(i int) literalRun {
	if i > int(t.l.Count) {
		return literalRun{}
	}
	a, n := 0, 0
	if i > 0 {
		a = int(t.l.Offsets[i-1]) + 1
		n = int(t.l.DigitsBefore[i-1])
	}
	if i == int(t.l.Count) {
		return literalRun{t.raw[a:], int(t.l.Digits) - n, 0}
	}
	b := int(t.l.Offsets[i])
	return literalRun{t.raw[a:b], int(t.l.DigitsBefore[i]) - n, t.raw[b]}
}

// Distinguish a long interior numeric component from digits scattered
// through ordinary words. A dot may introduce only a final version number.
func (t literalLayout) segmentedID() bool {
	words := 0
	var numeric, longWord bool
	for i := 0; i <= int(t.l.Count); i++ {
		r := t.at(i)
		if len(r.text) == 0 {
			return false
		}
		if r.number() {
			numeric = numeric || r.digits >= 4 && i > 0 && i < int(t.l.Count)
		} else {
			words++
			longWord = longWord || len(r.text)-r.digits >= 6
		}
		switch r.after {
		case '-', '_':
		case '.':
			return i+1 == int(t.l.Count) && t.at(i+1).number() && words >= 2 && numeric && longWord
		case 0:
			return words >= 2 && numeric && longWord
		default:
			return false
		}
	}
	return false
}

// Require three distinct value roles bound to named columns. No orphan
// pipe, empty value, free argument or second colon can be accounted for.
func (t literalLayout) typedRecord() bool {
	var text, integer, decimal bool
	for i := 0; i < int(t.l.Count); i++ {
		key := t.at(i)
		if !key.name() || len(key.text)-key.digits < 2 || key.after != ':' {
			return false
		}
		i++
		value := t.at(i)
		switch {
		case value.number() && value.after == '.':
			i++
			value = t.at(i)
			if !value.number() {
				return false
			}
			decimal = true
		case value.number():
			integer = true
		case len(value.text) > 0:
			text = true
		default:
			return false
		}
		if i == int(t.l.Count) {
			return text && integer && decimal
		}
		if value.after != '|' {
			return false
		}
	}
	return false
}

// Repeated bracketed bindings, including an explicit numeric subscript.
// An empty subscript alone does not distinguish a form from other syntax.
func (t literalLayout) arrayPairs() bool {
	indexed := false
	for i := 0; i+3 <= int(t.l.Count); i += 4 {
		key, index, eq, value := t.at(i), t.at(i+1), t.at(i+2), t.at(i+3)
		if !key.name() || len(key.text)-key.digits < 2 || key.after != '[' || index.after != ']' || len(eq.text) != 0 || eq.after != '=' ||
			len(value.text) < 4 || value.number() {
			return false
		}
		if index.number() {
			indexed = true
		} else if len(index.text) != 0 {
			return false
		}
		if i+3 == int(t.l.Count) {
			return i > 0 && indexed
		}
		if value.after != '&' {
			return false
		}
	}
	return false
}

// A metric series bound to a positive time span, enclosed in one or more
// named calls. Check nesting by position, since RawMaxBracketNest tracks
// the maximum for each bracket kind separately.
func (t literalLayout) rangeCall() bool {
	i, depth := 0, 0
	for {
		if !t.at(i).name() {
			return false
		}
		for t.at(i).after == '_' {
			i++
			if len(t.at(i).text) == 0 {
				return false
			}
		}
		if t.at(i).after != '(' {
			break
		}
		depth++
		i++
	}
	if depth == 0 {
		return false
	}
	if t.at(i).after == '{' {
		// Optional single quoted equality on the series, with an atomic value.
		key, eq, value, end := t.at(i+1), t.at(i+2), t.at(i+3), t.at(i+4)
		if !key.name() || key.after != '=' || len(eq.text) != 0 || eq.after != '"' || len(value.text) == 0 || value.after != '"' || len(end.text) != 0 || end.after != '}' || len(t.at(i+5).text) != 0 {
			return false
		}
		i += 5
	}
	if t.at(i).after != '[' {
		return false
	}
	span := t.at(i + 1)
	if span.after != ']' || span.digits == 0 || span.text[0] == '0' {
		return false
	}
	// All digits must precede the unit. A mix such as 1m2 is not a span.
	switch string(span.text[span.digits:]) {
	case "ms", "s", "m", "h", "d", "w", "y":
	default:
		return false
	}
	i += 2
	if len(t.at(i).text) != 0 {
		return false
	}
	if t.at(i).after == ' ' {
		i++
		switch string(t.at(i).text) {
		case "anchored", "smoothed":
		default:
			return false
		}
	}
	for ; depth > 0; depth-- {
		if t.at(i).after != ')' || len(t.at(i+1).text) != 0 {
			return false
		}
		i++
	}
	return i == int(t.l.Count)
}
