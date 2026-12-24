package secvec

import "github.com/yaklang/minirehs/ragel"

// Select the optional observation before scanning. Only whole records with
// viable endpoints qualify. The endpoints alone never affect a decision.
func indexLiteral(b []byte) bool {
	if len(b) < 5 || len(b) > ragel.MaxLayoutBytes {
		return false
	}
	z := b[len(b)-1]
	if b[0] == '$' {
		return (b[1] == '[' || b[1] == '.') && z == ']'
	}
	if !isASCIIAlphaByte(b[0]) {
		return false
	}
	if len(b) < 8 {
		return jsonDigit(z) || isASCIIAlphaByte(z) && b[len(b)-4] == '.'
	}
	return isASCIIAlphaByte(z) || jsonDigit(z) || z == ')' || z == ';' && b[len(b)-2] == ')'
}

func indexBinding(b []byte) bool {
	if len(b) < 7 || len(b) > ragel.MaxLayoutBytes {
		return false
	}
	switch b[len(b)-1] {
	case '>', '}':
		return (b[0] == '<' || b[0] == '{' || isASCIIAlphaByte(b[0])) && (httpHasSuffixFold(b, "%>") || httpHasSuffixFold(b, "}}"))
	case '"', '\'':
		return httpHasSuffixFold(b, "--'") || httpHasSuffixFold(b, "--\"")
	case '.', ';':
		return httpHasPrefixFold(b, "declare ")
	}
	return false
}

// Resolve a classifier-only collision. Require the entire punctuation
// layout and the roles on both sides, with no primitive even below the
// activation threshold. A partial chain or a second view is a veto.
// Preserve the underlying prediction and any evidence for callers.
func (s *payloadStream) structuredLiteral(label string) bool {
	sc, f := s.ws.sc, &s.engine.flags
	l := sc.RawLayout()
	if s.pre.peak != 0 || s.pre.active != 0 || !(indexLiteral(s.raw) || indexBinding(s.raw)) {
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

	if label == ClassCMDi && s.bytes[n-1] == ';' && st.Freq[';'] == 1 &&
		sc.TrackActiveChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{} &&
		(argumentLayout{s.bytes, sc.TrackRuns(ragel.TrackRaw)}).closedDataCall() {
		return true
	}
	if l == nil || l.Count == 0 {
		return false
	}
	t := literalLayout{s.bytes, l}
	h := &st.Freq
	if label == ClassCMDi && h[':'] == 1 && h['+'] == 1 && t.contactURI() {
		return true
	}
	if label == ClassReconScanner && h[':'] == 3 && n >= 25 && labelledTimestamp(s.bytes) {
		return true
	}
	switch label {
	case ClassCMDi, ClassCodeWebShell, ClassOpenRedirect:
		if h['.'] == 1 && t.displayFile() {
			return true
		}
	}
	if (label == ClassCMDi || label == ClassReconScanner) && h[','] >= 1 && t.displayNumber() {
		return true
	}
	if l.Count < 2 {
		return false
	}
	if label == ClassCMDi && h['('] == 1 && h[')'] == 1 && h['.'] == 1 && t.numberedFile() {
		return true
	}
	if (label == ClassCMDi || label == ClassOpenRedirect || label == ClassCodeWebShell) &&
		t.raw[n-1] == ')' && h['('] == 1 && sc.TrackActiveChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{} &&
		t.columnTransform() {
		return true
	}
	if (label == ClassCMDi || label == ClassCRLF) && t.raw[0] == '$' &&
		sc.TrackActiveChainWords(ragel.TrackRaw) == [ragel.DirtyChainWords]uint64{} && t.memberFilter() {
		return true
	}
	if label == ClassCMDi && (t.comparison() || t.selector() || t.typedCall() || t.columnCall()) {
		return true
	}
	if label == ClassReconScanner && n >= 24 && st.Alphas >= 10 && st.Lowers >= 3 && st.Uppers >= 2 && st.CaseFlips >= 2 && st.Digits >= 4 && h['_'] > 0 && h['-'] > 0 && t.segmentedID() {
		return true
	}
	if label == ClassSuspiciousObfusc && n >= 24 && st.Alphas >= 12 && sc.HasFlag(f.morphFormKV) && h['='] >= 2 && (t.arrayPairs() || t.memberPairs()) {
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

// A single international number, optionally followed by one plain SMS
// body. No service codes, second destination, escapes or parameters.
func (t literalLayout) contactURI() bool {
	sms := eqFoldASCII(t.at(0).text, "sms")
	if !sms && !eqFoldASCII(t.at(0).text, "tel") || t.at(0).after != ':' ||
		len(t.at(1).text) != 0 || t.at(1).after != '+' || len(t.at(2).text) == 0 || t.at(2).text[0] == '0' {
		return false
	}
	digits := 0
	for i := 2; i <= int(t.l.Count); i++ {
		r := t.at(i)
		if !r.number() {
			return false
		}
		digits += r.digits
		if r.after == '-' {
			continue
		}
		if digits < 7 || digits > 15 {
			return false
		}
		return r.after == 0 || sms && r.after == '?' && i+2 == int(t.l.Count) &&
			t.at(i+1).after == '=' && eqFoldASCII(t.at(i+1).text, "body") && t.at(i+2).name()
	}
	return false
}

// A record submitted as key[field]=literal pairs. Require a single
// owner, distinct named members and both a name and a number. Empty
// indices and numeric array positions have their own grammar.
func (t literalLayout) memberPairs() bool {
	var named, numbered bool
	for i := 0; i+3 <= int(t.l.Count); i += 4 {
		key, member, eq, value := t.at(i), t.at(i+1), t.at(i+2), t.at(i+3)
		if !key.name() || len(key.text) < 2 || key.after != '[' || string(key.text) != string(t.at(0).text) ||
			!member.name() || member.after != ']' || len(eq.text) != 0 || eq.after != '=' ||
			eqFoldASCII(member.text, "constructor") || eqFoldASCII(member.text, "prototype") ||
			eqFoldASCII(key.text, "constructor") || eqFoldASCII(key.text, "prototype") {
			return false
		}
		for j := 1; j < i; j += 4 {
			if string(t.at(j).text) == string(member.text) {
				return false
			}
		}
		if value.number() {
			numbered = true
		} else if value.name() {
			named = true
		} else {
			return false
		}
		if value.after != '&' {
			return value.after == 0 && named && numbered
		}
	}
	return false
}

// Document and image copies have a numeric suffix followed by a file
// extension. Require that entire layout and no independent command cue.
func (t literalLayout) numberedFile() bool {
	i := int(t.l.Count) - 3
	if i < 0 || !t.at(0).name() {
		return false
	}
	for j := 0; j < i; j++ {
		sep := t.at(j).after
		if j+1 == i && len(t.at(j+1).text) == 0 && (sep == ' ' || sep == '_') {
			break
		}
		if sep != '_' && sep != '-' || len(t.at(j+1).text) == 0 {
			return false
		}
	}
	copyNo, dot, ext := t.at(i+1), t.at(i+2), t.at(i+3)
	if t.at(i).after != '(' || !copyNo.number() || copyNo.after != ')' || len(dot.text) != 0 || dot.after != '.' {
		return false
	}
	return displayExtension(ext.text)
}

func displayExtension(ext []byte) bool {
	for _, suffix := range [...]string{"pdf", "txt", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "png", "gif", "jpg", "jpeg", "csv", "css", "webp"} {
		if eqFoldASCII(ext, suffix) {
			return true
		}
	}
	return false
}

// Use the indexed runs from the original scan. Every separator must
// belong to the basename. Paths, extra extensions and options cannot fit.
func (t literalLayout) displayFile() bool {
	if !t.at(0).name() {
		return false
	}
	last := int(t.l.Count)
	for i := 0; i < last-1; i++ {
		if sep := t.at(i).after; sep != '_' && sep != '-' || len(t.at(i+1).text) == 0 {
			return false
		}
	}
	return last > 0 && t.at(last-1).after == '.' && displayExtension(t.at(last).text)
}

// A label and one decimal field, or a labelled currency amount. Group
// separators are permitted only inside the currency amount.
func (t literalLayout) displayNumber() bool {
	i := t.identifierEnd(0)
	if i < 0 {
		return false
	}
	switch t.at(i).after {
	case ',':
		i++
	case ':':
		if gap, currency := t.at(i+1), t.at(i+2); len(gap.text)+len(currency.text) != 0 || gap.after != ' ' || currency.after != '$' {
			return false
		}
		i += 3
		if !t.at(i).number() || len(t.at(i).text) > 3 {
			return false
		}
		for t.at(i).after == ',' {
			i++
			if !t.at(i).number() || len(t.at(i).text) != 3 {
				return false
			}
		}
	default:
		return false
	}
	if !t.at(i).number() {
		return false
	}
	if t.at(i).after == '.' {
		i++
		if !t.at(i).number() {
			return false
		}
	}
	return i == int(t.l.Count)
}

// identifierEnd consumes an ASCII identifier starting with a letter.
// Every underscore must separate non-empty alphanumeric components.
func (t literalLayout) identifierEnd(i int) int {
	if !t.at(i).name() {
		return -1
	}
	for t.at(i).after == '_' {
		i++
		if len(t.at(i).text) == 0 {
			return -1
		}
	}
	return i
}

func (t literalLayout) at(i int) literalRun {
	if uint(i) > uint(t.l.Count) {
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

// Account for both operands and the complete comparison operator. Only
// accept a single member filter or a call with one numeric argument and a
// numeric comparator. The latter needs a fractional or unsigned literal.
// No free argument, nested evaluation or extra statement is permitted.
func (t literalLayout) comparison() bool {
	var i int
	var typed bool
	filter := t.raw[0] == '$'
	if filter {
		const member = "$[?@."
		if len(t.raw) < len(member)+4 || string(t.raw[:len(member)]) != member {
			return false
		}
		i = len(member) // Each byte of the prefix is a separator.
		if !t.at(i).name() {
			return false
		}
	} else {
		if !t.at(0).name() || t.at(0).after != '(' {
			return false
		}
		i, typed = t.numericEnd(1)
		if i < 0 || t.at(i).after != ')' || len(t.at(i+1).text) != 0 {
			return false
		}
		i++
	}
	i = t.comparatorEnd(i)
	if i < 0 {
		return false
	}
	a := t.at(i)
	switch {
	case filter && len(a.text) == 0 && (a.after == '\'' || a.after == '"'):
		if a.after != t.at(i+1).after || len(t.at(i+2).text) != 0 {
			return false
		}
		i += 2
	case filter && (string(a.text) == "true" || string(a.text) == "false" || string(a.text) == "null"):
	default:
		z, kind := t.numericEnd(i)
		if z < 0 || filter && !t.at(z).number() {
			return false
		}
		i, typed = z, typed || kind
	}
	if filter {
		return t.at(i).after == ']' && i+1 == int(t.l.Count) && len(t.at(i+1).text) == 0
	}
	return typed && i == int(t.l.Count)
}

// Return the first run of the right operand, allowing one space on
// either side. Equality requires a second sign to exclude assignments.
func (t literalLayout) comparatorEnd(i int) int {
	if t.at(i).after == ' ' {
		i++
		if len(t.at(i).text) != 0 {
			return -1
		}
	}
	next := t.at(i + 1)
	pair := len(next.text) == 0 && next.after == '='
	switch t.at(i).after {
	case '=', '!':
		if !pair {
			return -1
		}
	case '<', '>':
	default:
		return -1
	}
	i++
	if pair {
		i++
	}
	if v := t.at(i); len(v.text) == 0 && v.after == ' ' {
		i++
	}
	return i
}

// Return the last run of a number and whether it has a type marker.
func (t literalLayout) numericEnd(i int) (int, bool) {
	a := t.at(i)
	negative := len(a.text) == 0 && a.after == '-'
	if negative {
		i++
		a = t.at(i)
	}
	if !a.number() {
		if !negative && a.digits > 0 && len(a.text) == a.digits+1 && a.text[a.digits]|32 == 'u' {
			return i, true
		}
		return -1, false
	}
	if a.after == '.' {
		if !t.at(i + 1).number() {
			return -1, false
		}
		return i + 1, true
	}
	return i, false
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
