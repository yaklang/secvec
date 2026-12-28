package secvec

import "github.com/yaklang/minirehs/ragel"

// A classifier can react to the *spelling* of an encoded word even
// without a lexical match. Require an exact accounting of the bytes on
// both tracks and no evidence of a partial or complete operation. Only
// whole segments are eligible. Do not reinterpret natural language intent.
func (s *payloadStream) encodedWord(family string) bool {
	sc, f := s.ws.sc, &s.engine.flags
	st := &sc.Stats
	if family == ClassPromptInjection || s.sum.hardExploit || s.sum.inCodeFence ||
		st.BytesTotal != len(s.raw) || st.BytesTotal > summaryDecodeBytes ||
		!st.ValidUTF8 || st.HasFences || st.Ctrls != 0 || st.NullBytes != 0 || st.B64Len != 0 ||
		st.BidiMarkHits != 0 || st.LatinFoldHits != 0 || st.HTMLEntCount != 0 ||
		st.HexUniEsc != 0 || st.EvasionUnicodeHits != 0 || st.CommentHits != 0 ||
		sc.TrackActiveChainMask(ragel.TrackRaw)|sc.TrackActiveChainMask(ragel.TrackDecoded) != 0 ||
		sc.HasFlag(f.commandAction) || sc.HasFlag(f.promptImperativeTok) ||
		sc.HasFlag(f.hardSQLCore) || sc.HasFlag(f.hardSQLConfirm) ||
		sc.HasFlag(f.hardCmdUnix) || sc.HasFlag(f.hardCmdWin) || sc.HasFlag(f.hardUnixShellTok) || sc.HasFlag(f.hardXSS) {
		return false
	}
	if !st.HasDecoded {
		return family == ClassOpenRedirect && st.BytesTotal >= 12 && st.BytesTotal == 6*int(st.Freq['\\']) &&
			sc.TrackHasFlag(ragel.TrackRaw, f.escapedWord)
	}
	// The only admissible punctuation is the entire opening sequence
	// of an ATX heading, followed by whitespace and a plain title.
	if st.NormSymbols != 0 {
		if !encodedHeading(sc.NormBytes(), st) {
			return false
		}
	} else if st.NormHighBytes == 0 {
		return false
	}
	// Each percent triple consumes two extra bytes per layer. Account
	// for every contraction to exclude encoded ASCII commands, mixed
	// depths and residual escapes.
	escapes, plus := int(st.Freq['%']), int(st.Freq['+'])
	return st.NormValidUTF8 && st.NestedLayers >= 1 && st.NestedLayers <= 2 &&
		st.NormLetterBytes == st.NormHighBytes &&
		escapes > 0 && st.URLEncBytes == 3*escapes && (plus == 0 || st.QueryPlusDecoded) &&
		st.BytesTotal-st.NormLen == 2*st.NestedLayers*escapes &&
		escapes+plus == st.NormHighBytes+st.NormBlanks+st.NormSymbols &&
		st.Alphas+st.Digits+escapes+plus == st.BytesTotal &&
		st.NormAlphas+st.NormDigits+st.NormHighBytes+st.NormBlanks+st.NormSymbols == st.NormLen
}

func encodedHeading(b []byte, st *ragel.StreamStats) bool {
	n := st.NormSymbols
	if n < 1 || n > 6 || n+3 > len(b) || b[n] != ' ' || b[n+1] == ' ' || b[len(b)-1] == ' ' ||
		st.NormAlphas+st.NormLetterBytes < 2 {
		return false
	}
	for _, c := range b[:n] {
		if c != '#' {
			return false
		}
	}
	return true
}

// Only the final decision may use a placement proof. Preserve the original
// lexical evidence, category counts, vector and classifier prediction.
type labelPlacement uint8

const (
	noPlacement labelPlacement = iota
	wordList
	tagList
	caption
)

const (
	operandHints uint64 = 1<<(DimPrimCmdShellMeta-24) | 1<<(DimPrimCmdBinOS-24) | 1<<(Dim2xSubCMDiUnix-24)
	timerHints   uint64 = 1<<(DimPrimSQLFunc-24) | 1<<(Dim2xSubSQLiTimeError-24)
)

// A bare word between two separators can activate three dimensions. Require
// all three to come from a single argument-free match with an independently
// verifiable layout. A second hit, even on another track, is not explained
// unless its interval projects to exactly the same raw bytes.
func locateOperand(e *payloadRulesEngine, sc *ragel.Scratch, b []byte, active uint64) labelPlacement {
	return locateOperandSpec(&e.flags, &e.ids, sc, b, active)
}

func locateOperandSpec(f *payloadFlagIDs, ids *payloadChainIDs, sc *ragel.Scratch, b []byte, active uint64) labelPlacement {
	if active != operandHints && active != operandHints|timerHints {
		return noPlacement
	}
	s := &sc.Stats
	if s.BytesTotal != len(b) || !s.ValidUTF8 || s.HasFences || s.Ctrls != 0 || s.NullBytes != 0 ||
		s.B64Len != 0 || s.NestedLayers > 1 || s.CommentHits != 0 || s.HexUniEsc != 0 ||
		s.HTMLEntCount != 0 || s.EvasionUnicodeHits != 0 ||
		sc.HasFlag(f.hardCmdUnix) || sc.HasFlag(f.hardCmdWin) || sc.HasFlag(f.hardUnixShellTok) ||
		sc.HasFlag(f.pipeCommand) || sc.HasFlag(f.shellDelay) || sc.HasFlag(f.trailingBareShellCmd) ||
		sc.HasFlag(f.hardSQLCore) || sc.HasFlag(f.hardSQLConfirm) || sc.HasFlag(f.hardXSS) ||
		sc.HasFlag(f.highRiskFile) || sc.HasFlag(f.maskedSystemPath) || sc.HasFlag(f.tmplDelims) ||
		sc.HasFlag(f.oastCanaryHost) || sc.HasFlag(f.computedOutput) || sc.HasFlag(f.highRiskSSRF) {
		return noPlacement
	}

	const raw, decoded = ragel.TrackRaw, ragel.TrackDecoded
	tr := raw
	mask, letters, spaces, symbols := s.RawByteMask, s.Alphas, s.Spaces, s.Symbols
	if s.HasDecoded {
		if !s.NormValidUTF8 || s.NormLen == 0 || s.URLEncBytes != int(s.Freq['%'])*3 {
			return noPlacement
		}
		tr, b = decoded, sc.NormBytes()
		mask, letters, spaces, symbols = s.NormByteMask, s.NormAlphas, s.NormSpaces, s.NormSymbols
		// An inferred '+' has an alternative literal reading. It cannot
		// explain a raw hit. Only permit word spacing in a quoted record
		// when all other contractions are direct percent triples.
		if s.QueryPlusDecoded && (sc.TrackActiveChainMask(raw) != 0 || b[0] != '{' || b[len(b)-1] != '}' ||
			s.BytesTotal-s.NormLen != 2*(s.URLEncBytes/3) || s.NormSpaces < int(s.Freq['+'])) {
			return noPlacement
		}
	}
	if mask[0]&0xffffffff != 0 || mask[1]>>63 != 0 || sc.HasFlag(f.commandAction) {
		return noPlacement
	}

	// A partial time chain is sometimes an English conjunction. It is
	// eligible only in a closed caption with an alphabetic vocabulary.
	allowed := uint64(1) << ids.cmdShellExec
	timer := active&timerHints != 0
	if timer {
		if !sc.TrackHasFlag(tr, f.sqlBoolOrSelectSpace) || sc.HasFlag(f.doubleDash) || !plainCaptionMask(mask) {
			return noPlacement
		}
		allowed |= 1 << ids.sqlTimeBlind
	}
	a, z, ok := operandSpanIDs(sc, ids, tr, allowed)
	if !ok || z > len(b) || a < 3 || z <= a+4 {
		return noPlacement
	}
	if tr == decoded && sc.TrackActiveChainMask(raw) != 0 {
		left, right := sc.NormRawRange(a, z)
		i, j, ok := operandSpanIDs(sc, ids, raw, allowed)
		if !ok || i != left || j != right || j > s.BytesTotal {
			return noPlacement
		}
	}
	switch sep := b[a]; sep {
	case '|', ';':
		if timer || b[z-1] != sep || !isASCIIAlphaByte(b[a+1]) || z+3 > len(b) || !threeLetters(b, a-3) || !threeLetters(b, z) {
			return noPlacement
		}
		if tr == decoded {
			l, start := sc.NormRawRange(a, a+1)
			end, r := sc.NormRawRange(z-1, z)
			if start-l != r-end || end-start != z-a-2 {
				return noPlacement
			}
		}
		// The histogram accounts for every byte. At most one extra
		// separator is possible. The first, last and adjacent runs must
		// all have room for independent words.
		if symbols >= 2 && symbols <= 3 && letters+symbols == len(b) &&
			onlyWordSeparators(mask, sep) && threeLetters(b, 0) && threeLetters(b, len(b)-3) {
			return wordList
		}
		// Nested labels require a property boundary and a further
		// repeated separator outside the matched interval.
		if b[0] == '{' && b[len(b)-1] == '}' && tagNeighbors(b, a, z, sep) {
			return tagList
		}
	case '&':
		if b[a-1] != ' ' || b[a+1] != ' ' || !isASCIIAlphaByte(b[a+2]) ||
			spaces < 4 || letters < 16 || !captionPrefix(b, a-1) {
			return noPlacement
		}
		object := b[0] == '{' && b[len(b)-1] == '}' || b[0] == '[' && b[len(b)-1] == ']'
		if b[z-1] == '"' && object && z < len(b) && (b[z] == ',' || b[z] == '}') {
			return caption
		}
		if b[z-1] == ' ' && z+2 < len(b) && b[z] == '|' && b[z+1] == ' ' &&
			(object || plainCaptionMask(mask) && symbols <= 4) && captionSuffix(b, z+2, object) {
			return caption
		}
	}
	return noPlacement
}

func operandSpan(sc *ragel.Scratch, e *payloadRulesEngine, tr ragel.TrackKind, allowed uint64) (int, int, bool) {
	return operandSpanIDs(sc, &e.ids, tr, allowed)
}

func operandSpanIDs(sc *ragel.Scratch, ids *payloadChainIDs, tr ragel.TrackKind, allowed uint64) (int, int, bool) {
	id := ids.cmdShellExec
	if sc.TrackActiveChainMask(tr)&^allowed != 0 || sc.TrackChainHits(tr, id) != 1 ||
		sc.TrackUnfencedHits(tr, id) != 1 || sc.TrackChainHits(tr, ids.sqlTimeBlind) != 0 {
		return 0, 0, false
	}
	p, ok := sc.TrackChainPositions(tr)
	a, z := sc.TrackUnfencedSpan(tr, id)
	return int(a), int(z), ok && !p.Incomplete && p.Count == 1 && p.FirstFrom == a && p.FirstTo == z
}

const latinMask uint64 = (0x3ffffff << 1) | (0x3ffffff << 33)

func onlyWordSeparators(mask [4]uint64, sep byte) bool {
	mask[sep>>6] &^= uint64(1) << (sep & 63)
	return mask[0] == 0 && mask[1]&^latinMask == 0 && mask[2]|mask[3] == 0
}

func plainCaptionMask(mask [4]uint64) bool {
	return mask[0]&^(uint64(1)<<' '|1<<'&') == 0 && mask[1]&^(latinMask|1<<('|'&63)) == 0 && mask[2]|mask[3] == 0
}

func threeLetters(b []byte, i int) bool {
	return isASCIIAlphaByte(b[i]) && isASCIIAlphaByte(b[i+1]) && isASCIIAlphaByte(b[i+2])
}

// Probe only the immediate neighbors of the hit. None of these checks
// parses a second document or walks an unbounded token.
func tagNeighbors(b []byte, a, z int, sep byte) bool {
	left := a - 3
	for left > 0 && a-left < 24 && isASCIIAlphaByte(b[left-1]) {
		left--
	}
	if left < 4 || b[left-1] != '"' || b[left-2] != ':' || b[left-3] != '"' || !isASCIIAlphaByte(b[left-4]) {
		return false
	}
	right := z + 3
	for right < len(b) && right-z < 24 && isASCIIAlphaByte(b[right]) {
		right++
	}
	return right+4 <= len(b) && b[right] == sep && threeLetters(b, right+1)
}

// Two adjacent words, with ordinary word spacing or a list comma.
// The separator immediately preceding the match is outside this span.
func captionPrefix(b []byte, end int) bool {
	// A comma before the conjunction requires another comma between
	// the two preceding words, with the same single-space separator.
	serial := end > 0 && b[end-1] == ','
	if serial {
		end--
	}
	for k := 0; k < 2; k++ {
		start := end
		for start > 0 && end-start < 32 && isASCIIAlphaByte(b[start-1]) {
			start--
		}
		if end-start < 2 || start > 0 && b[start-1] != ' ' && b[start-1] != '"' {
			return false
		}
		if k == 1 {
			return true
		}
		if start == 0 || b[start-1] != ' ' {
			return false
		}
		end = start - 1
		if end > 0 && b[end-1] == ',' {
			end--
		} else if serial {
			return false
		}
	}
	return false
}

// A separated suffix must close as words. Preserve a prospective
// operation followed by arguments, metacharacters or an open-ended tail.
func captionSuffix(b []byte, start int, quoted bool) bool {
	run := 0
	for i := start; i < min(len(b), start+48); i++ {
		switch x := b[i]; {
		case isASCIIAlphaByte(x):
			run++
		case x == ' ' && run >= 2:
			run = 0
		case quoted && run >= 2:
			// A single JSON newline escape may terminate the label.
			// Never skip a literal line break or text after the escape.
			if x == '\\' && i+1 < len(b) && b[i+1] == 'n' {
				i += 2
			}
			return i+1 < len(b) && b[i] == '"' && (b[i+1] == ',' || b[i+1] == '}')
		default:
			return false
		}
	}
	return !quoted && len(b)-start <= 48 && run >= 2
}
