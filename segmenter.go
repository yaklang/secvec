package secvec

// SegmentKind classifies the syntactic boundary origin of a zero-copy segment span.
type SegmentKind uint8

const (
	SegKindPlain         SegmentKind = iota
	SegKindMarkdownFence             // Segment inside ``` or ~~~ code fence
	SegKindHTMLCodeBlock             // Segment inside <pre>...</pre> or <code>...</code>
	SegKindParagraph                 // Natural prose paragraph separated by \n\n
	SegKindCodeStatement             // Quote- & bracket-safe JS/JSON/code statement boundary
)

const (
	singleSegmentFastThreshold = 1536
	defaultTargetSegmentBytes  = 2048
	defaultHardMaxSegmentBytes = 4096
)

// SegmentSpan represents a zero-copy byte range [Start, End) within raw input bytes.
type SegmentSpan struct {
	Start       int
	End         int
	Kind        SegmentKind
	StartsFence bool // True when segment starts inside a Markdown/HTML code fence
}

type segSplitInfo struct {
	observed        segmentFlags
	unclosedQ       bool
	bracketImb      int
	docOuterJSON    bool
	docStartsMarkup bool
}

// SplitSegments partitions raw into zero-copy syntax-aware SegmentSpans without splitting
// identifiers, string constants, or attack keywords across boundaries.
//
//   - For len(raw) <= 1536 (with default maxSegBytes): returns a single SegmentSpan{0, len(raw)}.
//   - For longer payloads (.min.js bundles, source files, large JSONs, 20KB+ Markdown/HTML articles):
//     1. Priority 1: isolates ``` / ~~~ / <pre>...</pre> code fences and \n\n prose paragraphs;
//     2. Priority 2: tracks single/double/template quotes & bracket depth, cutting after
//     statement/element boundaries (';', '},', '};', ']\n', '\n', ',') near target ~2048B (hard max 4096B).
func SplitSegments(raw []byte, maxSegBytes int) []SegmentSpan {
	if len(raw) == 0 {
		return nil
	}
	spans, _ := splitSegmentsInto(raw, maxSegBytes, nil)
	return spans
}

func splitSegmentsInto(raw []byte, maxSegBytes int, dst []SegmentSpan) ([]SegmentSpan, segSplitInfo) {
	n := len(raw)
	dst = dst[:0]
	if n == 0 {
		return dst, segSplitInfo{}
	}

	lo := 0
	for lo < n && trimWSLUT[raw[lo]] {
		lo++
	}
	hi := n - 1
	for hi >= lo && trimWSLUT[raw[hi]] {
		hi--
	}
	info := segSplitInfo{
		docOuterJSON:    isCleanOuterJSONSpan(raw, lo, hi),
		docStartsMarkup: startsWithMarkupEscapeSpan(raw, lo, hi),
	}

	target := maxSegBytes
	if target <= 0 {
		target = defaultTargetSegmentBytes
	}
	fastCap := singleSegmentFastThreshold
	if maxSegBytes > 0 && maxSegBytes < fastCap {
		fastCap = maxSegBytes
	}
	if n <= fastCap {
		hasFences, unclosedQ, bImb, flags := fastInspectShortSegment(raw)
		if !hasFences {
			info.observed = flags
			info.unclosedQ = unclosedQ
			info.bracketImb = bImb
			return append(dst, SegmentSpan{
				Start: 0,
				End:   n,
				Kind:  SegKindPlain,
			}), info
		}
	}

	hardMax := target * 2
	if hardMax < defaultHardMaxSegmentBytes && maxSegBytes <= 0 {
		hardMax = defaultHardMaxSegmentBytes
	}
	if hardMax <= target {
		hardMax = target + target/2
	}

	segStart := 0
	inMDFence := false
	var mdFenceChar byte
	mdFenceLen := 0
	inHTMLPre := false

	inSingle := false
	inDouble := false
	inBacktick := false
	escaped := false
	inBlockComm := false
	inLineComm := false

	braceDepth := 0
	bracketDepth := 0
	parenDepth := 0
	bracketImb := 0

	emit := func(end int, kind SegmentKind, fenced bool) {
		if end > segStart {
			dst = append(dst, SegmentSpan{
				Start:       segStart,
				End:         end,
				Kind:        kind,
				StartsFence: fenced,
			})
			segStart = end
		}
	}

	// Accumulate the same whole-value conditions during long segmentation.
	// A skipped fence header is never evidence for narrowing a decoder.
	var observed segmentFlags
	complete := true
	atLineStart := true
	i := 0
	for i < n {
		b := raw[i]
		observed |= segmentByte[b]

		// Handle active line comment
		if inLineComm {
			if n-i >= 48 && b != '\n' {
				k, seen := lineCommentSpan.Scan(raw[i:])
				observed |= segmentFlags(seen)
				i += k
				if i == n {
					break
				}
				b = raw[i]
				observed |= segmentByte[b]
			}
			if b == '\n' {
				inLineComm = false
				atLineStart = true
				curLen := (i + 1) - segStart
				if !inMDFence && !inHTMLPre && curLen >= target {
					emit(i+1, SegKindCodeStatement, false)
				}
			}
			i++
			continue
		}

		// Handle active /* ... */ block comment
		if inBlockComm {
			if n-i >= 48 && b != '\n' && b != '*' {
				k, seen := blockCommentSpan.Scan(raw[i:])
				observed |= segmentFlags(seen)
				i += k
				if i == n {
					break
				}
				b = raw[i]
				observed |= segmentByte[b]
			}
			if b == '*' && i+1 < n && raw[i+1] == '/' {
				inBlockComm = false
				observed |= segmentByte['/']
				i += 2
				continue
			}
			if b == '\n' {
				atLineStart = true
			}
			i++
			continue
		}

		// Priority 1A: Markdown ``` or ~~~ fence detection at line start (when not inside single/double quotes)
		if atLineStart && !inSingle && !inDouble && !inHTMLPre &&
			(b == '`' || b == '~' || b == ' ' || b == '\t' || b == '>') {
			j := i
			spaces := 0
			for j < n && (raw[j] == ' ' || raw[j] == '\t' || raw[j] == '>') && spaces < 14 {
				j++
				spaces++
			}
			if j+2 < n && ((raw[j] == '`' && raw[j+1] == '`' && raw[j+2] == '`') ||
				(raw[j] == '~' && raw[j+1] == '~' && raw[j+2] == '~')) {
				fch := raw[j]
				runLen := 3
				for j+runLen < n && raw[j+runLen] == fch {
					runLen++
				}
				// Find end of fence header/closer line
				lineEnd := j + runLen
				onlySpaceTail := true
				for lineEnd < n && raw[lineEnd] != '\n' {
					if raw[lineEnd] != ' ' && raw[lineEnd] != '\t' && raw[lineEnd] != '\r' {
						onlySpaceTail = false
					}
					lineEnd++
				}
				if lineEnd < n && raw[lineEnd] == '\n' {
					lineEnd++
				}
				if !inMDFence {
					// Emit preceding unfenced prose segment before opening fence so fenced block is cleanly isolated
					if i > segStart {
						emit(i, SegKindParagraph, false)
					}
					inMDFence = true
					mdFenceChar = fch
					mdFenceLen = runLen
					inSingle, inDouble, inBacktick, escaped = false, false, false, false
					complete = false
					i = lineEnd
					atLineStart = true
					continue
				} else if fch == mdFenceChar && runLen >= mdFenceLen && onlySpaceTail {
					// Close current fenced segment right after the closing ``` line
					emit(lineEnd, SegKindMarkdownFence, true)
					inMDFence = false
					mdFenceChar = 0
					mdFenceLen = 0
					inSingle, inDouble, inBacktick, escaped = false, false, false, false
					complete = false
					i = lineEnd
					atLineStart = true
					continue
				}
			}
		}

		// Priority 1B: HTML <pre ...> / </pre> block isolation when outside quotes & MD fences
		if !inMDFence && !inSingle && !inDouble && !inBacktick && b == '<' && i+5 < n {
			if !inHTMLPre && (raw[i+1]|0x20) == 'p' && (raw[i+2]|0x20) == 'r' && (raw[i+3]|0x20) == 'e' && (raw[i+4] == '>' || raw[i+4] == ' ' || raw[i+4] == '\t') {
				if i > segStart {
					emit(i, SegKindParagraph, false)
				}
				inHTMLPre = true
			} else if inHTMLPre && raw[i+1] == '/' && (raw[i+2]|0x20) == 'p' && (raw[i+3]|0x20) == 'r' && (raw[i+4]|0x20) == 'e' && raw[i+5] == '>' {
				endPre := i + 6
				emit(endPre, SegKindHTMLCodeBlock, true)
				inHTMLPre = false
				complete = false
				i = endPre
				continue
			}
		}

		// Inside quotes (only track quotes carefully when not inside Markdown/HTML fences, or within code)
		if inSingle || inDouble || inBacktick {
			if escaped {
				escaped = false
				if b == '\n' {
					atLineStart = true
				}
				i++
				continue
			}
			// Fast-skip plain string content until quote, backslash, newline, or hardMax
			maxQuoteEnd := segStart + hardMax
			if maxQuoteEnd > n {
				maxQuoteEnd = n
			}
			if i < maxQuoteEnd {
				i, observed = skipSegmentBytes(raw[:maxQuoteEnd], i, segmentLongQuoteStop, observed)
			}
			if i >= maxQuoteEnd && (i-segStart) >= hardMax {
				cut := findSafeHardCut(raw, segStart, i, n)
				fenced := inMDFence || inHTMLPre
				kind := SegKindCodeStatement
				if inMDFence {
					kind = SegKindMarkdownFence
				}
				emit(cut, kind, fenced)
				i = cut
				continue
			}
			if i >= n {
				break
			}
			b = raw[i]
			observed |= segmentByte[b]
			if b == '\\' {
				escaped = true
				i++
				continue
			}
			if inSingle && b == '\'' {
				inSingle = false
			} else if inDouble && b == '"' {
				inDouble = false
			} else if inBacktick && b == '`' {
				inBacktick = false
			} else if b == '\n' {
				atLineStart = true
				// Unescaped newline resets single/double/inline-backtick state so Markdown inline code never swallows ``` fences
				if inSingle || inDouble || (!inMDFence && inBacktick) {
					inSingle = false
					inDouble = false
					inBacktick = false
					curLen := (i + 1) - segStart
					paraMin := target / 2
					if paraMin > 512 {
						paraMin = 512
					}
					if !inMDFence && !inHTMLPre && braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 && curLen >= paraMin {
						if i+1 < n && raw[i+1] == '\n' {
							emit(i+2, SegKindParagraph, false)
							i += 2
							continue
						}
						if i+2 < n && raw[i+1] == '\r' && raw[i+2] == '\n' {
							emit(i+3, SegKindParagraph, false)
							i += 3
							continue
						}
					}
				}
			}
			if (i+1)-segStart >= hardMax {
				cut := findSafeHardCut(raw, segStart, i+1, n)
				fenced := inMDFence || inHTMLPre
				kind := SegKindCodeStatement
				if inMDFence {
					kind = SegKindMarkdownFence
				}
				emit(cut, kind, fenced)
				i = cut
				continue
			}
			i++
			continue
		}

		// Fast-skip plain identifier/number/punctuation/UTF-8 runs when not starting a fence/pre delimiter and below target length
		if (!atLineStart || (b != '`' && b != '~' && b != '<')) && (i-segStart) < target {
			lim := segStart + target
			if lim > n {
				lim = n
			}
			if i < lim {
				i, observed = skipSegmentBytes(raw[:lim], i, segmentLongPlainStop, observed)
			}
			if i >= n {
				break
			}
			b = raw[i]
			observed |= segmentByte[b]
		} else if !atLineStart && i-segStart >= target && n-i >= 32 && segmentByte[b]&segmentLongPlainStop == 0 && b != ';' && b != ',' {
			// Between the target and hard cut only syntax, statement
			// delimiters and (at depth zero) relaxed spaces can split.
			lim := min(n, segStart+hardMax-1)
			table := statementSpan
			if braceDepth+bracketDepth+parenDepth == 0 {
				relax := segStart + target + (target*2)/5 - 1
				if i < relax {
					lim = min(lim, relax)
				} else {
					table = relaxedSpan
				}
			}
			if lim-i >= 16 {
				k, seen := table.Scan(raw[i:lim])
				if k > 0 {
					observed |= segmentFlags(seen)
					i += k
					// Re-enter fence recognition before consuming the delimiter.
					continue
				}
			}
		}

		// Outside quotes: update atLineStart, comments, quotes, and bracket depth
		if b == '\n' {
			atLineStart = true
		} else if b != ' ' && b != '\t' && b != '\r' {
			atLineStart = false
		}

		// Comment openers in JS/C/Go/Java/CSS
		if !inMDFence && b == '/' && i+1 < n {
			if raw[i+1] == '/' && (i == 0 || raw[i-1] != ':') { // avoid splitting http://
				inLineComm = true
				i += 2
				continue
			}
			if raw[i+1] == '*' {
				inBlockComm = true
				observed |= segmentByte['*']
				i += 2
				continue
			}
		}

		if b == '\'' {
			if !isProseContraction(raw, i) {
				inSingle = true
			}
		} else if b == '"' {
			inDouble = true
		} else if b == '`' && !inMDFence {
			inBacktick = true
		} else {
			switch b {
			case '{':
				braceDepth++
			case '}':
				if braceDepth > 0 {
					braceDepth--
				} else {
					bracketImb++
				}
			case '[':
				bracketDepth++
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				} else {
					bracketImb++
				}
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				} else {
					bracketImb++
				}
			}
		}

		curLen := (i + 1) - segStart
		fenced := inMDFence || inHTMLPre

		// Priority 1C: Double newline paragraph boundary (\n\n or \r\n\r\n) outside fences
		paraMin := target / 2
		if paraMin > 512 {
			paraMin = 512
		}
		if !fenced && b == '\n' && curLen >= paraMin {
			if i+1 < n && raw[i+1] == '\n' {
				emit(i+2, SegKindParagraph, false)
				i += 2
				atLineStart = true
				continue
			}
			if i+2 < n && raw[i+1] == '\r' && raw[i+2] == '\n' {
				emit(i+3, SegKindParagraph, false)
				i += 3
				atLineStart = true
				continue
			}
		}

		// Priority 2: Target size reached -> cut at quote-safe statement/structural boundary!
		if curLen >= target {
			totalDepth := braceDepth + bracketDepth + parenDepth
			// Ideal low-depth boundaries: ';', '\n', '},', '};', '],'
			if b == ';' && (totalDepth <= 2 || curLen >= target+target/4) {
				kind := SegKindCodeStatement
				if inMDFence {
					kind = SegKindMarkdownFence
				}
				emit(i+1, kind, fenced)
				i++
				continue
			}
			if b == '\n' {
				kind := SegKindParagraph
				if inMDFence {
					kind = SegKindMarkdownFence
				} else if braceDepth > 0 || parenDepth > 0 {
					kind = SegKindCodeStatement
				}
				emit(i+1, kind, fenced)
				i++
				atLineStart = true
				continue
			}
			if (b == ',' || b == ';') && i > segStart && (raw[i-1] == '}' || raw[i-1] == ']' || raw[i-1] == ')') {
				emit(i+1, SegKindCodeStatement, fenced)
				i++
				continue
			}
			// Relaxed cut once curLen >= 1.4 * target (e.g., dense minified JS comma expression or deep JSON array)
			if curLen >= target+(target*2)/5 {
				if b == ',' || b == '}' || (b == ' ' && totalDepth == 0) {
					emit(i+1, SegKindCodeStatement, fenced)
					i++
					continue
				}
			}
		}

		// Hard maximum safety cut (never mid-word if any delimiter exists nearby)
		if curLen >= hardMax {
			cut := findSafeHardCut(raw, segStart, i+1, n)
			kind := SegKindCodeStatement
			if inMDFence {
				kind = SegKindMarkdownFence
			}
			emit(cut, kind, fenced)
			i = cut
			continue
		}

		i++
	}

	if segStart < n {
		kind := SegKindPlain
		if inMDFence {
			kind = SegKindMarkdownFence
		} else if inHTMLPre {
			kind = SegKindHTMLCodeBlock
		} else if len(dst) > 0 {
			kind = SegKindParagraph
		}
		emit(n, kind, inMDFence || inHTMLPre)
	}
	if complete && len(dst) == 1 {
		info.observed = observed | segmentInspected
	}
	info.unclosedQ = !inMDFence && !inHTMLPre && (inSingle || inDouble || inBacktick)
	info.bracketImb = bracketImb + braceDepth + bracketDepth + parenDepth
	return dst, info
}

func isCleanOuterJSONSpan(raw []byte, lo, hi int) bool {
	if hi-lo+1 < 4 {
		return false
	}
	first, last := raw[lo], raw[hi]
	if first == '{' && last == '}' {
		j := lo + 1
		for j <= hi && trimWSLUT[raw[j]] {
			j++
		}
		return j <= hi && (raw[j] == '"' || raw[j] == '}')
	}
	if first == '[' && last == ']' {
		j := lo + 1
		for j <= hi && trimWSLUT[raw[j]] {
			j++
		}
		if !(j <= hi && (raw[j] == '{' || raw[j] == '"' || raw[j] == ']')) {
			return false
		}
		for k := j; k < hi; k++ {
			if raw[k] == ';' {
				return false
			}
		}
		return true
	}
	return false
}

func startsWithMarkupEscapeSpan(raw []byte, lo, hi int) bool {
	if lo > hi {
		return false
	}
	s := raw[lo : hi+1]
	return s[0] == '<' ||
		sliceHasPrefixASCII(s, "\"><") ||
		sliceHasPrefixASCII(s, "'><") ||
		sliceHasPrefixASCII(s, "javascript:") ||
		sliceHasPrefixASCII(s, "{%") ||
		sliceHasPrefixASCII(s, "{{") ||
		sliceHasPrefixASCII(s, "${jndi:")
}

// isProseContraction returns true when raw[idx] == '\” is an English contraction/possessive
// (e.g. don't, user's, it's, we'll) rather than a code string literal opener.
func isProseContraction(raw []byte, idx int) bool {
	if idx <= 0 || idx+1 >= len(raw) {
		return false
	}
	prev := raw[idx-1]
	next := raw[idx+1]
	prevAlpha := (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z')
	nextAlpha := (next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z')
	if !prevAlpha || !nextAlpha {
		return false
	}
	// Exclude Python raw/byte string prefixes like r'...', b'...', f'...', u'...'
	if (prev == 'r' || prev == 'R' || prev == 'b' || prev == 'B' || prev == 'f' || prev == 'F' || prev == 'u' || prev == 'U') &&
		(idx == 1 || !isASCIIAlpha(raw[idx-2])) {
		return false
	}
	return true
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// findSafeHardCut avoids slicing an identifier or keyword in half at hardMax by backing up
// (up to 96 bytes) to the nearest non-word delimiter if one exists.
func findSafeHardCut(raw []byte, segStart, pos, totalLen int) int {
	if pos >= totalLen {
		return totalLen
	}
	minBack := pos - 96
	if minBack <= segStart+64 {
		return pos
	}
	for k := pos; k >= minBack; k-- {
		c := raw[k-1]
		if !isWordByte(c) && c != '%' && c != '\\' {
			return k
		}
	}
	return pos
}

// Segment inspection visits every byte, including comment and quote
// contents. Record which whole-value decoders could still apply without
// another pass over the input. An early fence exit leaves no such proof.
type segmentFlags uint16

const (
	segmentPlainStop segmentFlags = 1 << iota
	segmentQuoteStop
	segmentLineStop
	segmentBlockStop
	segmentPercent
	segmentEscape
	segmentReference
	segmentOtherBase64
	segmentOtherComponent
	segmentPlus
	segmentInspected
	segmentLongPlainStop
	segmentLongQuoteStop
	segmentStage0Unsafe
)

const (
	stage0QueryReject0 = uint64(0xffffffff) | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') |
		(1 << '&') | (1 << '\'') | (1 << '(') | (1 << ')') | (1 << '*') | (1 << '/') |
		(1 << ';') | (1 << '<') | (1 << '=') | (1 << '>') | (1 << '?')
	stage0QueryReject1 = (1 << ('@' - 64)) | (1 << ('[' - 64)) | (1 << ('\\' - 64)) | (1 << (']' - 64)) |
		(1 << ('^' - 64)) | (1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('|' - 64)) |
		(1 << ('}' - 64)) | (1 << ('~' - 64)) | (uint64(1) << 63)
)

var segmentByte = func() (table [256]segmentFlags) {
	for i := range table {
		c := byte(i)
		var f segmentFlags
		switch c {
		case '\n', '\r', '/', '\'', '"', '`', '{', '}', '[', ']', '(', ')', '<':
			f |= segmentLongPlainStop
		}
		switch c {
		case '\\', '\'', '"', '`', '\n':
			f |= segmentLongQuoteStop
		}
		switch c {
		case '\'', '"', '`', '~', '<', '/', '(', ')', '[', ']', '{', '}':
			f |= segmentPlainStop
		}
		switch c {
		case '\\', '\'', '"', '`', '~', '<':
			f |= segmentQuoteStop
		}
		switch c {
		case '\n', '`', '~', '<':
			f |= segmentLineStop
		}
		switch c {
		case '*', '`', '~', '<':
			f |= segmentBlockStop
		}
		switch c {
		case '%':
			f |= segmentPercent
		case '\\':
			f |= segmentEscape
		case '&':
			f |= segmentReference
		case '+':
			f |= segmentPlus
		}
		if !isASCIIAlpha(c) && c-'0' > 9 && c != '%' && c != '+' {
			// Percent escapes can contribute bytes to either alphabet.
			if c != '/' && c != '=' {
				f |= segmentOtherBase64
			}
			if c != '_' && c != '.' && c != '-' && c != '~' {
				f |= segmentOtherComponent
			}
		}
		if c >= 128 || (c < 64 && stage0QueryReject0&(uint64(1)<<c) != 0) || (c >= 64 && stage0QueryReject1&(uint64(1)<<(c-64)) != 0) {
			f |= segmentStage0Unsafe
		}
		table[i] = f
	}
	return
}()

// Inspect four ordinary bytes at a time. Keep the delimiter itself in the
// caller, which has the quote and comment state and can consume two bytes.
func skipSegmentBytes(raw []byte, i int, stop, flags segmentFlags) (int, segmentFlags) {
	start := i
	for i+4 <= len(raw) {
		f := segmentByte[raw[i]] | segmentByte[raw[i+1]] | segmentByte[raw[i+2]] | segmentByte[raw[i+3]]
		if f&stop != 0 {
			break
		}
		flags |= f
		i += 4
		if i-start == 16 && len(raw)-i >= 32 {
			return scanSegmentSpan(raw, i, stop, flags)
		}
	}
	for i < len(raw) {
		f := segmentByte[raw[i]]
		if f&stop != 0 {
			break
		}
		flags |= f
		i++
	}
	return i, flags
}

// fastInspectShortSegment checks fences, quote and bracket balance and
// the whole-value alphabet together. Only balance ignores comment bodies.
func fastInspectShortSegment(raw []byte) (hasFences bool, unclosedQuote bool, bracketImb int, flags segmentFlags) {
	n := len(raw)
	inS, inD, inBT, esc := false, false, false, false
	inLineC, inBlockC := false, false
	rD, sD, cD, imb := 0, 0, 0, 0

	for i := 0; i < n; {
		if !inLineC && !inBlockC && !inS && !inD && !inBT {
			i, flags = skipSegmentBytes(raw, i, segmentPlainStop, flags)
		} else if (inS || inD || inBT) && !esc {
			i, flags = skipSegmentBytes(raw, i, segmentQuoteStop, flags)
		} else if inLineC {
			i, flags = skipSegmentBytes(raw, i, segmentLineStop, flags)
		} else if inBlockC {
			i, flags = skipSegmentBytes(raw, i, segmentBlockStop, flags)
		}
		if i == n {
			break
		}
		b := raw[i]
		flags |= segmentByte[b]
		if (b == '`' || b == '~') && i+2 < n && raw[i+1] == b && raw[i+2] == b {
			return true, false, 0, 0
		}
		if b == '<' && n >= 6 && i+4 < n && (raw[i+1]|0x20) == 'p' && (raw[i+2]|0x20) == 'r' && (raw[i+3]|0x20) == 'e' {
			return true, false, 0, 0
		}
		if inLineC {
			if b == '\n' {
				inLineC = false
			}
			i++
			continue
		}
		if inBlockC {
			if b == '*' && i+1 < n && raw[i+1] == '/' {
				inBlockC = false
				flags |= segmentByte[raw[i+1]]
				i += 2
				continue
			}
			i++
			continue
		}
		if inS || inD || inBT {
			if esc {
				esc = false
				i++
				continue
			}
			if b == '\\' {
				esc = true
				i++
				continue
			}
			if inS && b == '\'' {
				inS = false
			} else if inD && b == '"' {
				inD = false
			} else if inBT && b == '`' {
				inBT = false
			}
			i++
			continue
		}
		if b == '/' && i+1 < n {
			nx := raw[i+1]
			if nx == '/' && (i == 0 || raw[i-1] != ':') {
				inLineC = true
				flags |= segmentByte[raw[i+1]]
				i += 2
				continue
			}
			if nx == '*' {
				inBlockC = true
				flags |= segmentByte[raw[i+1]]
				i += 2
				continue
			}
		}
		switch b {
		case '\'':
			if !isProseContraction(raw, i) {
				inS = true
			}
		case '"':
			inD = true
		case '`':
			inBT = true
		case '(':
			rD++
		case ')':
			if rD > 0 {
				rD--
			} else {
				imb++
			}
		case '[':
			sD++
		case ']':
			if sD > 0 {
				sD--
			} else {
				imb++
			}
		case '{':
			cD++
		case '}':
			if cD > 0 {
				cD--
			} else {
				imb++
			}
		}
		i++
	}
	return false, inS || inD || inBT, imb + rD + sD + cD, flags | segmentInspected
}
