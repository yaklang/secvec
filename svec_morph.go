// Copyright (c) 2026 yaklang.io
// SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-Yaklang-Commercial

package secvec

import (
	"math"
	"math/bits"
)

// ==================== Morphology scalar helpers ====================

var svecWinP [25][25]float64
var svecWinLog2P [25][25]float64
var svecMaxTokenEntByCount [65]float64

func init() {
	for L := 1; L <= 24; L++ {
		for c := 1; c <= L; c++ {
			p := float64(c) / float64(L)
			svecWinP[L][c] = p
			svecWinLog2P[L][c] = math.Log2(p)
		}
	}
	for c := 1; c < len(svecMaxTokenEntByCount); c++ {
		svecMaxTokenEntByCount[c] = math.Log2(float64(c))
	}
}

func svecShannonBits(freq *[256]uint32, total int) float64 {
	if total <= 0 {
		return 0
	}
	n := float64(total)
	var h float64
	for i := 0; i < 256; i++ {
		c := freq[i]
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func svecShannonBitsMasked(freq *[256]uint32, seen *[4]uint64, total int) float64 {
	if total <= 0 {
		return 0
	}
	n := float64(total)
	var h float64
	for w := 0; w < 4; w++ {
		m := seen[w]
		for m != 0 {
			tz := bits.TrailingZeros64(m)
			idx := w*64 + tz
			if c := freq[idx]; c != 0 {
				p := float64(c) / n
				h -= p * math.Log2(p)
			}
			m &= m - 1
		}
	}
	return h
}

func svecNumericPurity(b []byte) float32 {
	if len(b) == 0 {
		return 0
	}
	i := 0
	if b[0] == '-' || b[0] == '+' {
		i++
		if i == len(b) {
			return 0
		}
	}
	digits, dots := 0, 0
	dotPos := 0
	for ; i < len(b); i++ {
		c := b[i]
		if c >= '0' && c <= '9' {
			digits++
		} else if c == '.' && dots == 0 {
			dots++
			dotPos = digits
		} else {
			return 0
		}
	}
	if digits == 0 || dots > 1 || dots == 1 && (dotPos == 0 || dotPos == digits) {
		return 0
	}
	return 1
}

func svecAlphaIdentPurity(b []byte) float32 {
	if len(b) == 0 {
		return 0
	}
	first := b[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') {
		return 0
	}
	valid := 0
	for i := 0; i < len(b); i++ {
		c := b[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			valid++
		}
	}
	if valid == len(b) {
		return 1
	}
	return float32(valid) / float32(len(b))
}

func svecIsHexBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if unhex(c) < 0 {
			return false
		}
	}
	return true
}

func svecUUIDLike(b []byte) bool {
	if len(b) != 36 {
		return false
	}
	for i, c := range b {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if unhex(c) < 0 {
				return false
			}
		}
	}
	return true
}

func svecHashLike(b []byte) float32 {
	if svecUUIDLike(b) || len(b) >= 16 && len(b) <= 128 && svecIsHexBytes(b) {
		return 1
	}
	return 0
}

func svecTokenQuality(b []byte) float32 {
	q, _ := svecTokenQualityMin(b, 0)
	return q
}

func svecTokenQualityMin(b []byte, minScore float32) (float32, bool) {
	n := len(b)
	if n == 0 {
		return 0, !(minScore > 0)
	}
	var seen [4]uint64
	var classes uint8
	for _, c := range b {
		seen[c>>6] |= uint64(1) << (c & 63)
		switch {
		case c >= 'a' && c <= 'z':
			classes |= 1
		case c >= 'A' && c <= 'Z':
			classes |= 2
		case c >= '0' && c <= '9':
			classes |= 4
		default:
			classes |= 8
		}
	}
	distinct := bits.OnesCount64(seen[0]) + bits.OnesCount64(seen[1]) +
		bits.OnesCount64(seen[2]) + bits.OnesCount64(seen[3])
	classCount := bits.OnesCount8(classes)
	if minScore > 0 {
		entropyUB := svecMaxTokenEntByCount[min(distinct, 64)] / 6.0
		if entropyUB > 1 {
			entropyUB = 1
		}
		distinctUB := float64(min(distinct, 8)) / 8.0
		lenUB := float64(min(n, 24)) / 24.0
		upperBound := .55*entropyUB + .25*distinctUB + .10*(float64(classCount)/4.0) + .25*lenUB
		if float32(svecClamp01(upperBound))+1e-6 < minScore {
			return 0, false
		}
	}
	var h float64
	nf := float64(n)
	if n <= 255 {
		var freq [256]uint8
		for _, c := range b {
			freq[c]++
		}
		for w := 0; w < 4; w++ {
			m := seen[w]
			for m != 0 {
				tz := bits.TrailingZeros64(m)
				idx := w*64 + tz
				if c := freq[idx]; c != 0 {
					p := float64(c) / nf
					h -= p * math.Log2(p)
				}
				m &= m - 1
			}
		}
	} else {
		var freq [256]uint32
		for _, c := range b {
			freq[c]++
		}
		for w := 0; w < 4; w++ {
			m := seen[w]
			for m != 0 {
				tz := bits.TrailingZeros64(m)
				idx := w*64 + tz
				if c := freq[idx]; c != 0 {
					p := float64(c) / nf
					h -= p * math.Log2(p)
				}
				m &= m - 1
			}
		}
	}
	entropy := h / 6.0
	if entropy > 1 {
		entropy = 1
	}
	distinctScore := float64(min(distinct, 8)) / 8.0
	lenScore := float64(min(n, 24)) / 24.0
	score := .55*entropy + .25*distinctScore + .10*(float64(classCount)/4.0) + .25*lenScore
	q := svecClamp01(score)
	if minScore > 0 && q < minScore {
		return q, false
	}
	return q, true
}

func svecProseScore(n, letters, spaces, digits, symbols int) float32 {
	if n == 0 {
		return 0
	}
	ratio := float64(letters+spaces) / float64(n)
	symDensity := float64(symbols) / float64(n)
	score := ratio * .75
	if spaces > 0 && symbols == 0 {
		score += .25
	} else if spaces > 0 && symDensity < .12 {
		score += .15
	}
	score -= symDensity * 1.2
	if digits > letters && letters > 0 {
		score -= .15
	}
	if letters == 0 {
		score = 0
	}
	return svecClamp01(score)
}

func svecEntropyJump(raw []byte) float32 {
	n := len(raw)
	if n < 8 {
		return 0
	}
	var maxH, minH float64
	first := true
	const win = 24
	limit := min(n, 768)
	var freq [256]uint8
	for start := 0; start < limit; start += win {
		end := min(n, start+win)
		L := end - start
		if L < 4 {
			break
		}
		var seen [4]uint64
		for _, c := range raw[start:end] {
			freq[c]++
			seen[c>>6] |= 1 << (c & 63)
		}
		pRow := &svecWinP[L]
		lpRow := &svecWinLog2P[L]
		var h float64
		for w := 0; w < 4; w++ {
			m := seen[w]
			for m != 0 {
				tz := bits.TrailingZeros64(m)
				idx := w*64 + tz
				c := int(freq[idx])
				h -= pRow[c] * lpRow[c]
				freq[idx] = 0
				m &= m - 1
			}
		}
		if first {
			maxH, minH, first = h, h, false
			continue
		}
		if h > maxH {
			maxH = h
		}
		if h < minH {
			minH = h
		}
	}
	if first {
		return 0
	}
	return svecClamp01((maxH - minH) / 4.0)
}

func svecBracketScore(raw []byte) float32 {
	if len(raw) == 0 {
		return 0
	}
	depth, maxDepth := 0, 0
	total, unmatched := 0, 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '%' && i+2 < len(raw) {
			n1 := unhex(raw[i+1])
			n2 := unhex(raw[i+2])
			if n1 >= 0 && n2 >= 0 {
				c = byte(n1<<4 | n2)
				i += 2
			}
		}
		switch c {
		case '(', '[', '{':
			total++
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
		case ')', ']', '}':
			total++
			if depth > 0 {
				depth--
			} else {
				unmatched++
			}
		}
	}
	if depth > 0 {
		unmatched += depth
	}
	if total == 0 {
		return 0
	}
	imb := min(unmatched, 4)
	return svecClamp01(.14*float64(min(maxDepth, 4)) + .28*float64(imb))
}

func svecQuoteImbalanceMetric(decodedLen, single, double, tick int) float32 {
	totalQuotes := single + double + tick
	if decodedLen <= 0 || totalQuotes == 0 {
		return 0
	}
	score := float64(totalQuotes) / math.Max(float64(decodedLen), 8.0) * 2.4
	unclosed := (single&1) == 1 || (double&1) == 1 || (tick&1) == 1
	if unclosed {
		score += .58
	} else if score > .42 {
		score = .42
	}
	return svecClamp01(score)
}

// svecDecodedFocusChar is one logical decoded focus byte (percent escapes and,
// in JSON containers, backslash string escapes).
type svecDecodedFocusChar struct {
	b            byte
	next         int
	hasPct       bool
	literalQuote bool
	nonASCII     bool
	whitespace   bool
}

func svecNextFocusChar(raw []byte, i int, isJSON bool) svecDecodedFocusChar {
	c := raw[i]
	if c == '%' && i+2 < len(raw) {
		n1 := unhex(raw[i+1])
		n2 := unhex(raw[i+2])
		if n1 >= 0 && n2 >= 0 {
			return svecDecodedFocusChar{b: byte(n1<<4 | n2), next: i + 3, hasPct: true}
		}
	}
	if isJSON && c == '\\' && i+1 < len(raw) {
		switch raw[i+1] {
		case '"':
			return svecDecodedFocusChar{b: '"', next: i + 2, literalQuote: true}
		case '\\':
			return svecDecodedFocusChar{b: '\\', next: i + 2}
		case '/':
			return svecDecodedFocusChar{b: '/', next: i + 2}
		case 'b', 'f', 'n', 'r', 't':
			return svecDecodedFocusChar{b: ' ', next: i + 2, whitespace: true}
		case 'u', 'U':
			nibbles := 4
			if raw[i+1] == 'U' {
				nibbles = 8
			}
			if i+1+nibbles < len(raw) {
				var cp uint32
				ok := true
				for j := 0; j < nibbles; j++ {
					h := unhex(raw[i+2+j])
					if h < 0 {
						ok = false
						break
					}
					cp = cp<<4 | uint32(h)
				}
				if ok {
					if cp < 0x80 {
						return svecDecodedFocusChar{b: byte(cp), next: i + 2 + nibbles}
					}
					return svecDecodedFocusChar{nonASCII: true, next: i + 2 + nibbles}
				}
			}
		}
	}
	return svecDecodedFocusChar{b: c, next: i + 1}
}

// svecDecodedFocusDelimiters decodes percent escapes and JSON string escapes
// in one pass and returns the decoded quote imbalance and bracket nesting
// metrics plus whether any percent escape was decoded.
func svecDecodedFocusDelimiters(raw []byte, isJSON bool) (quoteImb, bracketDepth float32, hasPct bool) {
	if len(raw) == 0 {
		return 0, 0, false
	}
	q1, q2, q3 := 0, 0, 0
	depth, maxDepth, totalBrackets, unmatched := 0, 0, 0, 0
	decodedLen := 0
	for i := 0; i < len(raw); {
		ch := svecNextFocusChar(raw, i, isJSON)
		if ch.next <= i {
			ch.next = i + 1
		}
		i = ch.next
		if ch.hasPct {
			hasPct = true
		}
		decodedLen++
		if ch.nonASCII || ch.literalQuote || ch.whitespace {
			continue
		}
		switch ch.b {
		case '\'':
			q1++
		case '"':
			q2++
		case '`':
			q3++
		case '(', '[', '{':
			totalBrackets++
			depth++
			if depth > maxDepth {
				maxDepth = depth
			}
		case ')', ']', '}':
			totalBrackets++
			if depth > 0 {
				depth--
			} else {
				unmatched++
			}
		}
	}
	if depth > 0 {
		unmatched += depth
	}
	quoteImb = svecQuoteImbalanceMetric(decodedLen, q1, q2, q3)
	if totalBrackets > 0 {
		bracketDepth = svecClamp01(.14*float64(min(maxDepth, 4)) + .28*float64(min(unmatched, 4)))
	}
	return quoteImb, bracketDepth, hasPct
}

func svecScanEscapeHints(raw []byte) (hasPct, hasEscOrAmp bool) {
	for _, c := range raw {
		switch c {
		case '%':
			hasPct = true
		case '\\', '&':
			hasEscOrAmp = true
		}
		if hasPct && hasEscOrAmp {
			break
		}
	}
	return
}

func svecIsB64Byte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '-' || c == '_' || c == '='
}

func svecEncodingScan(raw []byte) (StateEncodingMask, int) {
	return svecEncodingScanContainer(raw, false)
}

func svecLooksLikeJSONContainer(raw []byte) bool {
	i := 0
	for i < len(raw) && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n') {
		i++
	}
	return i < len(raw) && (raw[i] == '{' || raw[i] == '[')
}

func svecBackslashUnicodeCP(raw []byte, i int) (uint32, bool) {
	if i >= len(raw) {
		return 0, false
	}
	nibbles := 4
	if raw[i] == 'U' && i+8 < len(raw) {
		nibbles = 8
	}
	if i+nibbles >= len(raw) {
		return 0, false
	}
	var cp uint32
	for j := 0; j < nibbles; j++ {
		h := unhex(raw[i+1+j])
		if h < 0 {
			return 0, false
		}
		cp = cp<<4 | uint32(h)
	}
	return cp, true
}

func svecEncodingScanContainer(raw []byte, isJSON bool) (StateEncodingMask, int) {
	return svecEncodingScanOpts(raw, isJSON, false)
}

func svecEncodingScanOpts(raw []byte, isJSON, plusIsSpace bool) (StateEncodingMask, int) {
	var mask StateEncodingMask
	n := len(raw)
	nested := 0
	hasB64Candidate := false
	b64Start := -1
	b64Upper, b64Lower, b64Digit := false, false, false
	flushB64 := func(end int) {
		if b64Start < 0 {
			return
		}
		run := end - b64Start
		if run >= 16 && (run >= 24 || (b64Upper && b64Lower && b64Digit)) {
			hasPad := raw[end-1] == '=' || (end-2 >= b64Start && raw[end-2] == '=')
			if b64Upper && b64Lower && (b64Digit || hasPad || run >= 24) {
				hasB64Candidate = true
			}
		}
		b64Start = -1
		b64Upper, b64Lower, b64Digit = false, false, false
	}
	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '%' && i+2 < n {
			h1 := unhex(raw[i+1])
			h2 := unhex(raw[i+2])
			if h1 >= 0 && h2 >= 0 {
				mask |= StateEncodingURL
				val := byte(h1<<4 | h2)
				if raw[i+1] == '2' && raw[i+2] == '5' {
					mask |= StateEncodingNestedURL
					level := 2
					j := i + 3
					for level < 4 && j+1 < n && raw[j] == '2' && raw[j+1] == '5' {
						level++
						j += 2
					}
					if level > nested {
						nested = level
					}
				}
				if val == 0xc0 || val == 0xc1 || val == 0xf5 || val == 0xff || val == 0xfe {
					mask |= StateEncodingOverlongUTF8
				}
				if raw[i+1] == 'u' || raw[i+1] == 'U' {
					mask |= StateEncodingOverlongUTF8
				}
				continue
			}
			if i+5 < n && (raw[i+1] == 'u' || raw[i+1] == 'U') {
				ok := true
				for j := i + 2; j < i+6; j++ {
					if unhex(raw[j]) < 0 {
						ok = false
						break
					}
				}
				if ok {
					mask |= StateEncodingOverlongUTF8 | StateEncodingURL
					i += 5
					continue
				}
			}
		}
		if c == '\\' && i+1 < n {
			switch raw[i+1] {
			case 'x', 'X':
				mask |= StateEncodingBackslashUnicode
			case 'u', 'U':
				cp, ok := svecBackslashUnicodeCP(raw, i+1)
				if !ok {
					mask |= StateEncodingBackslashUnicode
				} else if !isJSON || !(cp == 0x003c || cp == 0x003e || cp == 0x0026 || cp >= 0x0080) {
					mask |= StateEncodingBackslashUnicode
				}
			}
		}
		if c == '&' {
			j := i + 1
			if j < n && raw[j] == '#' {
				j++
				if j < n && (raw[j] == 'x' || raw[j] == 'X') {
					j++
				}
			}
			start := j
			for j < n && j-i <= 12 && ((raw[j] >= 'a' && raw[j] <= 'z') || (raw[j] >= 'A' && raw[j] <= 'Z') || (raw[j] >= '0' && raw[j] <= '9')) {
				j++
			}
			if j > start && j < n && raw[j] == ';' && j-i <= 12 {
				mask |= StateEncodingHTMLEntity
			}
		}
		if svecIsB64Byte(c) && !(plusIsSpace && c == '+') {
			if b64Start < 0 {
				b64Start = i
			}
			switch {
			case c >= 'A' && c <= 'Z':
				b64Upper = true
			case c >= 'a' && c <= 'z':
				b64Lower = true
			case c >= '0' && c <= '9':
				b64Digit = true
			}
		} else {
			flushB64(i)
		}
	}
	flushB64(n)
	if hasB64Candidate {
		mask |= StateEncodingBase64Param
	}
	layers := 0
	if mask&StateEncodingURL != 0 {
		layers = 1
	}
	if nested > layers {
		layers = nested
	}
	if mask&StateEncodingBackslashUnicode != 0 && layers == 0 {
		layers = 1
	}
	if mask&StateEncodingHTMLEntity != 0 && layers == 0 {
		layers = 1
	}
	if mask&StateEncodingOverlongUTF8 != 0 && layers == 0 {
		layers = 1
	}
	if mask&StateEncodingBase64Param != 0 && layers == 0 {
		layers = 1
	}
	if layers > 4 {
		layers = 4
	}
	return mask, layers
}

func svecEvasionFromMask(mask StateEncodingMask) float32 {
	score := float32(0)
	count := 0
	consider := func(bit StateEncodingMask, w float32) {
		if mask&bit != 0 {
			if w > score {
				score = w
			}
			count++
		}
	}
	consider(StateEncodingURL, .12)
	consider(StateEncodingNestedURL, .62)
	consider(StateEncodingHTMLEntity, .42)
	consider(StateEncodingBackslashUnicode, .48)
	consider(StateEncodingBase64Param, .52)
	consider(StateEncodingOverlongUTF8, .72)
	consider(StateEncodingGhostBits, .85)
	if count > 1 {
		score += float32(count-1) * .03
	}
	return svecClamp01(float64(score))
}

type svecMorph struct {
	purity         float32
	prose          float32
	lenLog         float32
	entropy        float32
	entropyJump    float32
	symbolDensity  float32
	quoteImbalance float32
	bracketDepth   float32
	decodeDepth    float32
	evasion        float32
	layers         uint8
	encoding       StateEncodingMask
	sketch         [4]float32
}

func svecComputeMorph(raw []byte) svecMorph {
	return svecComputeMorphContainer(raw, false)
}

func svecComputeMorphContainer(raw []byte, isJSON bool) svecMorph {
	var m svecMorph
	n := len(raw)
	m.lenLog = svecClamp01(math.Log1p(float64(n)) / math.Log1p(4096))
	if n == 0 {
		return m
	}
	var freq [256]uint32
	var seen [4]uint64
	letters, spaces, digits, symbols, quotes := 0, 0, 0, 0, 0
	qSingle, qDouble, qTick := 0, 0, 0
	decodedLen := 0
	bracketTotal, bracketDepthCur, bracketMaxDepth, bracketUnmatched := 0, 0, 0, 0
	caseFlips, tokenSwitches, repeats := 0, 0, 0
	var prev byte
	prevClass := 0
	var ng [12]float32
	limit := min(n, 512)

	numOK := true
	numDigits, numDots, numDotPos := 0, 0, 0
	alphaFirstOK := raw[0] == '_' || (raw[0] >= 'a' && raw[0] <= 'z') || (raw[0] >= 'A' && raw[0] <= 'Z')
	alphaValid := 0
	allHex := true
	uuidOK := n == 36

	hasB64Candidate := false
	b64Start := -1
	b64Upper, b64Lower, b64Digit := false, false, false
	flushB64 := func(end int) {
		if b64Start < 0 {
			return
		}
		run := end - b64Start
		if run >= 16 && (run >= 24 || (b64Upper && b64Lower && b64Digit)) {
			hasPad := raw[end-1] == '=' || (end-2 >= b64Start && raw[end-2] == '=')
			if b64Upper && b64Lower && (b64Digit || hasPad || run >= 24) {
				hasB64Candidate = true
			}
		}
		b64Start = -1
		b64Upper, b64Lower, b64Digit = false, false, false
	}

	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '%' || c == '\\' || c == '&' {
			return svecComputeMorphContainerEscaped(raw, isJSON)
		}
		freq[c]++
		seen[c>>6] |= 1 << (c & 63)
		decodedLen++
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80:
			letters++
		case c >= '0' && c <= '9':
			digits++
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			spaces++
		case c == '\'' || c == '"' || c == '`':
			quotes++
			symbols++
			switch c {
			case '\'':
				qSingle++
			case '"':
				qDouble++
			case '`':
				qTick++
			}
		default:
			symbols++
		}
		switch c {
		case '(', '[', '{':
			bracketTotal++
			bracketDepthCur++
			if bracketDepthCur > bracketMaxDepth {
				bracketMaxDepth = bracketDepthCur
			}
		case ')', ']', '}':
			bracketTotal++
			if bracketDepthCur > 0 {
				bracketDepthCur--
			} else {
				bracketUnmatched++
			}
		}
		class := 0
		switch {
		case c >= 'a' && c <= 'z':
			class = 1
		case c >= 'A' && c <= 'Z':
			class = 2
		case c >= '0' && c <= '9':
			class = 3
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			class = 4
		default:
			class = 5
		}
		if i > 0 {
			if (prev >= 'a' && prev <= 'z' && c >= 'A' && c <= 'Z') ||
				(prev >= 'A' && prev <= 'Z' && c >= 'a' && c <= 'z') {
				caseFlips++
			}
			if class != prevClass {
				tokenSwitches++
			}
			if c == prev {
				repeats++
			}
		}
		prev = c
		prevClass = class

		if numOK {
			if i == 0 && (c == '-' || c == '+') {
				if n == 1 {
					numOK = false
				}
			} else if c >= '0' && c <= '9' {
				numDigits++
			} else if c == '.' && numDots == 0 {
				numDots++
				numDotPos = numDigits
			} else {
				numOK = false
			}
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' {
			alphaValid++
		}
		hx := unhex(c)
		if hx < 0 {
			allHex = false
		}
		if uuidOK {
			switch i {
			case 8, 13, 18, 23:
				if c != '-' {
					uuidOK = false
				}
			default:
				if hx < 0 {
					uuidOK = false
				}
			}
		}
		if svecIsB64Byte(c) {
			if b64Start < 0 {
				b64Start = i
			}
			switch {
			case c >= 'A' && c <= 'Z':
				b64Upper = true
			case c >= 'a' && c <= 'z':
				b64Lower = true
			case c >= '0' && c <= '9':
				b64Digit = true
			}
		} else {
			flushB64(i)
		}
		if i+4 <= limit {
			h := svecSketchSeed ^ svecDomainNgram
			h = (h ^ uint64(c)) * 0x100000001b3
			h = (h ^ uint64(raw[i+1])) * 0x100000001b3
			h = (h ^ uint64(raw[i+2])) * 0x100000001b3
			h = (h ^ uint64(raw[i+3])) * 0x100000001b3
			h = svecMix64(h)
			idx := h % uint64(len(ng))
			if h>>63 != 0 {
				ng[idx]--
			} else {
				ng[idx]++
			}
		}
	}
	flushB64(n)
	if numOK {
		if numDigits == 0 || numDots > 1 || (numDots == 1 && (numDotPos == 0 || numDotPos == numDigits)) {
			numOK = false
		}
	}
	var numericP, alphaP, hashP float32
	if numOK {
		numericP = 1
	}
	if alphaFirstOK {
		if alphaValid == n {
			alphaP = 1
		} else {
			alphaP = float32(alphaValid) / float32(n)
		}
	}
	if uuidOK || (n >= 16 && n <= 128 && allHex) {
		hashP = 1
	}
	if decodedLen <= 0 {
		decodedLen = 1
	}
	m.entropy = svecClamp01(svecShannonBitsMasked(&freq, &seen, decodedLen) / 8.0)
	m.purity = max(numericP, max(alphaP, hashP))
	m.prose = svecProseScore(decodedLen, letters, spaces, digits, symbols)
	m.entropyJump = svecEntropyJump(raw)
	m.symbolDensity = svecClamp01(float64(symbols) / float64(decodedLen))
	if quotes > 0 && (qSingle+qDouble+qTick) > 0 {
		m.quoteImbalance = svecQuoteImbalanceMetric(decodedLen, qSingle, qDouble, qTick)
	}
	if bracketDepthCur > 0 {
		bracketUnmatched += bracketDepthCur
	}
	if bracketTotal > 0 {
		imb := min(bracketUnmatched, 4)
		m.bracketDepth = svecClamp01(.14*float64(min(bracketMaxDepth, 4)) + .28*float64(imb))
	}
	var mask StateEncodingMask
	if hasB64Candidate {
		mask |= StateEncodingBase64Param
	}
	m.encoding = mask
	m.layers = uint8(functionalLayers(m.encoding))
	m.decodeDepth = svecClamp01(float64(m.layers) / 3.0)
	m.evasion = svecEvasionFromMask(m.encoding)
	m.sketch = svecFocusSketchFrom(n, caseFlips, tokenSwitches, repeats, ng, m)
	return m
}

func svecComputeMorphContainerEscaped(raw []byte, isJSON bool) svecMorph {
	var m svecMorph
	n := len(raw)
	m.lenLog = svecClamp01(math.Log1p(float64(n)) / math.Log1p(4096))
	if n == 0 {
		return m
	}
	var freq [256]uint32
	var seen [4]uint64
	letters, spaces, digits, symbols, quotes := 0, 0, 0, 0, 0
	qSingle, qDouble, qTick := 0, 0, 0
	decodedLen := 0
	for i := 0; i < len(raw); {
		ch := svecNextFocusChar(raw, i, isJSON)
		if ch.next <= i {
			ch.next = i + 1
		}
		i = ch.next
		decodedLen++
		if ch.nonASCII {
			letters++
			freq[0x80]++
			seen[0x80>>6] |= 1 << (0x80 & 63)
			continue
		}
		if ch.literalQuote {
			freq['"']++
			seen['"'>>6] |= 1 << ('"' & 63)
			quotes++
			symbols++
			continue
		}
		c := ch.b
		freq[c]++
		seen[c>>6] |= 1 << (c & 63)
		if ch.whitespace {
			spaces++
			continue
		}
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80:
			letters++
		case c >= '0' && c <= '9':
			digits++
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			spaces++
		case c == '\'' || c == '"' || c == '`':
			quotes++
			symbols++
			switch c {
			case '\'':
				qSingle++
			case '"':
				qDouble++
			case '`':
				qTick++
			}
		default:
			symbols++
		}
	}
	if decodedLen <= 0 {
		decodedLen = 1
	}
	m.entropy = svecClamp01(svecShannonBitsMasked(&freq, &seen, decodedLen) / 8.0)
	m.purity = max(svecNumericPurity(raw), max(svecAlphaIdentPurity(raw), svecHashLike(raw)))
	m.prose = svecProseScore(decodedLen, letters, spaces, digits, symbols)
	m.entropyJump = svecEntropyJump(raw)
	m.symbolDensity = svecClamp01(float64(symbols) / float64(decodedLen))
	if quotes > 0 && (qSingle+qDouble+qTick) > 0 {
		m.quoteImbalance = svecQuoteImbalanceMetric(decodedLen, qSingle, qDouble, qTick)
	}
	m.bracketDepth = svecBracketScore(raw)
	m.encoding, _ = svecEncodingScanContainer(raw, isJSON)
	m.layers = uint8(functionalLayers(m.encoding))
	m.decodeDepth = svecClamp01(float64(m.layers) / 3.0)
	m.evasion = svecEvasionFromMask(m.encoding)
	m.sketch = svecFocusSketch(raw, m)
	return m
}

func functionalLayers(mask StateEncodingMask) int {
	layers := 0
	if mask&StateEncodingURL != 0 {
		layers = 1
	}
	if mask&StateEncodingNestedURL != 0 && layers < 2 {
		layers = 2
	}
	if mask&StateEncodingOverlongUTF8 != 0 && layers < 1 {
		layers = 1
	}
	if mask&StateEncodingBackslashUnicode != 0 && layers < 1 {
		layers = 1
	}
	if mask&StateEncodingHTMLEntity != 0 && layers < 1 {
		layers = 1
	}
	if mask&StateEncodingBase64Param != 0 && layers < 1 {
		layers = 1
	}
	if layers > 4 {
		layers = 4
	}
	return layers
}

func svecFocusNgramBuckets(raw []byte) [12]float32 {
	var ng [12]float32
	limit := min(len(raw), 512)
	for i := 0; i+4 <= limit; i++ {
		h := svecSketchSeed ^ svecDomainNgram
		h = svecHashUpdate(h, raw[i:i+4])
		h = svecMix64(h)
		idx := h % uint64(len(ng))
		if h>>63 != 0 {
			ng[idx]--
		} else {
			ng[idx]++
		}
	}
	return ng
}

func svecFocusSketch(raw []byte, m svecMorph) [4]float32 {
	var sketch [4]float32
	if len(raw) == 0 {
		return sketch
	}
	// Eight syntax-rhythm coordinates derived from the focus value.
	var rhythm [8]float32
	n := len(raw)
	caseFlips, tokenSwitches, repeats := 0, 0, 0
	var prev uint8
	prevClass := 0
	for i := 0; i < n; i++ {
		c := raw[i]
		class := 0
		switch {
		case c >= 'a' && c <= 'z':
			class = 1
		case c >= 'A' && c <= 'Z':
			class = 2
		case c >= '0' && c <= '9':
			class = 3
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			class = 4
		default:
			class = 5
		}
		if i > 0 {
			if (raw[i-1] >= 'a' && raw[i-1] <= 'z' && c >= 'A' && c <= 'Z') ||
				(raw[i-1] >= 'A' && raw[i-1] <= 'Z' && c >= 'a' && c <= 'z') {
				caseFlips++
			}
			if class != prevClass {
				tokenSwitches++
			}
			if c == prev {
				repeats++
			}
		}
		prev = c
		prevClass = class
	}
	den := float32(max(1, n-1))
	rhythm[0] = svecClamp01(float64(caseFlips) / float64(den))
	rhythm[1] = svecClamp01(float64(tokenSwitches) / float64(den))
	rhythm[2] = svecClamp01(float64(repeats) / float64(den))
	rhythm[3] = m.symbolDensity
	rhythm[4] = m.quoteImbalance
	rhythm[5] = m.bracketDepth
	rhythm[6] = m.decodeDepth
	rhythm[7] = m.entropy
	for i := 0; i < len(rhythm); i++ {
		if rhythm[i] != 0 {
			svecProjectValue(sketch[:], svecDomainS3Sketch, uint64(i), rhythm[i])
		}
	}
	// 12-bucket signed 4-gram sketch compressed into the four focus buckets.
	// Hashing is content-only (no loop position), preserving shift invariance.
	ng := svecFocusNgramBuckets(raw)
	for i := 0; i < len(ng); i++ {
		if ng[i] != 0 {
			svecProjectValue(sketch[:], svecDomainS3Sketch^0x4cf5ad432745937f, uint64(100+i), ng[i])
		}
	}
	return sketch
}

func svecFocusSketchFrom(rawLen, caseFlips, tokenSwitches, repeats int, ng [12]float32, m svecMorph) [4]float32 {
	var sketch [4]float32
	if rawLen == 0 {
		return sketch
	}
	var rhythm [8]float32
	n := rawLen
	den := float32(max(1, n-1))
	rhythm[0] = svecClamp01(float64(caseFlips) / float64(den))
	rhythm[1] = svecClamp01(float64(tokenSwitches) / float64(den))
	rhythm[2] = svecClamp01(float64(repeats) / float64(den))
	rhythm[3] = m.symbolDensity
	rhythm[4] = m.quoteImbalance
	rhythm[5] = m.bracketDepth
	rhythm[6] = m.decodeDepth
	rhythm[7] = m.entropy
	for i := 0; i < len(rhythm); i++ {
		if rhythm[i] != 0 {
			svecProjectValue(sketch[:], svecDomainS3Sketch, uint64(i), rhythm[i])
		}
	}
	for i := 0; i < len(ng); i++ {
		if ng[i] != 0 {
			svecProjectValue(sketch[:], svecDomainS3Sketch^0x4cf5ad432745937f, uint64(100+i), ng[i])
		}
	}
	return sketch
}

// svecProjectFocusFromPVec2x projects the canonical Ragel-decoded PVec2x
// coordinates into the SVec S3 focus subspace.
func svecProjectFocusFromPVec2x(v *SVec, fv *PVec2x, raw []byte, enc StateEncodingMask, layers int, ghost bool) {
	svecProjectFocusFromPVec2xContainer(v, fv, raw, enc, layers, ghost, svecLooksLikeJSONContainer(raw))
}

// svecProjectFocusFromPVec2xContainer is the HTTP-aware form that uses the
// actual container type for JSON string escape handling.
func svecProjectFocusFromPVec2xContainer(v *SVec, fv *PVec2x, raw []byte, enc StateEncodingMask, layers int, ghost bool, isJSON bool) {
	svecProjectFocusFromPVec2xContainerKnownPct(v, fv, raw, enc, layers, ghost, isJSON, indexByteSlice(raw, '%') >= 0)
}

func svecProjectFocusFromPVec2xContainerKnownPct(v *SVec, fv *PVec2x, raw []byte, enc StateEncodingMask, layers int, ghost bool, isJSON bool, hasPct bool) {
	if v == nil || fv == nil {
		return
	}
	v[DimSVecFocusScalarPurity] = svecClamp01f(max(fv[DimNumericPurity], max(fv[DimAlphaIdentPurity], fv[DimHashLike])))
	v[DimSVecFocusProseNat] = svecClamp01f(fv[DimNaturalTextLike])
	v[DimSVecFocusLenLog] = svecClamp01f(fv[DimPayloadLenLog])
	v[DimSVecFocusEntropy] = svecClamp01f(fv[DimShannonEntropy])
	v[DimSVecFocusEntropyJump] = svecClamp01f(fv[DimEntropyJump])
	v[DimSVecFocusSymbolDensity] = svecClamp01f(fv[DimSymbolDensity])
	quoteImb := svecClamp01f(fv[DimQuoteImbalance])
	bracketDepth := svecClamp01f(fv[DimBracketNesting])
	if hasPct {
		if q, b, decodedPct := svecDecodedFocusDelimiters(raw, isJSON); decodedPct && len(raw) > 0 {
			quoteImb = max(quoteImb, q)
			bracketDepth = max(bracketDepth, b)
		}
	}
	v[DimSVecFocusQuoteImbalance] = quoteImb
	v[DimSVecFocusBracketDepth] = bracketDepth
	decode := max(svecClamp01f(fv[DimNestedEncodeDepth]), svecClamp01(float64(layers)/3.0))
	v[DimSVecDecodeDepth] = decode
	ev := svecEvasionFromMask(enc)
	ev = max(ev, fv[DimURLEncodeDensity]*.55)
	ev = max(ev, fv[DimEvasionUnicodeSplit])
	ev = max(ev, fv[Dim2xEvasionPackerObfusc])
	if ghost && ev < .85 {
		ev = .85
	}
	v[DimSVecEvasionEncoding] = svecClamp01f(ev)
	var sketch [4]float32
	for i := 0; i < 8; i++ {
		if x := fv[TransitionDimStart+i]; x != 0 {
			svecProjectValue(sketch[:], svecDomainS3Sketch, uint64(i), x)
		}
	}
	for i := 0; i < 12; i++ {
		if x := fv[SketchDimStart+i]; x != 0 {
			svecProjectValue(sketch[:], svecDomainS3Sketch^0x4cf5ad432745937f, uint64(100+i), x)
		}
	}
	copy(v[DimSVecFocusRhythmSketch0:DimSVecFocusRhythmSketch0+4], sketch[:])
}

// svecApplyQueryPlusProse adjusts prose naturalness and symbol density for
// form/query focus values where wire '+' encodes word spaces so single-pass
// RawView QueryValues match form-decoded morphology. It reports true when the
// decoded form text satisfies the clean-prose suppressor invariants without
// breakout or injection syntax.
func svecApplyQueryPlusProse(v *SVec, raw []byte) bool {
	n := len(raw)
	if v == nil || n == 0 {
		return false
	}
	letters, spaces, digits, symbols, decodedLen := 0, 0, 0, 0, 0
	hasDanger := false
	for i := 0; i < n; i++ {
		c := raw[i]
		if c == '%' && i+2 < n {
			hi, lo := unhex(raw[i+1]), unhex(raw[i+2])
			if hi >= 0 && lo >= 0 {
				c = byte(hi<<4 | lo)
				i += 2
			}
		} else if c == '+' {
			c = ' '
		}
		decodedLen++
		switch {
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c >= 0x80:
			letters++
		case c >= '0' && c <= '9':
			digits++
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			spaces++
		default:
			symbols++
			switch c {
			case '<', '>', '\'', '"', '`', ';', '|', '$', '=', '(', ')', '{', '}', '[', ']', '\\':
				hasDanger = true
			}
		}
	}
	if spaces == 0 || decodedLen == 0 {
		return false
	}
	prose := svecProseScore(decodedLen, letters, spaces, digits, symbols)
	if prose > v[DimSVecFocusProseNat] {
		v[DimSVecFocusProseNat] = svecClamp01f(prose)
	}
	symDen := svecClamp01(float64(symbols) / float64(decodedLen))
	if symDen < v[DimSVecFocusSymbolDensity] {
		v[DimSVecFocusSymbolDensity] = symDen
	}
	return !hasDanger && v[DimSVecFocusProseNat] >= 0.68 && symDen < 0.14
}

// svecProjectFocusFromCapturedFacts projects the single-pass PVec2x facts
// captured on svecFieldSummary into the SVec S3 focus subspace without
// rescanning raw focus bytes when sparseActive drops a clean field from w.out.
func svecProjectFocusFromCapturedFacts(v *SVec, f *svecFieldSummary, enc StateEncodingMask, layers int, ghost bool, isJSON bool, hasPct bool) {
	if v == nil || f == nil {
		return
	}
	v[DimSVecFocusScalarPurity] = f.vecPurity
	v[DimSVecFocusProseNat] = f.vecProse
	v[DimSVecFocusLenLog] = f.vecLenLog
	v[DimSVecFocusEntropy] = f.vecEnt
	v[DimSVecFocusEntropyJump] = f.vecEntJump
	v[DimSVecFocusSymbolDensity] = f.vecSym
	quoteImb := f.vecQuote
	bracketDepth := f.vecBracket
	if hasPct {
		if q, b, decodedPct := svecDecodedFocusDelimiters(f.raw, isJSON); decodedPct && len(f.raw) > 0 {
			quoteImb = max(quoteImb, q)
			bracketDepth = max(bracketDepth, b)
		}
	}
	v[DimSVecFocusQuoteImbalance] = quoteImb
	v[DimSVecFocusBracketDepth] = bracketDepth
	v[DimSVecDecodeDepth] = max(f.vecNestEnc, svecClamp01(float64(layers)/3.0))
	ev := svecEvasionFromMask(enc)
	ev = max(ev, f.vecURLEnc*.55)
	ev = max(ev, f.vecUniEsc)
	ev = max(ev, f.vecPacker)
	if ghost && ev < .85 {
		ev = .85
	}
	v[DimSVecEvasionEncoding] = svecClamp01f(ev)
	var sketch [4]float32
	for i := 0; i < 8; i++ {
		if x := f.vecTrans[i]; x != 0 {
			svecProjectValue(sketch[:], svecDomainS3Sketch, uint64(i), x)
		}
	}
	for i := 0; i < 12; i++ {
		if x := f.vecSketch[i]; x != 0 {
			svecProjectValue(sketch[:], svecDomainS3Sketch^0x4cf5ad432745937f, uint64(100+i), x)
		}
	}
	copy(v[DimSVecFocusRhythmSketch0:DimSVecFocusRhythmSketch0+4], sketch[:])
}

func svecTLSStackCoherence(t *TLSInfo, browser bool, automation float32, hasUA bool) float32 {
	if t == nil || !t.Present {
		return 0
	}
	if t.HasWeakCipher || t.SelfSignedOrBad || (t.Version != 0 && t.Version < 0x0303) {
		return .15
	}
	modern := t.Version == 0 || t.Version >= 0x0303
	alpnOK := t.ALPN == "" || t.ALPN == "h2" || t.ALPN == "http/1.1"
	if browser {
		if !modern || !t.HasGREASE || !alpnOK {
			return .15
		}
		score := float32(.85)
		if t.Version >= 0x0304 {
			score += .08
		}
		if t.ALPN == "h2" {
			score += .07
		}
		return svecClamp01f(score)
	}
	if automation >= .4 || !hasUA {
		if !modern || !alpnOK {
			return .15
		}
		return .5
	}
	if !modern || !alpnOK {
		return .15
	}
	return .5
}

func svecResponseErrorAuth(status int) float32 {
	if status <= 0 {
		return 0
	}
	switch {
	case status >= 200 && status < 400:
		return 0
	case status == 401 || status == 403:
		return .85
	case status == 404:
		return .70
	case status >= 400 && status < 500:
		return .50
	case status >= 500 && status < 600:
		return 1
	default:
		return 0
	}
}
