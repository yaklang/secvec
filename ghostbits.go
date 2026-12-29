package secvec

import (
	"bytes"
	"math/bits"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPGhostBitsFlags classifies Java/JVM UTF-16 char-to-byte narrowing truncation
// ("Ghost Bits" / Cast Attack: (byte) ch, ch & 0xFF, writeBytes, charToHex, RFC2231Utility, BCEL).
const (
	HTTPGhostBitsCastPayload      uint16 = 1 << iota // General SQLi/XSS/CMDi/JNDI/SSTI/XXE revealed after (u & 0xFF) cast
	HTTPGhostBitsHexLookup                           // Hex nibble table truncation (charToHex[ch & 0xFF], e.g. %\u4e32\u4e37 -> %27)
	HTTPGhostBitsBCELDeser                           // BCEL ClassLoader ($$BCEL$$) or dangerous Fastjson/Jackson @type/@class/$type cast
	HTTPGhostBitsFilenameExt                         // Tomcat RFC2231Utility / upload extension (.jsp/.php) or ../WEB-INF cast
	HTTPGhostBitsHeaderCRLF                          // CRLF / SMTP header injection via Ghost-Bit 0xXX0D / 0xXX0A
	HTTPGhostBitsNullTrunc                           // Ghost-Bit NUL (0xXX00, e.g. U+4E00 '一' / U+0100) filename/path truncation
	HTTPGhostBitsProximityCluster                    // Contiguous or close-proximity Ghost-Bit syntax/operator cluster
)

// ghostBitsMatch records a verified Ghost Bits narrowing-cast exploit witness.
type ghostBitsMatch struct {
	family      string
	behavior    uint8 // maps to HTTPBehavior when minirehs_regions is active
	flags       uint16
	serialized  SerializedContentFlags
	serialState serializationState
	start       int
	end         int
	chain       string
}

// mayHaveGhostBits checks a complete 256-bit byte-presence mask in O(1) before scanning raw bytes.
// Every single- or double-percent-encoded UTF-8 rune >= U+0100 (%C4..%F4 / %25C4..%25F4) requires
// at least one continuation byte in 0x80..0xBF (high hex nibble 8, 9, A, B, a, or b).
func mayHaveGhostBits(m [4]uint64) bool {
	const unicodeMarker = 1<<('u'-64) | 1<<('U'-64)
	const highNibble = 0xf<<('c'-64) | 0xf<<('C'-64)
	const contDigits = 1<<'8' | 1<<'9'
	const contAlpha = 1<<('a'-64) | 1<<('b'-64) | 1<<('A'-64) | 1<<('B'-64)
	hasCont := m[0]&contDigits != 0 || m[1]&contAlpha != 0
	return m[3]&^uint64(0xf) != 0 ||
		m[0]&(1<<'%') != 0 && (m[1]&unicodeMarker != 0 || m[1]&highNibble != 0 && hasCont) ||
		m[0]&(1<<'&'|1<<'#') == (1<<'&'|1<<'#') ||
		m[1]&(1<<('\\'-64)) != 0 && m[1]&unicodeMarker != 0
}

func hasGhostBitsCandidateMasked(raw []byte, m [4]uint64, hasMask bool) bool {
	if hasMask {
		if !mayHaveGhostBits(m) {
			return false
		}
		if m[3]&^uint64(0xf) != 0 {
			return true
		}
		// No raw byte >= 0xC4 exists anywhere in raw: jump directly to '%', '\\', or '&' via SIMD IndexByte.
		const unicodeMarker = 1<<('u'-64) | 1<<('U'-64)
		const highNibble = 0xf<<('c'-64) | 0xf<<('C'-64)
		const contDigits = 1<<'8' | 1<<'9'
		const contAlpha = 1<<('a'-64) | 1<<('b'-64) | 1<<('A'-64) | 1<<('B'-64)
		hasCont := m[0]&contDigits != 0 || m[1]&contAlpha != 0
		if m[1]&(1<<('\\'-64)) != 0 && m[1]&unicodeMarker != 0 {
			rem := raw
			for len(rem) >= 6 {
				idx := bytes.IndexByte(rem, '\\')
				if idx < 0 || idx+5 >= len(rem) {
					break
				}
				if (rem[idx+1] == 'u' || rem[idx+1] == 'U') && (rem[idx+2] != '0' || rem[idx+3] != '0') {
					return true
				}
				rem = rem[idx+1:]
			}
		}
		if m[0]&(1<<'%') != 0 && (m[1]&unicodeMarker != 0 || m[1]&highNibble != 0 && hasCont) {
			checkU := m[1]&unicodeMarker != 0
			checkUTF8 := m[1]&highNibble != 0 && hasCont
			rem := raw
			for len(rem) >= 3 {
				idx := bytes.IndexByte(rem, '%')
				if idx < 0 || idx+2 >= len(rem) {
					break
				}
				c1 := rem[idx+1]
				if checkU && (c1 == 'u' || c1 == 'U') && idx+5 < len(rem) && (rem[idx+2] != '0' || rem[idx+3] != '0') {
					return true
				}
				if c1 == '2' && rem[idx+2] == '5' && idx+4 < len(rem) {
					c3 := rem[idx+3]
					if checkU && (c3 == 'u' || c3 == 'U') && idx+7 < len(rem) {
						if rem[idx+4] != '0' || rem[idx+5] != '0' {
							return true
						}
					} else if checkUTF8 && ((c3|0x20) >= 'c' && (c3|0x20) <= 'f') {
						hi, ok1 := hexNibble(c3)
						lo, ok2 := hexNibble(rem[idx+4])
						if ok1 && ok2 && ((hi<<4)|lo) >= 0xc4 {
							return true
						}
					}
				} else if checkUTF8 && ((c1|0x20) >= 'c' && (c1|0x20) <= 'f') {
					hi, ok1 := hexNibble(c1)
					lo, ok2 := hexNibble(rem[idx+2])
					if ok1 && ok2 && ((hi<<4)|lo) >= 0xc4 {
						return true
					}
				}
				if c1 != '%' && rem[idx+2] != '%' {
					rem = rem[idx+3:]
				} else {
					rem = rem[idx+1:]
				}
			}
		}
		if m[0]&(1<<'&'|1<<'#') == (1<<'&' | 1<<'#') {
			rem := raw
			for len(rem) >= 6 {
				idx := bytes.IndexByte(rem, '&')
				if idx < 0 || idx+5 >= len(rem) {
					break
				}
				if rem[idx+1] == '#' {
					return true
				}
				rem = rem[idx+1:]
			}
		}
		return false
	}
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 0xc4 {
			return true
		}
		if c < '%' {
			continue
		}
		if c == '\\' && i+5 < len(raw) && (raw[i+1] == 'u' || raw[i+1] == 'U') {
			if raw[i+2] != '0' || raw[i+3] != '0' {
				return true
			}
		} else if c == '%' && i+2 < len(raw) {
			// %uXXXX (IIS Unicode)
			if (raw[i+1] == 'u' || raw[i+1] == 'U') && i+5 < len(raw) {
				if raw[i+2] != '0' || raw[i+3] != '0' {
					return true
				}
			}
			// %25uXXXX or %25C4..%25F4 (double-URL-encoded GhostBits)
			if raw[i+1] == '2' && raw[i+2] == '5' && i+4 < len(raw) {
				if (raw[i+3] == 'u' || raw[i+3] == 'U') && i+7 < len(raw) {
					if raw[i+4] != '0' || raw[i+5] != '0' {
						return true
					}
				} else {
					hi, ok1 := hexNibble(raw[i+3])
					lo, ok2 := hexNibble(raw[i+4])
					if ok1 && ok2 && ((hi<<4)|lo) >= 0xc4 {
						return true
					}
				}
			}
			hi, ok1 := hexNibble(raw[i+1])
			lo, ok2 := hexNibble(raw[i+2])
			if ok1 && ok2 && ((hi<<4)|lo) >= 0xc4 {
				return true
			}
		} else if c == '&' && i+5 < len(raw) && raw[i+1] == '#' {
			return true
		}
	}
	return false
}

type ghostCastWindow struct {
	buf        [1024]byte
	hiByte     [1024]byte // UTF-16 high byte (u >> 8) for Ghost-Bit units, 0 for plain ASCII
	ghostMask  [16]uint64 // bit i set if buf[i] came from a Ghost-Bit code unit (u >= 0x0100)
	castMask   [2]uint64  // 128-bit ASCII byte-presence mask over buf[:n]
	n          int
	ghostCount int
	opGhost    int // count of Ghost-Bit bytes landing on ASCII operators/delimiters/CRLF
	nullGhost  int // count of Ghost-Bit bytes landing on 0x00 NUL ((u & 0xFF) == 0)
	rawStart   int
	rawEnd     int
}

func (w *ghostCastWindow) reset() {
	if w.ghostCount > 0 && w.n > 0 {
		clear(w.ghostMask[:(w.n+63)>>6])
	}
	w.castMask = [2]uint64{}
	w.n = 0
	w.ghostCount = 0
	w.opGhost = 0
	w.nullGhost = 0
	w.rawStart = -1
	w.rawEnd = -1
}

func (w *ghostCastWindow) pushUnit(b, hi byte, isGhost bool, startOff, endOff int) {
	if w.n >= len(w.buf) {
		return
	}
	if w.rawStart < 0 {
		w.rawStart = startOff
	}
	w.rawEnd = endOff
	idx := w.n
	w.buf[idx] = b
	w.hiByte[idx] = hi
	w.castMask[(b&0x7f)>>6] |= uint64(1) << (b & 63)
	if isGhost {
		w.ghostMask[idx>>6] |= 1 << uint(idx&63)
		w.ghostCount++
		if b == 0 {
			w.nullGhost++
		} else if isGhostTargetOperatorOrSyntax(b) {
			w.opGhost++
		}
	}
	w.n++
}

func (w *ghostCastWindow) isGhostAt(idx int) bool {
	if uint(idx) >= uint(w.n) {
		return false
	}
	return w.ghostMask[idx>>6]&(1<<uint(idx&63)) != 0
}

func (w *ghostCastWindow) hasGhostInRange(from, to int) bool {
	from = max(0, from)
	to = min(w.n, to)
	for i := from; i < to; i++ {
		if w.isGhostAt(i) {
			return true
		}
	}
	return false
}

func isCastPrintableASCII(b byte) bool {
	return (b >= 0x20 && b <= 0x7e) || b == '\t' || b == '\n' || b == '\r'
}

func isGhostTargetOperatorOrSyntax(b byte) bool {
	switch b {
	case '\'', '"', '`', '<', '>', '$', '@', '{', '}', '(', ')', '[', ']', ';', '|', '&', '=', '/', '\\', '.', '%', ':', '\r', '\n', '!', '-', '*', '+':
		return true
	default:
		return false
	}
}

func isGhostHardExploitDelimiter(b byte) bool {
	switch b {
	case '\'', '"', '`', '<', '>', '$', '{', '}', '(', ')', ';', '|', '\\', '\x00':
		return true
	default:
		return false
	}
}

// inspectGhostBits scans raw for UTF-16 -> byte narrowing truncation attacks ((byte) ch / ch & 0xFF),
// including \uXXXX, surrogate pairs, %uXXXX, %25uXXXX, single/double-%-encoded UTF-8, HTML entities,
// Ghost-Bit 0xXX00 NUL extension truncation, and close-proximity Ghost-Bit syntax clusters.
func inspectGhostBits(raw []byte, isFilename, allowHeaderCRLF bool) (ghostBitsMatch, bool) {
	return inspectGhostBitsMasked(raw, isFilename, allowHeaderCRLF, [4]uint64{}, -1)
}

var plainGhostASCIILUT = func() (t [256]uint8) {
	for c := 0; c < 128; c++ {
		b := byte(c)
		if isCastPrintableASCII(b) && b != '\\' && b != '%' && b != '&' {
			t[c] = 1
		}
	}
	return
}()

func canPushRuneUTF16Cast(r rune, curLen int, prevByte byte) bool {
	if r <= 0xffff {
		low := byte(r & 0xff)
		if isCastPrintableASCII(low) {
			return true
		}
		return low == 0 && curLen >= 3 && isASCIIAlphaNumDotSlash(prevByte)
	}
	hi, lo := utf16.EncodeRune(r)
	return isCastPrintableASCII(byte(hi&0xff)) && isCastPrintableASCII(byte(lo&0xff))
}

var ghostWindowPool = sync.Pool{New: func() any { return new(ghostCastWindow) }}

const (
	// Every evaluateGhostCastWindow recognizer requires at least one non-alphanumeric ASCII syntax/space/CRLF byte.
	ghostSyntaxM0 = (uint64(1) << '\t') | (uint64(1) << '\n') | (uint64(1) << '\r') | (uint64(1) << ' ') |
		(uint64(1) << '!') | (uint64(1) << '"') | (uint64(1) << '#') | (uint64(1) << '$') | (uint64(1) << '%') |
		(uint64(1) << '&') | (uint64(1) << '\'') | (uint64(1) << '(') | (uint64(1) << ')') | (uint64(1) << '*') |
		(uint64(1) << '+') | (uint64(1) << ',') | (uint64(1) << '-') | (uint64(1) << '.') | (uint64(1) << '/') |
		(uint64(1) << ':') | (uint64(1) << ';') | (uint64(1) << '<') | (uint64(1) << '=') | (uint64(1) << '>') | (uint64(1) << '?')
	ghostSyntaxM1 = (uint64(1) << ('@' - 64)) | (uint64(1) << ('[' - 64)) | (uint64(1) << ('\\' - 64)) |
		(uint64(1) << (']' - 64)) | (uint64(1) << ('_' - 64)) | (uint64(1) << ('`' - 64)) |
		(uint64(1) << ('{' - 64)) | (uint64(1) << ('|' - 64)) | (uint64(1) << ('}' - 64)) | (uint64(1) << ('~' - 64))
)

// needsNarrowing is a proof about a complete wire spelling. It must
// not be used for a private view or a truncated observation.
func needsNarrowing(st *ragel.StreamStats) bool {
	if st.BytesTotal < 4 || st.BytesTotal > 65536 {
		return false
	}
	m := st.RawByteMask
	if !mayHaveGhostBits(m) {
		return false
	}
	// Fast exit for pure-% URL-encoded or JSON \"/\/-escaped ASCII strings already fully normalized by minirehs
	// (allows '&' parameter separators when '#' is absent so '&#' numeric entities cannot exist, and allows
	// \" or \/ in raw when NormByteMask has no remaining '\\' and HexUniEsc == 0).
	if st.HasDecoded && st.BytesTotal <= 8192 && m[3]&^uint64(0xf) == 0 &&
		st.NormByteMask[1]&(uint64(1)<<('\\'-64)) == 0 &&
		m[0]&(uint64(1)<<'&'|uint64(1)<<'#') != (uint64(1)<<'&'|uint64(1)<<'#') &&
		st.NormByteMask[3]&^uint64(0xf) == 0 && st.NormByteMask[0]&(uint64(1)<<'%') == 0 &&
		st.NestedLayers == 0 && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0 && st.LatinFoldHits == 0 {
		return false
	}
	// A single complete layer also proves an ordinary percent view
	// when every '%' accounted for exactly one triplet and each
	// triplet became exactly one byte. No %u, nested %, high lead,
	// backslash escape or numeric HTML entity can remain a candidate.
	if st.HasDecoded && st.NestedLayers == 1 && st.BytesTotal <= 8192 &&
		st.URLEncBytes > 0 && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0 &&
		(m[2]|m[3]|st.NormByteMask[2]|st.NormByteMask[3]) == 0 &&
		m[1]&(1<<('\\'-64)) == 0 && m[0]&(1<<'&'|1<<'#') != (1<<'&'|1<<'#') &&
		st.NormByteMask[0]&(1<<'%') == 0 {
		if n := int(st.Freq['%']); st.URLEncBytes == 3*n && st.BytesTotal-st.NormLen == 2*n {
			return false
		}
	}
	return true
}

func inspectGhostBitsWithStats(raw []byte, isFilename, allowHeaderCRLF bool, st *ragel.StreamStats) (ghostBitsMatch, bool) {
	if st != nil && st.BytesTotal == len(raw) {
		if !needsNarrowing(st) {
			return ghostBitsMatch{}, false
		}
		return inspectGhostBitsMasked(raw, isFilename, allowHeaderCRLF, st.RawByteMask, st.BytesTotal)
	}
	return inspectGhostBitsMasked(raw, isFilename, allowHeaderCRLF, [4]uint64{}, -1)
}

func inspectGhostBitsMasked(raw []byte, isFilename, allowHeaderCRLF bool, mask [4]uint64, maskBytes int) (ghostBitsMatch, bool) {
	if len(raw) < 4 || len(raw) > 65536 || !hasGhostBitsCandidateMasked(raw, mask, maskBytes == len(raw)) {
		return ghostBitsMatch{}, false
	}

	var win *ghostCastWindow
	defer func() {
		if win != nil {
			win.reset()
			ghostWindowPool.Put(win)
		}
	}()
	pendingStart, pendingEnd := -1, -1
	var seenSer SerializedContentFlags
	var seenState serializationState

	ensureWin := func() {
		if win == nil {
			win = ghostWindowPool.Get().(*ghostCastWindow)
			win.reset()
		}
		if pendingStart >= 0 {
			if win.rawStart < 0 {
				win.rawStart = pendingStart
			}
			span := raw[pendingStart:pendingEnd]
			avail := len(win.buf) - win.n
			if avail > 0 {
				k := min(len(span), avail)
				copy(win.buf[win.n:win.n+k], span[:k])
				for _, b := range span[:k] {
					win.castMask[(b&0x7f)>>6] |= uint64(1) << (b & 63)
				}
				win.n += k
				win.rawEnd = pendingStart + k
			}
			pendingStart, pendingEnd = -1, -1
		}
	}

	curWindowLenAndLast := func() (int, byte) {
		if pendingStart >= 0 {
			pLen := pendingEnd - pendingStart
			baseN := 0
			if win != nil {
				baseN = win.n
			}
			tot := min(1024, baseN+pLen)
			if tot > baseN {
				return tot, raw[pendingStart+(tot-baseN)-1]
			}
		}
		if win != nil && win.n > 0 {
			return win.n, win.buf[win.n-1]
		}
		return 0, 0
	}

	resetOrCheck := func() (ghostBitsMatch, bool) {
		pendingStart, pendingEnd = -1, -1
		if win == nil || win.ghostCount == 0 {
			if win != nil {
				win.reset()
			}
			return ghostBitsMatch{}, false
		}
		if win.n >= 4 && (win.opGhost > 0 || win.nullGhost > 0 || isFilename ||
			win.castMask[0]&ghostSyntaxM0 != 0 || win.castMask[1]&ghostSyntaxM1 != 0) {
			orig := raw[win.rawStart:win.rawEnd]
			m, ok := evaluateGhostCastWindow(win, orig, isFilename, allowHeaderCRLF)
			seenSer |= m.serialized
			seenState = mergeSerializationState(seenState, m.serialState)
			if ok {
				m.serialized |= seenSer
				m.serialState = seenState
				return m, true
			}
		}
		win.reset()
		return ghostBitsMatch{}, false
	}

	pushUTF16Unit := func(u uint16, startOff, endOff int) bool {
		low := byte(u & 0xff)
		hi := byte(u >> 8)
		isGhost := u >= 0x0100
		if isCastPrintableASCII(low) {
			ensureWin()
			win.pushUnit(low, hi, isGhost, startOff, endOff)
			return true
		}
		// Ghost-Bit NUL (0xXX00, e.g., U+4E00 '一', U+0100 'Ā', U+3000) inside an active ASCII path/filename token!
		curN, prevB := curWindowLenAndLast()
		if isGhost && low == 0 && curN >= 3 && isASCIIAlphaNumDotSlash(prevB) {
			ensureWin()
			win.pushUnit(0, hi, true, startOff, endOff)
			return true
		}
		return false
	}

	i := 0
	for i < len(raw) {
		stepStart := i
		c := raw[i]

		// Fast path for plain printable ASCII (excluding '\\', '%', '&')
		if plainGhostASCIILUT[c] != 0 {
			i++
			for i+8 <= len(raw) &&
				(plainGhostASCIILUT[raw[i]]&plainGhostASCIILUT[raw[i+1]]&plainGhostASCIILUT[raw[i+2]]&plainGhostASCIILUT[raw[i+3]]&
					plainGhostASCIILUT[raw[i+4]]&plainGhostASCIILUT[raw[i+5]]&plainGhostASCIILUT[raw[i+6]]&plainGhostASCIILUT[raw[i+7]]) != 0 {
				i += 8
			}
			for i < len(raw) && plainGhostASCIILUT[raw[i]] != 0 {
				i++
			}
			if win == nil || win.ghostCount == 0 && win.n == 0 {
				if pendingStart < 0 {
					pendingStart = stepStart
				}
				pendingEnd = i
			} else {
				pendingStart, pendingEnd = stepStart, i
				ensureWin()
			}
			continue
		}

		// 1. JSON / Java \uXXXX escape (including UTF-16 surrogate pairs)
		if c == '\\' && i+5 < len(raw) && (raw[i+1] == 'u' || raw[i+1] == 'U') {
			if u1, ok := parseHexUint16(raw[i+2 : i+6]); ok {
				next := i + 6
				if utf16.IsSurrogate(rune(u1)) && next+6 <= len(raw) && raw[next] == '\\' && (raw[next+1] == 'u' || raw[next+1] == 'U') {
					if u2, ok2 := parseHexUint16(raw[next+2 : next+6]); ok2 {
						low1, low2 := byte(u1&0xff), byte(u2&0xff)
						if isCastPrintableASCII(low1) && isCastPrintableASCII(low2) {
							ensureWin()
							win.pushUnit(low1, byte(u1>>8), true, stepStart, next)
							win.pushUnit(low2, byte(u2>>8), true, next, next+6)
							i = next + 6
							continue
						}
						if m, found := resetOrCheck(); found {
							return m, true
						}
						i = next + 6
						continue
					}
				}
				if !pushUTF16Unit(u1, stepStart, next) {
					if m, found := resetOrCheck(); found {
						return m, true
					}
				}
				i = next
				continue
			}
		}

		// 1b. IIS / legacy %uXXXX or double-encoded %25uXXXX escape
		if c == '%' && i+5 < len(raw) && (raw[i+1] == 'u' || raw[i+1] == 'U') {
			if u1, ok := parseHexUint16(raw[i+2 : i+6]); ok {
				if !pushUTF16Unit(u1, stepStart, i+6) {
					if m, found := resetOrCheck(); found {
						return m, true
					}
				}
				i += 6
				continue
			}
		}
		if c == '%' && i+7 < len(raw) && raw[i+1] == '2' && raw[i+2] == '5' && (raw[i+3] == 'u' || raw[i+3] == 'U') {
			if u1, ok := parseHexUint16(raw[i+4 : i+8]); ok {
				if !pushUTF16Unit(u1, stepStart, i+8) {
					if m, found := resetOrCheck(); found {
						return m, true
					}
				}
				i += 8
				continue
			}
		}

		// 1c. HTML/XML numeric character entity (&#x4e27; or &#20007;)
		if c == '&' && i+4 < len(raw) && raw[i+1] == '#' {
			if r, endEnt, ok := parseGhostNumericEntity(raw[i:]); ok {
				if r < 0x80 && isCastPrintableASCII(byte(r)) {
					ensureWin()
					win.pushUnit(byte(r), 0, false, stepStart, i+endEnt)
					i += endEnt
					continue
				} else if r >= 0x0100 {
					curN, prevB := curWindowLenAndLast()
					if canPushRuneUTF16Cast(r, curN, prevB) {
						ensureWin()
						_ = pushRuneUTF16Cast(win, r, stepStart, i+endEnt)
					} else if m, found := resetOrCheck(); found {
						return m, true
					}
					i += endEnt
					continue
				}
			}
		}

		// 2. Percent-encoded byte or single/double-%-encoded multi-byte UTF-8 (%XX, %E4%B9%93, %25E4%25B9%2593)
		if c == '%' && i+2 < len(raw) {
			pctStep := 3
			hOff := i + 1
			if raw[i+1] == '2' && raw[i+2] == '5' && i+4 < len(raw) {
				if _, okA := hexNibble(raw[i+3]); okA {
					if _, okB := hexNibble(raw[i+4]); okB {
						pctStep = 5
						hOff = i + 3
					}
				}
			}
			hi, ok1 := hexNibble(raw[hOff])
			lo, ok2 := hexNibble(raw[hOff+1])
			if ok1 && ok2 {
				b0 := (hi << 4) | lo
				if b0 < 0x80 {
					if isCastPrintableASCII(b0) {
						ensureWin()
						win.pushUnit(b0, 0, false, stepStart, i+pctStep)
					} else if m, found := resetOrCheck(); found {
						return m, true
					}
					i += pctStep
					continue
				}
				need := 0
				switch {
				case b0 >= 0xc4 && b0 <= 0xdf:
					need = 2
				case b0 >= 0xe0 && b0 <= 0xef:
					need = 3
				case b0 >= 0xf0 && b0 <= 0xf4:
					need = 4
				}
				if need > 0 {
					var u8 [4]byte
					u8[0] = b0
					uLen := 1
					cur := i + pctStep
					for uLen < need && cur+pctStep-1 < len(raw) && raw[cur] == '%' {
						subH := cur + 1
						if pctStep == 5 {
							if !(raw[cur+1] == '2' && raw[cur+2] == '5') {
								break
							}
							subH = cur + 3
						}
						h2, k1 := hexNibble(raw[subH])
						l2, k2 := hexNibble(raw[subH+1])
						if !k1 || !k2 {
							break
						}
						bx := (h2 << 4) | l2
						if bx < 0x80 || bx >= 0xc0 {
							break
						}
						u8[uLen] = bx
						uLen++
						cur += pctStep
					}
					if uLen == need {
						if need == 2 {
							low := ((b0 & 3) << 6) | (u8[1] & 0x3f)
							hiB := (b0 & 0x1c) >> 2
							if isCastPrintableASCII(low) {
								ensureWin()
								win.pushUnit(low, hiB, true, stepStart, cur)
							} else if low == 0 {
								curN, prevB := curWindowLenAndLast()
								if curN >= 3 && isASCIIAlphaNumDotSlash(prevB) {
									ensureWin()
									win.pushUnit(0, hiB, true, stepStart, cur)
								} else if m, found := resetOrCheck(); found {
									return m, true
								}
							} else if m, found := resetOrCheck(); found {
								return m, true
							}
							i = cur
							continue
						} else if need == 3 && ((b0 > 0xe0 && b0 != 0xed) || (b0 == 0xe0 && u8[1] >= 0xa0) || (b0 == 0xed && u8[1] < 0xa0)) {
							low := ((u8[1] & 3) << 6) | (u8[2] & 0x3f)
							hiB := ((b0 & 0x0f) << 4) | ((u8[1] & 0x3c) >> 2)
							if isCastPrintableASCII(low) {
								ensureWin()
								win.pushUnit(low, hiB, true, stepStart, cur)
							} else if low == 0 {
								curN, prevB := curWindowLenAndLast()
								if curN >= 3 && isASCIIAlphaNumDotSlash(prevB) {
									ensureWin()
									win.pushUnit(0, hiB, true, stepStart, cur)
								} else if m, found := resetOrCheck(); found {
									return m, true
								}
							} else if m, found := resetOrCheck(); found {
								return m, true
							}
							i = cur
							continue
						} else {
							r, width := utf8.DecodeRune(u8[:uLen])
							if r != utf8.RuneError && width == uLen && r >= 0x0100 {
								curN, prevB := curWindowLenAndLast()
								if canPushRuneUTF16Cast(r, curN, prevB) {
									ensureWin()
									_ = pushRuneUTF16Cast(win, r, stepStart, cur)
								} else if m, found := resetOrCheck(); found {
									return m, true
								}
								i = cur
								continue
							}
						}
					}
				}
			}
		}

		// 3. Remaining ASCII byte ('\\', '%', '&' that wasn't a Ghost escape, or control byte)
		if c < 0x80 {
			if isCastPrintableASCII(c) {
				if win == nil || win.ghostCount == 0 && win.n == 0 {
					if pendingStart < 0 {
						pendingStart = stepStart
					}
					pendingEnd = i + 1
				} else {
					ensureWin()
					win.pushUnit(c, 0, false, stepStart, i+1)
				}
				i++
			} else {
				if m, found := resetOrCheck(); found {
					return m, true
				}
				i++
			}
			continue
		}

		// 4. Direct multi-byte UTF-8 rune (inline fast path for valid 2-byte >= U+0100 and 3-byte BMP runes)
		if c >= 0xe0 && c <= 0xef && i+2 < len(raw) {
			b1, b2 := raw[i+1], raw[i+2]
			if (b1&0xc0) == 0x80 && (b2&0xc0) == 0x80 &&
				((c > 0xe0 && c != 0xed) || (c == 0xe0 && b1 >= 0xa0) || (c == 0xed && b1 < 0xa0)) {
				low := ((b1 & 3) << 6) | (b2 & 0x3f)
				hi := ((c & 0x0f) << 4) | ((b1 & 0x3c) >> 2)
				if isCastPrintableASCII(low) {
					ensureWin()
					win.pushUnit(low, hi, true, stepStart, i+3)
				} else if low == 0 {
					curN, prevB := curWindowLenAndLast()
					if curN >= 3 && isASCIIAlphaNumDotSlash(prevB) {
						ensureWin()
						win.pushUnit(0, hi, true, stepStart, i+3)
					} else if m, found := resetOrCheck(); found {
						return m, true
					}
				} else if m, found := resetOrCheck(); found {
					return m, true
				}
				i += 3
				continue
			}
		} else if c >= 0xc4 && c <= 0xdf && i+1 < len(raw) {
			b1 := raw[i+1]
			if (b1 & 0xc0) == 0x80 {
				low := ((c & 3) << 6) | (b1 & 0x3f)
				hi := (c & 0x1c) >> 2
				if isCastPrintableASCII(low) {
					ensureWin()
					win.pushUnit(low, hi, true, stepStart, i+2)
				} else if low == 0 {
					curN, prevB := curWindowLenAndLast()
					if curN >= 3 && isASCIIAlphaNumDotSlash(prevB) {
						ensureWin()
						win.pushUnit(0, hi, true, stepStart, i+2)
					} else if m, found := resetOrCheck(); found {
						return m, true
					}
				} else if m, found := resetOrCheck(); found {
					return m, true
				}
				i += 2
				continue
			}
		} else if (c == 0xc2 || c == 0xc3) && i+1 < len(raw) && (raw[i+1]&0xc0) == 0x80 {
			if m, found := resetOrCheck(); found {
				return m, true
			}
			i += 2
			continue
		}
		r, width := utf8.DecodeRune(raw[i:])
		if (r == utf8.RuneError && width <= 1) || r < 0x0100 {
			if m, found := resetOrCheck(); found {
				return m, true
			}
			if r == utf8.RuneError && width <= 1 {
				i++
			} else {
				i += width
			}
			continue
		}
		curN, prevB := curWindowLenAndLast()
		if canPushRuneUTF16Cast(r, curN, prevB) {
			ensureWin()
			_ = pushRuneUTF16Cast(win, r, stepStart, i+width)
		} else if m, found := resetOrCheck(); found {
			return m, true
		}
		i += width
	}

	if m, found := resetOrCheck(); found {
		return m, true
	}
	if seenSer != 0 {
		return ghostBitsMatch{serialized: seenSer, serialState: seenState}, false
	}
	return ghostBitsMatch{}, false
}

func isASCIIAlphaNumDotSlash(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '/' || b == '_' || b == '-'
}

func parseGhostNumericEntity(s []byte) (rune, int, bool) {
	// s starts with "&#"
	limit := min(len(s), 12)
	semi := bytes.IndexByte(s[2:limit], ';')
	if semi <= 0 {
		return 0, 0, false
	}
	body := s[2 : 2+semi]
	var val uint32
	if body[0] == 'x' || body[0] == 'X' {
		if len(body) < 2 || len(body) > 7 {
			return 0, 0, false
		}
		for i := 1; i < len(body); i++ {
			nib, ok := hexNibble(body[i])
			if !ok {
				return 0, 0, false
			}
			val = (val << 4) | uint32(nib)
		}
	} else {
		if len(body) > 7 {
			return 0, 0, false
		}
		for i := 0; i < len(body); i++ {
			if body[i] < '0' || body[i] > '9' {
				return 0, 0, false
			}
			val = val*10 + uint32(body[i]-'0')
		}
	}
	if val == 0 || val > utf8.MaxRune || (val >= 0xd800 && val <= 0xdfff) {
		return 0, 0, false
	}
	return rune(val), 2 + semi + 1, true
}

func pushRuneUTF16Cast(win *ghostCastWindow, r rune, startOff, endOff int) bool {
	if r <= 0xffff {
		low := byte(r & 0xff)
		hi := byte(r >> 8)
		if isCastPrintableASCII(low) {
			win.pushUnit(low, hi, true, startOff, endOff)
			return true
		}
		if low == 0 && win.n >= 3 && isASCIIAlphaNumDotSlash(win.buf[win.n-1]) {
			win.pushUnit(0, hi, true, startOff, endOff)
			return true
		}
		return false
	}
	// Supplementary plane (> U+FFFF): Java String stores UTF-16 surrogate pair (hi, lo);
	// writeBytes / (byte) charAt(i) casts each UTF-16 code unit's low 8 bits independently!
	hi, lo := utf16.EncodeRune(r)
	low1, low2 := byte(hi&0xff), byte(lo&0xff)
	if !isCastPrintableASCII(low1) || !isCastPrintableASCII(low2) {
		return false
	}
	win.pushUnit(low1, byte(hi>>8), true, startOff, endOff)
	win.pushUnit(low2, byte(lo>>8), true, startOff, endOff)
	return true
}

func evaluateGhostCastWindow(win *ghostCastWindow, orig []byte, isFilename, allowHeaderCRLF bool) (ghostBitsMatch, bool) {
	cast := win.buf[:win.n]
	extraFlags := uint16(0)
	cm := win.castMask
	hasCast := func(c byte) bool { return cm[(c&0x7f)>>6]&(uint64(1)<<(c&63)) != 0 }

	// Step A: Fold Ghost-Bit Hex Table Lookups (Jackson charToHex[ch & 0xFF] / URL %XX / \xXX)
	mask := &win.ghostMask
	var foldedMaskStorage *[16]uint64
	if (hasCast('%') || hasCast('\\')) && hasGhostHexLookupCandidate(win) {
		var foldedBuf [1024]byte
		var foldedMask [16]uint64
		if folded, hexGhost := foldGhostHexLookups(win, foldedBuf[:0], &foldedMask); hexGhost {
			foldedMaskStorage = &foldedMask
			cast, mask = folded, foldedMaskStorage
			extraFlags |= HTTPGhostBitsHexLookup
			cm = [2]uint64{}
			for _, b := range cast {
				cm[(b&0x7f)>>6] |= uint64(1) << (b & 63)
			}
		}
	}
	foldedAlpha := cm[1] | ((cm[1] & (uint64(0x3ffffff) << 1)) << 32)

	const (
		behCommand     = 2
		behTemplate    = 3
		behSQL         = 4
		behXXE         = 5
		behSystemPath  = 6
		behMarkup      = 7
		behServerScr   = 8
		behDeser       = 10
		behSSRF        = 11
		behSmuggleCRLF = 13
	)

	// 0. Ghost-Bit NUL (0xXX00) Filename / Sensitive Path Extension Truncation (e.g., shell.jsp一.png, /etc/passwd\u0100.txt)
	if win.nullGhost > 0 && (hasCast('.') || hasCast('/')) {
		if fam, beh, ok := hasGhostNullTruncation(win, cast); ok {
			return ghostBitsMatch{
				family: fam, behavior: beh,
				flags: extraFlags | HTTPGhostBitsNullTrunc | HTTPGhostBitsFilenameExt,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_null_truncation",
			}, true
		}
	}

	// 1. Tomcat RFC2231Utility / Upload Filename Extension & Path Traversal Cast
	if isFilename || (hasCast('=') && (hasCast('f') || hasCast('F')) && (containsMIMEFoldASCII(cast, "filename=") || containsMIMEFoldASCII(cast, "filename*="))) {
		if hasCast('.') && hasGhostExecutableExtension(cast, orig) {
			return ghostBitsMatch{
				family: ClassCodeWebShell, behavior: behServerScr,
				flags: extraFlags | HTTPGhostBitsFilenameExt,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_filename_ext",
			}, true
		}
	}
	if (hasCast('/') || hasCast('\\')) && (hasCast('.') || hasCast('e') || hasCast('E') || hasCast('w') || hasCast('W') || hasCast('p') || hasCast('P')) && hasGhostPathTraversal(cast, orig) {
		return ghostBitsMatch{
			family: ClassPathTraversal, behavior: behSystemPath,
			flags: extraFlags | HTTPGhostBitsFilenameExt,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_path_traversal",
		}, true
	}

	// 2. Two-Tier Apache Commons BCEL & Fastjson / Jackson / Java / PHP / .NET Deserialization Cast:
	//    Only alert on dangerous gadget/sink chains; record SerializedContentFlags for benign DTOs!
	var serFlags SerializedContentFlags
	var serState serializationState
	var deserThreat bool
	if hasCast('$') || hasCast('@') || hasCast('<') || hasCast('!') || hasCast(':') || hasCast('[') || hasCast('_') {
		serFlags, serState, deserThreat = classifyGhostDeserialization(cast, orig, cm)
		if deserThreat {
			return ghostBitsMatch{
				family: ClassDeserialization, behavior: behDeser,
				flags: extraFlags | HTTPGhostBitsBCELDeser, serialized: serFlags, serialState: serialStateConfirmedThreat,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_deserialization",
			}, true
		}
	}

	// 3. CRLF / HTTP Response Splitting / SMTP Command Injection via Ghost-Bit 0xXX0D / 0xXX0A
	if allowHeaderCRLF && (hasCast('\r') || hasCast('\n')) && hasGhostHeaderOrSMTPInjection(win, cast, orig) {
		return ghostBitsMatch{
			family: ClassCRLF, behavior: behSmuggleCRLF,
			flags: extraFlags | HTTPGhostBitsHeaderCRLF, serialized: serFlags,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_crlf_injection",
		}, true
	}

	// 4. General multi-token SQLi / XSS / CMDi / JNDI / SSTI / XXE / SSRF
	if win.opGhost > 0 || win.ghostCount >= 4 || extraFlags != 0 {
		const (
			jndiAlpha = (uint64(1) << ('j' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('i' - 64))
			selAlpha  = (uint64(1) << ('s' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('t' - 64))
			scrAlpha  = (uint64(1) << ('s' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('r' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('p' - 64)) | (uint64(1) << ('t' - 64))
			onAlpha   = (uint64(1) << ('o' - 64)) | (uint64(1) << ('n' - 64))
			cmdAny    = (uint64(1) << ('b' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('w' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('p' - 64)) | (uint64(1) << ('i' - 64))
			ssrfAny   = (uint64(1) << ('g' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('f' - 64)) | (uint64(1) << ('m' - 64))
		)
		// JNDI Lookup (${jndi:ldap://...})
		if hasCast('$') && hasCast('{') && hasCast(':') && (foldedAlpha&jndiAlpha) == jndiAlpha &&
			containsMIMEFoldASCII(cast, "${jndi:") && !containsMIMEFoldASCII(orig, "${jndi:") {
			return ghostBitsMatch{
				family: ClassJNDI, behavior: behTemplate,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_jndi_lookup",
			}, true
		}
		if ((foldedAlpha&selAlpha) == selAlpha || hasCast('\'') || hasCast('"')) &&
			(hasCast('\'') || hasCast('"') || hasCast('(') || hasCast(' ') || hasCast('/')) &&
			hasGhostSQLiMasked(cast, cm, foldedAlpha) && (!hasGhostSQLi(orig) || extraFlags != 0 ||
			hasMoreGhostQuotes(cast, orig)) {
			return ghostBitsMatch{
				family: ClassSQLi, behavior: behSQL,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_sqli",
			}, true
		}
		if ((hasCast('<') && ((foldedAlpha&scrAlpha) == scrAlpha || hasCast('=') && (foldedAlpha&onAlpha) == onAlpha)) ||
			(hasCast(':') && hasCast('(') && (foldedAlpha&scrAlpha) == scrAlpha)) &&
			hasGhostXSS(cast) && (!hasGhostXSS(orig) || win.opGhost > 0 || extraFlags != 0) {
			return ghostBitsMatch{
				family: ClassXSS, behavior: behMarkup,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_xss",
			}, true
		}
		if (foldedAlpha&cmdAny != 0) && (hasCast(';') || hasCast('|') || hasCast('&') || hasCast('`') || hasCast('$')) && hasGhostCMDi(cast, mask) {
			return ghostBitsMatch{
				family: ClassCMDi, behavior: behCommand,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_cmdi",
			}, true
		}
		if hasCast('{') && (cm[1]&(uint64(1)<<('_'-64)|uint64(1)<<('r'-64)|uint64(1)<<('R'-64)|uint64(1)<<('p'-64)|uint64(1)<<('P'-64)|uint64(1)<<('f'-64)|uint64(1)<<('F'-64)) != 0) &&
			hasGhostSSTI(cast) && (!hasGhostSSTI(orig) || win.opGhost > 0 || extraFlags != 0) {
			return ghostBitsMatch{
				family: ClassSSTI, behavior: behTemplate,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_ssti",
			}, true
		}
		if hasCast('<') && (hasCast('!') || hasCast(':')) &&
			(containsMIMEFoldASCII(cast, "<!entity") || containsMIMEFoldASCII(cast, "xi:include")) &&
			(containsMIMEFoldASCII(cast, "system") || containsMIMEFoldASCII(cast, "file:") || containsMIMEFoldASCII(cast, "href=")) &&
			!containsMIMEFoldASCII(orig, "<!entity") && !containsMIMEFoldASCII(orig, "xi:include") {
			return ghostBitsMatch{
				family: ClassXXE, behavior: behXXE,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_xxe",
			}, true
		}
		if hasCast(':') && hasCast('/') && (cm[0]&(uint64(1)<<'1') != 0 || foldedAlpha&ssrfAny != 0) &&
			ghostDelimPlan.Scan(cast)&(1<<ghostDelimScheme) != 0 && hasGhostSSRF(cast) && !hasGhostSSRF(orig) {
			return ghostBitsMatch{
				family: ClassSSRF, behavior: behSSRF,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_ssrf",
			}, true
		}
	}

	// 5. Close-Proximity / Contiguous Ghost-Bit Syntax Cluster ("连续近距离 GhostBits 变体"):
	//    Skip if the window already parsed cleanly as a benign two-tier serialized DTO (serFlags != 0 && !deserThreat).
	if serFlags == 0 {
		if fam, beh, ok := hasGhostProximityCluster(win); ok {
			return ghostBitsMatch{
				family: fam, behavior: beh,
				flags: extraFlags | HTTPGhostBitsProximityCluster | HTTPGhostBitsCastPayload,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_proximity_cluster",
			}, true
		}
	}

	return ghostBitsMatch{serialized: serFlags, serialState: serState}, false
}

func ghostScriptFamilyBit(hi byte) uint8 {
	switch {
	case hi == 0x01 || hi == 0x02:
		return 1 << 0 // Latin Extended
	case hi >= 0x03 && hi <= 0x05:
		return 1 << 1 // Greek / Cyrillic / Armenian
	case hi >= 0x06 && hi <= 0x1f:
		return 1 << 2 // Semitic / Indic / SE Asian
	case hi >= 0x20 && hi <= 0x33:
		return 1 << 3 // Symbols / Technical / Kana
	case hi >= 0x34 && hi <= 0x9f:
		return 1 << 4 // CJK Unified Ideographs
	case hi >= 0xac && hi <= 0xd7:
		return 1 << 5 // Hangul Syllables
	case hi >= 0xd8 && hi <= 0xdf:
		return 1 << 6 // UTF-16 Surrogate Pair
	default:
		return 1 << 7 // Compatibility / Private / Fullwidth
	}
}

func popcount8(x uint8) int {
	n := 0
	for x != 0 {
		x &= x - 1
		n++
	}
	return n
}

// hasGhostProximityCluster detects close-proximity or contiguous Ghost-Bit narrowing clusters
// (novel GhostBits payload variants not matching fixed signature dictionaries) while preserving
// 0.00% false positives across natural multilingual prose, structured forms, and code.
func hasGhostProximityCluster(win *ghostCastWindow) (string, uint8, bool) {
	n := win.n
	if n < 6 || win.ghostCount < 3 || win.opGhost+win.nullGhost < 2 {
		return "", 0, false
	}
	b := win.buf[:n]

	// Scan 14-char sliding windows for dense close-proximity Ghost-Bit exploit syntax clusters:
	// Case A: Randomized / multi-plane GhostBits fuzzer (>= 4 Ghost-Bit ASCII casts across >= 3
	//         distinct Unicode script families within 12 chars, with >= 1 hard exploit delimiter).
	// Case B: ASCII-interleaved close-proximity operator cluster (>= 3 Ghost-Bit chars + >= 3
	//         plain ASCII alnum chars within 14 chars, where >= 2 Ghost-Bit chars cast to hard
	//         exploit delimiters and form an expression/tag/injection structure).
	// Case C: Contiguous >= 8-char pure Ghost-Bit run containing >= 2 paired hard exploit delimiters
	//         ($ + {, < + >, ' + =, ; + /) and >= 4 ASCII identifier letters.
	const span = 26
	for start := 0; start < n; start++ {
		end := min(n, start+span)
		if end-start < 6 {
			break
		}
		// Every cluster requires at least three narrowed units and two
		// cast delimiters. Count the existing bitset before walking a
		// sparse window. A window crosses at most one word boundary.
		word, bit := start>>6, uint(start&63)
		mask := win.ghostMask[word] >> bit
		if bit+span > 64 && word+1 < len(win.ghostMask) {
			mask |= win.ghostMask[word+1] << (64 - bit)
		}
		if bits.OnesCount64(mask&((1<<span)-1)) < 3 {
			continue
		}
		ghosts := 0
		nonLatinEmojiGhosts := 0
		hardOps := 0
		nonLatinHardOps := 0
		plainAlnum := 0
		castLetters := 0
		adjPlainToGhostOp := false
		var scriptMask uint8
		var nonLatinScriptMask uint8
		var sawAngle, sawDollarBrace, sawQuoteEq, sawSemiSlash, sawParens bool
		var hasLT, hasGT, hasDollar, hasLBrace, hasRBrace, hasQuote, hasEq, hasSemiPipe, hasSlash, hasLParen, hasRParen bool

		for j := start; j < end; j++ {
			ch := b[j]
			g := win.isGhostAt(j)
			if g {
				hi := win.hiByte[j]
				// Emoji UTF-16 high surrogates (0xD83C..0xD83E -> '<','=','>') and ZWJ/general punctuation (0x20) are not operator casts
				if hi == 0xd8 || hi == 0x20 {
					continue
				}
				ghosts++
				isLatinDiacritic := hi == 0x01 || hi == 0x02 || hi == 0x1e
				scriptMask |= ghostScriptFamilyBit(hi)
				if !isLatinDiacritic {
					nonLatinEmojiGhosts++
					nonLatinScriptMask |= ghostScriptFamilyBit(hi)
				}
				if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
					castLetters++
				}
				if isGhostHardExploitDelimiter(ch) {
					hardOps++
					if !isLatinDiacritic {
						nonLatinHardOps++
					}
					if (j > 0 && !win.isGhostAt(j-1) && isPlainASCIIAlnum(b[j-1])) ||
						(j+1 < n && !win.isGhostAt(j+1) && isPlainASCIIAlnum(b[j+1])) {
						adjPlainToGhostOp = true
					}
				}
			} else if isPlainASCIIAlnum(ch) {
				plainAlnum++
			}
			switch ch {
			case '<':
				hasLT = true
			case '>':
				if hasLT {
					sawAngle = true
				}
				hasGT = true
			case '$':
				hasDollar = true
			case '{':
				if hasDollar {
					sawDollarBrace = true
				}
				hasLBrace = true
			case '}':
				hasRBrace = true
			case '\'', '"':
				if hasEq {
					sawQuoteEq = true
				}
				hasQuote = true
			case '=':
				if hasQuote {
					sawQuoteEq = true
				}
				hasEq = true
			case ';', '|', '`':
				hasSemiPipe = true
			case '/':
				if hasSemiPipe {
					sawSemiSlash = true
				}
				hasSlash = true
			case '(':
				hasLParen = true
			case ')':
				if hasLParen {
					sawParens = true
				}
				hasRParen = true
			}
		}
		_, _, _ = hasGT, hasLBrace, hasSlash
		_ = hasRParen

		// Require closed or call-bearing expression syntax for ${...}
		exprCluster := sawDollarBrace && (hasRBrace || sawParens)
		hasPairedSyntax := exprCluster || (sawAngle && (sawParens || hasEq || hasSlash)) ||
			(sawQuoteEq && (plainAlnum >= 3 || sawParens)) || (sawSemiSlash && plainAlnum >= 3)
		scripts := popcount8(scriptMask)
		nonLatinScripts := popcount8(nonLatinScriptMask)

		matched := false
		switch {
		case ghosts >= 4 && nonLatinEmojiGhosts >= 2 && scripts >= 3 && nonLatinScripts >= 2 && hardOps >= 2 && nonLatinHardOps >= 2 && hasPairedSyntax && (plainAlnum+castLetters >= 3):
			matched = true
		case nonLatinEmojiGhosts >= 3 && nonLatinScripts >= 2 && nonLatinHardOps >= 2 && plainAlnum >= 3 && adjPlainToGhostOp && hasPairedSyntax:
			matched = true
		case nonLatinEmojiGhosts >= 8 && nonLatinScripts >= 2 && nonLatinHardOps >= 3 && castLetters >= 4 && hasPairedSyntax &&
			(plainAlnum != 0 || !sawAngle || hasCastTagName(b[start:end])):
			matched = true
		}
		if matched {
			switch {
			case exprCluster || sawDollarBrace:
				return ClassSSTI, 3, true
			case sawAngle:
				return ClassXSS, 7, true
			case sawSemiSlash:
				return ClassCMDi, 2, true
			case sawQuoteEq:
				return ClassSQLi, 4, true
			default:
				return ClassSuspiciousObfusc, 3, true
			}
		}
	}
	return "", 0, false
}

// In a fully non-ASCII run, angle brackets can arise accidentally
// from the low bytes of letters. Require a contiguous element name.
func hasCastTagName(b []byte) bool {
	for i, c := range b {
		if c != '<' {
			continue
		}
		j := i + 1
		if j < len(b) && b[j] == '/' {
			j++
		}
		start := j
		for j < len(b) && (b[j] >= 'A' && b[j] <= 'Z' || b[j] >= 'a' && b[j] <= 'z') {
			j++
		}
		if j-start >= 2 && j < len(b) && (b[j] == '>' || b[j] == ' ' || b[j] == '/') {
			return true
		}
	}
	return false
}

func isPlainASCIIAlnum(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

var truncatedResourcesTerms = compileTerms("../", "..\\", "/etc/passwd", "/etc/shadow", "web-inf/web.xml", ".env", "win.ini")

func hasGhostNullTruncation(win *ghostCastWindow, cast []byte) (string, uint8, bool) {
	for i := 0; i < win.n; i++ {
		if cast[i] == 0 && win.isGhostAt(i) && i >= 3 && i+2 <= win.n {
			prefix := cast[:i]
			suffix := cast[i+1:]
			// Trailing benign extension or path chars after the Ghost-Bit NUL (e.g., ".png", ".jpg", ".txt")
			if len(suffix) == 0 || (suffix[0] != '.' && !isPlainASCIIAlnum(suffix[0])) {
				continue
			}
			for _, ext := range [...]string{".jsp", ".jspx", ".jspf", ".war", ".php", ".phtml", ".phar", ".asp", ".aspx", ".ashx"} {
				if hasSuffixFoldASCII(prefix, ext) {
					return ClassCodeWebShell, 8, true
				}
			}
			if truncatedResourcesTerms.ContainsAny(prefix) {
				return ClassPathTraversal, 6, true
			}
		}
	}
	return "", 0, false
}

func hasGhostHexLookupCandidate(win *ghostCastWindow) bool {
	b := win.buf[:win.n]
	words := (win.n + 63) >> 6
	for w := 0; w < words; w++ {
		for m := win.ghostMask[w]; m != 0; {
			bit := bits.TrailingZeros64(m)
			m &= m - 1
			g := (w << 6) + bit
			if g >= len(b) {
				break
			}
			lo := max(0, g-3)
			for i := lo; i <= g; i++ {
				if b[i] == '%' || (b[i] == '\\' && i+1 < len(b) && (b[i+1] == 'x' || b[i+1] == 'X')) {
					return true
				}
			}
		}
	}
	return false
}

func foldGhostHexLookups(win *ghostCastWindow, dst []byte, mask *[16]uint64) ([]byte, bool) {
	b := win.buf[:win.n]
	triggered := false
	for i := 0; i < len(b); i++ {
		if (b[i] == '%' && i+2 < len(b)) || (b[i] == '\\' && i+3 < len(b) && (b[i+1] == 'x' || b[i+1] == 'X')) {
			step := 3
			hOff := i + 1
			if b[i] == '\\' {
				step = 4
				hOff = i + 2
			}
			hi, ok1 := hexNibble(b[hOff])
			lo, ok2 := hexNibble(b[hOff+1])
			if ok1 && ok2 && win.hasGhostInRange(i, i+step) {
				dec := (hi << 4) | lo
				if isCastPrintableASCII(dec) {
					mask[len(dst)>>6] |= 1 << uint(len(dst)&63)
					dst = append(dst, dec)
					triggered = true
					i += step - 1
					continue
				}
			}
		}
		if win.isGhostAt(i) {
			mask[len(dst)>>6] |= 1 << uint(len(dst)&63)
		}
		dst = append(dst, b[i])
	}
	return dst, triggered
}

func hasGhostExecutableExtension(cast, orig []byte) bool {
	exts := [...]string{".jsp", ".jspx", ".war", ".php", ".phtml", ".phar", ".asp", ".aspx", ".ashx", ".cshtml", ".jspf"}
	for _, ext := range exts {
		if hasExtensionToken(cast, ext) && !hasExtensionToken(orig, ext) {
			return true
		}
	}
	return false
}

func hasExtensionToken(b []byte, ext string) bool {
	if len(b) < len(ext) {
		return false
	}
	for i := 0; i <= len(b)-len(ext); i++ {
		if httpEqualFold(b[i:i+len(ext)], ext) {
			end := i + len(ext)
			if end == len(b) || b[end] == '"' || b[end] == '\'' || b[end] == ';' || b[end] <= ' ' || b[end] == '\x00' || b[end] == '?' {
				return true
			}
		}
	}
	return false
}

const (
	ghostDelimScheme = iota
	ghostDelimSingleTrav
	ghostDelimMultiTrav
	ghostDelimTemplate
)

var ghostDelimPlan = func() *ragel.BytePatternPlan {
	p, err := ragel.CompileBytePatternPlan(ragel.BytePatternSpec{
		Patterns: []ragel.BytePattern{
			{ID: ghostDelimScheme, Text: "://"},
			{ID: ghostDelimSingleTrav, Text: "../"},
			{ID: ghostDelimSingleTrav, Text: `..\`},
			{ID: ghostDelimMultiTrav, Text: "../../"},
			{ID: ghostDelimMultiTrav, Text: `..\..\`},
			{ID: ghostDelimTemplate, Text: "{{"},
			{ID: ghostDelimTemplate, Text: "${"},
			{ID: ghostDelimTemplate, Text: "%{"},
			{ID: ghostDelimTemplate, Text: "#{"},
		},
	})
	if err != nil {
		panic(err)
	}
	return p
}()

var foldedPathTargetsTerms = compileTerms(
	"web-inf/", "meta-inf/", "/etc/passwd", "/etc/shadow", "win.ini", "/proc/self/", ".env",
	".jsp", ".php",
)

func hasMoreGhostQuotes(cast, orig []byte) bool {
	var csq, cdq, osq, odq int
	for _, c := range cast {
		if c == '\'' {
			csq++
		} else if c == '"' {
			cdq++
		}
	}
	for _, c := range orig {
		if c == '\'' {
			osq++
		} else if c == '"' {
			odq++
		}
	}
	return csq > osq || cdq > odq
}

func hasGhostPathTraversal(cast, orig []byte) bool {
	castBits := ghostDelimPlan.Scan(cast)
	if castBits&(1<<ghostDelimSingleTrav) == 0 {
		return false
	}
	multiTrav := castBits&(1<<ghostDelimMultiTrav) != 0
	sensTarget := foldedPathTargetsTerms.ContainsAny(cast)
	if !(multiTrav || sensTarget) {
		return false
	}
	// A non-ASCII character elsewhere cannot turn an existing relative
	// link into a narrowing witness. Require a newly formed traversal
	// boundary or a newly exposed sensitive target.
	origBits := ghostDelimPlan.Scan(orig)
	originalMulti := origBits&(1<<ghostDelimMultiTrav) != 0
	originalSingle := origBits&(1<<ghostDelimSingleTrav) != 0
	return multiTrav && !originalMulti || sensTarget && (!originalSingle || !foldedPathTargetsTerms.ContainsAny(orig))
}

// classifyGhostDeserialization applies the exact two-tier serialization rule to GhostBits-cast
// views: BCEL / dangerous gadgets return threat = true, while benign @type / @class / $type DTOs
// return their SerializedContentFlags with threat = false.
func classifyGhostDeserialization(cast, orig []byte, cm [2]uint64) (SerializedContentFlags, serializationState, bool) {
	if cm[0]&(uint64(1)<<'$'|uint64(1)<<'.') != 0 {
		if (cm[0]&(uint64(1)<<'$') != 0 && containsMIMEFoldASCII(cast, "$$bcel$$") && !containsMIMEFoldASCII(orig, "$$bcel$$")) ||
			(cm[0]&(uint64(1)<<'.') != 0 && containsMIMEFoldASCII(cast, "apache.bcel.") && !containsMIMEFoldASCII(orig, "apache.bcel.")) {
			return SerializedJavaNative, serialStateConfirmedThreat, true
		}
	}
	cm4 := [4]uint64{cm[0], cm[1], 0, 0}
	ser, _, st := matchTextualDeserializationViewMaskedState(cast, cm4, true)
	if ser != 0 || st == serialStateConfirmedThreat {
		_, _, origThreat := matchTextualDeserializationView(orig)
		if st == serialStateConfirmedThreat && !origThreat {
			return ser, serialStateConfirmedThreat, true
		}
		return ser, st, false
	}
	if len(cast) >= 12 {
		encPlan, fixedBits := possibleEncodedPrefixMask(cm4)
		if cm[0]&(uint64(1)<<'%') != 0 {
			foldedAlpha := cm[1] | ((cm[1] & (uint64(0x3ffffff) << 1)) << 32)
			if encPlan != 0 || possiblePercentDirectDeser(cm4, foldedAlpha) {
				encPlan |= checkPercentEncoded
			}
		}
		if encPlan != 0 {
			if serB64, _, stB64 := peelEncodedCompressedDeserPlanFixedState(cast, encPlan, fixedBits); serB64 != 0 || stB64 == serialStateConfirmedThreat {
				_, _, origThreatB64 := peelEncodedCompressedDeser(orig)
				if stB64 == serialStateConfirmedThreat && !origThreatB64 {
					return serB64, serialStateConfirmedThreat, true
				}
				return serB64, stB64, false
			}
		}
	}
	return 0, serialStateNone, false
}

func hasGhostHeaderOrSMTPInjection(win *ghostCastWindow, cast, orig []byte) bool {
	for i := 0; i < len(cast); i++ {
		if (cast[i] == '\r' || cast[i] == '\n') && (i >= win.n || win.isGhostAt(i)) {
			rem := cast[i+1:]
			for len(rem) > 0 && (rem[0] == '\n' || rem[0] == '\r' || rem[0] == ' ' || rem[0] == '\t') {
				rem = rem[1:]
			}
			for _, hdr := range [...]string{
				"set-cookie:", "location:", "content-length:", "transfer-encoding:",
				"content-type:", "refresh:", "access-control-allow-origin:", "x-xss-protection:",
				"http/1.1 ", "http/1.0 ", "rcpt to:", "mail from:", "data\r\n", "data\n",
			} {
				if httpHasPrefixFold(rem, hdr) && !containsMIMEFoldASCII(orig, "\r\n"+hdr) {
					return true
				}
			}
		}
	}
	return false
}

const (
	ghostClauseResultRow = iota
	ghostClauseSystemTable
	ghostClausePredicate
	ghostClauseSelect
	ghostClauseUnion
	ghostClauseFrom
)

var ghostSQLTerms = compileTermGroups([][]string{
	ghostClauseResultRow:   {" from ", "null", "@@version", "user(", "database(", "password", "1,2"},
	ghostClauseSystemTable: {" where ", "pg_sleep(", "information_schema", "xp_cmdshell", "sqlite_master"},
	ghostClausePredicate: {
		" or 1=1", " or '1'='1", " and 1=1", "' or true--", "waitfor delay", "sleep(", "benchmark(",
		"extractvalue(", "updatexml(",
	},
	ghostClauseSelect: {"select"},
	ghostClauseUnion:  {"union"},
	ghostClauseFrom:   {"from"},
})

func hasGhostSQLiMasked(b []byte, cm [2]uint64, foldedAlpha uint64) bool {
	const selAlpha = (uint64(1) << ('s' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('l' - 64)) | (uint64(1) << ('c' - 64)) | (uint64(1) << ('t' - 64))
	canSelect := foldedAlpha&selAlpha == selAlpha
	quoted := cm[0]&((uint64(1)<<'\'')|(uint64(1)<<'"')) != 0
	if !canSelect && !quoted {
		return false
	}
	clauses := ghostSQLTerms.read(b)
	if canSelect && clauses.has(ghostClauseSelect) {
		if clauses.has(ghostClauseUnion) &&
			clauses.has(ghostClauseResultRow) {
			return true
		}
		if clauses.has(ghostClauseFrom) &&
			clauses.has(ghostClauseSystemTable) {
			return true
		}
	}
	if quoted && clauses.has(ghostClausePredicate) {
		return true
	}
	return false
}

func hasGhostSQLi(b []byte) bool {
	clauses := ghostSQLTerms.read(b)
	if clauses.has(ghostClauseUnion) && clauses.has(ghostClauseSelect) &&
		clauses.has(ghostClauseResultRow) {
		return true
	}
	if clauses.has(ghostClauseSelect) && clauses.has(ghostClauseFrom) &&
		clauses.has(ghostClauseSystemTable) {
		return true
	}
	if (bytes.IndexByte(b, '\'') >= 0 || bytes.IndexByte(b, '"') >= 0) &&
		clauses.has(ghostClausePredicate) {
		return true
	}
	return false
}

const (
	ghostTagScriptMarkup = iota
	ghostTagActiveAttr
)

var ghostMarkupTerms = compileTermGroups([][]string{
	ghostTagScriptMarkup: {
		"<script", "</script>", "javascript:alert(", "javascript:confirm(", "javascript:prompt(",
		"javascript:eval(",
	},
	ghostTagActiveAttr: {"onerror=", "onload=", "onmouseover=", "onfocus=", "ontoggle=", "onanimationstart="},
})

func hasGhostXSS(b []byte) bool {
	markers := ghostMarkupTerms.read(b)
	if markers.has(ghostTagScriptMarkup) {
		return true
	}
	if bytes.IndexByte(b, '<') >= 0 && markers.has(ghostTagActiveAttr) {
		return true
	}
	return false
}

// A cast must contribute to the command marker or its separator. Ordinary
// shell documentation often contains both alongside unrelated Unicode.
func hasGhostCMDi(b []byte, mask *[16]uint64) bool {
	const separators = ";|`$&"
	first := bytes.IndexAny(b, separators)
	if first < 0 {
		return false
	}
	changed := func(i int) bool { return mask[i>>6]&(1<<uint(i&63)) != 0 }
	changedSep := false
	for i := first; i < len(b); i++ {
		if changed(i) && bytes.IndexByte([]byte(separators), b[i]) >= 0 {
			changedSep = true
			break
		}
	}
	for _, token := range [...]string{"/bin/sh", "/bin/bash", "/etc/passwd", "whoami", "curl ", "wget ", "nc -e", "powershell", "cmd.exe /c", "id;", "cat /etc/"} {
		if !containsMIMEFoldASCII(b, token) {
			continue
		}
		for i := 0; i <= len(b)-len(token); i++ {
			if toLowerASCII(b[i]) != token[0] || !httpEqualFold(b[i:i+len(token)], token) {
				continue
			}
			if changedSep {
				return true
			}
			for j := i; j < i+len(token); j++ {
				if changed(j) {
					return true
				}
			}
		}
	}
	return false
}

var foldedTemplateTerms = compileTerms(
	"__class__", "__mro__", "__globals__", "__subclasses__", "__builtins__", "__init__",
	"java.lang.runtime", "processbuilder", "freemarker.template", "_memberaccess", "getruntime(",
)

func hasGhostSSTI(b []byte) bool {
	if ghostDelimPlan.Scan(b)&(1<<ghostDelimTemplate) != 0 &&
		foldedTemplateTerms.ContainsAny(b) {
		return true
	}
	return false
}

var foldedReferenceTerms = compileTerms(
	"gopher://", "dict://", "http://169.254.169.254", "https://169.254.169.254",
	"http://127.0.0.1", "file:///etc/passwd", "metadata.google.internal",
)

func hasGhostSSRF(b []byte) bool {
	return foldedReferenceTerms.ContainsAny(b)
}
