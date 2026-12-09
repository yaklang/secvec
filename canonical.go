package secvec

import (
	"bytes"
	"encoding/base64"
)

const canonicalSegmentCap = 8192 // Accommodates full segments up to hardMax (7168B+) with zero mid-body truncation

// canonicalView holds full-segment decoded representations and encoding telemetry
// without truncating inputs at 1024B. When hasDecoded == false, callers scan the
// original zero-copy segment slice directly without a second minirehs pass!
type canonicalView struct {
	normBuf            [canonicalSegmentCap]byte
	bufA               [canonicalSegmentCap]byte
	bufB               [canonicalSegmentCap]byte
	normLen            int
	hasDecoded         bool
	b64Buf             [512]byte
	b64Len             int
	urlEncBytes        int
	htmlEntCount       int
	hexUniEsc          int
	evasionUnicodeHits int
	commentHits        int
	nullBytes          int
	nestedLayers       int
}

func (cv *canonicalView) reset() {
	cv.normLen = 0
	cv.hasDecoded = false
	cv.b64Len = 0
	cv.urlEncBytes = 0
	cv.htmlEntCount = 0
	cv.hexUniEsc = 0
	cv.evasionUnicodeHits = 0
	cv.commentHits = 0
	cv.nullBytes = 0
	cv.nestedLayers = 0
}

func unhex(b byte) int {
	switch {
	case b >= '0' && b <= '9':
		return int(b - '0')
	case b >= 'a' && b <= 'f':
		return int(b - 'a' + 10)
	case b >= 'A' && b <= 'F':
		return int(b - 'A' + 10)
	default:
		return -1
	}
}

func toLowerASCII(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// hasEncodingTriggers performs an O(N) zero-copy pre-check for escape/comment/null sequences.
// Unencoded .min.js bundles, engineering code, JSONs, and prose skip 3-pass decoding completely!
func hasEncodingTriggers(src []byte) bool {
	n := len(src)
	for i := 0; i < n; i++ {
		switch src[i] {
		case 0, 0xc0, 0xc1, 0xc4, 0xe0, 0xe2, 0xe5, 0xef, 0xf0:
			if hasUTF8EvasionAt(src, i, n) || src[i] == 0 {
				return true
			}
		case '%':
			if i+2 < n && (unhex(src[i+1]) >= 0 && unhex(src[i+2]) >= 0 ||
				src[i+1] == 'u' || src[i+1] == 'U' ||
				((src[i+1] == 'b' || src[i+1] == 'B') && (src[i+2] == 'g' || src[i+2] == 'G')) ||
				((src[i+1] == 'q' || src[i+1] == 'Q') && (src[i+2] == 'f' || src[i+2] == 'F'))) {
				return true
			}
		case '0':
			if i+7 < n && (src[i+1] == 'x' || src[i+1] == 'X') && src[i+2] == '2' && (src[i+3] == 'e' || src[i+3] == 'E') &&
				src[i+4] == '0' && (src[i+5] == 'x' || src[i+5] == 'X') && src[i+6] == '2' && (src[i+7] == 'e' || src[i+7] == 'E') {
				return true
			}
		case '\\':
			if i+1 < n && (src[i+1] == '"' || src[i+1] == '/' || src[i+1] == '0' || src[i+1] == '\\' ||
				isASCIIAlphaByte(src[i+1]) || (i+2 < n && isHexChar(src[i+1]) && isHexChar(src[i+2]))) {
				return true
			}
		case '<':
			if i+2 < n && (src[i+1] == 'x' || src[i+1] == 'y' || src[i+1] == 'z' || src[i+1] == 'X') && src[i+2] == '>' {
				return true
			}
		case '\'', '"':
			if i+1 < n && src[i+1] == src[i] {
				return true
			}
		case '&':
			if i+3 < n {
				nx := src[i+1]
				if nx == '#' || nx == 'l' || nx == 'L' || nx == 'g' || nx == 'G' ||
					nx == 'q' || nx == 'Q' || nx == 'a' || nx == 'A' ||
					nx == 't' || nx == 'T' || nx == 'n' || nx == 'N' ||
					nx == 'c' || nx == 'C' || nx == 's' || nx == 'S' || nx == 'r' || nx == 'R' {
					return true
				}
			}
		case '$':
			if i+4 < n && src[i+1] == '{' {
				return true
			}
		case '/':
			if i+3 < n && src[i+1] == '*' {
				return true
			}
		}
	}
	return false
}

func hasUTF8EvasionAt(src []byte, i, n int) bool {
	b := src[i]
	switch b {
	case 0xc0, 0xc1:
		return i+1 < n && src[i+1] >= 0x80 && src[i+1] <= 0xbf
	case 0xc4:
		return i+1 < n && (src[i+1] == 0x8a || src[i+1] == 0x8d)
	case 0xe0:
		return i+2 < n && src[i+1] == 0x80 && src[i+2] >= 0x80 && src[i+2] <= 0xbf
	case 0xe2:
		if i+2 < n && src[i+1] == 0x80 {
			b3 := src[i+2]
			return (b3 >= 0x8b && b3 <= 0x8f) || (b3 >= 0xaa && b3 <= 0xae)
		}
	case 0xe5:
		return i+2 < n && src[i+1] == 0x98 && (src[i+2] == 0x8a || src[i+2] == 0x8d)
	case 0xef:
		return i+2 < n && ((src[i+1] == 0xbf && src[i+2] == 0xbd) || (src[i+1] == 0xbb && src[i+2] == 0xbf) ||
			(src[i+1] == 0xbc && (src[i+2] == 0x8e || src[i+2] == 0x8f || src[i+2] == 0x9c || src[i+2] == 0x9e)))
	case 0xf0:
		return i+3 < n && src[i+1] == 0x80 && src[i+2] == 0x80 && src[i+3] >= 0x80 && src[i+3] <= 0xbf
	}
	return false
}

// isSplitURISchemeCtrl checks if a control byte (\t/\r/\n) at src[i] sits inside a browser-stripped
// "javascript:" or "vbscript:" URI scheme (e.g. j\n\ravascript:, java\r\nscript\r\n:).
func isSplitURISchemeCtrl(dst []byte, w int, src []byte, i, n int) bool {
	if w == 0 || !isASCIIAlphaByte(dst[w-1]) {
		return false
	}
	var word [16]byte
	// Walk back over already-written alpha chars (up to 10)
	back := w
	for back > 0 && w-back < 10 && isASCIIAlphaByte(dst[back-1]) {
		back--
	}
	wl := 0
	for k := back; k < w && wl < 15; k++ {
		word[wl] = toLowerASCII(dst[k])
		wl++
	}
	// Walk forward skipping \t/\r/\n and collecting ASCII letters up to ':'
	j := i
	foundColon := false
	for j < n && j-i < 24 && wl < 15 {
		c := src[j]
		if c == '\t' || c == '\r' || c == '\n' {
			j++
			continue
		}
		if c == ':' {
			foundColon = true
			break
		}
		if isASCIIAlphaByte(c) {
			word[wl] = toLowerASCII(c)
			wl++
			j++
			continue
		}
		break
	}
	if !foundColon {
		return false
	}
	return bytes.Equal(word[:wl], []byte("javascript")) || bytes.Equal(word[:wl], []byte("vbscript"))
}

func isCSSHexEscapeAt(src []byte, i, n int) (byte, int, bool) {
	if i+2 >= n || src[i] != '\\' {
		return 0, 0, false
	}
	h1, h2 := unhex(src[i+1]), unhex(src[i+2])
	if h1 < 0 || h2 < 0 {
		return 0, 0, false
	}
	val := byte((h1 << 4) | h2)
	if val < 0x20 || val > 0x7e {
		return 0, 0, false
	}
	adv := 3
	if i+3 < n && src[i+3] == ' ' {
		adv = 4
	}
	return val, adv, true
}

func countConsecutiveCSSHex(src []byte, i, n int) int {
	cnt := 0
	pos := i
	for pos < n && cnt < 4 {
		_, adv, ok := isCSSHexEscapeAt(src, pos, n)
		if !ok {
			break
		}
		cnt++
		pos += adv
	}
	return cnt
}

// decodePass performs one pass of URL (%XX, %u00XX, IIS fullwidth %uff0e/%u2215/%u2216,
// overlong 2/3/4-byte UTF-8 %C0%AE/%E0%80%AE/%F0%80%80%AF, malformed IIS %c0%qf/%c0%9v/%bg%qf, query '+'),
// hex-literal path traversal (0x2e0x2e0x2f), Unicode ZWSP/Bidi/U+FFFD stripping,
// Unicode CRLF truncation (%E5%98%8A/%8D), backslash (\xXX, \u00XX, octal \74..\176, CSS \6A\61, \0, tag/shell unescape),
// HTML entity (&Tab;, &colon;, &#x000006A;), dummy-tag stripping (<x>),
// Log4j/EL lookup (${lower:x}, ${::-x}), and inline SQL comment (/**/ / /*!50000...*/) normalization.
func decodePass(src []byte, dst []byte, cv *canonicalView, pass int) (int, bool) {
	n := len(src)
	w := 0
	changed := false
	convertQueryPlus := pass == 0 && bytes.IndexByte(src, ' ') < 0 && hasPctHexEscape(src)

	// Pre-detect short non-JSON obfuscation splitting patterns (zero cost on long docs/JSON)
	stripJSONSplit := false
	stripShellDblBS := false
	stripShellEmptyQ := false
	stripEscELBraces := false
	if n < 512 && n >= 10 {
		if src[0] != '{' && src[0] != '[' && bytes.Count(src, []byte(`\",\"`)) >= 2 {
			stripJSONSplit = true
		}
		if bytes.Contains(src, []byte(`$\{`)) && bytes.Contains(src, []byte(`::`)) {
			stripEscELBraces = true
		}
		if bytes.IndexAny(src, ";|&{") >= 0 {
			if bytes.Count(src, []byte(`\\`)) >= 4 {
				stripShellDblBS = true
			}
			if bytes.Contains(src, []byte(`''`)) || bytes.Contains(src, []byte(`""`)) {
				stripShellEmptyQ = true
			}
		}
	}

	inCSSHexRun := false
	lastOpenTagW := -1
	for i := 0; i < n && w < len(dst); {
		b := src[i]
		if b == 0 {
			cv.nullBytes++
			dst[w] = ' '
			w++
			i++
			changed = true
			inCSSHexRun = false
			continue
		}
		// Raw 2-byte overlong UTF-8 bypass (0xC0 0x80..0xBF -> ASCII 0x00..0x3F, 0xC1 0x80..0xBF -> 0x40..0x7F)
		if (b == 0xc0 || b == 0xc1) && i+1 < n && src[i+1] >= 0x80 && src[i+1] <= 0xbf {
			dec := (src[i+1] & 0x3f)
			if b == 0xc1 {
				dec |= 0x40
			}
			if dec == 0 {
				cv.nullBytes++
				dec = ' '
			}
			cv.hexUniEsc++
			cv.evasionUnicodeHits++
			dst[w] = toLowerASCII(dec)
			w++
			i += 2
			changed = true
			inCSSHexRun = false
			continue
		}
		// Raw 3-byte overlong UTF-8 (0xE0 0x80 0x80..0xBF -> ASCII 0x00..0x3F)
		if b == 0xe0 && i+2 < n && src[i+1] == 0x80 && src[i+2] >= 0x80 && src[i+2] <= 0xbf {
			dec := src[i+2] & 0x3f
			if dec == 0 {
				cv.nullBytes++
				dec = ' '
			}
			cv.hexUniEsc++
			cv.evasionUnicodeHits++
			dst[w] = toLowerASCII(dec)
			w++
			i += 3
			changed = true
			inCSSHexRun = false
			continue
		}
		// Raw 4-byte overlong UTF-8 (0xF0 0x80 0x80 0x80..0xBF -> ASCII 0x00..0x3F)
		if b == 0xf0 && i+3 < n && src[i+1] == 0x80 && src[i+2] == 0x80 && src[i+3] >= 0x80 && src[i+3] <= 0xbf {
			dec := src[i+3] & 0x3f
			if dec == 0 {
				cv.nullBytes++
				dec = ' '
			}
			cv.hexUniEsc++
			cv.evasionUnicodeHits++
			dst[w] = toLowerASCII(dec)
			w++
			i += 4
			changed = true
			inCSSHexRun = false
			continue
		}
		// UTF-8 CRLF truncation (U+010A/U+010D -> 0xC4 0x8A/8D; U+560A/U+560D -> 0xE5 0x98 0x8A/8D)
		if b == 0xc4 && i+1 < n && (src[i+1] == 0x8a || src[i+1] == 0x8d) {
			cv.hexUniEsc++
			cv.evasionUnicodeHits++
			if src[i+1] == 0x8a {
				dst[w] = '\n'
			} else {
				dst[w] = '\r'
			}
			w++
			i += 2
			changed = true
			inCSSHexRun = false
			continue
		}
		if b == 0xe5 && i+2 < n && src[i+1] == 0x98 && (src[i+2] == 0x8a || src[i+2] == 0x8d) {
			cv.hexUniEsc++
			cv.evasionUnicodeHits++
			if src[i+2] == 0x8a {
				dst[w] = '\n'
			} else {
				dst[w] = '\r'
			}
			w++
			i += 3
			changed = true
			inCSSHexRun = false
			continue
		}
		// UTF-8 invisible evasion chars: ZWSP/ZWNJ/ZWJ/LRM/RLM/Bidi (E2 80 [8B..8F, AA..AE]), U+FFFD (EF BF BD), BOM (EF BB BF), fullwidth (EF BC 8E/8F/9C/9E)
		if b == 0xe2 && i+2 < n && src[i+1] == 0x80 && ((src[i+2] >= 0x8b && src[i+2] <= 0x8f) || (src[i+2] >= 0xaa && src[i+2] <= 0xae)) {
			asciiNeighbor := (w > 0 && dst[w-1] < 0x80 && dst[w-1] > ' ') || (i+3 < n && src[i+3] < 0x80 && src[i+3] > ' ')
			if asciiNeighbor {
				cv.hexUniEsc++
				cv.evasionUnicodeHits++
			}
			i += 3
			changed = true
			inCSSHexRun = false
			continue
		}
		if b == 0xef && i+2 < n {
			asciiNeighbor := (w > 0 && dst[w-1] < 0x80 && dst[w-1] > ' ') || (i+3 < n && src[i+3] < 0x80 && src[i+3] > ' ')
			if (src[i+1] == 0xbf && src[i+2] == 0xbd) || (src[i+1] == 0xbb && src[i+2] == 0xbf) {
				if asciiNeighbor {
					cv.hexUniEsc++
					cv.evasionUnicodeHits++
				}
				i += 3
				changed = true
				inCSSHexRun = false
				continue
			}
			if src[i+1] == 0xbc && (src[i+2] == 0x8e || src[i+2] == 0x8f || src[i+2] == 0x9c || src[i+2] == 0x9e) {
				if asciiNeighbor {
					cv.hexUniEsc++
					cv.evasionUnicodeHits++
				}
				switch src[i+2] {
				case 0x8e:
					dst[w] = '.'
				case 0x8f:
					dst[w] = '/'
				case 0x9c:
					dst[w] = '<'
				case 0x9e:
					dst[w] = '>'
				}
				w++
				i += 3
				changed = true
				inCSSHexRun = false
				continue
			}
		}
		// Hex-literal path traversal bypass: 0x2e0x2e0x2f / 0x2e0x2e0x5c / 0x2e0x2e
		if b == '0' && i+7 < n && (src[i+1] == 'x' || src[i+1] == 'X') && src[i+2] == '2' && (src[i+3] == 'e' || src[i+3] == 'E') &&
			src[i+4] == '0' && (src[i+5] == 'x' || src[i+5] == 'X') && src[i+6] == '2' && (src[i+7] == 'e' || src[i+7] == 'E') {
			cv.hexUniEsc += 2
			cv.evasionUnicodeHits += 2
			if w+2 < len(dst) {
				dst[w] = '.'
				dst[w+1] = '.'
				w += 2
			}
			i += 8
			if i+3 < n && src[i] == '0' && (src[i+1] == 'x' || src[i+1] == 'X') {
				if src[i+2] == '2' && (src[i+3] == 'f' || src[i+3] == 'F') && w < len(dst) {
					dst[w] = '/'
					w++
					i += 4
				} else if src[i+2] == '5' && (src[i+3] == 'c' || src[i+3] == 'C') && w < len(dst) {
					dst[w] = '\\'
					w++
					i += 4
				}
			}
			changed = true
			inCSSHexRun = false
			continue
		}
		// Strip raw control chars (\t/\r/\n) splitting javascript:/vbscript: schemes (e.g. after pass-0 %0d%0a decode)
		if (b == '\t' || b == '\r' || b == '\n') && isSplitURISchemeCtrl(dst, w, src, i, n) {
			i++
			changed = true
			inCSSHexRun = false
			continue
		}
		if convertQueryPlus && b == '+' {
			dst[w] = ' '
			w++
			i++
			changed = true
			inCSSHexRun = false
			continue
		}
		// Strip HTML sanitizer-bypass dummy single-letter tags <x>/<y>/<z> embedded inside ASCII identifiers (e.g. o<x>nfocus=alert<x>(1))
		if b == '<' && i+2 < n && w > 0 && isASCIIAlphaByte(dst[w-1]) &&
			(toLowerASCII(src[i+1]) == 'x' || toLowerASCII(src[i+1]) == 'y' || toLowerASCII(src[i+1]) == 'z') && src[i+2] == '>' {
			cv.hexUniEsc++
			cv.evasionUnicodeHits++
			i += 3
			changed = true
			inCSSHexRun = false
			continue
		}
		// Strip shell empty quotes '' / "" embedded between identifier/path chars (e.g. \c''\a""t, e''cho)
		if stripShellEmptyQ && (b == '\'' || b == '"') && i+1 < n && src[i+1] == b &&
			w > 0 && (isASCIIAlphaByte(dst[w-1]) || dst[w-1] == '/' || dst[w-1] == '*') {
			cv.hexUniEsc++
			cv.evasionUnicodeHits++
			i += 2
			changed = true
			inCSSHexRun = false
			continue
		}
		// Strip non-JSON escaped quote-comma SQLi keyword splitting (e.g. un\",\"ion se\",\"lect)
		if stripJSONSplit && b == '\\' && i+4 < n && w > 0 && isASCIIAlphaByte(dst[w-1]) &&
			src[i+1] == '"' && src[i+2] == ',' && src[i+3] == '\\' && src[i+4] == '"' &&
			i+5 < n && isASCIIAlphaByte(src[i+5]) {
			cv.hexUniEsc++
			cv.evasionUnicodeHits++
			i += 5
			changed = true
			inCSSHexRun = false
			continue
		}

		// 1. Percent encoding %XX, Overlong UTF-8 %C0%AE/%C0%AF/%E0%80%AE/%F0%80%80%AF, Malformed IIS %C0%QF/%C0%9V/%BG%QF & IIS %uXXXX
		if b == '%' && i+2 < n {
			inCSSHexRun = false
			// Malformed IIS non-hex slash bypass: %bg%qf -> /
			if i+5 < n && toLowerASCII(src[i+1]) == 'b' && toLowerASCII(src[i+2]) == 'g' && src[i+3] == '%' &&
				toLowerASCII(src[i+4]) == 'q' && toLowerASCII(src[i+5]) == 'f' {
				cv.hexUniEsc++
				cv.evasionUnicodeHits++
				dst[w] = '/'
				w++
				i += 6
				changed = true
				continue
			}
			hi, lo := unhex(src[i+1]), unhex(src[i+2])
			if hi >= 0 && lo >= 0 {
				dec := byte((hi << 4) | lo)
				if pass == 0 {
					cv.urlEncBytes += 3
				}
				// Detect percent-encoded 2-byte overlong UTF-8 (%C0%AE='.', %C0%AF='/', %C0%A0=' ', %C1%9C='\')
				// plus malformed IIS traversal encodings (%C0%2E='.', %C0%QF='/', %C0%9V='/', %C1%PC='\', %C1%1C='/')
				if (dec == 0xc0 || dec == 0xc1) && i+5 < n && src[i+3] == '%' {
					c4, c5 := toLowerASCII(src[i+4]), toLowerASCII(src[i+5])
					hi2, lo2 := unhex(c4), unhex(c5)
					if hi2 >= 0 && lo2 >= 0 {
						b2 := byte((hi2 << 4) | lo2)
						if b2 >= 0x80 && b2 <= 0xbf {
							if pass == 0 {
								cv.urlEncBytes += 3
							}
							ov := b2 & 0x3f
							if dec == 0xc1 {
								ov |= 0x40
							}
							if ov == 0 {
								cv.nullBytes++
								ov = ' '
							}
							cv.hexUniEsc++
							cv.evasionUnicodeHits++
							dst[w] = toLowerASCII(ov)
							w++
							i += 6
							changed = true
							continue
						}
						if dec == 0xc0 && b2 == 0x2e {
							if pass == 0 {
								cv.urlEncBytes += 3
							}
							cv.hexUniEsc++
							cv.evasionUnicodeHits++
							dst[w] = '.'
							w++
							i += 6
							changed = true
							continue
						}
						if dec == 0xc1 && b2 == 0x1c {
							if pass == 0 {
								cv.urlEncBytes += 3
							}
							cv.hexUniEsc++
							cv.evasionUnicodeHits++
							dst[w] = '/'
							w++
							i += 6
							changed = true
							continue
						}
					} else if (dec == 0xc0 && ((c4 == 'q' && c5 == 'f') || (c4 == '9' && c5 == 'v'))) ||
						(dec == 0xc1 && c4 == 'p' && c5 == 'c') {
						cv.hexUniEsc++
						cv.evasionUnicodeHits++
						if dec == 0xc1 {
							dst[w] = '\\'
						} else {
							dst[w] = '/'
						}
						w++
						i += 6
						changed = true
						continue
					}
				}
				// Detect percent-encoded 3-byte overlong UTF-8 (%E0%80%AE='.', %E0%80%AF='/', etc.)
				if dec == 0xe0 && i+8 < n && src[i+3] == '%' && src[i+6] == '%' {
					h2a, h2b := unhex(src[i+4]), unhex(src[i+5])
					h3a, h3b := unhex(src[i+7]), unhex(src[i+8])
					if h2a == 8 && h2b == 0 && h3a >= 8 && h3a <= 11 && h3b >= 0 {
						b3 := byte((h3a << 4) | h3b)
						ov := b3 & 0x3f
						if pass == 0 {
							cv.urlEncBytes += 6
						}
						cv.hexUniEsc++
						cv.evasionUnicodeHits++
						if ov == 0 {
							cv.nullBytes++
							ov = ' '
						}
						dst[w] = toLowerASCII(ov)
						w++
						i += 9
						changed = true
						continue
					}
				}
				// Detect percent-encoded 4-byte overlong UTF-8 (%F0%80%80%AE='.', %F0%80%80%AF='/')
				if dec == 0xf0 && i+11 < n && src[i+3] == '%' && src[i+6] == '%' && src[i+9] == '%' {
					if unhex(src[i+4]) == 8 && unhex(src[i+5]) == 0 && unhex(src[i+7]) == 8 && unhex(src[i+8]) == 0 {
						h4a, h4b := unhex(src[i+10]), unhex(src[i+11])
						if h4a >= 8 && h4a <= 11 && h4b >= 0 {
							ov := byte((h4a<<4)|h4b) & 0x3f
							if pass == 0 {
								cv.urlEncBytes += 9
							}
							cv.hexUniEsc++
							cv.evasionUnicodeHits++
							if ov == 0 {
								cv.nullBytes++
								ov = ' '
							}
							dst[w] = toLowerASCII(ov)
							w++
							i += 12
							changed = true
							continue
						}
					}
				}
				if dec == 0 {
					cv.nullBytes++
					dec = ' '
				}
				// Strip browser-ignored TAB (\t) or scheme-splitting \r/\n inside ASCII URI schemes (e.g. java%09script:, javascript%0a:)
				if (dec == '\t' || dec == '\r' || dec == '\n') && w > 0 && isASCIIAlphaByte(dst[w-1]) && i+3 < n {
					nx := src[i+3]
					if dec == '\t' && (isASCIIAlphaByte(nx) || nx == ':' || nx == '&' || nx == '%') {
						i += 3
						changed = true
						continue
					}
					if nx == ':' || (w >= 4 && bytes.HasSuffix(dst[:w], []byte("java")) && hasPrefixFold(src[i+3:], "script")) {
						i += 3
						changed = true
						continue
					}
				}
				dst[w] = toLowerASCII(dec)
				w++
				i += 3
				changed = true
				continue
			}
			if (src[i+1] == 'u' || src[i+1] == 'U') && i+5 < n {
				h1, h2, h3, h4 := unhex(src[i+2]), unhex(src[i+3]), unhex(src[i+4]), unhex(src[i+5])
				if h1 >= 0 && h2 >= 0 && h3 >= 0 && h4 >= 0 {
					cp := (h1 << 12) | (h2 << 8) | (h3 << 4) | h4
					var mapped byte
					switch {
					case cp > 0 && cp < 128:
						mapped = toLowerASCII(byte(cp))
					case cp == 0xff0e: // fullwidth '.'
						mapped = '.'
					case cp == 0x2215 || cp == 0xff0f: // division slash / fullwidth '/'
						mapped = '/'
					case cp == 0x2216 || cp == 0xff3c: // set minus / fullwidth '\'
						mapped = '\\'
					case cp == 0xff1c: // fullwidth '<'
						mapped = '<'
					case cp == 0xff1e: // fullwidth '>'
						mapped = '>'
					case cp == 0xff07: // fullwidth '\''
						mapped = '\''
					case cp == 0xff02: // fullwidth '"'
						mapped = '"'
					}
					if mapped != 0 {
						cv.hexUniEsc++
						cv.evasionUnicodeHits++
						dst[w] = mapped
						w++
						i += 6
						changed = true
						continue
					}
				}
			}
		}

		// 2. Backslash escapes: literal \0 in words, tag \<char>, shell \\<char>, CSS \6A\61, JSON \" \/, \xXX, \u00XX, octal \74..\176
		if b == '\\' && i+1 < n {
			nx := src[i+1]
			// Literal \0 inside ASCII keyword (e.g. <<scr\0ipt/src=...)
			if nx == '0' && w > 0 && isASCIIAlphaByte(dst[w-1]) && i+2 < n && isASCIIAlphaByte(src[i+2]) {
				cv.nullBytes++
				i += 2
				changed = true
				inCSSHexRun = false
				continue
			}
			// CSS hex escape run (\6A\61\76\61\73\63\72\69\70\74 -> javascript)
			if val, adv, ok := isCSSHexEscapeAt(src, i, n); ok && (inCSSHexRun || countConsecutiveCSSHex(src, i, n) >= 3) {
				cv.hexUniEsc++
				dst[w] = toLowerASCII(val)
				w++
				i += adv
				changed = true
				inCSSHexRun = true
				continue
			}
			inCSSHexRun = false
			// Shell double-backslash letter/slash quoting (; c\\a\\t \\/\\e\\t\\c)
			if stripShellDblBS && nx == '\\' && i+2 < n && (isASCIIAlphaByte(src[i+2]) || src[i+2] == '/') {
				cv.hexUniEsc++
				i += 2
				changed = true
				continue
			}
			// Shell single-backslash quoting inside {...} brace expansion (e.g. {\c''\a""t,/e''*?})
			if stripShellEmptyQ && isASCIIAlphaByte(nx) && w > 0 && (dst[w-1] == '{' || dst[w-1] == ',' || isASCIIAlphaByte(dst[w-1])) {
				cv.hexUniEsc++
				i++
				changed = true
				continue
			}
			// Shell-escaped Log4j/EL braces ($\{::-j\} -> ${::-j})
			if stripEscELBraces && (nx == '{' || nx == '}') {
				cv.hexUniEsc++
				dst[w] = nx
				w++
				i += 2
				changed = true
				continue
			}
			// Backslash-escaped tag letters inside short <tag...> (e.g. <s\Cr\ipt\>)
			if lastOpenTagW >= 0 && w-lastOpenTagW <= 24 && (isASCIIAlphaByte(nx) || nx == '>') {
				cv.hexUniEsc++
				i++
				changed = true
				continue
			}
			if pass == 0 && (nx == '"' || nx == '/') {
				dst[w] = nx
				w++
				i += 2
				changed = true
				continue
			}
			if i+2 < n {
				if i+3 < n && (nx == 'x' || nx == 'X') {
					hi, lo := unhex(src[i+2]), unhex(src[i+3])
					if hi >= 0 && lo >= 0 {
						cv.hexUniEsc++
						dst[w] = toLowerASCII(byte((hi << 4) | lo))
						w++
						i += 4
						changed = true
						continue
					}
				}
				if i+5 < n && (nx == 'u' || nx == 'U') {
					h1, h2, h3, h4 := unhex(src[i+2]), unhex(src[i+3]), unhex(src[i+4]), unhex(src[i+5])
					if h1 == 0 && h2 == 0 && h3 >= 0 && h4 >= 0 {
						cv.hexUniEsc++
						dst[w] = toLowerASCII(byte((h3 << 4) | h4))
						w++
						i += 6
						changed = true
						continue
					}
				}
				// JS/Python octal ASCII escape: 3-digit \100..\176 (letters/symbols) or 2-digit \74 ('<'), \75 ('='), \76 ('>')
				if i+3 < n && nx == '1' && src[i+2] >= '0' && src[i+2] <= '7' && src[i+3] >= '0' && src[i+3] <= '7' {
					val := 64 + int(src[i+2]-'0')*8 + int(src[i+3]-'0')
					if val >= 64 && val < 127 {
						cv.hexUniEsc++
						dst[w] = toLowerASCII(byte(val))
						w++
						i += 4
						changed = true
						continue
					}
				}
				if nx == '7' && (src[i+2] == '4' || src[i+2] == '5' || src[i+2] == '6') {
					val := 56 + int(src[i+2]-'0') // '<', '=', '>'
					cv.hexUniEsc++
					dst[w] = byte(val)
					w++
					i += 3
					changed = true
					continue
				}
			}
		} else {
			inCSSHexRun = false
		}

		// 3. HTML entities (&lt; &gt; &quot; &apos; &amp; &Tab; &NewLine; &colon; &#x000003c; &#000000000041)
		if b == '&' && i+3 < n {
			if dec, adv := tryDecodeHTMLEntity(src[i:]); adv > 0 {
				cv.htmlEntCount++
				// Strip injected control/tab/newline entities inside URI schemes or identifiers (e.g. java&Tab;script:, a&Tab;lert)
				if dec < 0x20 && w > 0 && isASCIIAlphaByte(dst[w-1]) {
					i += adv
					changed = true
					continue
				}
				dst[w] = toLowerASCII(dec)
				w++
				i += adv
				changed = true
				continue
			}
		}

		// 4. Log4j / EL single-char lookup obfuscation: ${lower:x}, ${upper:x}, ${::-x}, ${env:FOO:-x}
		if b == '$' && i+4 < n && src[i+1] == '{' {
			if ch, adv := tryUnrollLookupChar(src[i:]); adv > 0 {
				cv.hexUniEsc++
				dst[w] = toLowerASCII(ch)
				w++
				i += adv
				changed = true
				continue
			}
		}

		// 5. SQL inline comment /**/ or versioned MySQL comment /*!50000union*/ (exclude JS /*! license banners!)
		if b == '/' && i+3 < n && src[i+1] == '*' {
			if src[i+2] == '!' && src[i+3] != '\n' && src[i+3] != '\r' && src[i+3] != ' ' && src[i+3] != '*' {
				cv.commentHits += 2
				j := i + 3
				for j < n && src[j] >= '0' && src[j] <= '9' {
					j++
				}
				dst[w] = ' '
				w++
				i = j
				changed = true
				continue
			}
			// Collapse bounded single-line inline SQL bypass comments (<= 1024B without newlines, e.g. UNION/*55_bytes*/SELECT)
			end := -1
			limit := i + 1026
			if limit > n {
				limit = n
			}
			hasNL := false
			for j := i + 2; j+1 < limit; j++ {
				if src[j] == '\n' {
					hasNL = true
					break
				}
				if src[j] == '*' && src[j+1] == '/' {
					end = j + 2
					break
				}
			}
			if end > 0 && !hasNL {
				cv.commentHits++
				dst[w] = ' '
				w++
				i = end
				changed = true
				continue
			}
		}
		if b == '*' && i+1 < n && src[i+1] == '/' && cv.commentHits > 0 {
			dst[w] = ' '
			w++
			i += 2
			changed = true
			continue
		}

		outB := toLowerASCII(b)
		if outB == '<' {
			lastOpenTagW = w
		} else if outB == '>' || outB == ' ' || outB == '\n' {
			lastOpenTagW = -1
		}
		dst[w] = outB
		w++
		i++
	}
	return w, changed
}

func hasPctHexEscape(src []byte) bool {
	for i := 0; i+2 < len(src); i++ {
		if src[i] == '%' && unhex(src[i+1]) >= 0 && unhex(src[i+2]) >= 0 {
			return true
		}
	}
	return false
}

func tryDecodeHTMLEntity(s []byte) (byte, int) {
	if len(s) >= 4 && s[1] == '#' {
		if s[2] == 'x' || s[2] == 'X' {
			j := 3
			for j < len(s) && j < 40 && s[j] == '0' {
				j++
			}
			sigStart := j
			val := 0
			for j < len(s) && j-sigStart < 6 && s[j] != ';' {
				h := unhex(s[j])
				if h < 0 {
					break
				}
				if val < 0x10000 {
					val = (val << 4) | h
				}
				j++
			}
			if j > 3 && val > 0 && val < 128 {
				if j < len(s) && s[j] == ';' {
					return byte(val), j + 1
				}
				if j >= 5 && (j == len(s) || !isASCIIAlphaByte(s[j])) {
					return byte(val), j
				}
			}
			return 0, 0
		}
		j := 2
		for j < len(s) && j < 40 && s[j] == '0' {
			j++
		}
		sigStart := j
		val := 0
		for j < len(s) && j-sigStart < 6 && s[j] != ';' {
			if s[j] < '0' || s[j] > '9' {
				break
			}
			if val < 100000 {
				val = val*10 + int(s[j]-'0')
			}
			j++
		}
		if j > 2 && val > 0 && val < 128 {
			if j < len(s) && s[j] == ';' {
				return byte(val), j + 1
			}
			if j >= 4 && (j == len(s) || !isASCIIAlphaByte(s[j])) {
				return byte(val), j
			}
		}
		return 0, 0
	}
	switch {
	case hasPrefixFold(s, "&lt;"):
		return '<', 4
	case hasPrefixFold(s, "&gt;"):
		return '>', 4
	case hasPrefixFold(s, "&amp;"):
		return '&', 5
	case hasPrefixFold(s, "&quot;"):
		return '"', 6
	case hasPrefixFold(s, "&apos;"):
		return '\'', 6
	case hasPrefixFold(s, "&tab;"):
		return '\t', 5
	case hasPrefixFold(s, "&newline;"):
		return '\n', 9
	case hasPrefixFold(s, "&comma;"):
		return ',', 7
	case hasPrefixFold(s, "&colon;"):
		return ':', 7
	case hasPrefixFold(s, "&sol;"):
		return '/', 5
	case hasPrefixFold(s, "&lpar;"):
		return '(', 6
	case hasPrefixFold(s, "&rpar;"):
		return ')', 6
	}
	return 0, 0
}

func hasPrefixFold(s []byte, p string) bool {
	if len(s) < len(p) {
		return false
	}
	for i := 0; i < len(p); i++ {
		if toLowerASCII(s[i]) != p[i] {
			return false
		}
	}
	return true
}

func tryUnrollLookupChar(s []byte) (byte, int) {
	limit := len(s)
	if limit > 36 {
		limit = 36
	}
	end := -1
	for i := 2; i < limit; i++ {
		if s[i] == '$' && i+1 < limit && s[i+1] == '{' {
			return 0, 0
		}
		if s[i] == '}' {
			end = i
			break
		}
	}
	if end < 4 {
		return 0, 0
	}
	inner := s[2:end]
	if hasPrefixFold(inner, "lower:") && len(inner) == 7 {
		return inner[6], end + 1
	}
	if hasPrefixFold(inner, "upper:") && len(inner) == 7 {
		return inner[6], end + 1
	}
	for i := 0; i+2 < len(inner); i++ {
		if inner[i] == ':' && inner[i+1] == '-' && i+3 == len(inner) {
			return inner[i+2], end + 1
		}
	}
	return 0, 0
}

const (
	encKindEscape uint8 = 1 << 0
	encKindBase64 uint8 = 1 << 1
)

// canonicalizeSegment populates cv only when encoding escapes or embedded Base64 blobs exist.
// When cv.hasDecoded == false, callers use the zero-copy raw segment directly!
func canonicalizeSegment(src []byte, cv *canonicalView) {
	var mask uint8
	if hasEncodingTriggers(src) {
		mask |= encKindEscape
	}
	mask |= encKindBase64
	canonicalizeSegmentWithMask(src, mask, cv)
}

// canonicalizeSegmentWithMask executes only the escape and/or Base64 decode passes flagged in encMask
// by asciiLowerAndInspectMask, avoiding redundant O(N) pre-scans on multi-kilobyte segments.
func canonicalizeSegmentWithMask(src []byte, encMask uint8, cv *canonicalView) {
	cv.reset()
	if len(src) == 0 || encMask == 0 {
		return
	}
	if len(src) > canonicalSegmentCap {
		src = src[:canonicalSegmentCap]
	}
	if (encMask & encKindEscape) != 0 {
		n1, ch1 := decodePass(src, cv.bufA[:], cv, 0)
		if ch1 {
			cv.hasDecoded = true
			cv.nestedLayers = 1
			n2, ch2 := decodePass(cv.bufA[:n1], cv.bufB[:], cv, 1)
			if !ch2 {
				copy(cv.normBuf[:n2], cv.bufB[:n2])
				cv.normLen = n2
			} else {
				cv.nestedLayers = 2
				n3, ch3 := decodePass(cv.bufB[:n2], cv.normBuf[:], cv, 2)
				if ch3 {
					cv.nestedLayers = 3
				}
				cv.normLen = n3
			}
		}
	}
	if (encMask & encKindBase64) != 0 {
		tryDecodeBase64Peek(src, cv)
	}
}

func isASCIIAlphaByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isB64Char(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') || b == '+' || b == '/' || b == '-' || b == '_' || b == '='
}

func isB64BodyChar(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') || b == '+' || b == '/' || b == '-' || b == '_'
}

func tryDecodeBase64Peek(src []byte, cv *canonicalView) {
	writePos := 0
	// 1. If a JWT header token ("eyJ...") is present, always decode its header first (even if payload/sig is longer!)
	if jwtIdx := bytes.Index(src, []byte("eyJ")); jwtIdx >= 0 {
		end := jwtIdx + 3
		for end < len(src) && isB64BodyChar(src[end]) {
			end++
		}
		if end-jwtIdx >= 12 && end-jwtIdx <= 320 {
			writePos = appendDecodedB64Token(src[jwtIdx:end], cv, writePos, false)
		}
	}

	// 2. Also decode the longest Base64 token in the segment (treating '=' only as trailing padding, never mid-token!)
	bestStart, bestLen := 0, 0
	curStart := -1
	for i := 0; i < len(src); i++ {
		c := src[i]
		if isB64BodyChar(c) {
			if curStart < 0 {
				curStart = i
			}
		} else if c == '=' {
			if curStart >= 0 {
				end := i + 1
				if end < len(src) && src[end] == '=' {
					end++
					i++
				}
				if end-curStart >= 12 && end-curStart > bestLen {
					bestStart, bestLen = curStart, end-curStart
				}
				curStart = -1
			}
		} else if curStart >= 0 {
			if i-curStart > bestLen {
				bestStart, bestLen = curStart, i-curStart
			}
			curStart = -1
		}
	}
	if curStart >= 0 && len(src)-curStart > bestLen {
		bestStart, bestLen = curStart, len(src)-curStart
	}
	if bestLen < 16 {
		return
	}
	if bestLen > 680 {
		bestLen = 680
	}
	seg := src[bestStart : bestStart+bestLen]
	hasUpper, hasLower, hasDigitOrPad, hasB64Punct := false, false, false, false
	for _, b := range seg {
		if b >= 'A' && b <= 'Z' {
			hasUpper = true
		} else if b >= 'a' && b <= 'z' {
			hasLower = true
		} else if b >= '0' && b <= '9' {
			hasDigitOrPad = true
		} else if b == '=' || b == '+' || b == '/' || b == '-' || b == '_' {
			hasDigitOrPad = true
			hasB64Punct = true
		}
	}
	if !hasB64Punct && len(seg) < 24 {
		return
	}
	if bestLen < 20 && !hasB64Punct {
		return
	}
	if !(hasUpper && (hasLower || hasDigitOrPad)) {
		return
	}
	_ = appendDecodedB64Token(seg, cv, writePos, !hasB64Punct)
}

func appendDecodedB64Token(seg []byte, cv *canonicalView, writePos int, requireSpaceOrOp bool) int {
	if writePos+8 >= len(cv.b64Buf) {
		return writePos
	}
	var decBuf [512]byte
	enc := base64.StdEncoding
	for _, b := range seg {
		if b == '-' || b == '_' {
			enc = base64.URLEncoding
			break
		}
	}
	trimmed := seg
	if len(trimmed) > 680 {
		trimmed = trimmed[:680]
	}
	if len(trimmed)%4 != 0 {
		trimmed = bytes.TrimRight(trimmed, "=")
		enc = base64.RawURLEncoding
		for _, b := range trimmed {
			if b == '+' || b == '/' {
				enc = base64.RawStdEncoding
				break
			}
		}
	}
	n, err := enc.Decode(decBuf[:], trimmed)
	if err != nil || n < 4 {
		return writePos
	}
	printable := 0
	hasSpaceOrOp := false
	for i := 0; i < n; i++ {
		c := decBuf[i]
		if (c >= 0x20 && c < 0x7f) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
		switch c {
		case ' ', '\'', '"', '<', '>', '(', ')', '=', ';', '/', ':', '$':
			hasSpaceOrOp = true
		}
		decBuf[i] = toLowerASCII(c)
	}
	isJavaMagic := n >= 4 && decBuf[0] == 0xac && decBuf[1] == 0xed
	minPrintable := 0.72
	if requireSpaceOrOp {
		minPrintable = 0.88
	}
	ok := isJavaMagic || (float64(printable)/float64(n) >= minPrintable && (!requireSpaceOrOp || hasSpaceOrOp))
	if ok {
		if writePos > 0 && writePos < len(cv.b64Buf) {
			cv.b64Buf[writePos] = ' '
			writePos++
		}
		avail := len(cv.b64Buf) - writePos
		if n > avail {
			n = avail
		}
		copy(cv.b64Buf[writePos:writePos+n], decBuf[:n])
		writePos += n
		cv.b64Len = writePos
	}
	return writePos
}
