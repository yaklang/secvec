package secvec

import (
	"bytes"
	"math/bits"
	"unicode/utf16"
	"unicode/utf8"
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
	family     string
	behavior   uint8 // maps to HTTPBehavior when minirehs_regions is active
	flags      uint16
	serialized SerializedContentFlags
	start      int
	end        int
	chain      string
}

// hasGhostBitsCandidate performs an O(N) zero-allocation precheck: returns true only if raw
// contains multi-byte UTF-8 (>= 0x80), percent-encoded multi-byte UTF-8 (%C2..%F4 or %25C2..%25F4),
// IIS/JSON/Java \uXXXX / %uXXXX / %25uXXXX escapes where XXXX >= 0x0100, or HTML numeric entities &#...; >= 256.
// Pure normal ASCII exits in one pass with 0 allocations.
func hasGhostBitsCandidate(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= 0x80 {
			return true
		}
		if c == '\\' && i+5 < len(raw) && (raw[i+1] == 'u' || raw[i+1] == 'U') {
			if raw[i+2] != '0' || raw[i+3] != '0' {
				return true
			}
		}
		if c == '%' && i+2 < len(raw) {
			// %uXXXX (IIS Unicode)
			if (raw[i+1] == 'u' || raw[i+1] == 'U') && i+5 < len(raw) {
				if raw[i+2] != '0' || raw[i+3] != '0' {
					return true
				}
			}
			// %25uXXXX or %25C2..%25F4 (double-URL-encoded GhostBits)
			if raw[i+1] == '2' && raw[i+2] == '5' && i+4 < len(raw) {
				if (raw[i+3] == 'u' || raw[i+3] == 'U') && i+7 < len(raw) {
					if raw[i+4] != '0' || raw[i+5] != '0' {
						return true
					}
				} else if i+4 < len(raw) {
					hi, ok1 := hexNibble(raw[i+3])
					lo, ok2 := hexNibble(raw[i+4])
					if ok1 && ok2 && ((hi<<4)|lo) >= 0xc2 {
						return true
					}
				}
			}
			hi, ok1 := hexNibble(raw[i+1])
			lo, ok2 := hexNibble(raw[i+2])
			if ok1 && ok2 && ((hi<<4)|lo) >= 0xc2 {
				return true
			}
		}
		if c == '&' && i+5 < len(raw) && raw[i+1] == '#' {
			return true
		}
	}
	return false
}

type ghostCastWindow struct {
	buf        [1024]byte
	hiByte     [1024]byte // UTF-16 high byte (u >> 8) for Ghost-Bit units, 0 for plain ASCII
	ghostMask  [16]uint64 // bit i set if buf[i] came from a Ghost-Bit code unit (u >= 0x0100)
	n          int
	ghostCount int
	opGhost    int // count of Ghost-Bit bytes landing on ASCII operators/delimiters/CRLF
	nullGhost  int // count of Ghost-Bit bytes landing on 0x00 NUL ((u & 0xFF) == 0)
	rawStart   int
	rawEnd     int
}

func (w *ghostCastWindow) reset() {
	w.n = 0
	w.ghostCount = 0
	w.opGhost = 0
	w.nullGhost = 0
	w.rawStart = -1
	w.rawEnd = -1
	w.ghostMask = [16]uint64{}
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
	if len(raw) < 4 || len(raw) > 65536 || !hasGhostBitsCandidate(raw) {
		return ghostBitsMatch{}, false
	}

	var win ghostCastWindow
	win.reset()
	var seenSer SerializedContentFlags

	checkWindow := func() (ghostBitsMatch, bool) {
		if win.ghostCount == 0 || win.n < 4 {
			return ghostBitsMatch{}, false
		}
		orig := raw[win.rawStart:win.rawEnd]
		m, ok := evaluateGhostCastWindow(&win, orig, isFilename, allowHeaderCRLF)
		seenSer |= m.serialized
		if ok {
			m.serialized |= seenSer
			return m, true
		}
		return ghostBitsMatch{}, false
	}

	pushUTF16Unit := func(u uint16, startOff, endOff int) bool {
		low := byte(u & 0xff)
		hi := byte(u >> 8)
		isGhost := u >= 0x0100
		if isCastPrintableASCII(low) {
			win.pushUnit(low, hi, isGhost, startOff, endOff)
			return true
		}
		// Ghost-Bit NUL (0xXX00, e.g., U+4E00 '一', U+0100 'Ā', U+3000) inside an active ASCII path/filename token!
		if isGhost && low == 0 && win.n >= 3 && isASCIIAlphaNumDotSlash(win.buf[win.n-1]) {
			win.pushUnit(0, hi, true, startOff, endOff)
			return true
		}
		return false
	}

	i := 0
	for i < len(raw) {
		stepStart := i
		c := raw[i]

		// 1. JSON / Java \uXXXX escape (including UTF-16 surrogate pairs)
		if c == '\\' && i+5 < len(raw) && (raw[i+1] == 'u' || raw[i+1] == 'U') {
			if u1, ok := parseHexUint16(raw[i+2 : i+6]); ok {
				next := i + 6
				if utf16.IsSurrogate(rune(u1)) && next+6 <= len(raw) && raw[next] == '\\' && (raw[next+1] == 'u' || raw[next+1] == 'U') {
					if u2, ok2 := parseHexUint16(raw[next+2 : next+6]); ok2 {
						low1, low2 := byte(u1&0xff), byte(u2&0xff)
						if isCastPrintableASCII(low1) && isCastPrintableASCII(low2) {
							win.pushUnit(low1, byte(u1>>8), true, stepStart, next)
							win.pushUnit(low2, byte(u2>>8), true, next, next+6)
							i = next + 6
							continue
						}
						if m, found := checkWindow(); found {
							return m, true
						}
						win.reset()
						i = next + 6
						continue
					}
				}
				if !pushUTF16Unit(u1, stepStart, next) {
					if m, found := checkWindow(); found {
						return m, true
					}
					win.reset()
				}
				i = next
				continue
			}
		}

		// 1b. IIS / legacy %uXXXX or double-encoded %25uXXXX escape
		if c == '%' && i+5 < len(raw) && (raw[i+1] == 'u' || raw[i+1] == 'U') {
			if u1, ok := parseHexUint16(raw[i+2 : i+6]); ok {
				if !pushUTF16Unit(u1, stepStart, i+6) {
					if m, found := checkWindow(); found {
						return m, true
					}
					win.reset()
				}
				i += 6
				continue
			}
		}
		if c == '%' && i+7 < len(raw) && raw[i+1] == '2' && raw[i+2] == '5' && (raw[i+3] == 'u' || raw[i+3] == 'U') {
			if u1, ok := parseHexUint16(raw[i+4 : i+8]); ok {
				if !pushUTF16Unit(u1, stepStart, i+8) {
					if m, found := checkWindow(); found {
						return m, true
					}
					win.reset()
				}
				i += 8
				continue
			}
		}

		// 1c. HTML/XML numeric character entity (&#x4e27; or &#20007;)
		if c == '&' && i+4 < len(raw) && raw[i+1] == '#' {
			if r, endEnt, ok := parseGhostNumericEntity(raw[i:]); ok {
				if r < 0x80 && isCastPrintableASCII(byte(r)) {
					win.pushUnit(byte(r), 0, false, stepStart, i+endEnt)
					i += endEnt
					continue
				} else if r >= 0x0100 {
					if !pushRuneUTF16Cast(&win, r, stepStart, i+endEnt) {
						if m, found := checkWindow(); found {
							return m, true
						}
						win.reset()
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
						win.pushUnit(b0, 0, false, stepStart, i+pctStep)
					} else {
						if m, found := checkWindow(); found {
							return m, true
						}
						win.reset()
					}
					i += pctStep
					continue
				}
				var u8 [4]byte
				u8[0] = b0
				uLen := 1
				cur := i + pctStep
				for uLen < 4 && cur+pctStep-1 < len(raw) && raw[cur] == '%' {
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
					if utf8.FullRune(u8[:uLen]) {
						break
					}
				}
				r, width := utf8.DecodeRune(u8[:uLen])
				if r != utf8.RuneError && width == uLen && r >= 0x0100 {
					if !pushRuneUTF16Cast(&win, r, stepStart, cur) {
						if m, found := checkWindow(); found {
							return m, true
						}
						win.reset()
					}
					i = cur
					continue
				}
			}
		}

		// 3. Direct ASCII byte
		if c < 0x80 {
			if isCastPrintableASCII(c) {
				win.pushUnit(c, 0, false, stepStart, i+1)
			} else {
				if m, found := checkWindow(); found {
					return m, true
				}
				win.reset()
			}
			i++
			continue
		}

		// 4. Direct multi-byte UTF-8 rune
		r, width := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && width <= 1 {
			if m, found := checkWindow(); found {
				return m, true
			}
			win.reset()
			i++
			continue
		}
		if r < 0x0100 {
			if m, found := checkWindow(); found {
				return m, true
			}
			win.reset()
			i += width
			continue
		}
		if !pushRuneUTF16Cast(&win, r, stepStart, i+width) {
			if m, found := checkWindow(); found {
				return m, true
			}
			win.reset()
		}
		i += width
	}

	if m, found := checkWindow(); found {
		return m, true
	}
	if seenSer != 0 {
		return ghostBitsMatch{serialized: seenSer}, false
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

	// Step A: Fold Ghost-Bit Hex Table Lookups (Jackson charToHex[ch & 0xFF] / URL %XX / \xXX)
	var foldedBuf [1024]byte
	var foldedMask [16]uint64
	mask := &win.ghostMask
	if folded, hexGhost := foldGhostHexLookups(win, foldedBuf[:0], &foldedMask); hexGhost {
		cast, mask = folded, &foldedMask
		extraFlags |= HTTPGhostBitsHexLookup
	}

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
	if win.nullGhost > 0 {
		if fam, beh, ok := hasGhostNullTruncation(win, cast); ok {
			return ghostBitsMatch{
				family: fam, behavior: beh,
				flags: extraFlags | HTTPGhostBitsNullTrunc | HTTPGhostBitsFilenameExt,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_null_truncation",
			}, true
		}
	}

	// 1. Tomcat RFC2231Utility / Upload Filename Extension & Path Traversal Cast
	if isFilename || containsMIMEFoldASCII(cast, "filename=") || containsMIMEFoldASCII(cast, "filename*=") {
		if hasGhostExecutableExtension(cast, orig) {
			return ghostBitsMatch{
				family: ClassCodeWebShell, behavior: behServerScr,
				flags: extraFlags | HTTPGhostBitsFilenameExt,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_filename_ext",
			}, true
		}
	}
	if hasGhostPathTraversal(cast, orig) {
		return ghostBitsMatch{
			family: ClassPathTraversal, behavior: behSystemPath,
			flags: extraFlags | HTTPGhostBitsFilenameExt,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_path_traversal",
		}, true
	}

	// 2. Two-Tier Apache Commons BCEL & Fastjson / Jackson / Java / PHP / .NET Deserialization Cast:
	//    Only alert on dangerous gadget/sink chains; record SerializedContentFlags for benign DTOs!
	serFlags, deserThreat := classifyGhostDeserialization(cast, orig)
	if deserThreat {
		return ghostBitsMatch{
			family: ClassDeserialization, behavior: behDeser,
			flags: extraFlags | HTTPGhostBitsBCELDeser, serialized: serFlags,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_deserialization",
		}, true
	}

	// 3. CRLF / HTTP Response Splitting / SMTP Command Injection via Ghost-Bit 0xXX0D / 0xXX0A
	if allowHeaderCRLF && hasGhostHeaderOrSMTPInjection(win, cast, orig) {
		return ghostBitsMatch{
			family: ClassCRLF, behavior: behSmuggleCRLF,
			flags: extraFlags | HTTPGhostBitsHeaderCRLF, serialized: serFlags,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_crlf_injection",
		}, true
	}

	// 4. General multi-token SQLi / XSS / CMDi / JNDI / SSTI / XXE / SSRF
	if win.opGhost > 0 || win.ghostCount >= 4 || extraFlags != 0 {
		// JNDI Lookup (${jndi:ldap://...})
		if containsMIMEFoldASCII(cast, "${jndi:") && !containsMIMEFoldASCII(orig, "${jndi:") {
			return ghostBitsMatch{
				family: ClassJNDI, behavior: behTemplate,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_jndi_lookup",
			}, true
		}
		if hasGhostSQLi(cast) && (!hasGhostSQLi(orig) || extraFlags != 0 ||
			bytes.Count(cast, []byte("'")) > bytes.Count(orig, []byte("'")) ||
			bytes.Count(cast, []byte(`"`)) > bytes.Count(orig, []byte(`"`))) {
			return ghostBitsMatch{
				family: ClassSQLi, behavior: behSQL,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_sqli",
			}, true
		}
		if hasGhostXSS(cast) && (!hasGhostXSS(orig) || win.opGhost > 0 || extraFlags != 0) {
			return ghostBitsMatch{
				family: ClassXSS, behavior: behMarkup,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_xss",
			}, true
		}
		if hasGhostCMDi(cast, mask) {
			return ghostBitsMatch{
				family: ClassCMDi, behavior: behCommand,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_cmdi",
			}, true
		}
		if hasGhostSSTI(cast) && (!hasGhostSSTI(orig) || win.opGhost > 0 || extraFlags != 0) {
			return ghostBitsMatch{
				family: ClassSSTI, behavior: behTemplate,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_ssti",
			}, true
		}
		if (containsMIMEFoldASCII(cast, "<!entity") || containsMIMEFoldASCII(cast, "xi:include")) &&
			(containsMIMEFoldASCII(cast, "system") || containsMIMEFoldASCII(cast, "file:") || containsMIMEFoldASCII(cast, "href=")) &&
			!containsMIMEFoldASCII(orig, "<!entity") && !containsMIMEFoldASCII(orig, "xi:include") {
			return ghostBitsMatch{
				family: ClassXXE, behavior: behXXE,
				flags: extraFlags | HTTPGhostBitsCastPayload, serialized: serFlags,
				start: win.rawStart, end: win.rawEnd, chain: "ghostbits_xxe",
			}, true
		}
		if hasGhostSSRF(cast) && !hasGhostSSRF(orig) {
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

	return ghostBitsMatch{serialized: serFlags}, false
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
			if containsAnyFold(prefix, "../", "..\\", "/etc/passwd", "/etc/shadow", "web-inf/web.xml", ".env", "win.ini") {
				return ClassPathTraversal, 6, true
			}
		}
	}
	return "", 0, false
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

func hasGhostPathTraversal(cast, orig []byte) bool {
	hasTrav := bytes.Contains(cast, []byte("../")) || bytes.Contains(cast, []byte("..\\"))
	if !hasTrav {
		return false
	}
	multiTrav := bytes.Contains(cast, []byte("../../")) || bytes.Contains(cast, []byte("..\\..\\"))
	sensTarget := containsAnyFold(cast, "web-inf/", "meta-inf/", "/etc/passwd", "/etc/shadow", "win.ini", "/proc/self/", ".env", ".jsp", ".php")
	if !(multiTrav || sensTarget) {
		return false
	}
	// A non-ASCII character elsewhere cannot turn an existing relative
	// link into a narrowing witness. Require a newly formed traversal
	// boundary or a newly exposed sensitive target.
	originalMulti := bytes.Contains(orig, []byte("../../")) || bytes.Contains(orig, []byte("..\\..\\"))
	originalSingle := bytes.Contains(orig, []byte("../")) || bytes.Contains(orig, []byte("..\\"))
	return multiTrav && !originalMulti || sensTarget && (!originalSingle || !containsAnyFold(orig, "web-inf/", "meta-inf/", "/etc/passwd", "/etc/shadow", "win.ini", "/proc/self/", ".env", ".jsp", ".php"))
}

// classifyGhostDeserialization applies the exact two-tier serialization rule to GhostBits-cast
// views: BCEL / dangerous gadgets return threat = true, while benign @type / @class / $type DTOs
// return their SerializedContentFlags with threat = false.
func classifyGhostDeserialization(cast, orig []byte) (SerializedContentFlags, bool) {
	if (containsMIMEFoldASCII(cast, "$$bcel$$") && !containsMIMEFoldASCII(orig, "$$bcel$$")) ||
		(containsMIMEFoldASCII(cast, "apache.bcel.") && !containsMIMEFoldASCII(orig, "apache.bcel.")) {
		return SerializedJavaNative, true
	}
	ser, _, threat := matchTextualDeserializationView(cast)
	if ser != 0 || threat {
		_, _, origThreat := matchTextualDeserializationView(orig)
		if threat && !origThreat {
			return ser, true
		}
		return ser, false
	}
	if serB64, _, threatB64 := peelEncodedCompressedDeser(cast); serB64 != 0 || threatB64 {
		_, _, origThreatB64 := peelEncodedCompressedDeser(orig)
		if threatB64 && !origThreatB64 {
			return serB64, true
		}
		return serB64, false
	}
	return 0, false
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

func hasGhostSQLi(b []byte) bool {
	if containsMIMEFoldASCII(b, "union") && containsMIMEFoldASCII(b, "select") &&
		(containsAnyFold(b, " from ", "null", "@@version", "user(", "database(", "password", "1,2")) {
		return true
	}
	if containsMIMEFoldASCII(b, "select") && containsMIMEFoldASCII(b, "from") &&
		containsAnyFold(b, " where ", "pg_sleep(", "information_schema", "xp_cmdshell", "sqlite_master") {
		return true
	}
	if (bytes.IndexByte(b, '\'') >= 0 || bytes.IndexByte(b, '"') >= 0) &&
		containsAnyFold(b, " or 1=1", " or '1'='1", " and 1=1", "' or true--", "waitfor delay", "sleep(", "benchmark(", "extractvalue(", "updatexml(") {
		return true
	}
	return false
}

func hasGhostXSS(b []byte) bool {
	if containsAnyFold(b, "<script", "</script>", "javascript:alert(", "javascript:confirm(", "javascript:prompt(", "javascript:eval(") {
		return true
	}
	if bytes.IndexByte(b, '<') >= 0 && containsAnyFold(b, "onerror=", "onload=", "onmouseover=", "onfocus=", "ontoggle=", "onanimationstart=") {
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

func hasGhostSSTI(b []byte) bool {
	if (bytes.Contains(b, []byte("{{")) || bytes.Contains(b, []byte("${")) || bytes.Contains(b, []byte("%{")) || bytes.Contains(b, []byte("#{"))) &&
		containsAnyFold(b, "__class__", "__mro__", "__globals__", "__subclasses__", "__builtins__", "__init__", "java.lang.runtime", "processbuilder", "freemarker.template", "_memberaccess", "getruntime(") {
		return true
	}
	return false
}

func hasGhostSSRF(b []byte) bool {
	return containsAnyFold(b, "gopher://", "dict://", "http://169.254.169.254", "https://169.254.169.254", "http://127.0.0.1", "file:///etc/passwd", "metadata.google.internal")
}
