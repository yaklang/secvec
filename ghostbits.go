package secvec

import (
	"bytes"
	"unicode/utf16"
	"unicode/utf8"
)

// HTTPGhostBitsFlags classifies Java/JVM UTF-16 char-to-byte narrowing truncation
// ("Ghost Bits" / Cast Attack: (byte) ch, ch & 0xFF, writeBytes, charToHex, RFC2231Utility, BCEL).
const (
	HTTPGhostBitsCastPayload uint16 = 1 << iota // General SQLi/XSS/CMDi/JNDI/SSTI/XXE revealed after (u & 0xFF) cast
	HTTPGhostBitsHexLookup                      // Hex nibble table truncation (charToHex[ch & 0xFF], e.g. %\u4e32\u4e37 -> %27)
	HTTPGhostBitsBCELDeser                      // BCEL ClassLoader ($$BCEL$$) or Fastjson/Jackson @type/$type class cast
	HTTPGhostBitsFilenameExt                    // Tomcat RFC2231Utility / upload extension (.jsp/.php) or ../WEB-INF cast
	HTTPGhostBitsHeaderCRLF                     // CRLF / SMTP header injection via Ghost-Bit 0xXX0D / 0xXX0A
)

// ghostBitsMatch records a verified Ghost Bits narrowing-cast exploit witness.
type ghostBitsMatch struct {
	family   string
	behavior uint8 // maps to HTTPBehavior when minirehs_regions is active
	flags    uint16
	start    int
	end      int
	chain    string
}

// hasGhostBitsCandidate performs an O(N) zero-allocation precheck: returns true only if raw
// contains multi-byte UTF-8 (>= 0x80), percent-encoded multi-byte UTF-8 (%C2..%F4), or
// JSON/Java \uXXXX escapes where XXXX >= 0x0100. Pure ASCII exits in one pass with 0 allocations.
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
			hi, ok1 := hexNibble(raw[i+1])
			lo, ok2 := hexNibble(raw[i+2])
			if ok1 && ok2 && ((hi<<4)|lo) >= 0xc2 {
				return true
			}
		}
	}
	return false
}

type ghostCastWindow struct {
	buf        [1024]byte
	ghostMask  [16]uint64 // bit i set if buf[i] came from a Ghost-Bit code unit (u >= 0x0100)
	n          int
	ghostCount int
	opGhost    int // count of Ghost-Bit bytes landing on ASCII operators/delimiters/CRLF
	rawStart   int
	rawEnd     int
}

func (w *ghostCastWindow) reset() {
	w.n = 0
	w.ghostCount = 0
	w.opGhost = 0
	w.rawStart = -1
	w.rawEnd = -1
	w.ghostMask = [16]uint64{}
}

func (w *ghostCastWindow) push(b byte, isGhost bool, startOff, endOff int) {
	if w.n >= len(w.buf) {
		return
	}
	if w.rawStart < 0 {
		w.rawStart = startOff
	}
	w.rawEnd = endOff
	idx := w.n
	w.buf[idx] = b
	if isGhost {
		w.ghostMask[idx>>6] |= 1 << uint(idx&63)
		w.ghostCount++
		if isGhostTargetOperatorOrSyntax(b) {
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

// inspectGhostBits scans raw for UTF-16 -> byte narrowing truncation attacks ((byte) ch / ch & 0xFF).
// Evaluates contiguous cast-printable runs that contain at least one Ghost-Bit unit (u >= 0x0100)
// and verifies deterministic multi-token exploit structures that were absent in the un-cast raw slice.
func inspectGhostBits(raw []byte, isFilename, allowHeaderCRLF bool) (ghostBitsMatch, bool) {
	if len(raw) < 4 || len(raw) > 65536 || !hasGhostBitsCandidate(raw) {
		return ghostBitsMatch{}, false
	}

	var win ghostCastWindow
	win.reset()

	checkWindow := func() (ghostBitsMatch, bool) {
		if win.ghostCount == 0 || win.n < 4 {
			return ghostBitsMatch{}, false
		}
		orig := raw[win.rawStart:win.rawEnd]
		return evaluateGhostCastWindow(&win, orig, isFilename, allowHeaderCRLF)
	}

	i := 0
	for i < len(raw) {
		stepStart := i
		c := raw[i]

		// 1. JSON / Java \uXXXX escape (including surrogate pairs)
		if c == '\\' && i+5 < len(raw) && raw[i+1] == 'u' {
			if u1, ok := parseHexUint16(raw[i+2 : i+6]); ok {
				next := i + 6
				low1 := byte(u1 & 0xff)
				isGhost1 := u1 >= 0x0100
				if utf16.IsSurrogate(rune(u1)) && next+6 <= len(raw) && raw[next] == '\\' && raw[next+1] == 'u' {
					if u2, ok2 := parseHexUint16(raw[next+2 : next+6]); ok2 {
						low2 := byte(u2 & 0xff)
						if isCastPrintableASCII(low1) && isCastPrintableASCII(low2) {
							win.push(low1, true, stepStart, next)
							win.push(low2, true, next, next+6)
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
				if isCastPrintableASCII(low1) {
					win.push(low1, isGhost1, stepStart, next)
				} else {
					if m, found := checkWindow(); found {
						return m, true
					}
					win.reset()
				}
				i = next
				continue
			}
		}

		// 2. Percent-encoded byte or multi-byte UTF-8 (%XX or %E4%B9%93)
		if c == '%' && i+2 < len(raw) {
			hi, ok1 := hexNibble(raw[i+1])
			lo, ok2 := hexNibble(raw[i+2])
			if ok1 && ok2 {
				b0 := (hi << 4) | lo
				if b0 < 0x80 {
					if isCastPrintableASCII(b0) {
						win.push(b0, false, stepStart, i+3)
					} else {
						if m, found := checkWindow(); found {
							return m, true
						}
						win.reset()
					}
					i += 3
					continue
				}
				// Decode percent-encoded multi-byte UTF-8 rune
				var u8 [4]byte
				u8[0] = b0
				uLen := 1
				cur := i + 3
				for uLen < 4 && cur+2 < len(raw) && raw[cur] == '%' {
					h2, k1 := hexNibble(raw[cur+1])
					l2, k2 := hexNibble(raw[cur+2])
					if !k1 || !k2 {
						break
					}
					bx := (h2 << 4) | l2
					if bx < 0x80 || bx >= 0xc0 {
						break
					}
					u8[uLen] = bx
					uLen++
					cur += 3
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
				win.push(c, false, stepStart, i+1)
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
			// U+0080..U+00FF (Latin-1 Supplement): already 8-bit in ISO-8859-1, high 8 bits in UTF-16 are 0x00!
			// Its UTF-16 low byte is >= 0x80, so it breaks an ASCII cast-printable window.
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
	return ghostBitsMatch{}, false
}

func pushRuneUTF16Cast(win *ghostCastWindow, r rune, startOff, endOff int) bool {
	if r <= 0xffff {
		low := byte(r & 0xff)
		if !isCastPrintableASCII(low) {
			return false
		}
		win.push(low, true, startOff, endOff)
		return true
	}
	// Supplementary plane (> U+FFFF): Java String stores UTF-16 surrogate pair (hi, lo);
	// writeBytes / (byte) charAt(i) casts each UTF-16 code unit's low 8 bits independently!
	hi, lo := utf16.EncodeRune(r)
	low1, low2 := byte(hi&0xff), byte(lo&0xff)
	if !isCastPrintableASCII(low1) || !isCastPrintableASCII(low2) {
		return false
	}
	win.push(low1, true, startOff, endOff)
	win.push(low2, true, startOff, endOff)
	return true
}

func evaluateGhostCastWindow(win *ghostCastWindow, orig []byte, isFilename, allowHeaderCRLF bool) (ghostBitsMatch, bool) {
	cast := win.buf[:win.n]
	extraFlags := uint16(0)

	// Step A: Fold Ghost-Bit Hex Table Lookups (Jackson charToHex[ch & 0xFF] / URL %XX / \xXX where Ghost Bits disguised hex digits or '%')
	var foldedBuf [1024]byte
	if folded, hexGhost := foldGhostHexLookups(win, foldedBuf[:0]); hexGhost {
		cast = folded
		extraFlags |= HTTPGhostBitsHexLookup
	}

	// Behavior ordinal constants matching http_behavior.go (keep numeric values decoupled from build tags):
	// 2=Command, 3=TemplateProbe, 4=SQL, 5=ExternalEntity, 6=SystemPath, 7=ActiveMarkup, 8=ServerScript, 10=Deser, 11=SSRF, 13=Smuggling/CRLF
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

	// 2. Apache Commons BCEL ClassLoader & Fastjson / Jackson / Java / PHP / .NET Deserialization Cast
	if hasGhostDeserialization(cast, orig) {
		return ghostBitsMatch{
			family: ClassDeserialization, behavior: behDeser,
			flags: extraFlags | HTTPGhostBitsBCELDeser,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_deserialization",
		}, true
	}

	// 3. CRLF / HTTP Response Splitting / SMTP Command Injection via Ghost-Bit 0xXX0D / 0xXX0A
	if allowHeaderCRLF && hasGhostHeaderOrSMTPInjection(win, cast, orig) {
		return ghostBitsMatch{
			family: ClassCRLF, behavior: behSmuggleCRLF,
			flags: extraFlags | HTTPGhostBitsHeaderCRLF,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_crlf_injection",
		}, true
	}

	// 4. Require sufficient printable coherence for general multi-token SQLi / XSS / CMDi / JNDI / SSTI / XXE / SSRF
	// Either at least one Ghost-Bit landed directly on an operator/delimiter, OR >= 6 Ghost-Bit chars formed a coherent multi-keyword statement.
	if win.opGhost == 0 && win.ghostCount < 5 && extraFlags == 0 {
		return ghostBitsMatch{}, false
	}

	// JNDI Lookup (${jndi:ldap://...})
	if containsMIMEFoldASCII(cast, "${jndi:") && !containsMIMEFoldASCII(orig, "${jndi:") {
		return ghostBitsMatch{
			family: ClassJNDI, behavior: behTemplate,
			flags: extraFlags | HTTPGhostBitsCastPayload,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_jndi_lookup",
		}, true
	}

	// SQL Injection (multi-token syntactic confirmation absent on orig, or quote/operator supplied via Ghost Bit)
	if hasGhostSQLi(cast) && (!hasGhostSQLi(orig) || win.opGhost > 0 || extraFlags != 0) {
		return ghostBitsMatch{
			family: ClassSQLi, behavior: behSQL,
			flags: extraFlags | HTTPGhostBitsCastPayload,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_sqli",
		}, true
	}

	// XSS / Active Markup
	if hasGhostXSS(cast) && (!hasGhostXSS(orig) || win.opGhost > 0 || extraFlags != 0) {
		return ghostBitsMatch{
			family: ClassXSS, behavior: behMarkup,
			flags: extraFlags | HTTPGhostBitsCastPayload,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_xss",
		}, true
	}

	// OS Command Injection
	if hasGhostCMDi(cast) && (!hasGhostCMDi(orig) || win.opGhost > 0 || extraFlags != 0) {
		return ghostBitsMatch{
			family: ClassCMDi, behavior: behCommand,
			flags: extraFlags | HTTPGhostBitsCastPayload,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_cmdi",
		}, true
	}

	// SSTI / Expression Language
	if hasGhostSSTI(cast) && (!hasGhostSSTI(orig) || win.opGhost > 0 || extraFlags != 0) {
		return ghostBitsMatch{
			family: ClassSSTI, behavior: behTemplate,
			flags: extraFlags | HTTPGhostBitsCastPayload,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_ssti",
		}, true
	}

	// XXE
	if containsMIMEFoldASCII(cast, "<!entity") && (containsMIMEFoldASCII(cast, "system") || containsMIMEFoldASCII(cast, "file://")) &&
		!containsMIMEFoldASCII(orig, "<!entity") {
		return ghostBitsMatch{
			family: ClassXXE, behavior: behXXE,
			flags: extraFlags | HTTPGhostBitsCastPayload,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_xxe",
		}, true
	}

	// SSRF
	if hasGhostSSRF(cast) && !hasGhostSSRF(orig) {
		return ghostBitsMatch{
			family: ClassSSRF, behavior: behSSRF,
			flags: extraFlags | HTTPGhostBitsCastPayload,
			start: win.rawStart, end: win.rawEnd, chain: "ghostbits_ssrf",
		}, true
	}

	return ghostBitsMatch{}, false
}

func foldGhostHexLookups(win *ghostCastWindow, dst []byte) ([]byte, bool) {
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
					dst = append(dst, dec)
					triggered = true
					i += step - 1
					continue
				}
			}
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
	// Either multiple traversal hops + target or high-value target file hidden in orig
	multiTrav := bytes.Contains(cast, []byte("../../")) || bytes.Contains(cast, []byte("..\\..\\"))
	sensTarget := containsAnyFold(cast, "web-inf/", "meta-inf/", "/etc/passwd", "/etc/shadow", "win.ini", "/proc/self/", ".env", ".jsp", ".php")
	if !(multiTrav || sensTarget) {
		return false
	}
	origTrav := (bytes.Contains(orig, []byte("../../")) || bytes.Contains(orig, []byte("..\\..\\"))) &&
		containsAnyFold(orig, "web-inf/", "meta-inf/", "/etc/passwd", "/etc/shadow", "win.ini")
	return !origTrav
}

func hasGhostDeserialization(cast, orig []byte) bool {
	if (containsMIMEFoldASCII(cast, "$$bcel$$") && !containsMIMEFoldASCII(orig, "$$bcel$$")) ||
		(containsMIMEFoldASCII(cast, "apache.bcel.") && !containsMIMEFoldASCII(orig, "apache.bcel.")) {
		return true
	}
	if (containsMIMEFoldASCII(cast, "\"@type\"") && !containsMIMEFoldASCII(orig, "\"@type\"")) ||
		(containsMIMEFoldASCII(cast, "\"$type\"") && !containsMIMEFoldASCII(orig, "\"$type\"")) {
		return true
	}
	gadgets := [...]string{
		"com.sun.rowset", "jdbcrowsetimpl", "templatesimpl", "javax.naming.",
		"org.springframework.", "java.lang.runtime", "java.lang.processbuilder",
		"commons.collections", "commons.beanutils", "ro0abxny",
	}
	for _, g := range gadgets {
		if containsMIMEFoldASCII(cast, g) && !containsMIMEFoldASCII(orig, g) {
			return true
		}
	}
	if matchPHPSerializedObject(cast) && !matchPHPSerializedObject(orig) {
		return true
	}
	return false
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
	if bytes.IndexByte(b, '<') >= 0 && containsAnyFold(b, "onerror=", "onload=", "onmouseover=", "onfocus=", "ontoggle=") {
		return true
	}
	return false
}

func hasGhostCMDi(b []byte) bool {
	if (bytes.IndexAny(b, ";|`$") >= 0) &&
		containsAnyFold(b, "/bin/sh", "/bin/bash", "/etc/passwd", "whoami", "curl ", "wget ", "nc -e", "powershell", "cmd.exe /c") {
		return true
	}
	return false
}

func hasGhostSSTI(b []byte) bool {
	if (bytes.Contains(b, []byte("{{")) || bytes.Contains(b, []byte("${")) || bytes.Contains(b, []byte("%{")) || bytes.Contains(b, []byte("#{"))) &&
		containsAnyFold(b, "__class__", "__mro__", "__globals__", "__subclasses__", "java.lang.runtime", "processbuilder", "freemarker.template", "_memberaccess") {
		return true
	}
	return false
}

func hasGhostSSRF(b []byte) bool {
	return containsAnyFold(b, "gopher://", "dict://", "http://169.254.169.254", "https://169.254.169.254", "http://127.0.0.1", "file:///etc/passwd")
}
