package secvec

import (
	"bytes"
	"encoding/base64"
	"sync"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

var (
	safeCleanMask0 = ragel.BuildByteSetMask("0123456789-./:+~=, &")[0]
	safeCleanMask1 = ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_~")[1]

	// Extended JSON mask allows normal benign JSON payload characters (?, @, #, (), \, %, ;, $, *, !)
	// while strictly forbidding <, >, ', `, |, ^ and guarding escapes, %XX, ;/& cmd, $/$/var, /*, !!.
	safeJSONBodyMask0 = ragel.BuildByteSetMask("\t\n\r 0123456789-./:+~=, &\"?#()%;$*!")[0]
	safeJSONBodyMask1 = ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_~[]{}@\\")[1]

	// Extended clean cookie mask (no <, >, ', `, ^; guards |, ;, &, %, $, *, !, \, .., --, 0x, b64).
	safeCookieMask0 = safeJSONBodyMask0
	safeCookieMask1 = safeJSONBodyMask1 | (uint64(1) << ('|' - 64))

	// Pipe-separated cookie token mask (no whitespace, no /, no quotes, no shell/XSS meta).
	safePipeMask0 = ragel.BuildByteSetMask("0123456789-.:+~=,")[0]
	safePipeMask1 = ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_~|")[1]

	safeB64DecodedMask0 = ragel.BuildByteSetMask("\t\n\r 0123456789-./:+~=, &\"?#()%;$*!")[0]
	safeB64DecodedMask1 = ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_~[]{}@\\|")[1]

	b64TokenByte = func() (t [256]bool) {
		for _, c := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_" {
			t[c] = true
		}
		return t
	}()

	hexValTable = func() (t [256]int8) {
		for i := range t {
			t[i] = -1
		}
		for c := byte('0'); c <= '9'; c++ {
			t[c] = int8(c - '0')
		}
		for c := byte('a'); c <= 'f'; c++ {
			t[c] = int8(c - 'a' + 10)
		}
		for c := byte('A'); c <= 'F'; c++ {
			t[c] = int8(c - 'A' + 10)
		}
		return t
	}()
)

const (
	upperAlphaMask1 uint64 = 0x07fffffe // 'A'..'Z' in Mask[1] (bits 1..26)
	hexDigitMask0   uint64 = 0x03ff000000000000
	hexAlphaMask1   uint64 = 0x0000007e0000007e // 'A'..'F' and 'a'..'f' in Mask[1]
)

var fastScreenDFA = sync.OnceValue(func() *ragel.LiteralMask {
	terms := []string{
		// Deserialization, prototype pollution, JWT tampering, YAML/XXE/PHP, HTML entities
		"@type", "@class", "$type", "__type", "__proto__", "\"constructor\"", "\"prototype\"",
		"\"alg\":\"none\"", "\"alg\": \"none\"", "\"jku\"", "\"jwk\"", "\"x5u\"", "\"x5c\"",
		"ro0ab", "__halt_compiler", "!!python", "!!php", "!ruby/", "tag:yaml.org",
		"<!doctype", "<!entity", "<?php",
		// SQLi multi-word / function-call patterns
		"union select", "union all select", "select * from", "select count(", "select 1",
		"insert into ", "delete from ", "drop table", "drop database", "alter table",
		"waitfor delay", "sleep(", "benchmark(", "extractvalue(", "updatexml(",
		"information_schema", "load_file(", "into outfile", "into dumpfile",
		"group_concat(", "concat(", "char(", "chr(", "cast(", "convert(",
		" order by ", " group by ", " having ", "1=1", "1 = 1", " or true", " and 1=",
		// XSS / HTML / JS / SSTI
		"<script", "</script", "javascript:", "vbscript:", "onerror=", "onload=", "onclick=",
		"onmouseover=", "onfocus=", "eval(", "alert(", "prompt(", "confirm(",
		"document.cookie", "document.domain", "document.write", "window.location",
		"<iframe", "<embed", "<object", "<svg", "data:text/html",
		// CMDi / LFI / SSRF / sensitive files
		"/etc/passwd", "/etc/shadow", "/etc/hosts", "/proc/self", "/bin/sh", "/bin/bash",
		"c:\\windows", "cmd.exe", "powershell", "whoami", "win.ini", "boot.ini",
		"file://", "gopher://", "dict://", "ldap://", "ldaps://", "tftp://", "php://",
		"expect://", "jar://", "netdoc://",
		"169.254.169.254", "metadata.google", "127.0.0.1", "0.0.0.0", "[::1]",
		".env", ".git/", ".htaccess", ".htpasswd",
		"system(", "passthru(", "popen(", "proc_open(", "shell_exec(", "exec(",
		"os.system", "subprocess.", "runtime.getruntime", "processbuilder",
		"curl ", "wget ", "nc -", "chmod ", "chown ",
	}
	spec := make([]ragel.LiteralBit, len(terms))
	for i, s := range terms {
		spec[i] = ragel.LiteralBit{Bit: i & 63, Text: s}
	}
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
})

func fastScreenHits(raw []byte) bool {
	lo, hi := fastScreenDFA().Matches(raw)
	return lo|hi != 0
}

func isIdentAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '_'
}

func hasRealHexLiteral(raw []byte) bool {
	n := len(raw)
	for i := 0; i+3 < n; {
		idx := bytes.IndexByte(raw[i:n-3], '0')
		if idx < 0 {
			return false
		}
		p := i + idx
		i = p + 1
		if (raw[p+1] == 'x' || raw[p+1] == 'X') && (p == 0 || !isIdentAlnum(raw[p-1])) && hexValTable[raw[p+2]] >= 0 && hexValTable[raw[p+3]] >= 0 {
			return true
		}
	}
	return false
}

func hasSQLDashComment(raw []byte) bool {
	n := len(raw)
	for i := 0; i+1 < n; {
		idx := bytes.IndexByte(raw[i:n-1], '-')
		if idx < 0 {
			return false
		}
		p := i + idx
		i = p + 1
		if raw[p+1] == '-' {
			if p+2 == n || raw[p+2] == ' ' || raw[p+2] == '\t' || raw[p+2] == '\r' || raw[p+2] == '\n' || raw[p+2] == '+' || raw[p+2] == '-' {
				return true
			}
			if p == 0 || raw[p-1] == ' ' || raw[p-1] == '\t' || raw[p-1] == '\n' || raw[p-1] == '\r' {
				return true
			}
		}
	}
	return false
}

func hasPrintableHexRun(raw []byte) bool {
	n := len(raw)
	for i := 0; i < n; {
		if hexValTable[raw[i]] < 0 {
			i++
			continue
		}
		start := i
		i++
		for i < n && hexValTable[raw[i]] >= 0 {
			i++
		}
		runLen := i - start
		if runLen < 16 || runLen&1 != 0 {
			continue
		}
		pairs := runLen >> 1
		printable := 0
		for j := start; j < i; j += 2 {
			val := (byte(hexValTable[raw[j]]) << 4) | byte(hexValTable[raw[j+1]])
			if (val >= 0x20 && val <= 0x7e) || val == '\t' || val == '\n' || val == '\r' {
				printable++
			}
		}
		if printable*5 >= pairs*4 {
			return true
		}
	}
	return false
}

func hasUnsafeJSONBackslash(raw []byte) bool {
	n := len(raw)
	for i := 0; i < n; {
		idx := bytes.IndexByte(raw[i:], '\\')
		if idx < 0 {
			return false
		}
		p := i + idx
		if p+1 >= n {
			return true
		}
		switch raw[p+1] {
		case '"', '\\', '/', 'n', 'r', 't', 'b', 'f':
			i = p + 2
		default:
			return true
		}
	}
	return false
}

// hasUnsafePercentEscape checks %XX sequences in JSON strings; forbids encoded
// attack metacharacters (< > ' " $ ` | ; \ % & ( ) * ! ^ { } CR LF NUL), encoded '..' (%2e%2e), and %uXXXX.
func hasUnsafePercentEscape(raw []byte) bool {
	n := len(raw)
	for i := 0; i < n; {
		idx := bytes.IndexByte(raw[i:], '%')
		if idx < 0 {
			return false
		}
		p := i + idx
		i = p + 1
		if p+1 < n && (raw[p+1] == 'u' || raw[p+1] == 'U') {
			return true
		}
		if p+2 >= n {
			continue
		}
		hi, lo := hexValTable[raw[p+1]], hexValTable[raw[p+2]]
		if hi < 0 || lo < 0 {
			continue
		}
		val := (byte(hi) << 4) | byte(lo)
		switch val {
		case 0, '\n', '\r', '<', '>', '\'', '"', '$', '`', '|', ';', '\\', '%', '&', '(', ')', '*', '!', '^', '{', '}':
			return true
		case '.':
			// Check for %2e%2e or %2e.
			if p+3 < n {
				if raw[p+3] == '.' {
					return true
				}
				if p+5 < n && raw[p+3] == '%' {
					h2, l2 := hexValTable[raw[p+4]], hexValTable[raw[p+5]]
					if h2 >= 0 && l2 >= 0 && ((byte(h2)<<4)|byte(l2)) == '.' {
						return true
					}
				}
			}
		}
	}
	return false
}

// hasUnsafeCommandSep rejects command separators (';' or '&') followed by shell/SQL injection starters.
func hasUnsafeCommandSep(raw []byte, sep byte) bool {
	n := len(raw)
	for i := 0; i < n; {
		idx := bytes.IndexByte(raw[i:], sep)
		if idx < 0 {
			return false
		}
		p := i + idx + 1
		i = p
		if sep == '&' && p < n {
			c := raw[p]
			if c == '&' || c == '#' || c == '\n' || c == '\r' {
				return true
			}
			// Reject named HTML entities (&lt; &gt; &quot; &apos; &amp;) used for obfuscation/XSS.
			if bytes.HasPrefix(raw[p:], []byte("lt;")) || bytes.HasPrefix(raw[p:], []byte("gt;")) ||
				bytes.HasPrefix(raw[p:], []byte("quot;")) || bytes.HasPrefix(raw[p:], []byte("apos;")) ||
				bytes.HasPrefix(raw[p:], []byte("amp;")) {
				return true
			}
		}
		for p < n && (raw[p] == ' ' || raw[p] == '\t') {
			p++
		}
		if p >= n {
			continue
		}
		if raw[p] == '/' || raw[p] == '\\' || raw[p] == '-' {
			return true
		}
		// Extract next alpha word up to 8 chars.
		end := p
		for end < n && end-p < 8 && ((raw[end] >= 'a' && raw[end] <= 'z') || (raw[end] >= 'A' && raw[end] <= 'Z')) {
			end++
		}
		if end == p {
			continue
		}
		// Only flag if word is followed by space, separator, or end (not key=val or CSS/UA tokens like q=0.9).
		if end < n && (raw[end] == '=' || raw[end] == ':' || raw[end] == '-' || raw[end] == '_' || (raw[end] >= '0' && raw[end] <= '9')) {
			continue
		}
		var lo [8]byte
		for k := 0; k < end-p; k++ {
			c := raw[p+k]
			if c >= 'A' && c <= 'Z' {
				c += 32
			}
			lo[k] = c
		}
		switch string(lo[:end-p]) {
		case "id", "ls", "sh", "ps", "nc", "cat", "env", "pwd", "dir", "rm", "cp", "mv", "echo", "bash", "curl", "wget", "ping", "sleep", "whoami", "uname", "python", "perl", "php", "ruby", "eval", "exec", "system", "select", "union", "drop", "delete", "insert", "update", "alter", "declare", "waitfor", "nslookup", "dig", "netstat", "ifconfig", "ip", "kill", "chmod", "chown", "touch", "mkdir", "awk", "sed", "find", "grep", "head", "tail", "base64":
			return true
		}
	}
	return false
}

func hasUnsafeDollar(raw []byte) bool {
	n := len(raw)
	for i := 0; i < n; {
		idx := bytes.IndexByte(raw[i:], '$')
		if idx < 0 {
			return false
		}
		p := i + idx + 1
		i = p
		if p < n {
			c := raw[p]
			if c == '{' || c == '(' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' {
				return true
			}
		}
	}
	return false
}

func hasUnsafePipe(raw []byte) bool {
	n := len(raw)
	for i := 0; i < n; {
		idx := bytes.IndexByte(raw[i:], '|')
		if idx < 0 {
			return false
		}
		p := i + idx + 1
		i = p
		if p < n && raw[p] == '|' {
			return true
		}
		for p < n && (raw[p] == ' ' || raw[p] == '\t') {
			p++
		}
		if p >= n {
			continue
		}
		if raw[p] == '/' || raw[p] == '\\' {
			return true
		}
		end := p
		for end < n && end-p < 6 && ((raw[end] >= 'a' && raw[end] <= 'z') || (raw[end] >= 'A' && raw[end] <= 'Z')) {
			end++
		}
		if end > p && (end == n || raw[end] == ' ' || raw[end] == '\t' || raw[end] == '|' || raw[end] == ';') {
			if isShortShellWord(raw[p:end]) {
				return true
			}
		}
	}
	return false
}

// hasSuspiciousBase64 proves whether any Base64 candidate in raw could carry
// decoded attack primitives. Runs a single pass matching b64Tracker's exact
// eligibility and printability thresholds; binary ciphertext (<72% printable
// ASCII, no serialization magic) is discarded by Base64 peek and certified safe.
func hasSuspiciousBase64(raw []byte) bool {
	n := len(raw)
	if n < 12 {
		return false
	}
	var dst [512]byte
	for i := 0; i < n; {
		if !b64TokenByte[raw[i]] {
			i++
			continue
		}
		start := i
		hasUpper := false
		hasOther := false
		hasURL := false
		hasStd := false
		for i < n && b64TokenByte[raw[i]] {
			c := raw[i]
			if c >= 'A' && c <= 'Z' {
				hasUpper = true
			} else {
				hasOther = true
				if c == '-' || c == '_' {
					hasURL = true
				} else if c == '+' || c == '/' {
					hasStd = true
				}
			}
			i++
		}
		pad := 0
		for i < n && raw[i] == '=' && pad < 2 {
			i++
			pad++
		}
		seg := raw[start:i]
		if len(seg) < 12 || !hasUpper || !hasOther {
			continue
		}
		if hasURL && hasStd {
			// b64Tracker.finish explicitly discards mixed URL+Std tokens.
			continue
		}
		if bytes.HasPrefix(seg, []byte("rO0AB")) {
			return true
		}
		isPfx := bytes.HasPrefix(seg, []byte("eyJ"))
		plain := !hasURL && !hasStd && pad == 0
		if !isPfx {
			if len(seg) < 16 && pad == 0 {
				continue
			}
			if plain && len(seg) < 24 {
				continue
			}
		}
		if len(seg) > 680 {
			// Match b64Tracker.finish's 680-byte prefix window.
			seg = seg[:680]
			pad = 0
		}
		core := seg[:len(seg)-pad]
		if len(core)%4 == 1 {
			continue
		}
		if !ragel.HasEligibleBase64(seg) {
			continue
		}
		var decN int
		var err error
		if hasURL {
			decN, err = base64.RawURLEncoding.Decode(dst[:], core)
		} else {
			decN, err = base64.RawStdEncoding.Decode(dst[:], core)
		}
		if err != nil || decN == 0 {
			continue
		}
		dec := dst[:decN]
		// Reject Java serialization / Python pickle magic in decoded Base64.
		if decN >= 4 && dec[0] == 0xac && dec[1] == 0xed && dec[2] == 0x00 && dec[3] == 0x05 {
			return true
		}
		if decN >= 2 && dec[0] == 0x80 && dec[1] >= 2 && dec[1] <= 5 {
			return true
		}
		// Match b64Tracker's printability thresholds: 88% (22/25) for plain alnum,
		// 72% (18/25) otherwise. Binary ciphertext below threshold is discarded.
		printable := 0
		hasNonASCII := false
		hasCtrl := false
		unsafeASCII := false
		for _, c := range dec {
			if (c >= 0x20 && c <= 0x7e) || c == '\t' || c == '\n' || c == '\r' {
				printable++
				bit := uint64(1) << (c & 63)
				if c < 64 {
					if safeB64DecodedMask0&bit == 0 {
						unsafeASCII = true
					}
				} else {
					if safeB64DecodedMask1&bit == 0 {
						unsafeASCII = true
					}
				}
			} else if c >= 0x80 {
				hasNonASCII = true
			} else {
				hasCtrl = true
			}
		}
		thresh := 18
		if plain && !isPfx {
			thresh = 22
		}
		if printable*25 < decN*thresh {
			continue
		}
		if unsafeASCII || hasCtrl || (hasNonASCII && !utf8.Valid(dec)) {
			return true
		}
		if bytes.Index(dec, []byte("..")) >= 0 || bytes.Index(dec, []byte("//")) >= 0 || bytes.Index(dec, []byte("/\\")) >= 0 ||
			bytes.Index(dec, []byte("/*")) >= 0 || bytes.Index(dec, []byte("*/")) >= 0 || bytes.Index(dec, []byte("!!")) >= 0 ||
			hasSQLDashComment(dec) || hasRealHexLiteral(dec) ||
			hasUnsafeDollar(dec) || hasUnsafeCommandSep(dec, ';') || hasUnsafeCommandSep(dec, '&') ||
			hasUnsafePercentEscape(dec) || hasUnsafePipe(dec) {
			return true
		}
		if fastScreenHits(dec) {
			return true
		}
	}
	return false
}

func isShortShellWord(seg []byte) bool {
	if len(seg) == 0 || len(seg) > 4 {
		return false
	}
	var lo [4]byte
	for i, c := range seg {
		if c >= 'A' && c <= 'Z' {
			c += 32
		}
		lo[i] = c
	}
	switch string(lo[:len(seg)]) {
	case "id", "ls", "sh", "ps", "nc", "w", "cat", "env", "pwd", "dir", "set", "who", "tty", "cal", "awk", "sed", "tar", "zip", "scp", "ssh", "ftp", "php", "lua", "gcc", "cmd":
		return true
	}
	return false
}

func isCleanPipeCookie(raw []byte) bool {
	if len(raw) == 0 || raw[0] == '|' || raw[len(raw)-1] == '|' {
		return false
	}
	if bytes.Index(raw, []byte("||")) >= 0 || bytes.Index(raw, []byte("..")) >= 0 {
		return false
	}
	if hasSQLDashComment(raw) || hasRealHexLiteral(raw) || fastScreenHits(raw) {
		return false
	}
	start := 0
	for i := 0; i <= len(raw); i++ {
		if i == len(raw) || raw[i] == '|' {
			seg := raw[start:i]
			if len(seg) == 0 || (start > 0 && isShortShellWord(seg)) {
				return false
			}
			start = i + 1
		}
	}
	if len(raw) >= 12 && hasSuspiciousBase64(raw) {
		return false
	}
	return true
}

func isOpaqueBinaryBody(raw []byte) bool {
	n := len(raw)
	if n < 64 {
		return false
	}
	// Never bypass Java serialization (AC ED 00 05) or Python pickle (80 02..05).
	if raw[0] == 0xac && raw[1] == 0xed && raw[2] == 0x00 && raw[3] == 0x05 {
		return false
	}
	if raw[0] == 0x80 && raw[1] >= 2 && raw[1] <= 5 {
		return false
	}
	knownMagic := (raw[0] == 0x1f && raw[1] == 0x8b) || // GZIP
		(raw[0] == 0x89 && raw[1] == 'P' && raw[2] == 'N' && raw[3] == 'G') || // PNG
		(raw[0] == 0xff && raw[1] == 0xd8 && raw[2] == 0xff) || // JPEG
		bytes.HasPrefix(raw, []byte("GIF87a")) || bytes.HasPrefix(raw, []byte("GIF89a")) ||
		bytes.HasPrefix(raw, []byte("PK\x03\x04")) || // ZIP
		bytes.HasPrefix(raw, []byte("%PDF-"))
	if !knownMagic {
		checkN := min(n, 2048)
		ctrl := 0
		nuls := 0
		for i := 0; i < checkN; i++ {
			c := raw[i]
			if c == 0 {
				nuls++
				ctrl++
			} else if c < 0x09 || (c > 0x0d && c < 0x20) {
				ctrl++
			}
		}
		if nuls == 0 || (ctrl*40 < checkN && utf8.Valid(raw[:checkN])) {
			return false
		}
	}
	if bytes.Index(raw, []byte{0xac, 0xed, 0x00, 0x05}) >= 0 {
		return false
	}
	if fastScreenHits(raw) {
		return false
	}
	return true
}

func hasPHPSerialize(raw []byte) bool {
	n := len(raw)
	for i := 1; i+2 < n; {
		idx := bytes.IndexByte(raw[i:n-2], ':')
		if idx < 0 {
			return false
		}
		p := i + idx
		i = p + 1
		prev := raw[p-1]
		if prev != 'O' && prev != 'C' && prev != 'a' && prev != 's' {
			continue
		}
		if p >= 2 && isIdentAlnum(raw[p-2]) {
			continue
		}
		j := p + 1
		for j < n && raw[j] >= '0' && raw[j] <= '9' {
			j++
		}
		if j > p+1 && j < n && raw[j] == ':' {
			if prev == 'O' || prev == 'C' {
				return true
			}
			if j+1 < n && ((prev == 'a' && raw[j+1] == '{') || (prev == 's' && raw[j+1] == '"')) {
				return true
			}
		}
	}
	return false
}

// hasJSONPolymorphicTuple detects Jackson polymorphic array tuples such as
// ["pkg.sub.Type", {...}] or ["[Lpkg.sub.Type;", ...] so isCleanJSONPayload
// never bypasses FlowActionPlan on valid JSON deserialization gadgets.
func hasJSONPolymorphicTuple(raw []byte) bool {
	n := len(raw)
	for i := 0; i < n; {
		idx := bytes.IndexByte(raw[i:], '[')
		if idx < 0 {
			return false
		}
		p := i + idx + 1
		i = p
		for p < n && raw[p] <= ' ' {
			p++
		}
		if p >= n || raw[p] != '"' {
			continue
		}
		p++
		if p < n && raw[p] == '[' {
			p++
		}
		segs, curLen := 0, 0
		for p < n {
			c := raw[p]
			if isIdentAlnum(c) || c == '$' {
				curLen++
				p++
				continue
			}
			if (c == '.' || c == '/') && curLen > 0 {
				segs++
				curLen = 0
				p++
				continue
			}
			break
		}
		if segs >= 2 && curLen > 0 {
			if p < n && raw[p] == ';' {
				p++
			}
			if p < n && raw[p] == '"' {
				p++
				for p < n && raw[p] <= ' ' {
					p++
				}
				if p < n && raw[p] == ',' {
					return true
				}
			}
		}
	}
	return false
}

func isCleanJSONPayload(v *ragel.ViewFacts, raw []byte) bool {
	if v.Surface.Imbalance != 0 || v.Mask[0]&^safeJSONBodyMask0 != 0 || v.Mask[1]&^safeJSONBodyMask1 != 0 {
		return false
	}
	if (v.Mask[2] != 0 || v.Mask[3] != 0) && !utf8.Valid(raw) {
		return false
	}
	if v.ContainsByte('[') && v.ContainsByte('"') && v.ContainsByte('.') && v.ContainsByte(',') && hasJSONPolymorphicTuple(raw) {
		return false
	}
	if v.ContainsByte(':') && (v.ContainsByte('{') || v.ContainsByte(';')) && hasPHPSerialize(raw) {
		return false
	}
	if v.ContainsByte('\\') {
		if hasUnsafeJSONBackslash(raw) {
			return false
		}
		if v.ContainsByte('/') && bytes.Index(raw, []byte("/\\")) >= 0 {
			return false
		}
	}
	if v.ContainsByte('$') && hasUnsafeDollar(raw) {
		return false
	}
	if v.ContainsByte('*') && (bytes.Index(raw, []byte("/*")) >= 0 || bytes.Index(raw, []byte("*/")) >= 0) {
		return false
	}
	if v.ContainsByte('!') && bytes.Index(raw, []byte("!!")) >= 0 {
		return false
	}
	if v.ContainsByte('%') && hasUnsafePercentEscape(raw) {
		return false
	}
	if v.ContainsByte(';') && hasUnsafeCommandSep(raw, ';') {
		return false
	}
	if v.ContainsByte('&') && hasUnsafeCommandSep(raw, '&') {
		return false
	}
	if v.ContainsByte('.') && (bytes.Index(raw, []byte("..")) >= 0 || bytes.Index(raw, []byte("/.")) >= 0) {
		return false
	}
	if v.ContainsByte('-') && hasSQLDashComment(raw) {
		return false
	}
	if v.ContainsByte('0') && (v.ContainsByte('x') || v.ContainsByte('X')) && hasRealHexLiteral(raw) {
		return false
	}
	if fastScreenHits(raw) {
		return false
	}
	if len(raw) >= 12 && v.Mask[1]&upperAlphaMask1 != 0 && hasSuspiciousBase64(raw) {
		return false
	}
	return true
}

func isCleanStructuredCookie(v *ragel.ViewFacts, raw []byte) bool {
	if v.Mask[0]&^safeCookieMask0 != 0 || v.Mask[1]&^safeCookieMask1 != 0 {
		return false
	}
	if v.ContainsByte('/') && bytes.Index(raw, []byte("//")) >= 0 {
		return false
	}
	if v.ContainsByte(':') && (v.ContainsByte('{') || v.ContainsByte(';')) && hasPHPSerialize(raw) {
		return false
	}
	if v.ContainsByte('\\') && (hasUnsafeJSONBackslash(raw) || (v.ContainsByte('/') && bytes.Index(raw, []byte("/\\")) >= 0)) {
		return false
	}
	if v.ContainsByte('$') && hasUnsafeDollar(raw) {
		return false
	}
	if v.ContainsByte('*') && (bytes.Index(raw, []byte("/*")) >= 0 || bytes.Index(raw, []byte("*/")) >= 0) {
		return false
	}
	if v.ContainsByte('!') && bytes.Index(raw, []byte("!!")) >= 0 {
		return false
	}
	if v.ContainsByte('%') && hasUnsafePercentEscape(raw) {
		return false
	}
	if v.ContainsByte(';') && hasUnsafeCommandSep(raw, ';') {
		return false
	}
	if v.ContainsByte('&') && hasUnsafeCommandSep(raw, '&') {
		return false
	}
	if v.ContainsByte('|') && hasUnsafePipe(raw) {
		return false
	}
	if v.ContainsByte('.') && (bytes.Index(raw, []byte("..")) >= 0 || bytes.Index(raw, []byte("/.")) >= 0) {
		return false
	}
	if v.ContainsByte('-') && hasSQLDashComment(raw) {
		return false
	}
	if v.ContainsByte('0') && (v.ContainsByte('x') || v.ContainsByte('X')) && hasRealHexLiteral(raw) {
		return false
	}
	if fastScreenHits(raw) {
		return false
	}
	if len(raw) >= 12 && v.Mask[1]&upperAlphaMask1 != 0 && hasSuspiciousBase64(raw) {
		return false
	}
	if len(raw) >= 16 && (v.Mask[0]&hexDigitMask0 != 0 || v.Mask[1]&hexAlphaMask1 != 0) && hasPrintableHexRun(raw) {
		return false
	}
	return true
}

func isZeroSyntaxCleanASCII(part ragel.FlowPart, role ragel.Role, v *ragel.ViewFacts, raw []byte) bool {
	if v.Bytes <= 0 || len(raw) == 0 || !v.Surface.Committed {
		return false
	}
	// Case 1: FlowBody / FlowOpaque (supports both unsampled <=65KB and post-selection 65KB sampled bodies).
	if part == plans.FlowBody || part == plans.FlowOpaque {
		if v.ContainsByte(0) && isOpaqueBinaryBody(raw) {
			return true
		}
		first := byte(0)
		for _, c := range raw {
			if c != ' ' && c != '\t' && c != '\r' && c != '\n' {
				first = c
				break
			}
		}
		if (first == '{' || first == '[') && isCleanJSONPayload(v, raw) {
			return true
		}
		return false
	}

	// Case 2: Non-body fields (CookieValue, HeaderValue, QueryValue, FormValue, Target, JSON).
	if v.Bytes > 4096 || len(raw) != v.Bytes || v.Words != 0 || v.Islands != 0 || v.Classes != 0 || v.Surface.Imbalance != 0 || v.Mask[2] != 0 || v.Mask[3] != 0 {
		return false
	}
	// Subcase 2A: Pure safe scalar/token/KV (no quotes, no brackets).
	if v.Surface.Quotes == 0 && v.Surface.Depth == 0 && v.Mask[0]&^safeCleanMask0 == 0 && v.Mask[1]&^safeCleanMask1 == 0 {
		if part == plans.FlowTarget && v.ContainsByte('.') {
			return false
		}
		if v.ContainsByte('.') && (bytes.Index(raw, []byte("..")) >= 0 || bytes.Index(raw, []byte("/.")) >= 0) {
			return false
		}
		if v.ContainsByte('.') && v.ContainsByte('/') {
			return false
		}
		if v.ContainsByte('/') && bytes.Index(raw, []byte("//")) >= 0 {
			return false
		}
		if v.ContainsByte('-') && hasSQLDashComment(raw) {
			return false
		}
		if v.ContainsByte('0') && (v.ContainsByte('x') || v.ContainsByte('X')) && hasRealHexLiteral(raw) {
			return false
		}
		if v.Bytes >= 12 && v.Mask[1]&upperAlphaMask1 != 0 && hasSuspiciousBase64(raw) {
			return false
		}
		if v.Bytes >= 16 && (v.Mask[0]&hexDigitMask0 != 0 || v.Mask[1]&hexAlphaMask1 != 0) && hasPrintableHexRun(raw) {
			return false
		}
		return true
	}

	// Subcase 2B: Balanced clean JSON cookie/param value.
	if (raw[0] == '{' || raw[0] == '[') && isCleanJSONPayload(v, raw) {
		return true
	}

	// Subcase 2C: Clean structured/pipe/KV/quoted cookie value (no syntax/attack triggers).
	if part == plans.FlowCookieValue && isCleanStructuredCookie(v, raw) {
		return true
	}
	return false
}
