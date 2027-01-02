package secvec

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

// A complete scalar proof is independent of the pooled vector. Both
// transports consult the same lexical grammar while the scan is live.
// Never pool tokens, operands or source ranges from different tracks.
type scalarProof struct {
	family, chain string
}

const maxProofBytes = 2048

// A product can share a prefix with a protocol or an independent
// lexical cue. Keep all accepting prefixes on the same view. Only the
// slash production needs a following byte, which need not be ASCII.
const (
	scalarSlash uint64 = 1 << iota
	scalarScheme
	scalarArchive
	scalarEncoded
	scalarVersion
	scalarBrowser
	scalarIsProduct = scalarSlash | scalarScheme
)

var scalarHeads = vecplan.ScalarHeads()

var foldedSQLStmtMask = fieldplan.CompileFieldLiterals([]ragel.LiteralBit{
	{Bit: 0, Text: "union select "}, {Bit: 0, Text: "union all select "},
	{Bit: 0, Text: "select * from "}, {Bit: 0, Text: "drop table "},
	{Bit: 0, Text: "drop database "}, {Bit: 0, Text: "insert into "},
	{Bit: 0, Text: "delete from "}, {Bit: 0, Text: "waitfor delay"},
	{Bit: 0, Text: "benchmark("}, {Bit: 0, Text: "pg_sleep("},
	{Bit: 0, Text: "sleep("}, {Bit: 0, Text: " or 1=1"},
	{Bit: 0, Text: " and 1=1"}, {Bit: 0, Text: "' or '1'='1"},
	{Bit: 0, Text: "' or 1=1"},
	{Bit: 1, Text: "select "}, {Bit: 2, Text: " from "},
	{Bit: 3, Text: "update "}, {Bit: 4, Text: " set "},
})

func scalarHead(b []byte) uint64 {
	bits, end := scalarHeads.PrefixClasses(b)
	if bits&scalarSlash != 0 && (end == len(b) || b[end] == '*' || b[end] == '/') {
		bits &^= scalarSlash
	}
	return bits
}

func scalarProduct(b []byte) bool {
	return len(b) >= 3 && isASCIIAlphaByte(b[0]) && scalarHead(b)&scalarIsProduct != 0
}

func foldedScalarProof(raw []byte) scalarProof {
	if len(raw) > maxNumericView || len(raw) < 3 {
		return scalarProof{}
	}
	if hasNonASCIIBytes(raw) {
		if p := unicodeTruncCRLFProof(raw); p.family != "" {
			return p
		}
	}
	var view [maxNumericView]byte
	var lex ragel.LexicalCursor
	fold := scalarFoldPlan.StartLexical(view[:], nil, recordWords, &lex)
	result := fold.Feed(raw, true)
	if result.Status != 0 || !result.Changed || result.Bytes == 0 {
		return scalarProof{}
	}
	b := view[:result.Bytes]
	if completeLaunchBytes(b) || !foldedDiagnosticLaunch(raw) && foldedDiagnosticLaunch(b) {
		return scalarProof{ClassCMDi, "folded_launch"}
	}
	// A compatibility glyph can change a tag, an attribute, or the
	// action inside it. Verify the complete element in one view.
	if inlineBrowserAction(b) {
		return scalarProof{ClassXSS, "folded_browser_action"}
	}
	if raw[0] >= 0x80 && b[0] == '<' && foldedEntityCall(b) {
		return scalarProof{ClassXSS, "folded_entity_call"}
	}
	// An ordinary external script include is common in source listings.
	// Require the alternate view to change the tag name itself. A
	// non-ASCII character in a path or label is not enough.
	if sliceHasPrefixASCII(b, "<script") && !sliceHasPrefixASCII(trimScalar(raw), "<script") {
		t, tail, ok := readBrowserTag(b)
		if ok && eqFoldASCII(t.name, "script") && !t.selfClosing && eqFoldASCII(trimScalar(tail), "</script>") &&
			browserAuthority(t.dest) && (len(t.kind) == 0 || eqFoldASCII(t.kind, "module") ||
			eqFoldASCII(t.kind, "text/javascript") || eqFoldASCII(t.kind, "application/javascript")) {
			return scalarProof{ClassXSS, "external_script"}
		}
	}
	if p := proveFoldedLayer(&fold, b); p.family != "" {
		return p
	}
	if p := foldedPromptSSRFProof(raw, b); p.family != "" {
		return p
	}
	if p := unicodeTruncCRLFProof(raw); p.family != "" {
		return p
	}
	tb := trimScalar(b)
	if directoryFoldedWildcard(tb) {
		return scalarProof{ClassNoSQLiLDAPi, "folded_directory_filter"}
	}
	if foldedSystemTraversal(tb) {
		return scalarProof{ClassPathTraversal, "folded_system_path"}
	}
	if dp := destinationProof(tb, incidentalDestination, nil); dp.family != "" {
		return dp
	}
	if dp := destinationProof(tb, navigationDestination, nil); dp.family == ClassOpenRedirect {
		return scalarProof{ClassOpenRedirect, "folded_navigation"}
	}
	if findByte(tb, '%') >= 0 && findByte(raw, '%') < 0 {
		var decBuf [maxNumericView]byte
		if dec, ok := singlePercentDecodeUTF8(tb, false, decBuf[:0]); ok && len(dec) < len(tb) {
			if headerTransition(dec) {
				return scalarProof{ClassCRLF, "folded_percent_crlf"}
			}
			if p := proveScalar(dec); p.family != "" {
				return p
			}
			if inlineBrowserAction(dec) {
				return scalarProof{ClassXSS, "folded_browser_action"}
			}
			if foldedSystemTraversal(dec) {
				return scalarProof{ClassPathTraversal, "folded_system_path"}
			}
		}
	}
	if transportedSQL(tb, false) {
		return scalarProof{ClassSQLi, "folded_sql_predicate"}
	}
	if hasNonASCIIBytes(raw) {
		if p := foldedNonASCIICRLFProof(raw, tb); p.family != "" {
			return p
		}
		if p := foldedNonASCIISQLProof(raw, tb); p.family != "" {
			return p
		}
	}
	if tbm := computeBytePresenceMask(tb); tbm[0]|tbm[1] != 0 {
		if p := decodedScalarOperationMasked(tb, &tbm); p.family != "" {
			return p
		}
	}
	return scalarProof{}
}

func hasNonASCIIBytes(b []byte) bool {
	for i := 0; i < len(b); i++ {
		if b[i] >= 0x80 {
			return true
		}
	}
	return false
}

func foldedNonASCIICRLFProof(raw, tb []byte) scalarProof {
	hasFWBackslash, hasFWColon := false, false
	for i := 0; i+2 < len(raw); i++ {
		if raw[i] == 0xef && raw[i+1] == 0xbc {
			if raw[i+2] == 0xbc {
				hasFWBackslash = true
			} else if raw[i+2] == 0x9a {
				hasFWColon = true
			}
		}
	}
	if hasFWBackslash && findByte(tb, '\\') >= 0 {
		var ubuf [maxNumericView]byte
		out := 0
		changed := false
		for i := 0; i < len(tb) && out < len(ubuf); i++ {
			if tb[i] == '\\' && i+1 < len(tb) {
				if tb[i+1] == 'r' || tb[i+1] == 'R' {
					ubuf[out] = '\r'
					out++
					changed = true
					i++
					continue
				}
				if tb[i+1] == 'n' || tb[i+1] == 'N' {
					ubuf[out] = '\n'
					out++
					changed = true
					i++
					continue
				}
			}
			ubuf[out] = tb[i]
			out++
		}
		if changed && headerTransition(ubuf[:out]) {
			return scalarProof{ClassCRLF, "folded_escaped_crlf"}
		}
	}
	if hasFWColon && findByte(tb, ':') >= 0 {
		if headerTransition(tb) {
			return scalarProof{ClassCRLF, "folded_colon_crlf"}
		}
		if p := singleLineHeaderSpoofProof(tb); p.family != "" {
			return p
		}
	}
	return scalarProof{}
}

func foldedNonASCIISQLProof(raw, tb []byte) scalarProof {
	if len(tb) < 8 || len(tb) > maxNumericView {
		return scalarProof{}
	}
	var norm [maxNumericView]byte
	var nbMask [4]uint64
	out := 0
	for i := 0; i < len(tb) && out < len(norm); {
		c := tb[i]
		if c == '\t' || c == '\r' || c == '\n' {
			norm[out] = ' '
			nbMask[0] |= 1 << ' '
			out++
			i++
			continue
		}
		if c == 0xe2 && i+2 < len(tb) && tb[i+1] == 0x80 && (tb[i+2] == 0xa8 || tb[i+2] == 0xa9) {
			norm[out] = ' '
			nbMask[0] |= 1 << ' '
			out++
			i += 3
			continue
		}
		norm[out] = c
		nbMask[c>>6] |= uint64(1) << (c & 63)
		out++
		i++
	}
	if nbMask[0]&((1<<' ')|(1<<'(')) == 0 {
		return scalarProof{}
	}
	nb := norm[:out]
	lo, _ := foldedSQLStmtMask.MatchesMasked(nb, &nbMask)
	if lo == 0 {
		return scalarProof{}
	}
	matched := lo&(1<<0) != 0 || (lo&(1<<1|1<<2) == (1<<1 | 1<<2)) || (lo&(1<<3|1<<4) == (1<<3 | 1<<4))
	if !matched {
		return scalarProof{}
	}
	rawMask := computeBytePresenceMask(raw)
	rawLo, _ := foldedSQLStmtMask.MatchesMasked(raw, &rawMask)
	if (rawLo & lo) == lo {
		return scalarProof{}
	}
	return scalarProof{ClassSQLi, "folded_sql_statement"}
}

// unicodeTruncCRLFProof detects HTTP/Node.js 8-bit Unicode codepoint truncation
// CRLF injection (e.g. U+FF0D/U+FF0A, U+010D/U+010A, U+0085, U+2028/U+2029)
// combined with fullwidth ASCII header spelling.
func unicodeTruncCRLFProof(raw []byte) scalarProof {
	if len(raw) < 6 || len(raw) > maxNumericView {
		return scalarProof{}
	}
	var buf [maxNumericView]byte
	out := 0
	hasBreak := false
	for i := 0; i < len(raw); {
		c := raw[i]
		if c < 0x80 {
			buf[out] = c
			out++
			i++
			continue
		}
		// 2-byte UTF-8: U+0085 (C2 85), U+010A (C4 8A), U+010D (C4 8D)
		if c == 0xc2 && i+1 < len(raw) && raw[i+1] == 0x85 {
			buf[out] = '\n'
			out++
			hasBreak = true
			i += 2
			continue
		}
		if c == 0xc4 && i+1 < len(raw) && (raw[i+1] == 0x8a || raw[i+1] == 0x8d) {
			if raw[i+1] == 0x8d {
				buf[out] = '\r'
			} else {
				buf[out] = '\n'
			}
			out++
			hasBreak = true
			i += 2
			continue
		}
		// 3-byte UTF-8: U+2028/U+2029 (E2 80 A8/A9), U+560D/U+560A (E5 98 8D/8A), Fullwidth U+FF01..U+FF5E (EF BC 81..EF BD 9E)
		if c == 0xe2 && i+2 < len(raw) && raw[i+1] == 0x80 && (raw[i+2] == 0xa8 || raw[i+2] == 0xa9) {
			buf[out] = '\n'
			out++
			hasBreak = true
			i += 3
			continue
		}
		if c == 0xe5 && i+2 < len(raw) && raw[i+1] == 0x98 && (raw[i+2] == 0x8d || raw[i+2] == 0x8a) {
			if raw[i+2] == 0x8d {
				buf[out] = '\r'
			} else {
				buf[out] = '\n'
			}
			out++
			hasBreak = true
			i += 3
			continue
		}
		if c == 0xef && i+2 < len(raw) {
			b1, b2 := raw[i+1], raw[i+2]
			if b1 == 0xbc && b2 == 0x8d { // U+FF0D -> 0x0D (\r)
				buf[out] = '\r'
				out++
				hasBreak = true
				i += 3
				continue
			}
			if b1 == 0xbc && b2 == 0x8a { // U+FF0A -> 0x0A (\n)
				buf[out] = '\n'
				out++
				hasBreak = true
				i += 3
				continue
			}
			if b1 == 0xbc && b2 >= 0x81 && b2 <= 0xbf {
				buf[out] = b2 - 0x60 // U+FF01..U+FF3F -> 0x21..0x5F
				out++
				i += 3
				continue
			}
			if b1 == 0xbd && b2 >= 0x80 && b2 <= 0x9e {
				buf[out] = b2 - 0x20 // U+FF40..U+FF5E -> 0x60..0x7E
				out++
				i += 3
				continue
			}
		}
		// Unknown non-ASCII byte: preserve
		buf[out] = c
		out++
		i++
	}
	if !hasBreak || out < 6 {
		return scalarProof{}
	}
	norm := buf[:out]
	if headerTransition(norm) {
		return scalarProof{ClassCRLF, "unicode_crlf_truncation"}
	}
	return scalarProof{}
}

func foldedSystemTraversal(b []byte) bool {
	if len(b) < 12 || len(b) > 512 {
		return false
	}
	dots := false
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '.' && b[i+1] == '.' && (b[i+2] == '/' || b[i+2] == '\\') {
			dots = true
			break
		}
	}
	if !dots {
		return false
	}
	for _, target := range [...]string{"/etc/passwd", "/etc/password", "/etc/shadow", "/etc/hosts", "\\etc\\passwd", "\\etc\\shadow", "\\etc\\hosts", "/proc/self/", "windows/win.ini", "windows\\win.ini"} {
		if sliceHasSuffixASCII(b, target) {
			return true
		}
	}
	return false
}

func trimScalar(b []byte) []byte {
	for len(b) > 0 && trimWSLUT[b[0]] {
		b = b[1:]
	}
	for len(b) > 0 && trimWSLUT[b[len(b)-1]] {
		b = b[:len(b)-1]
	}
	return b
}

func nativeProgramPath(b []byte) bool {
	return len(b) >= 8 && b[1] == ':' && (b[2] == '\\' || b[2] == '/') && isASCIIAlphaByte(b[0])
}

func foldedDiagnosticLaunch(b []byte) bool {
	b = trimScalar(b)
	name, rest := programWord(b)
	if eqFoldASCII(name, "ping") {
		name = []byte("ping")
	} else if eqFoldASCII(name, "ping6") {
		name = []byte("ping6")
	}
	rest = trimScalar(rest)
	return fieldplan.IdentifyProgram(name).Dialect == "ping" && len(rest) > 0 && rest[0] == '-' && networkOperand("ping", rest)
}

func proveScalar(b []byte) scalarProof {
	m := computeBytePresenceMask(b)
	return proveScalarMasked(b, &m)
}

func morphHitsAny(hits, mask *[4]uint64) bool {
	return ((hits[0] & mask[0]) | (hits[1] & mask[1]) | (hits[2] & mask[2]) | (hits[3] & mask[3])) != 0
}

func morphHitsRule(hits *[4]uint64, id ragel.MorphemeRuleID) bool {
	return (hits[id>>6] & (uint64(1) << (id & 63))) != 0
}

func canNoSQLScalar(b []byte, m *[4]uint64) bool {
	c0 := b[0] | 32
	if b[0] == '_' || (b[0] == '*' && maskHas(m, '$')) {
		return true
	}
	if (c0 == 'e' || c0 == 's') && m[0]&(1<<' '|1<<'\t') != 0 &&
		(m[0]&(1<<'"'|1<<'\'') != 0 || c0 == 'e' && len(b) > 48) {
		return true
	}
	if c0 == 't' && maskHas(m, '(') && maskHas(m, '.') {
		return true
	}
	if m[0]&(1<<'\''|1<<'"') != 0 && (maskHas(m, ';') || maskHas(m, '|')) {
		return true
	}
	if maskHas(m, '$') && maskHas(m, '{') && (maskHas(m, '\'') || maskHas(m, '(') && maskHas(m, ')') && maskHas(m, '"')) {
		return true
	}
	return len(b) >= 24 && maskHas(m, '.') && maskHas(m, '{') && maskHas(m, '}') &&
		m[0]&(1<<' '|1<<'\t') != 0 && maskLetter(m, 'f') && maskLetter(m, 'g') && maskLetter(m, 'm')
}

func canObjectTemplateCorePreMask(b []byte, m *[4]uint64) bool {
	c0 := b[0] | 32
	switch b[0] {
	case '{':
		if len(b) >= 2 && b[1] != '"' && b[1] != '}' {
			return true
		}
	case '[':
		if m[0]&(1<<'.'|1<<'('|1<<')') == (1<<'.'|1<<'('|1<<')') && maskLetter(m, 'x') {
			return true
		}
	case '&':
		if len(b) >= 2 && b[1] == '#' {
			return true
		}
	case '<', '#', '$', '%', '@', '_', '\\', 0x80, 0xc2:
		return true
	}
	return maskHas(m, '<') ||
		(c0 == 'b' && len(b) >= 14 && b[6] == ':') ||
		((c0 == 'n' || c0 == 'd') && maskHas(m, '(') && maskHas(m, ')') && maskHas(m, '.')) ||
		(jsonDigit(b[0]) && maskHas(m, '\n') && maskHas(m, '{') && maskHas(m, '}')) ||
		(c0 == 'c' && b[len(b)-1] == ')' && sliceHasPrefixASCII(b, "call ")) ||
		(c0 == 's' && b[len(b)-1] == '-' && sliceHasPrefixASCII(b, "select ")) ||
		(c0 == 'p' && len(b) >= 12 && b[4] == ':') ||
		(c0 == 'a' && len(b) >= 26 && b[1] == ':') ||
		(c0 == 'j' && len(b) >= 17 && b[4] == ':') ||
		(c0 == 'o' && len(b) >= 12 && maskHas(m, '%') && (b[1] == '%' || b[1] == ':')) ||
		(c0 == 'g' && len(b) >= 16 && (b[1]|32) == 'a' && (b[2]|32) == 's' && (b[3]|32) == 'v') ||
		(c0 == 'y' && len(b) >= 24 && (b[1]|32) == 'w')
}

func (facts literalEvidence) canObjectTemplatePreMask(b []byte, m *[4]uint64) bool {
	return canObjectTemplateCorePreMask(b, m) ||
		(maskHas(m, '\\') && maskHas(m, '.')) ||
		phpSerializeHandlerMaskPossible(m) ||
		(len(b) >= 15 && marshalBareMaskPossible(m)) ||
		(len(b) >= 24 && (spring4ShellMaskPossible(m) || rmiDGCMaskPossible(m))) ||
		(len(b) >= 28 && hessianMaskPossible(m)) ||
		facts.deserLitPreGate(b, m)
}

// Reuse the track's presence mask. Decoded private views accumulate a
// separate mask as they are written. None of these gates supplies evidence.
func proveScalarMasked(b []byte, m *[4]uint64) scalarProof {
	return literalEvidence{}.proveScalarCore(b, m, nil, nil, nil, false, nil)
}

func canLinkedCommandMasked(b []byte, m *[4]uint64) bool {
	if len(b) < 6 || len(b) > 512 {
		return false
	}
	if m[0]&(1<<'>'|1<<';') != 0 || m[1]&(1<<('|'&63)|1<<('^'&63)) != 0 || b[0] <= ' ' || b[0] == '/' || b[0] == '.' {
		return true
	}
	const leadMask = (uint32(1) << ('s' - 'a')) | (uint32(1) << ('e' - 'a')) | (uint32(1) << ('m' - 'a')) |
		(uint32(1) << ('c' - 'a')) | (uint32(1) << ('d' - 'a')) | (uint32(1) << ('w' - 'a'))
	c0 := (b[0] | 32) - 'a'
	return c0 < 26 && (leadMask&(uint32(1)<<c0)) != 0 && m[0]&(1<<' '|1<<'\t') != 0
}

func jsonMaskMayNeedSchemaCheck(n int, m *[4]uint64) bool {
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	const (
		ofMask   = uint64(1)<<('o'-64) | uint64(1)<<('f'-64)
		anyMask  = ofMask | uint64(1)<<('a'-64) | uint64(1)<<('n'-64) | uint64(1)<<('y'-64)
		oneMask  = ofMask | uint64(1)<<('n'-64) | uint64(1)<<('e'-64)
		allMask  = ofMask | uint64(1)<<('a'-64) | uint64(1)<<('l'-64)
		propMask = uint64(1)<<('p'-64) | uint64(1)<<('r'-64) | uint64(1)<<('o'-64) | uint64(1)<<('e'-64) | uint64(1)<<('t'-64) | uint64(1)<<('i'-64) | uint64(1)<<('s'-64) | uint64(1)<<('y'-64)
		refMask  = uint64(1)<<('r'-64) | uint64(1)<<('e'-64) | uint64(1)<<('f'-64) | uint64(1)<<('d'-64) | uint64(1)<<('s'-64)
	)
	return (maskHas(m, '$') && low1&refMask == refMask) ||
		(n >= 45 && (low1&anyMask == anyMask || low1&oneMask == oneMask || low1&allMask == allMask)) ||
		(n >= 120 && low1&propMask == propMask)
}

func canUploadFilenamePreMask(raw []byte, trimmedLen int, m *[4]uint64) bool {
	if len(raw) < 4 || len(raw) > 512 || m[0]&(1<<'\n'|1<<'\r') != 0 {
		return false
	}
	percent := maskHas(m, '%')
	escape := maskHas(m, '\\') && maskLetter(m, 'u')
	wide := maskHas(m, 0xef) || maskHas(m, 0xe3) || maskHas(m, 0xe2) || maskHas(m, 0xf3) ||
		(percent && maskLetter(m, 'e') && maskHas(m, '8')) ||
		(escape && (maskHas(m, '0') || maskHas(m, '2') || maskLetter(m, 'd')))
	dot := maskHas(m, '.')
	if !dot && !wide && len(raw) > 4 && len(raw) < 200 {
		return false
	}
	if trimmedLen != len(raw) {
		return true
	}
	contentDisp := (m[0]&(1<<'"'|1<<'\'') != 0 && maskHas(m, ';') && maskHas(m, '=')) ||
		(percent && maskHas(m, '2') && maskHas(m, '3') && maskLetter(m, 'b') && maskLetter(m, 'd'))
	if m[0]&(1<<' '|1<<'\t') != 0 {
		last := raw[len(raw)-1]
		return contentDisp ||
			(dot && tailSafeExtDot(raw) > 4) ||
			((last == '.' || (percent && (last == '0' || last == '9'))) && cleanFilenameMask(m))
	}
	if wide || len(raw) <= 4 || contentDisp ||
		(raw[0] == '"' && raw[len(raw)-1] == '"') ||
		((maskHas(m, 0xbf) || maskHas(m, 0xdf) || percent) &&
			(maskHas(m, '\'') || (maskHas(m, '2') && (maskHas(m, '7') || maskHas(m, '0'))) || (maskHas(m, '0') && maskHas(m, '9')))) {
		return true
	}
	if !cleanFilenameMask(m) {
		return false
	}
	if maskHas(m, 0) || maskHas(m, ';') || maskHas(m, '|') || maskHas(m, ':') ||
		(len(raw) >= 200 && (m[2]|m[3]) != 0) {
		return true
	}
	return uploadPathAlphabet(m)
}

func canResourcePathPreMask(b []byte, m *[4]uint64) bool {
	if len(b) < 3 || len(b) > maxProofBytes {
		return false
	}
	return m[0]&(1<<'\n'|1<<'\r'|1<<'/'|1<<':'|1<<'='|1<<'.') != 0 ||
		m[1]&(1<<('\\'&63)|1<<('~'&63)) != 0 || (m[2]|m[3]) != 0 ||
		len(b) <= 4 || b[0] == '0' || (b[0]|32) == 'c' || (maskHas(m, '-') && maskLetter(m, 'x'))
}

func canServerScriptPreMask(raw []byte, m *[4]uint64) bool {
	if len(raw) < 6 || len(raw) > maxProofBytes {
		return false
	}
	tag := m[0]&(1<<'<'|1<<'%') == 1<<'<'|1<<'%'
	phpTag := m[0]&(1<<'<'|1<<'?') == 1<<'<'|1<<'?'
	razor := maskHas(m, '@') && maskHas(m, '{') && maskHas(m, '}')
	backtick := maskHas(m, '`') && (phpTag || maskHas(m, '#') || maskHas(m, '$'))
	dynamic := (maskHas(m, '$') || maskHas(m, '\\') && maskLetter(m, 'x')) && (maskHas(m, '(') || maskHas(m, '`') || phpTag)
	call := len(raw) <= 512 && maskHas(m, '(')
	const hyphenated = 1<<'-' | 1<<' '
	low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
	const psOrWebMaskA = (uint64(1) << ('w' - 64)) | (uint64(1) << ('i' - 64))
	const psOrWebMaskB = (uint64(1) << ('c' - 64)) | (uint64(1) << ('e' - 64))
	shell := len(raw) <= 512 && (m[0]&hyphenated == hyphenated && (low1&psOrWebMaskA != 0 && low1&psOrWebMaskB != 0) && (maskHas(m, '.') || maskLetter(m, 'x')) ||
		maskHas(m, '|') && maskHas(m, ':') && maskHas(m, '/') ||
		maskHas(m, '$') && maskHas(m, ';') && maskHas(m, '`'))
	return tag || phpTag || razor || backtick || dynamic || call || shell
}

const (
	pfJSONLarge uint32 = 1 << iota
	pfUploadFile
	pfDirOrTabCmd
	pfLog4j
	pfResourcePath
	pfCRLF
	pfHPP
	pfShortServer
	pfUploadCfg
	pfUploadPart
	pfMultipartScript
	pfNativeCmd
	pfStructuredJSON
	pfNoSQL
	pfSQLDoc
	pfBrowserXSS
	pfServerScript
	pfObjectTemplate
)

func (facts literalEvidence) proveScalarCore(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, hits *[4]uint64, proto *reactiveProtocolIOSpec, caseFoldProved bool, shared *quoteIndex) scalarProof {
	return facts.proveScalarCoreWithLinkSkip(b, m, morph, hits, proto, caseFoldProved, shared, nil, 0)
}

func (facts literalEvidence) proveScalarCoreWithLink(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, hits *[4]uint64, proto *reactiveProtocolIOSpec, caseFoldProved bool, shared *quoteIndex, link *referenceField) scalarProof {
	return facts.proveScalarCoreWithLinkSkip(b, m, morph, hits, proto, caseFoldProved, shared, link, 0)
}

func (facts literalEvidence) proveScalarCoreWithLinkSkip(b []byte, m *[4]uint64, morph *ragel.MorphemeSummary, hits *[4]uint64, proto *reactiveProtocolIOSpec, caseFoldProved bool, shared *quoteIndex, link *referenceField, skipFams uint32) scalarProof {
	var loader func(bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec)
	if morph != nil && hits != nil && proto != nil {
		loader = func(bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec) {
			return morph, hits, proto
		}
	}
	return facts.proveScalarSkip(b, m, loader, caseFoldProved, assignmentInput{link: link}, shared, skipFams)
}

func (facts literalEvidence) proveScalar(b []byte, m *[4]uint64, loader func(bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec), caseFoldProved bool, list assignmentInput, shared *quoteIndex) scalarProof {
	return facts.proveScalarSkip(b, m, loader, caseFoldProved, list, shared, 0)
}

func (facts literalEvidence) proveScalarSkip(b []byte, m *[4]uint64, loader func(bool) (*ragel.MorphemeSummary, *[4]uint64, *reactiveProtocolIOSpec), caseFoldProved bool, list assignmentInput, shared *quoteIndex, skipFams uint32) scalarProof {
	var morph *ragel.MorphemeSummary
	var hits *[4]uint64
	var proto *reactiveProtocolIOSpec
	loadedEager := false
	loadedForced := false
	noSwallowed := false
	loadMorph := func(force bool) {
		if loadedForced || (!force && loadedEager) {
			return
		}
		if force {
			loadedForced = true
			loadedEager = true
		} else {
			loadedEager = true
		}
		if loader != nil {
			morph, hits, proto = loader(force)
			noSwallowed = morph != nil && hits != nil && proto != nil &&
				(m[0]&(1<<0|1<<'%')) == 0 &&
				!maskHas(m, '\\') &&
				(m[2]|m[3]) == 0 &&
				(morph.BoundMask&(ragel.MorphBoundString|ragel.MorphBoundCommentCand|ragel.MorphBoundControlChar|ragel.MorphBoundUnparseable)) == 0
		}
	}

	canCleanNoSwallowed := (m[0]&(1<<0|1<<'%')) == 0 && !maskHas(m, '\\') && (m[2]|m[3]) == 0
	loadCleanMorph := func() {
		if canCleanNoSwallowed {
			loadMorph(false)
		}
	}

	const preCmdMask0 = 1<<'>' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'(' | 1<<')' | 1<<'-' | 1<<'\'' | 1<<'"' | 1<<'=' | 1<<'$' | 1<<'\n' | 1<<' ' | 1<<'\t' | 1<<'#' | 1<<'.' | 1<<'/' | 1<<':' | 1<<'%' | 1<<8 | 1<<'\f' | 1<<'\v'
	const preCmdMask1 = 1<<('|'&63) | 1<<('^'&63) | 1<<('\\'&63) | 1<<(0x60&63)
	const preCmdSyntax0 = 1<<'>' | 1<<';' | 1<<'&' | 1<<'\r' | 1<<'(' | 1<<')' | 1<<'\'' | 1<<'"' | 1<<'$' | 1<<'\n' | 1<<' ' | 1<<'\t' | 1<<'#' | 1<<'%' | 1<<8 | 1<<'\f' | 1<<'\v'
	if len(b) >= 3 && ((m[0]&preCmdSyntax0) != 0 || (m[1]&preCmdMask1) != 0 || (m[2]|m[3]) != 0 || b[0] <= ' ' || b[0] == '-' || ((b[0]|32) == 'v' && len(b) > 9 && sliceHasPrefixASCII(b, "vbscript:"))) &&
		((m[0]&preCmdMask0) != 0 || (m[1]&preCmdMask1) != 0 || (m[2]|m[3]) != 0 || b[0] <= ' ') {
		if (canLinkedCommandMasked(b, m) && linkedCommandMasked(b, m)) ||
			(len(b) >= 6 && len(b) <= 512 && ((b[0] == '\\' && maskHas(m, '{') && maskHas(m, '}')) || ((b[0]|32) == 's' && m[0]&(1<<'('|1<<')') == 1<<'('|1<<')') || ((b[0]|32) == 'h' && m[0]&(1<<'?'|1<<'='|1<<';'|1<<'#') == 1<<'?'|1<<'='|1<<';'|1<<'#')) && embeddedOperation(b)) ||
			m[0]&(1<<'#'|1<<';') == 1<<'#'|1<<';' && quotedOperation(b) ||
			maskHas(m, '(') && nativeExpression(trimScalar(b)) {
			return scalarProof{ClassCMDi, "linked_command"}
		}
		if len(b) >= 7 && len(b) <= 512 && b[0] == '-' && executionOption(b) {
			return scalarProof{ClassCMDi, "execution_option"}
		}
		if len(b) > 9 && sliceHasPrefixASCII(b, "vbscript:") && browserActionCall(b[9:]) {
			return scalarProof{ClassXSS, "script_destination"}
		}
		if maskHas(m, '|') && m[0]&(1<<' '|1<<'\t'|1<<'/'|1<<':'|1<<'.'|1<<'\''|1<<'"') != 0 {
			loadCleanMorph()
			if (!noSwallowed || morphHitsRule(hits, proto.cmdShellRule)) && transferReceiver(b) {
				return scalarProof{ClassCMDi, "transfer_pipeline"}
			}
		}
		const splitProgramForbidden0 = (uint64(0x3ff) << '0') | 1<<':' | 1<<',' | 1<<'.' | 1<<'/' | 1<<'=' | 1<<'-'
		if len(b) <= 192 &&
			(len(b) <= 64 && m[0]&(1<<'\''|1<<'"') != 0 && m[0]&splitProgramForbidden0 == 0 && splitProgram(b) ||
				m[0]&(1<<'='|1<<';'|1<<'$') == 1<<'='|1<<';'|1<<'$' && boundProgram(b)) {
			return scalarProof{ClassCMDi, "constructed_program"}
		}
		// Whole substitutions, command boundaries, quoted byte sequences
		// and interrupted addresses each require their own punctuation.
		if ((tailCue(m) || m[0]&(1<<'$'|1<<'\'') == 1<<'$'|1<<'\'') && interruptedOperationMasked(b, m)) ||
			(len(b) >= 10 && len(b) <= 192 && m[0]&(0x3ff<<'0') != 0 && maskHas(m, '.') &&
				(m[0]&(1<<8|1<<'\f'|1<<'\v'|1<<'%') != 0 || maskHas(m, 0x85) || maskHas(m, 0xe2)) && interruptedAddressOperation(b)) {
			return scalarProof{ClassCMDi, "shell_command"}
		}
		if (maskHas(m, '\n') || maskHas(m, '=') && (maskHas(m, 0x60) || maskHas(m, '$'))) && commandRecord(b) {
			return scalarProof{ClassCMDi, "embedded_command"}
		}
	}

	orig := b
	b = trimScalar(b)
	if len(b) != len(orig) {
		facts.octets = nil
	}
	n := len(b)
	if n == 0 {
		return scalarProof{}
	}

	var famMask uint32
	if !caseFoldProved && n >= 32 && n <= 16384 && (b[0] == '{' || b[0] == '[') {
		famMask |= pfJSONLarge
	}
	if !caseFoldProved && canUploadFilenamePreMask(orig, n, m) {
		famMask |= pfUploadFile
	}
	if n >= 4 && n <= 512 && (maskHas(m, '\\') || m[0]&(1<<'('|1<<')'|1<<'\t') != 0 || m[0]&(1<<'*'|1<<'='|1<<'&') == (1<<'*'|1<<'='|1<<'&')) {
		famMask |= pfDirOrTabCmd
	}
	if n >= 7 && n <= 512 && b[0] == '$' && m[0]&(1<<'$'|1<<':') == 1<<'$'|1<<':' &&
		m[1]&(1<<('{'&63)|1<<('}'&63)) == 1<<('{'&63)|1<<('}'&63) {
		famMask |= pfLog4j
	}
	if (!caseFoldProved || n <= 4 || maskHas(m, '/') && maskHas(m, '.') && m[0]&(1<<' '|1<<'\t') == 0) &&
		canResourcePathPreMask(b, m) {
		famMask |= pfResourcePath
	}
	if len(orig) >= 6 && len(orig) <= 1536 && orig[0] != '"' && orig[0] != '-' &&
		(m[0]&(1<<'\n'|1<<'\r'|1<<0x1b) != 0 ||
			(maskHas(m, '%') && (maskHas(m, '0') || maskHas(m, '1') || maskHas(m, '2') || maskLetter(m, 'c') || maskLetter(m, 'e'))) ||
			(maskHas(m, '\\') && (maskLetter(m, 'r') || maskLetter(m, 'n') || (maskLetter(m, 'u') && maskHas(m, '0')))) ||
			(maskHas(m, '$') && maskHas(m, '{') && maskHas(m, ':')) ||
			m[3]&((1<<(0xc2-192))|(1<<(0xc4-192))|(1<<(0xe2-192))|(1<<(0xe5-192))|(1<<(0xef-192))) != 0) {
		famMask |= pfCRLF
	}
	if n >= 6 && n <= maxProofBytes &&
		(!caseFoldProved ||
			maskHas(m, '.') && maskLetter(m, 'j') && maskLetter(m, 'e') && maskLetter(m, 'y') ||
			maskHas(m, '=') && m[0]&(1<<'&'|1<<';') != 0 ||
			maskHas(m, '\n') ||
			n <= 64 && b[0] == '/' ||
			n <= 9 && (b[0]|32) == 'h' && maskHas(m, '/')) &&
		(maskHas(m, '\n') ||
			(maskHas(m, '=') && m[0]&(1<<'&'|1<<';'|1<<','|1<<'%') != 0) ||
			(maskHas(m, '%') && ((maskHas(m, '2') && (maskHas(m, '6') || maskLetter(m, 'c'))) || (maskHas(m, '0') && maskLetter(m, 'a')))) ||
			m[0]&(1<<'.') != 0 && maskLetter(m, 'j') && maskLetter(m, 'e') && maskLetter(m, 'y') ||
			(maskHas(m, '}') && m[0]&(1<<'\''|1<<'"') != 0 && jwtDecomposedHeader.possible(m) && jwtDecomposedSig.possible(m)) ||
			n <= 64 && b[0] == '/' && maskLetter(m, 'a') && maskLetter(m, 'd') && maskLetter(m, 'm') && maskLetter(m, 'i') && maskLetter(m, 'n') ||
			n <= 9 && (b[0]|32) == 'h' && maskHas(m, '/') ||
			n >= 12 && (b[0] == ':' || isASCIIAlphaByte(b[0]) || (n >= 23 && m[0]&(1<<','|1<<':'|1<<' ') == (1<<','|1<<':'|1<<' '))) &&
				((m[0]&(1<<' '|1<<'/') == 1<<' '|1<<'/' && (b[0]|32 != 'm') && !((b[0]|32) == 'h' && (sliceHasPrefixASCII(b, "https://") || sliceHasPrefixASCII(b, "http://")))) ||
					maskHas(m, ':') && mayBeSingleLineHeaderSpoofLead(b, m) && !((b[0]|32) == 'h' && m[0]&(1<<' '|1<<'\t') == 0 && (sliceHasPrefixASCII(b, "https://") || sliceHasPrefixASCII(b, "http://"))))) {
		famMask |= pfHPP
	}
	srvPre := !caseFoldProved && canServerScriptPreMask(b, m)
	if n >= 6 && n < 8 {
		if srvPre {
			famMask |= pfShortServer
		}
	} else if n >= 8 && n <= maxProofBytes {
		if (!caseFoldProved || m[0]&(1<<1|1<<3|1<<5) != 0) &&
			(m[0]&(1<<'<'|1<<'='|1<<3|1<<'\n'|1<<'\r'|1<<'/'|1<<'+'|1<<'.'|1<<':'|1<<';') != 0 || maskHas(m, '_') || maskHas(m, '\\') ||
				(n >= 263 && b[257] == 'u') || (n >= 30 && b[0] == 'P' && b[1] == 'K')) &&
			(m[0]&(1<<'<'|1<<' '|1<<'\t'|1<<3|1<<'\n') != 0 || maskHas(m, '_') || maskHas(m, '\\') ||
				(maskHas(m, '=') && uploadLinkname.possible(m)) ||
				(n >= 263 && b[257] == 'u') || (n >= 30 && b[0] == 'P' && b[1] == 'K')) {
			famMask |= pfUploadCfg
		}
		if !caseFoldProved && n >= 16 && m[0]&(1<<'='|1<<':'|1<<'*') != 0 {
			low1 := m[1] | ((m[1] & 0x07fffffe) << 32)
			const fnameLetters = (uint64(1) << ('f' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('l' - 64)) |
				(uint64(1) << ('e' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('a' - 64)) | (uint64(1) << ('m' - 64))
			const cdispLetters = (uint64(1) << ('c' - 64)) | (uint64(1) << ('o' - 64)) | (uint64(1) << ('n' - 64)) |
				(uint64(1) << ('t' - 64)) | (uint64(1) << ('e' - 64)) | (uint64(1) << ('d' - 64)) | (uint64(1) << ('i' - 64)) |
				(uint64(1) << ('s' - 64)) | (uint64(1) << ('p' - 64))
			canFname := (low1&fnameLetters) == fnameLetters && (m[0]&((1<<'=')|(1<<'*')|(1<<':')) != 0) && facts.containsMasked(b, m, 1<<factFile)
			canCDisp := (low1&cdispLetters) == cdispLetters && (m[0]&((1<<':')|(1<<'-')) == ((1 << ':') | (1 << '-'))) && facts.containsMasked(b, m, 1<<factDisposition)
			if canFname || canCDisp || (uploadH2Method.possible(m) && uploadH2Path.possible(m) && facts.containsMasked(b, m, 1<<factPath)) {
				famMask |= pfUploadPart
			}
		}
		if n >= 40 && b[0] == '-' && b[1] == '-' && maskHas(m, '\n') && (maskHas(m, ':') || maskHas(m, '=')) {
			famMask |= pfMultipartScript
		}
		if m[0]&(1<<':') != 0 && nativeProgramPath(b) {
			famMask |= pfNativeCmd
		}
		if (b[0] == '{' && m[0]&(1<<'"'|1<<':') == (1<<'"'|1<<':')) || (b[0] == '[' && maskHas(m, '"')) || (n <= 1024 && (b[0] == '{' || b[0] == 0xef)) {
			famMask |= pfStructuredJSON
		}
		if (!caseFoldProved ||
			(m[0]&(1<<'\''|1<<'=') == 1<<'\''|1<<'=' && maskHas(m, '|')) ||
			(maskHas(m, '.') && maskHas(m, '{') && maskHas(m, '}'))) && canNoSQLScalar(b, m) {
			famMask |= pfNoSQL
		}
		if n <= maxNumericView && (((isASCIIAlphaByte(b[0]) || b[0] == '_') && m[0]&(1<<'*'|1<<'('|1<<':'|1<<'>'|1<<'<') != 0) ||
			(n >= 24 && m[0]&(1<<' '|1<<'/'|1<<'?'|1<<'=') == (1<<' '|1<<'/'|1<<'?'|1<<'='))) {
			famMask |= pfSQLDoc
		}
		if browserFieldCandidate(b, m) {
			famMask |= pfBrowserXSS
		}
		if srvPre {
			famMask |= pfServerScript
		}
		if (!caseFoldProved || (b[0]|32) == 'g' || b[0] == '{' || b[0] == '%' || b[0] == '\\' || b[0] == '&') &&
			facts.canObjectTemplatePreMask(b, m) {
			famMask |= pfObjectTemplate
		}
	}

	famMask &^= skipFams
	if famMask == 0 {
		return scalarProof{}
	}

	morphTrackOf := func(force bool) (ragel.TrackKind, *reactiveWebDataSpec) {
		loadMorph(force)
		var tr ragel.TrackKind
		var webSpec *reactiveWebDataSpec
		if morph != nil && hits != nil {
			if hits == &morph.NormHits {
				tr = ragel.TrackDecoded
			}
			webSpec = &getRulesEngine().reactive.web
		}
		return tr, webSpec
	}

	// Share only facts computed on this exact view. Trimmed names and
	// private decodes keep their own masks and literal matching.
	records := unknownScalarFacts
	if consumers := famMask & (pfHPP | pfUploadCfg | pfUploadFile); (consumers != 0 || famMask&pfResourcePath != 0) && len(b) == len(orig) {
		records = facts.scalarRecords(len(b), m)
		if records == unknownScalarFacts && consumers&(consumers-1) != 0 && maskHas(m, '%') {
			records = classifyScalarLiterals(b, m)
		}
	}
	var quotes *quoteIndex
	if famMask&pfStructuredJSON != 0 && n >= 8 && n <= maxProofBytes {
		quotes = shared
		if quotes == nil || len(b) != len(orig) {
			var index quoteIndex
			quotes = &index
		}
	}
	for famMask != 0 {
		bit := uint32(1) << bits.TrailingZeros32(famMask)
		famMask &^= bit
		switch bit {
		case pfJSONLarge:
			schemaPossible := true
			if b[0] == '{' && maskHas(m, '"') && (m[0]&(1<<0|1<<'%')) == 0 && !maskHas(m, '\\') && (m[2]|m[3]) == 0 &&
				jsonMaskMayNeedSchemaCheck(n, m) {
				loadMorph(true)
				if morph != nil && hits != nil && proto != nil && !morph.Status.HasOverflow() {
					schemaPossible = morphHitsAny(hits, &proto.jsonParserMask)
				}
			}
			var q *quoteIndex
			if famMask&pfStructuredJSON != 0 && quotes != nil && (b[0] == '{' && m[0]&(1<<'"'|1<<':') == 1<<'"'|1<<':' || b[0] == '[' && maskHas(m, '"')) {
				q = quotes
			}
			if p := q.scan(b, true, !facts.known || facts.bits&(1<<factSchema) != 0, schemaPossible, m); p.family != "" {
				return p
			}
		case pfUploadFile:
			if p := uploadFilenameTokens(orig, false, m, records); p.family != "" {
				return p
			}
			if n >= 4 && n <= 512 && n != len(orig) {
				if p := uploadFilenameProof(b, false); p.family != "" {
					return p
				}
			}
		case pfDirOrTabCmd:
			if (maskHas(m, '\\') || m[0]&(1<<'('|1<<')') != 0 || m[0]&(1<<'*'|1<<'='|1<<'&') == 1<<'*'|1<<'='|1<<'&') && directoryTransition(b) {
				return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}
			}
			if maskHas(m, '\t') && findByte(b, '\t') >= 0 && findByte(b, ' ') < 0 && foldedDiagnosticLaunch(b) {
				return scalarProof{ClassCMDi, "folded_launch"}
			}
		case pfLog4j:
			if p := log4jLookupProof(b); p.family != "" {
				return p
			}
		case pfResourcePath:
			if b[0] != '/' && b[0] != '\\' && len(b) > 64 {
				loadCleanMorph()
			}
			if b[0] == '/' || b[0] == '\\' || len(b) <= 64 || !noSwallowed || morphHitsAny(hits, &proto.pathMask) {
				link := list.link
				if len(b) != len(orig) {
					link = nil
				}
				if p := link.resourcePathFacts(b, m, records); p.family != "" {
					return p
				}
			}
		case pfCRLF:
			if cp := (*fieldProjections)(nil).checkLineViews(orig, nil, false, m, nil, nil, facts, literalEvidence{}); cp.family != "" {
				return cp
			}
		case pfHPP:
			if len(b) != len(orig) {
				list.wire = nil
			}
			if facts.size == len(orig) && maskHas(m, ';') && records.has(sfDisposition) && uploadDisposition.possible(m) {
				list.parts = committedPartDecision(facts.source)
			}
			if p := list.hppScalarTokens(nil, b, m, records); p.family != "" {
				return p
			}
		case pfShortServer:
			loadCleanMorph()
			if !noSwallowed || maskHas(m, '@') || maskHas(m, '<') && maskHas(m, '?') ||
				(morph.PairFlags&(ragel.MorphPairDoubleBrace|ragel.MorphPairDollarBrace)) != 0 ||
				morphHitsAny(hits, &proto.serverMask) {
				return serverScriptProofMasked(b, m)
			}
			return scalarProof{}
		case pfUploadCfg:
			loadCleanMorph()
			if !noSwallowed || m[0]&(1<<1|1<<3|1<<5) != 0 || (n >= 263 && b[257] == 'u') ||
				morphHitsAny(hits, &proto.uploadCfgMask) || morphHitsAny(hits, &proto.uploadExtMask) {
				if p := facts.uploadConfigWithTokens(b, m, records); p.family != "" {
					return p
				}
			}
		case pfUploadPart:
			loadCleanMorph()
			if !noSwallowed || morphHitsAny(hits, &proto.uploadPartMask) {
				if p := facts.uploadExcerpt(b, m); p.family != "" {
					return p
				}
			}
		case pfMultipartScript:
			if p := multipartFieldScriptProof(b); p.family != "" {
				return p
			}
		case pfNativeCmd:
			if completeLaunchBytes(b) {
				return scalarProof{ClassCMDi, "shell_command"}
			}
		case pfStructuredJSON:
			if b[0] == '{' && m[0]&(1<<'"'|1<<':') == (1<<'"'|1<<':') || b[0] == '[' && maskHas(m, '"') {
				var morphTrack ragel.TrackKind
				var webSpec *reactiveWebDataSpec
				if !maskHas(m, '\\') && (m[2]|m[3]) == 0 &&
					m[0]&(1<<';'|1<<'\''|1<<'\n'|1<<'\r'|1<<'*'|1<<'?'|1<<'$'|1<<'\v'|1<<'\f') == 0 &&
					m[0]&(1<<'('|1<<')'|1<<'.') != (1<<'('|1<<')'|1<<'.') {
					morphTrack, webSpec = morphTrackOf(true)
				}
				if quotes != nil && !canSkipStructuredArgument(b, m, morph, morphTrack, webSpec) && quotes.requiresArgument(b) {
					var jf argumentFacts
					var eligible *argumentFacts
					if n <= 1024 && m[2]|m[3] == 0 && m[0]&((1<<32-1)|1<<'\''|1<<'$') == 0 && !maskHas(m, '\\') {
						eligible = &jf
					}
					if p, _ := readArgumentView(b, nil, eligible, quotes); p.family != "" {
						return p
					}
					if jf.ordinary {
						continue
					}
				}
			}
			if n <= 1024 && (b[0] == '{' || b[0] == 0xef) {
				if p := jsonParserDifferentialIndexed(b, m, quotes); p.family != "" {
					return p
				}
			}
		case pfNoSQL:
			var morphTrack ragel.TrackKind
			var webSpec *reactiveWebDataSpec
			if !maskHas(m, '\\') {
				morphTrack, webSpec = morphTrackOf(false)
			}
			if p := facts.noSQLScalarReactive(b, m, morph, morphTrack, webSpec); p.family != "" {
				return p
			}
		case pfSQLDoc:
			if ((isASCIIAlphaByte(b[0]) || b[0] == '_') && m[0]&(1<<'*'|1<<'('|1<<':'|1<<'>'|1<<'<') != 0 && sqlDocumentPredicate(b)) ||
				(n >= 24 && m[0]&(1<<' '|1<<'/'|1<<'?'|1<<'=') == 1<<' '|1<<'/'|1<<'?'|1<<'=' && loggedRequestTargetSQL(b)) {
				return scalarProof{ClassSQLi, "document_predicate"}
			}
		case pfBrowserXSS:
			if !(m[0]&(1<<'/'|1<<':') != 0 && scalarProduct(b) &&
				m[0]&(1<<';'|1<<'='|1<<'"'|1<<'\''|1<<'<'|1<<'$'|1<<'%'|1<<'\n'|1<<'\r') == 0 &&
				m[1]&(1<<(0x60&63)|1<<('['&63)|1<<('{'&63)|1<<('\\'&63)) == 0) {
				var morphTrack ragel.TrackKind
				var webSpec *reactiveWebDataSpec
				if !maskHas(m, '\\') {
					morphTrack, webSpec = morphTrackOf(false)
				}
				if chain := BrowserScalarReactive(b, m, morph, morphTrack, webSpec); chain != "" {
					if chain == "process_invocation" {
						return scalarProof{ClassCMDi, chain}
					}
					return scalarProof{ClassXSS, chain}
				}
			}
		case pfServerScript:
			loadCleanMorph()
			if !noSwallowed || maskHas(m, '@') || maskHas(m, '<') && maskHas(m, '?') ||
				(morph.PairFlags&(ragel.MorphPairDoubleBrace|ragel.MorphPairDollarBrace)) != 0 ||
				morphHitsAny(hits, &proto.serverMask) {
				if p := serverScriptProofMasked(b, m); p.family != "" {
					return p
				}
			}
		case pfObjectTemplate:
			var morphTrack ragel.TrackKind
			var webSpec *reactiveWebDataSpec
			if !maskHas(m, '\\') {
				morphTrack, webSpec = morphTrackOf(false)
			}
			if !noSwallowed || canObjectTemplateCorePreMask(b, m) || morphHitsRule(hits, proto.objDeserRule) {
				if p := facts.objectTemplateReactive(b, m, morph, morphTrack, webSpec); p.family != "" {
					return p
				}
			}
		}
	}
	return scalarProof{}
}

func loggedRequestTargetSQL(b []byte) bool {
	if len(b) < 24 || len(b) > maxNumericView || findByte(b, '\n') >= 0 || findByte(b, '\r') >= 0 || !recordMethod(b) {
		return false
	}
	sp := findByte(b[:8], ' ')
	if sp < 3 || sp+2 >= len(b) || b[sp+1] != '/' {
		return false
	}
	target := b[sp+1:]
	if i := findLastByte(target, ' '); i >= 0 && operandStarts(target[i+1:], "HTTP/") {
		target = target[:i]
	}
	qIdx := findByte(target, '?')
	if qIdx < 1 || qIdx+12 >= len(target) {
		return false
	}
	rem := target[qIdx+1:]
	var dbuf [maxNumericView]byte
	for pairs := 0; len(rem) > 0 && pairs < 16; pairs++ {
		var pair []byte
		if amp := findByte(rem, '&'); amp >= 0 {
			pair, rem = rem[:amp], rem[amp+1:]
		} else {
			pair, rem = rem, nil
		}
		eq := findByte(pair, '=')
		if eq < 1 || eq+10 >= len(pair) {
			continue
		}
		val := pair[eq+1:]
		if findByte(val, '%') >= 0 || findByte(val, '+') >= 0 {
			dec, ok := singlePercentDecodeUTF8(val, true, dbuf[:0])
			if !ok {
				continue
			}
			val = dec
		}
		val = trimScalar(val)
		if len(val) >= 12 && val[0] == '(' && scalarSubquery(val) {
			return true
		}
	}
	return false
}
