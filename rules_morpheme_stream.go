package secvec

import (
	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// Single-pass L0–L4 morpheme grammar-island observer registered inside the
// unified FlowActionPlan on TrackRaw (EOFOnly, ReuseUnchangedRegionReset).
// Clean fields exit in O(1) inside SubEOFGuard / regionEOF so WCP hot-path
// fields remain on CommitZeroAction with zero allocations and ~0 ms overhead.
type morphemeStreamState struct {
	spec    *embedRulesSpec
	ws      *morpheme.Workspace
	lexBuf  ragel.LexemeBuffer
	lexWork ragel.LexemeWork
}

func (s *morphemeStreamState) Reset()                           {}
func (s *morphemeStreamState) EOFOnly() bool                    { return true }
func (s *morphemeStreamState) ReuseUnchangedRegionReset() bool  { return true }
func (s *morphemeStreamState) Step(*ragel.ActionCtx, byte) bool { return false }

func (s *morphemeStreamState) OnEOF(c *ragel.ActionCtx) {
	evalMorphemeIsland(c, s)
}

// Compact packed representation of a committed morpheme island/relation outcome
// emitted into TrackRaw registers (zero slice/pointer retention past EOF).
const (
	morphemeFamMask int32 = 0x3f

	morphemeBitRecover         int32 = 1 << 6
	morphemeBitDecoded         int32 = 1 << 7
	morphemeBitContextual      int32 = 1 << 8
	morphemeBitVisual          int32 = 1 << 9
	morphemeBitStructural      int32 = 1 << 10
	morphemeBitRelation        int32 = 1 << 11
	morphemeBitOverflow        int32 = 1 << 12
	morphemeBitPercentLit      int32 = 1 << 13
	morphemeBitSingleLine      int32 = 1 << 14
	morphemeBitNeedsUploadPair int32 = 1 << 15
	morphemeBitNeedsFileKey    int32 = 1 << 16
	morphemeBitControlDelim    int32 = 1 << 17
	morphemeBitFromMessage     int32 = 1 << 18
	morphemeBitFromMemberWrite int32 = 1 << 19
	morphemeBitFromInterp      int32 = 1 << 20
	morphemeBitFromCounted     int32 = 1 << 21
	morphemeBitTypedSource     int32 = 1 << 22
	morphemeBitFromFormMode    int32 = 1 << 23

	morphemeStrengthShift = 24
	morphemeStrengthMask  = 0x7f
)

const (
	mFamNone int32 = iota
	mFamSQLi
	mFamXSS
	mFamCMDi
	mFamPathTraversal
	mFamSSTI
	mFamNoSQLiLDAPi
	mFamXXE
	mFamCodeWebShell
	mFamHPP
	mFamJSONParser
	mFamHTTPSmuggling
	mFamFileUpload
	mFamOpenRedirect
	mFamCRLF
	mFamProtoPollution
	mFamDeserialization
	mFamSSRF
)

func morphemeFamilyCode(fam string) int32 {
	switch fam {
	case ClassSQLi:
		return mFamSQLi
	case ClassXSS:
		return mFamXSS
	case ClassCMDi:
		return mFamCMDi
	case ClassPathTraversal:
		return mFamPathTraversal
	case ClassSSTI, ClassJNDI:
		return mFamSSTI
	case ClassNoSQLiLDAPi:
		return mFamNoSQLiLDAPi
	case ClassXXE:
		return mFamXXE
	case ClassCodeWebShell:
		return mFamCodeWebShell
	case ClassHPP:
		return mFamHPP
	case ClassJSONParser:
		return mFamJSONParser
	case ClassHTTPSmuggling:
		return mFamHTTPSmuggling
	case ClassFileUpload:
		return mFamFileUpload
	case ClassOpenRedirect:
		return mFamOpenRedirect
	case ClassCRLF:
		return mFamCRLF
	case ClassProtoPollution:
		return mFamProtoPollution
	case ClassDeserialization:
		return mFamDeserialization
	case ClassSSRF:
		return mFamSSRF
	}
	return mFamNone
}

func morphemeFamilyName(code int32) string {
	switch code {
	case mFamSQLi:
		return ClassSQLi
	case mFamXSS:
		return ClassXSS
	case mFamCMDi:
		return ClassCMDi
	case mFamPathTraversal:
		return ClassPathTraversal
	case mFamSSTI:
		return ClassSSTI
	case mFamNoSQLiLDAPi:
		return ClassNoSQLiLDAPi
	case mFamXXE:
		return ClassXXE
	case mFamCodeWebShell:
		return ClassCodeWebShell
	case mFamHPP:
		return ClassHPP
	case mFamJSONParser:
		return ClassJSONParser
	case mFamHTTPSmuggling:
		return ClassHTTPSmuggling
	case mFamFileUpload:
		return ClassFileUpload
	case mFamOpenRedirect:
		return ClassOpenRedirect
	case mFamCRLF:
		return ClassCRLF
	case mFamProtoPollution:
		return ClassProtoPollution
	case mFamDeserialization:
		return ClassDeserialization
	case mFamSSRF:
		return ClassSSRF
	}
	return ""
}

func packMorphemeDecision(d islandDecision, extra int32) int32 {
	code := morphemeFamilyCode(d.family)
	if code == mFamNone {
		return 0
	}
	v := code | extra
	if d.recover {
		v |= morphemeBitRecover
	}
	if d.decoded {
		v |= morphemeBitDecoded
	}
	if d.contextual {
		v |= morphemeBitContextual
	}
	if d.visual {
		v |= morphemeBitVisual
	}
	if d.structural {
		v |= morphemeBitStructural
	}
	if d.percentLiteral {
		v |= morphemeBitPercentLit
	}
	if d.singleLineScalar {
		v |= morphemeBitSingleLine
	}
	if d.typedSource {
		v |= morphemeBitTypedSource
	}
	s := d.strength
	if s < 0 {
		s = 0
	} else if s > 1 {
		s = 1
	}
	v |= int32(uint32(s*127+0.5)&morphemeStrengthMask) << morphemeStrengthShift
	return v
}

func unpackMorphemeDecision(v, start, end int32) islandDecision {
	strength := float32((uint32(v)>>morphemeStrengthShift)&morphemeStrengthMask) / 127.0
	return islandDecision{
		start:            uint32(start),
		end:              uint32(end),
		family:           morphemeFamilyName(v & morphemeFamMask),
		strength:         strength,
		recover:          v&morphemeBitRecover != 0,
		decoded:          v&morphemeBitDecoded != 0,
		contextual:       v&morphemeBitContextual != 0,
		visual:           v&morphemeBitVisual != 0,
		structural:       v&morphemeBitStructural != 0,
		percentLiteral:   v&morphemeBitPercentLit != 0,
		singleLineScalar: v&morphemeBitSingleLine != 0,
		typedSource:      v&morphemeBitTypedSource != 0,
	}
}

// SubEOFGuard byte mask: every byte that can participate in any morpheme
// grammar island, structural conflict, or escape/unicode transform. Pure
// alphanumeric identifiers, numbers, UUIDs, and static slugs exit in C99.
const (
	morphemeGuardM0 = ((uint64(1)<<32 - 1) &^ (1 << '\t')) |
		(1 << '!') | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') | (1 << '&') |
		(1 << '\'') | (1 << '(') | (1 << ')') | (1 << '*') | (1 << '+') |
		(1 << ';') | (1 << '<') | (1 << '=') | (1 << '>')
	morphemeGuardM1 = (1 << ('[' - 64)) | (1 << ('\\' - 64)) | (1 << (']' - 64)) | (1 << ('^' - 64)) |
		(1 << ('`' - 64)) | (1 << ('{' - 64)) | (1 << ('|' - 64)) | (1 << ('}' - 64)) | (1 << (127 - 64))
)

// O(1) L0 physical silence check safe for regionEOF (reads ONLY RawByteMask,
// RawTrim, Spaces, TrackLen — all populated before regionEOF on every path).
func morphemeL0Candidate(n int, t *ragel.TrackTrimStats, m *[4]uint64, spaces int) bool {
	if n < 3 || n > 32768 {
		return false
	}
	// Group A: operators, quotes, containers, escapes, controls, non-ASCII.
	const grpA0 = ((uint64(1)<<32 - 1) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')) |
		(1 << '!') | (1 << '"') | (1 << '#') | (1 << '$') | (1 << '%') | (1 << '&') |
		(1 << '\'') | (1 << '*') | (1 << ';') | (1 << '<') | (1 << '=') | (1 << '>')
	const grpA1 = morphemeGuardM1
	if m[0]&grpA0 != 0 || m[1]&grpA1 != 0 || m[2]|m[3] != 0 {
		return true
	}
	// Group B: function/member calls `(...)`, or spaced commands/applications/mappings.
	if m[0]&((1<<'(')|(1<<')')) == ((1 << '(') | (1 << ')')) {
		return true
	}
	if spaces > 0 && m[0]&((1<<'.')|(1<<'/')|(1<<'-')|(1<<':')) != 0 {
		return true
	}
	// Group C: line-oriented HTTP smuggling / header split without quotes/angles.
	if m[0]&((1<<'\r')|(1<<'\n')) != 0 && m[0]&((1<<'/')|(1<<':')) != 0 {
		return true
	}
	_ = t
	return false
}

// TrackRaw-only structural shape helpers (strictly independent of TrackDecoded
// fields because TrackRaw OnEOF executes before TrackDecoded on non-zero paths).
func morphemeQualifiedMarkupRaw(n int, t ragel.TrackTrimStats, m [4]uint64) bool {
	const need = 1<<'<' | 1<<'>' | 1<<'=' | 1<<':' | 1<<'/'
	return n <= 3*morpheme.MaxLayoutBytes && t.FirstByte == '<' && t.LastByte == '>' &&
		m[0]&need == need && m[0]&(1<<'"'|1<<'\'') != 0
}

func morphemeInterpolationRaw(n int, t ragel.TrackTrimStats, m [4]uint64) bool {
	if n > maxProofBytes || m[0]&1 != 0 {
		return false
	}
	const braces = 1<<('{'-64) | 1<<('}'-64)
	const angles = 1<<'<' | 1<<'>'
	switch t.FirstByte {
	case '{', '$', '#', '%':
		return m[1]&braces == braces && t.LastByte == '}' && m[0]&(1<<':') == 0
	case '<':
		return (t.LastByte == '>' || t.LastByte == '}' && m[1]&braces == braces && m[0]&(1<<'$') != 0) &&
			m[0]&angles == angles && (m[0]&(1<<'#'|1<<'%') != 0 || m[2]|m[3] != 0)
	case 0xef:
		return m[2]|m[3] != 0
	}
	return false
}

func morphemeRelativeRaw(n int, t ragel.TrackTrimStats, m [4]uint64) bool {
	return n <= maxProofBytes && m[0]&1 == 0 && t.FirstByte == '.' && (m[2]|m[3] != 0 || m[1]&(1<<('\\'-64)) != 0)
}

func morphemeNetworkFileRaw(n int, t ragel.TrackTrimStats, m [4]uint64) bool {
	return n <= 3*morpheme.MaxLayoutBytes && t.FirstByte == '\\' && m[0]&(1<<'.') != 0
}

func countByteSlice(b []byte, c byte) int {
	n := 0
	for i := 0; i < len(b); i++ {
		if b[i] == c {
			n++
		}
	}
	return n
}

func morphemeHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// morphemeTransferExact verifies in O(n) with 0 allocs whether buf could yield
// a valid TextTransfer() printable base64/hex hypothesis, eliminating dry-fires
// on ordinary URL-encoded parameters and non-printable random tokens.
func morphemeTransferExact(buf []byte, st *ragel.StreamStats) bool {
	if !transferShape(st) {
		return false
	}
	if st.RawByteMask[0]&(1<<'%') == 0 {
		return morpheme.MayHaveTextTransferASCII(buf)
	}
	var dec [morpheme.MaxTransferToken]byte
	k := 0
	for i := 0; i < len(buf); i++ {
		b := buf[i]
		if b == '%' {
			if i+2 >= len(buf) {
				return false
			}
			hi, ok1 := morphemeHexNibble(buf[i+1])
			lo, ok2 := morphemeHexNibble(buf[i+2])
			if !ok1 || !ok2 {
				return false
			}
			b = (hi << 4) | lo
			i += 2
		}
		if k >= len(dec) {
			return false
		}
		// Reject any decoded byte outside the base64/hex transfer alphabet immediately.
		if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '=') {
			return false
		}
		dec[k] = b
		k++
	}
	return morpheme.MayHaveTextTransferASCII(dec[:k])
}

func hasPctLineBreakBytes(buf []byte) bool {
	n := len(buf)
	for i := 0; i+2 < n; i++ {
		if buf[i] != '%' {
			continue
		}
		b1 := buf[i+1] | 0x20
		b2 := buf[i+2] | 0x20
		if b1 == '0' && (b2 == 'a' || b2 == 'd') {
			return true
		}
		// Double-encoded (%250a / %250d / %2525 / %25c0 / %25e2 / %25u), %u000a / %u000d,
		// overlong %c0%8a / %c0%8d, or UTF-8 line/paragraph separators (%e2%80%a8 / %e2%80%a9).
		if b1 == '2' && b2 == '5' && i+4 < n {
			c1, c2 := buf[i+3]|0x20, buf[i+4]|0x20
			if (c1 == '0' && (c2 == 'a' || c2 == 'd')) || (c1 == '2' && c2 == '5') ||
				(c1 == 'c' && c2 == '0') || (c1 == 'e' && c2 == '2') || c1 == 'u' {
				return true
			}
		}
		if b1 == 'u' && i+5 < n && buf[i+2] == '0' && buf[i+3] == '0' && buf[i+4] == '0' {
			c := buf[i+5] | 0x20
			if c == 'a' || c == 'd' {
				return true
			}
		}
		if b1 == 'c' && b2 == '0' && i+5 < n && buf[i+3] == '%' && buf[i+4] == '8' {
			c := buf[i+5] | 0x20
			if c == 'a' || c == 'd' {
				return true
			}
		}
		if b1 == 'e' && b2 == '2' && i+8 < n &&
			buf[i+3] == '%' && buf[i+4] == '8' && buf[i+5] == '0' &&
			buf[i+6] == '%' && (buf[i+7]|0x20) == 'a' && (buf[i+8] == '8' || buf[i+8] == '9') {
			return true
		}
	}
	return false
}

// hasBindingRedirectCue verifies in O(1) that the percent-encoded assignment value
// after '=' in a bindingShape(st) URL can decode to a protocol-relative authority
// ("//" / "/\" / "\/" / "\\") required by routeReference (r.relative == true).
func hasBindingRedirectCue(buf []byte) bool {
	eq := findByte(buf, '=')
	if eq < 0 {
		// Encoded '=' (%3d/%3D) falls back to workspace.
		return containsMIMEFoldASCII(buf, "%3d")
	}
	if eq+2 >= len(buf) {
		return false
	}
	val := buf[eq+1:]
	var first [2]byte
	got := 0
	for i := 0; i < len(val) && got < 2; {
		b := val[i]
		if b == '%' && i+2 < len(val) {
			hi, ok1 := morphemeHexNibble(val[i+1])
			lo, ok2 := morphemeHexNibble(val[i+2])
			if ok1 && ok2 {
				d := (hi << 4) | lo
				if d == '%' || d >= 0x80 {
					return true
				}
				i += 3
				if d == ' ' || d == '\t' || d == '\r' || d == '\n' {
					continue
				}
				first[got] = d
				got++
				continue
			}
		}
		if b == '+' || b == ' ' || b == '\t' {
			i++
			continue
		}
		if b >= 0x80 {
			return true
		}
		first[got] = b
		got++
		i++
	}
	return got == 2 && (first[0] == '/' || first[0] == '\\') && (first[1] == '/' || first[1] == '\\')
}

func hasJSONLineBreakBytes(buf []byte) bool {
	hasBreak := false
	for i := 0; i+1 < len(buf); i++ {
		if buf[i] != '\\' {
			continue
		}
		c := buf[i+1]
		if c == 'r' || c == 'n' {
			hasBreak = true
			i++
		} else if c == 'u' && i+5 < len(buf) && buf[i+2] == '0' && buf[i+3] == '0' {
			if buf[i+4] == '0' && (buf[i+5]|0x20 == 'a' || buf[i+5]|0x20 == 'd') {
				hasBreak = true
			}
			i += 5
		}
	}
	return hasBreak
}

func hasCtrlOrPctCtrlBytes(buf []byte, st *ragel.StreamStats) bool {
	m := st.RawByteMask
	const rawCtrl0 = (uint64(1)<<32 - 1) &^ (1<<'\t' | 1<<'\n' | 1<<'\r')
	if m[0]&rawCtrl0 != 0 || m[1]&(1<<(127-64)) != 0 {
		return true
	}
	if m[0]&(1<<'%') == 0 {
		return false
	}
	// %80..%9f are normal UTF-8 continuation bytes in valid URL-encoded UTF-8
	// (e.g. CJK/Unicode text); only treat them as C1 control delimiters when
	// decoded UTF-8 is invalid.
	allowC1 := st.HasDecoded && !st.NormValidUTF8
	for i := 0; i+2 < len(buf); i++ {
		if buf[i] != '%' {
			continue
		}
		hi, ok1 := morphemeHexNibble(buf[i+1])
		lo, ok2 := morphemeHexNibble(buf[i+2])
		if !ok1 || !ok2 {
			continue
		}
		v := (hi << 4) | lo
		if (v < 0x20 && v != '\t' && v != '\n' && v != '\r') || v == 0x7f || (allowC1 && v >= 0x80 && v <= 0x9f) {
			return true
		}
		i += 2
	}
	return false
}

// hasMemberWriteCue checks in O(n) with 0 allocs whether raw or decoded bytes
// contain any of the 4 exact receiver stems accepted by memberWriteDecision /
// propertyDecision ("__proto__", "prototype", "constructor", "classLoader").
func unescapePctFormInto(dst, src []byte) int {
	k := 0
	for i := 0; i < len(src) && k < len(dst); i++ {
		b := src[i]
		if b == '%' && i+2 < len(src) {
			if hi, ok1 := morphemeHexNibble(src[i+1]); ok1 {
				if lo, ok2 := morphemeHexNibble(src[i+2]); ok2 {
					b = (hi << 4) | lo
					i += 2
				}
			}
		} else if b == '+' {
			b = ' '
		}
		dst[k] = b
		k++
	}
	return k
}

func hasMemberWriteCueSlice(buf []byte) bool {
	for i := 0; i+5 <= len(buf); i++ {
		c := buf[i] | 0x20
		if c == 'p' && i+5 <= len(buf) &&
			(buf[i+1]|0x20) == 'r' && (buf[i+2]|0x20) == 'o' &&
			(buf[i+3]|0x20) == 't' && (buf[i+4]|0x20) == 'o' {
			return true
		}
		if c == 'c' && i+11 <= len(buf) {
			if (buf[i+1]|0x20) == 'o' && (buf[i+2]|0x20) == 'n' &&
				(buf[i+3]|0x20) == 's' && (buf[i+4]|0x20) == 't' &&
				(buf[i+5]|0x20) == 'r' && (buf[i+6]|0x20) == 'u' &&
				(buf[i+7]|0x20) == 'c' && (buf[i+8]|0x20) == 't' &&
				(buf[i+9]|0x20) == 'o' && (buf[i+10]|0x20) == 'r' {
				return true
			}
			if (buf[i+1]|0x20) == 'l' && (buf[i+2]|0x20) == 'a' &&
				(buf[i+3]|0x20) == 's' && (buf[i+4]|0x20) == 's' &&
				(buf[i+5]|0x20) == 'l' && (buf[i+6]|0x20) == 'o' &&
				(buf[i+7]|0x20) == 'a' && (buf[i+8]|0x20) == 'd' &&
				(buf[i+9]|0x20) == 'e' && (buf[i+10]|0x20) == 'r' {
				return true
			}
		}
	}
	return false
}

// morphemeGateCompact is a ZeroLane-safe O(1) structural/predicate admission
// gate matching v0.4.2 islandGate. Uses ONLY StreamStats fields populated
// identically on PK_OUT_ACTION_ZERO, PK_OUT_ACTION_DEC_ZERO, and stream_exec.
type morphemeGateCompact struct {
	predicate, shell, htmlMarkup, indexed, memberCall, template, relative, memberWrite bool
	counted, mapping, markup, tagged, prop, linePair, binding, message, escaped        bool
	networkFile, transfer, members, deep, ctrlDelim                                    bool
}

func computeMorphemeGate(c *ragel.ActionCtx, spec *embedRulesSpec, n int, st *ragel.StreamStats) morphemeGateCompact {
	var g morphemeGateCompact
	m := st.RawByteMask
	t := st.RawTrim
	hasDec := st.HasDecoded && st.NormLen > 0
	nm := st.NormByteMask
	nt := st.NormTrim
	mask := m[0]
	hi := m[1]
	if hasDec {
		mask |= nm[0]
		hi |= nm[1]
	}

	const digits0 uint64 = (1<<10 - 1) << '0'
	const alpha1 uint64 = ((1<<26 - 1) << ('A' - 64)) | ((1<<26 - 1) << ('a' - 64))
	const edges0 = 1<<'\'' | 1<<'"' | 1<<')'
	const cmp0 = 1<<'=' | 1<<'>' | 1<<'<'
	const brackets1 = 1<<('['-64) | 1<<(']'-64)
	const ctrl0 = (1<<32 - 1) &^ (1<<'\n' | 1<<'\r' | 1<<'\t' | 1)

	hasDigits := mask&digits0 != 0
	hasAlphas := hi&alpha1 != 0
	wide := st.HighBytes > 0 || (hasDec && st.NormHighBytes > 0)
	// Distinguish Unicode evasion/fullwidth/confusable/invalid-UTF-8 leads from
	// ordinary valid CJK/multilingual UTF-8 prose so clean UTF-8 text never
	// synthesizes fake quote/operator/member-write triggers.
	const evasionLead3 uint64 = (1 << (0xc2 & 63)) | (1 << (0xc3 & 63)) | (1 << (0xe2 & 63)) | (1 << (0xe3 & 63)) | (1 << (0xef & 63))
	evasionWide := wide && (!st.ValidUTF8 || (hasDec && !st.NormValidUTF8) ||
		st.EvasionUnicodeHits > 0 || st.LatinFoldHits > 0 ||
		((m[3]|nm[3])&evasionLead3) != 0)
	edge := mask&edges0 != 0
	comparison := mask&cmp0 != 0
	spaces := st.Spaces
	if hasDec {
		spaces += st.NormSpaces
	}

	f := &spec.flags
	sc := c.Scratch()
	tmplCue := c.Flag(f.morphemeTmplCue) || (hasDec && sc.TrackHasFlag(ragel.TrackDecoded, f.morphemeTmplCue))

	// Dispatch (shell separators / attached expansion / hash-spaced / cmd slash)
	const sepNoAmp = 1<<';' | 1<<'>'
	ampEligible := mask&(1<<'&') != 0 && (mask&(1<<'=') != 0 || st.URLEncBytes != 0 || st.Backslashes != 0 || evasionWide || st.HTMLEntCount != 0)
	dispatch := (st.RawMaxBracketNest == 0 && mask&(1<<'('|1<<')'|1<<'<'|1<<'\n'|1<<'\r') == 0 &&
		(mask&sepNoAmp != 0 || ampEligible || hi&(1<<('|'-64)) != 0 || cmdSlashShape(st))) ||
		attachedShape(t, m) || (hasDec && attachedShape(nt, nm)) ||
		(mask&(1<<'#') != 0 && spaces >= 2 && mask&(1<<'\r'|1<<'\n') == 0 && st.RawMaxBracketNest == 0)
	isHTTPURL := ((t.FirstByte|0x20 == 'h') && m[0]&(1<<':'|1<<'/') == (1<<':'|1<<'/')) ||
		(hasDec && st.SingleLayerURL && (nt.FirstByte|0x20 == 'h') && nm[0]&(1<<':'|1<<'/') == (1<<':'|1<<'/'))
	g.shell = dispatch ||
		(mask&(1<<'$'|1<<'(') == (1<<'$' | 1<<'(')) ||
		(hi&(1<<('`'-64)) != 0) ||
		(hi&(1<<('|'-64)) != 0) ||
		cmdSlashShape(st)

	// Member call / relay (matches v0.4.2 islandGate.method plus quoted/assigned/closed member calls)
	method := memberCallShape(t, m) || (hasDec && memberCallShape(nt, nm))
	g.memberCall = method || (!isHTTPURL && mask&(1<<'.'|1<<'('|1<<')') == (1<<'.'|1<<'('|1<<')') && (mask&(1<<'\''|1<<'"'|1<<';'|1<<'=') != 0 || t.LastByte == ')' || (hasDec && nt.LastByte == ')')))

	// Invocation / sequence
	const application = 1<<'-' | 1<<'(' | 1<<')'
	const statement = 1<<';' | 1<<'(' | 1<<')'
	const chain = 1<<';' | 1<<'-'
	invocation := (mask&application == application && mask&(1<<'\''|1<<'"') != 0 && hasDigits && st.QuotesSingle+st.QuotesDouble <= 1) ||
		(mask&statement == statement && mask&(1<<'\''|1<<'"') != 0)
	sequence := (mask&chain == chain && mask&(1<<'\''|1<<'"') != 0 && comparison) ||
		quotedOperandShape(t, m) || (hasDec && quotedOperandShape(nt, nm))

	// Qualified word application
	qualified := false
	if mask&(1<<'.') != 0 && (spaces > 0 || mask&(1<<'+'|1<<'\t') != 0) &&
		mask&(1<<'<'|1<<'>'|1<<'='|1<<';'|1<<'('|1<<')'|1<<'"'|1<<'\'') == 0 {
		qualified = evasionWide || st.HexUniEsc != 0 || qualifiedTrack(t, m[0]) || (hasDec && qualifiedTrack(nt, nm[0]))
	}

	// SQL clause / filter / projection / interruption
	const comment0 = 1<<'/' | 1<<'*'
	clause := (mask&comment0 == comment0 || (st.CommentHits >= 2 && st.URLEncBytes > 0 && st.NormSymbols == 0)) && hasDigits && hasAlphas
	filter := (st.Freq['-'] >= 2 || (st.URLEncBytes > 0 && mask&(1<<'-') != 0)) &&
		(spaces >= 2 || mask&(1<<'+'|1<<'\t') != 0) && (hasAlphas || evasionWide)
	interruption := st.EvasionUnicodeHits > 0 || st.CommentHits > 0 || mask&ctrl0 != 0 || st.HexUniEsc > 0
	projection := mask&(1<<','|1<<'*') != 0 && (evasionWide || interruption)

	// Deep nesting
	const openHigh1 = 1<<('['-64) | 1<<('{'-64)
	nested := hasDec && (st.URLEncBytes > 0 || st.Backslashes > 0 || st.HTMLEntCount > 0 || st.HexUniEsc > 0 || evasionWide) &&
		st.NormSymbols >= morpheme.MaxExprStackDepth && (nm[0]&(1<<'(') != 0 || nm[1]&openHigh1 != 0)
	g.deep = st.RawMaxBracketNest >= morpheme.MaxExprStackDepth || nested

	// Indexed assignments (matches v0.4.2 islandGate.indexed; only consumes AssignmentRewrites)
	const assignments = 1<<'&' | 1<<'='
	g.indexed = (hi&brackets1 == brackets1 || dispatch) && mask&assignments == assignments

	// HTML/attribute XSS & template expression/tag & relative path
	g.htmlMarkup = (mask&(1<<'<'|1<<'>') == (1<<'<' | 1<<'>')) ||
		(mask&(1<<'='|1<<'('|1<<')') == (1<<'='|1<<'('|1<<')') &&
			(hi&((1<<('o'-64))|(1<<('O'-64))) != 0) && (hi&((1<<('n'-64))|(1<<('N'-64))) != 0))
	g.template = (tmplCue && (hi&(1<<('{'-64)|1<<('}'-64)) == (1<<('{'-64)|1<<('}'-64)) || mask&(1<<'<'|1<<'>') == (1<<'<'|1<<'>'))) ||
		(hi&(1<<('{'-64)|1<<('}'-64)) == (1<<('{'-64)|1<<('}'-64)) &&
			(evasionWide || (m[0]&(1<<'%') != 0 && !st.SingleLayerURL) || m[1]&(1<<('\\'-64)) != 0 || st.HexUniEsc > 0 || st.HTMLEntCount > 0)) ||
		morphemeInterpolationRaw(n, t, m)
	g.relative = relativeShape(st)

	// Control-delimited SQL predicate: raw non-WS control or invalid UTF-8 with numeric/SQL cue.
	g.ctrlDelim = (mask&ctrl0 != 0 || hi&(1<<(127-64)) != 0 || (hasDec && !st.NormValidUTF8)) &&
		hasDigits && (comparison || edge || spaces > 0)

	g.predicate = g.deep || sequence || dispatch || method || qualified || invocation || clause || projection ||
		(edge && (hasDigits || evasionWide) && (comparison || evasionWide)) ||
		((evasionWide || interruption) && hasDigits && comparison) ||
		(filter && ((hasDigits && comparison) || evasionWide))

	// Structural & relation shapes
	g.counted = n <= 3*maxProofBytes && m[0]&1 == 0 && (countedShape(t, m) || (hasDec && countedShape(nt, nm)))
	g.mapping = n <= 3*morpheme.MaxLayoutBytes && (mappingTrack(t, m, m[1]&(1<<('\\'-64)) != 0) || (hasDec && mappingTrack(nt, nm, false)))
	g.markup = morphemeQualifiedMarkupRaw(n, t, m) || (mask&(1<<'<'|1<<'>') == (1<<'<'|1<<'>') && mask&(1<<'!'|1<<'?') != 0)
	g.tagged = n <= 3*morpheme.MaxLayoutBytes && (taggedShape(m) || (hasDec && taggedShape(nm)))
	if g.tagged && !evasionWide && m[1]&(1<<('\\'-64)) == 0 && st.HexUniEsc == 0 && st.HTMLEntCount == 0 && (m[0]&(1<<'%') == 0 || st.SingleLayerURL) {
		low1 := hi | ((hi & 0x07fffffe) << 32)
		const jsFuncLetters = (uint64(1) << ('j' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('f' - 64)) |
			(uint64(1) << ('u' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('c' - 64)) |
			(uint64(1) << ('t' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('o' - 64))
		if low1&jsFuncLetters != jsFuncLetters {
			g.tagged = false
		}
	}
	normTransformed := st.EvasionUnicodeHits > 0 || st.LatinFoldHits > 0
	g.memberWrite = (!isHTTPURL && memberPathTrack(t, m, st.Spaces, evasionWide && st.HighBytes > 0, normTransformed)) ||
		(hasDec && !isHTTPURL && memberPathTrack(nt, nm, st.NormSpaces, evasionWide && st.NormHighBytes > 0, normTransformed)) ||
		(t.FirstByte == '{' && t.LastByte == '}' && mask&(1<<'"'|1<<':') == (1<<'"'|1<<':'))
	g.prop = propertyShape(st)
	if (g.memberWrite || g.prop) && !evasionWide && m[1]&(1<<('\\'-64)) == 0 && st.HexUniEsc == 0 && st.HTMLEntCount == 0 && (m[0]&(1<<'%') == 0 || st.SingleLayerURL) {
		protoHit := c.Flag(f.morphemeProtoCue) || (hasDec && sc.TrackHasFlag(ragel.TrackDecoded, f.morphemeProtoCue))
		if !protoHit {
			rawBits, okRaw := sc.LiteralFacts(ragel.TrackRaw)
			if okRaw && rawBits&(1<<fieldplan.FactPrototype) != 0 {
				protoHit = true
			} else if !okRaw {
				// Fallback when LiteralFacts wasn't populated (standalone test contexts)
				protoHit = true
			} else if hasDec {
				decBits, okDec := sc.LiteralFacts(ragel.TrackDecoded)
				if !okDec || decBits&(1<<fieldplan.FactPrototype) != 0 {
					protoHit = true
				}
			}
		}
		if !protoHit {
			g.memberWrite = false
			g.prop = false
		}
	}
	const lineParts = 1<<':' | 1<<'/' | 1<<'.' | 1<<'<' | 1<<'>' | 1<<';' | 1<<'='
	g.linePair = n <= 3*morpheme.MaxTransferToken &&
		((m[0]&(1<<'%') != 0 && mask&lineParts == lineParts) ||
			(hi&(1<<('\\'-64)) != 0 && mask&(1<<':'|1<<'-') == (1<<':'|1<<'-')))
	g.binding = bindingShape(st)
	g.message = morphemeMessageExact(st)
	g.escaped = morphemeEscapedExact(st)
	g.networkFile = morphemeNetworkFileRaw(n, t, m) || (hasDec && n <= 3*morpheme.MaxLayoutBytes && nt.FirstByte == '\\' && nm[0]&(1<<'.') != 0)
	if m[0]&(1<<'%') != 0 {
		g.transfer = declaredTransferShape(st)
	} else {
		g.transfer = transferShape(st)
	}
	const record0 = 1<<'"' | 1<<':' | 1<<','
	g.members = mask&record0 == record0 && ((t.FirstByte == '{' && t.LastByte == '}') || (hasDec && nt.FirstByte == '{' && nt.LastByte == '}'))
	return g
}

func morphemeGateAny(c *ragel.ActionCtx, spec *embedRulesSpec, n int, st *ragel.StreamStats) bool {
	g := computeMorphemeGate(c, spec, n, st)
	return g.predicate || g.shell || g.htmlMarkup || g.indexed || g.memberCall || g.template || g.relative ||
		g.memberWrite || g.counted || g.mapping || g.markup || g.tagged || g.prop ||
		g.linePair || g.binding || g.message || g.escaped || g.networkFile || g.transfer ||
		g.members || g.deep || g.ctrlDelim
}

func morphemeLinePairExact(buf []byte, st *ragel.StreamStats) bool {
	n := len(buf)
	if n > 3*morpheme.MaxTransferToken {
		return false
	}
	const parts = 1<<':' | 1<<'/' | 1<<'.' | 1<<'<' | 1<<'>' | 1<<';' | 1<<'='
	comb0 := st.RawByteMask[0] | st.NormByteMask[0]
	comb1 := st.RawByteMask[1] | st.NormByteMask[1]
	if st.RawByteMask[0]&(1<<'%') != 0 && comb0&parts == parts &&
		(comb0&(1<<'\n'|1<<'\r') != 0 || hasPctLineBreakBytes(buf)) {
		return true
	}
	if comb1&(1<<('\\'-64)) != 0 && comb0&(1<<':'|1<<'-') == (1<<':'|1<<'-') {
		if st.RawByteMask[1]&(1<<('\\'-64)) != 0 {
			return hasJSONLineBreakBytes(buf)
		}
		if st.HasDecoded && n <= 4096 {
			var dec [4096]byte
			k := unescapePctFormInto(dec[:], buf)
			return hasJSONLineBreakBytes(dec[:k])
		}
	}
	return false
}

func morphemeMessageExact(st *ragel.StreamStats) bool {
	const msg = 1<<'/' | 1<<'.' | 1<<':' | 1<<'-'
	const pair = 1<<'\r' | 1<<'\n'
	if !canStartEmbeddedHTTPRequest(st) {
		return false
	}
	mask := st.RawByteMask[0] | st.NormByteMask[0]
	if mask&msg != msg {
		return false
	}
	if mask&pair == pair {
		return true
	}
	canHaveHidden := !st.SingleLayerURL || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0
	return canHaveHidden && (st.URLEncBytes >= 6 || st.Backslashes >= 2)
}

func morphemeEscapedExact(st *ragel.StreamStats) bool {
	const target = 1<<'?' | 1<<'=' | 1<<'/' | 1<<'.' | 1<<':'
	const pair = 1<<'\r' | 1<<'\n'
	if st.URLEncBytes == 0 || !canStartEmbeddedHTTPRequest(st) {
		return false
	}
	mask := st.RawByteMask[0] | st.NormByteMask[0]
	if mask&target != target {
		return false
	}
	if mask&pair != 0 {
		return true
	}
	canHaveHidden := !st.SingleLayerURL || st.HighBytes != 0 || st.NormHighBytes != 0 ||
		st.Backslashes != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0
	return canHaveHidden && (st.Backslashes >= 4 || (st.HasDecoded && st.RawByteMask[0]&(1<<'%') != 0))
}

func evalMorphemeIsland(c *ragel.ActionCtx, s *morphemeStreamState) {
	if c.Track() != ragel.TrackRaw {
		return
	}
	n := c.TrackLen()
	st := c.Stats()
	if n < 3 || n > 4096 || st.HasFences {
		return
	}
	m := st.RawByteMask
	t := st.RawTrim
	if !morphemeL0Candidate(n, &t, &m, st.Spaces) {
		return
	}
	hasPct := m[0]&(1<<'%') != 0
	if !hasPct && st.Ctrls >= 2 && st.HighBytes >= 4 {
		return
	}
	buf := c.Lookbehind(n)
	if len(buf) != n {
		return
	}

	// Select input mode and single-view fast-path cleanly:
	// - Pure unescaped ASCII runs ModeHTTPField + SingleView (half the workspace cost).
	// - Percent/plus-encoded fields run ModeForm.
	// - JSON backslash-escaped values without percent/entity escapes run ModeJSON.
	hasPlusNoSpace := m[0]&(1<<'+') != 0 && m[0]&(1<<' ') == 0
	hasBackslash := m[1]&(1<<('\\'-64)) != 0
	hasRawBackslashOrEnt := hasBackslash || (m[0]&(1<<'&') != 0 && m[0]&(1<<';') != 0)
	hasEscOrHigh := hasPct || hasPlusNoSpace || m[0]&(1<<'&') != 0 || hasBackslash || m[2]|m[3] != 0
	mode := morpheme.ModePayload
	singleView := false
	if !hasEscOrHigh {
		mode = morpheme.ModeHTTPField
		singleView = true
	} else if (hasPct || hasPlusNoSpace) && !hasRawBackslashOrEnt {
		mode = morpheme.ModeForm
	}

	// Pre-L1 O(1) gate evaluation.
	g := computeMorphemeGate(c, s.spec, n, st)

	// Pre-L1 Zero-Workspace JSON fast certification: when a raw `{...}` JSON object
	// has no non-JSON-safe structural or predicate cue, certify unique keys & shallow
	// depth directly via islandJSONKeys.Project BEFORE invoking BeginField / igniteL1ASCII.
	if g.members && !hasEscOrHigh && t.FirstByte == '{' && t.LastByte == '}' &&
		!c.HasAnyChain() && st.HexUniEsc == 0 && st.HTMLEntCount == 0 &&
		!g.message && !g.counted && !g.mapping && !g.markup && !g.tagged &&
		!g.memberWrite && !g.prop && !g.relative && !g.template && !g.linePair &&
		!g.binding && !g.escaped && !g.networkFile && !g.transfer && !g.indexed &&
		!g.htmlMarkup && !g.memberCall && !g.ctrlDelim &&
		!c.Flag(s.spec.flags.ssTrigUpload) && !c.Flag(s.spec.flags.morphemeTmplCue) &&
		c.Reg(s.spec.regs.attributeEnd) == 0 &&
		m[0]&((1<<'<')|(1<<'(')) == 0 && m[1]&(1<<('`'-64)) == 0 {
		noDup, shallowOK := checkJSONDuplicateKeysAndDepthL2(islandJSONKeys.Project(buf, false), true)
		if noDup && (shallowOK || !g.deep) {
			return
		}
	}

	// L1 Micro-DFA ignition (reuses s.lexBuf / s.lexWork -> 0 heap allocs).
	words := islandIdentifiers.BeginField(buf, 0, ragel.RunIndex{}, &s.lexBuf, &s.lexWork)
	if g.members && !hasPct && !hasPlusNoSpace && t.FirstByte == '{' && t.LastByte == '}' {
		words.RequestJSONKeys(islandJSONKeys, false)
	}
	var lit LampMask
	if hasEscOrHigh {
		lit = igniteL1Symbols(buf, mode, nil, &words)
	} else {
		lit = igniteL1ASCII(buf, &words)
	}

	// Clear L1 lamps that have no consumer here or fire noisily on ordinary syntax:
	// - LampGraphQLSelect has no GraphQL decider in evalMorphemeIsland.
	// - LampServiceURL is lit by QuerySeparator on every `a=1&b=2`; re-admitted strictly by binding/escaped.
	lit &^= LampBit(LampGraphQLSelect) | LampBit(LampServiceURL)

	// Intersect L1 predicate lamps with O(1) islandGate (matching v0.4.2 L1 & gate
	// contract) so benign prose `foo(bar)`, `-flag`, `#tag`, `a=1&a=2` stay dark.
	if !g.predicate {
		lit &^= LampBit(LampSQLPredicate) | LampBit(LampSQLProjection) | LampBit(LampQuotedSeq)
	}
	if !g.predicate && !g.shell {
		if lit.Has(LampShellDispatch) && (m[0]|st.NormByteMask[0])&(1<<'&') != 0 &&
			st.RawMaxBracketNest == 0 && (m[0]|st.NormByteMask[0])&(1<<'('|1<<')'|1<<'<'|1<<'\n'|1<<'\r') == 0 &&
			countByteSlice(buf, '&') >= 2 {
			g.shell = true
		} else {
			lit &^= LampBit(LampShellDispatch)
		}
	}
	if !g.htmlMarkup {
		lit &^= LampBit(LampHTMLMarkup)
	}
	if !g.memberCall && !g.predicate {
		lit &^= LampBit(LampJSMemberCall)
	}
	if !g.indexed {
		lit &^= LampBit(LampNoSQLOp)
	}
	if !g.deep {
		lit &^= LampBit(LampBracketOverflow)
	}

	// Guard LampCtrlDelimPred against benign literal '%' (e.g. "50%"), whitespace %09/%0a/%0d,
	// valid UTF-8 continuation bytes %80..%9f, and GBK non-SQL text.
	if lit.Has(LampCtrlDelimPred) && (!g.ctrlDelim || !hasCtrlOrPctCtrlBytes(buf, st)) {
		lit &^= LampBit(LampCtrlDelimPred)
	}

	// Structural lamps using finalized raw + decoded StreamStats (PostDecodeEOF).
	counted := g.counted
	comb0 := m[0] | st.NormByteMask[0]
	mapping := g.mapping || (n <= 3*morpheme.MaxLayoutBytes && c.Flag(s.spec.flags.ssTrigUpload) &&
		(comb0&(1<<' '|1<<'\t'|1<<'='|1<<'<'|1<<'\n'|1<<'+') != 0 || hasPct || hasBackslash) &&
		comb0&(1<<'.'|1<<'/'|1<<':') != 0)
	markup := lit.Has(LampStylesheetXML) || g.markup
	const evasionLead3 uint64 = (1 << (0xc2 & 63)) | (1 << (0xc3 & 63)) | (1 << (0xe2 & 63)) | (1 << (0xe3 & 63)) | (1 << (0xef & 63))
	evasionWide := (st.HighBytes > 0 || (st.HasDecoded && st.NormHighBytes > 0)) &&
		(!st.ValidUTF8 || (st.HasDecoded && !st.NormValidUTF8) || st.EvasionUnicodeHits > 0 || st.LatinFoldHits > 0 ||
			((m[3]|st.NormByteMask[3])&evasionLead3) != 0)
	comb1 := m[1]
	if st.HasDecoded && st.NormLen > 0 {
		comb1 |= st.NormByteMask[1]
	}
	singleLayerKnown := !evasionWide && !hasBackslash && st.HexUniEsc == 0 && st.HTMLEntCount == 0 && (!hasPct || st.SingleLayerURL)
	tagged := n <= 3*morpheme.MaxLayoutBytes && (g.tagged || (lit.Has(LampTaggedCall) && (comb0&(1<<'!') != 0 || !singleLayerKnown)))
	if tagged && singleLayerKnown {
		low1 := comb1 | ((comb1 & 0x07fffffe) << 32)
		const jsFuncLetters = (uint64(1) << ('j' - 64)) | (uint64(1) << ('s' - 64)) | (uint64(1) << ('f' - 64)) |
			(uint64(1) << ('u' - 64)) | (uint64(1) << ('n' - 64)) | (uint64(1) << ('c' - 64)) |
			(uint64(1) << ('t' - 64)) | (uint64(1) << ('i' - 64)) | (uint64(1) << ('o' - 64))
		if comb0&(1<<'!') == 0 || low1&jsFuncLetters != jsFuncLetters {
			tagged = false
		}
	}
	if !tagged && comb1&(1<<('`'-64)) == 0 && singleLayerKnown {
		lit &^= LampBit(LampTaggedCall)
	}
	var memberWrite, prop bool
	if (lit.Has(LampMemberWrite) && g.memberWrite) || g.prop {
		hasMemberCue := hasMemberWriteCueSlice(buf) || evasionWide || hasBackslash || st.HexUniEsc > 0 || st.HTMLEntCount > 0
		if !hasMemberCue && hasPct && n <= 4096 {
			var dec [4096]byte
			k := unescapePctFormInto(dec[:], buf)
			hasMemberCue = hasMemberWriteCueSlice(dec[:k])
		}
		memberWrite = lit.Has(LampMemberWrite) && g.memberWrite && hasMemberCue
		prop = g.prop && hasMemberCue
	}
	if !memberWrite && !prop {
		lit &^= LampBit(LampMemberWrite)
	}
	relative := (lit.Has(LampRelativePath) && g.relative) || morphemeRelativeRaw(n, t, m)
	if !relative {
		lit &^= LampBit(LampRelativePath)
	}
	// Trust L1's exact 2-byte template transitions ({{, {%, ${, #{, %{, <%, <#).
	interp := lit.HasAny(LampBit(LampTemplateTag)|LampBit(LampTemplateExpr)) || morphemeInterpolationRaw(n, t, m)
	linePair := morphemeLinePairExact(buf, st)
	binding := g.binding && hasBindingRedirectCue(buf)
	message := g.message
	escaped := g.escaped
	networkFile := g.networkFile
	transfer := g.transfer && morphemeTransferExact(buf, st)
	if transfer && mode == morpheme.ModeHTTPField {
		mode = morpheme.ModePayload
		singleView = false
	}
	members := g.members || (lit.Has(LampJSONMembers) && ((t.FirstByte == '{' && t.LastByte == '}') ||
		(st.HasDecoded && st.NormTrim.FirstByte == '{' && st.NormTrim.LastByte == '}')))
	if !members && !message {
		lit &^= LampBit(LampJSONMembers)
	}
	indexed := lit.Has(LampNoSQLOp) && g.indexed
	relay := n <= 3*morpheme.MaxLayoutBytes && lit.Has(LampJSMemberCall) && (memberCallShape(t, m) || (st.HasDecoded && memberCallShape(st.NormTrim, st.NormByteMask)))

	if counted || mapping {
		lit |= LampBit(LampCountedMap)
	}
	if markup {
		lit |= LampBit(LampStylesheetXML)
	}
	if tagged {
		lit |= LampBit(LampTaggedCall)
	}
	if prop {
		lit |= LampBit(LampMemberWrite)
	}
	if relative || networkFile {
		lit |= LampBit(LampRelativePath)
	}
	if interp {
		lit |= LampBit(LampTemplateExpr)
	}
	if linePair {
		lit |= LampBit(LampEscapedLinePair)
	}
	if binding || escaped {
		lit |= LampBit(LampServiceURL)
	}
	if message {
		lit |= LampBit(LampJSONMembers)
	}
	if transfer {
		lit |= LampBit(LampTextTransfer)
	}
	if members {
		lit |= LampBit(LampJSONMembers)
	}
	if lit == 0 {
		return
	}

	// Switch JSON-escaped or raw Apache RewriteCond/mapping values cleanly:
	// - When mapping has real URL percent-encoding or '+'-as-space (without JSON \n breaks),
	//   use ModeForm even if regex patterns contain literal `\.` backslashes.
	// - When linePair/mapping has backslash escapes and no real %XX URL encoding (even if
	//   Apache `%{REQUEST_URI}` contains literal `%`), use ModeJSON.
	// - When mapping has literal `%` (e.g. `%{REQUEST_URI}`) without real %XX, '+', or `\`,
	//   use ModeHTTPField + SingleView so ModeForm does not reject literal `%{`.
	if mapping {
		if (st.URLEncBytes > 0 || hasPlusNoSpace) && !hasJSONLineBreakBytes(buf) {
			mode = morpheme.ModeForm
			singleView = false
		} else if hasBackslash && st.URLEncBytes == 0 && m[0]&(1<<'&') == 0 {
			mode = morpheme.ModeJSON
			singleView = false
		} else if !hasBackslash && st.URLEncBytes == 0 && !hasPlusNoSpace && m[0]&(1<<'&') == 0 && m[2]|m[3] == 0 {
			mode = morpheme.ModeHTTPField
			singleView = true
		}
	} else if mode == morpheme.ModePayload && hasBackslash && st.URLEncBytes == 0 && m[0]&(1<<'&') == 0 && linePair {
		mode = morpheme.ModeJSON
	}

	// L2 Zero-Workspace JSON duplicate-key & shallow-depth fast certification:
	// certifies both raw JSON objects and URL-encoded single-layer JSON objects
	// in ~50 ns without touching Workspace.
	const jsonClosedStringSafeLamps LampMask = (1 << LampJSONMembers) | (1 << LampBracketOverflow) |
		(1 << LampSQLPredicate) | (1 << LampSQLProjection) | (1 << LampQuotedSeq) | (1 << LampShellDispatch) |
		(1 << LampHypothesis2x)
	noOtherStruct := !message && !counted && !mapping && !markup && !tagged &&
		!memberWrite && !prop && !relative && !interp && !linePair && !binding && !escaped &&
		!networkFile && !transfer && !relay && !indexed
	membersOnly := members && noOtherStruct &&
		(lit&^(LampBit(LampJSONMembers)|LampBit(LampBracketOverflow))) == 0
	jsonSafeOnly := members && noOtherStruct && (lit&^jsonClosedStringSafeLamps) == 0
	if (membersOnly || jsonSafeOnly) && !c.HasAnyChain() &&
		!evasionWide && st.HexUniEsc == 0 && st.HTMLEntCount == 0 {
		if !hasPct && !hasPlusNoSpace && t.FirstByte == '{' && t.LastByte == '}' {
			noDup, shallowOK := checkJSONDuplicateKeysAndDepthL2(words.JSONKeys(islandJSONKeys, buf, false))
			if noDup && (shallowOK || !lit.Has(LampBracketOverflow)) {
				return
			}
		} else if hasPct && st.HasDecoded && st.NormLen > 0 && st.SingleLayerURL &&
			st.NormTrim.FirstByte == '{' && st.NormTrim.LastByte == '}' && n <= 4096 {
			var dec [4096]byte
			k := unescapePctFormInto(dec[:], buf)
			if k > 0 && dec[0] == '{' && dec[k-1] == '}' {
				noDup, shallowOK := checkJSONDuplicateKeysAndDepthL2(islandJSONKeys.Project(dec[:k], false), true)
				if noDup && (shallowOK || !lit.Has(LampBracketOverflow)) {
					return
				}
			}
		}
	}

	// L3/L4 Workspace reduction (reuses s.ws per lane -> 0 steady-state allocs).
	if s.ws == nil {
		s.ws = morpheme.NewWorkspace()
	}
	w := s.ws
	needLayout := mapping || markup || relay || tagged || prop || networkFile
	needLangObs := lit.HasAny(PredicateLampsMask) || counted || transfer || escaped || binding
	req := morpheme.FieldRequest{
		Words:          &words,
		SingleView:     singleView,
		Transfer:       transfer,
		Operand:        binding || escaped,
		Columns:        mapping,
		Layout:         needLayout,
		Pair:           linePair,
		ActiveGrammars: LampsToActiveGrammars(lit, needLangObs),
	}
	w.ReduceField(buf, mode, req)

	formModeFlag := int32(0)
	if mode == morpheme.ModeForm && hasPct {
		formModeFlag = morphemeBitFromFormMode
	}
	spec := s.spec
	if w.Status.HasOverflow() {
		if w.Status&morpheme.StatusInvalidEncoding == 0 &&
			((w.Status&morpheme.StatusOverflowDepth != 0 && st.RawMaxBracketNest >= morpheme.MaxExprStackDepth) ||
				(!membersOnly && !jsonSafeOnly && w.Status&(morpheme.StatusOverflowViews|morpheme.StatusOverflowBytes) != 0)) {
			c.SetReg(spec.regs.morphemeDecision, morphemeBitOverflow|formModeFlag)
		}
		return
	}
	if w.Status.IsIncomplete() {
		return
	}
	emit := func(d islandDecision, extra int32) {
		if !d.recover || d.family == "" || d.end <= d.start || int(d.end) > n {
			return
		}
		packed := packMorphemeDecision(d, extra|formModeFlag)
		if packed == 0 {
			return
		}
		c.SetReg(spec.regs.morphemeDecision, packed)
		c.SetReg(spec.regs.morphemeSpanStart, int32(d.start))
		c.SetReg(spec.regs.morphemeSpanEnd, int32(d.end))
	}

	if counted {
		if d := countedDecision(w, n); d.recover {
			emit(d, morphemeBitRelation|morphemeBitFromCounted)
			return
		}
	}
	if (c.UnfencedHits(spec.ids.protoFormat) > 0 || (st.HasDecoded && c.Scratch().TrackUnfencedHits(ragel.TrackDecoded, spec.ids.protoFormat) > 0)) &&
		memberLabels(w) {
		c.SetFlag(spec.flags.recordLabelBenign)
	}

	var trace *familyTrace
	if w.Status&morpheme.StatusInvalidEncoding != 0 {
		if seen, balanced := w.DocumentFences(); !seen && balanced {
			if g, ok := w.ControlDelimitedPredicate(); ok && boundNumeric(&g) {
				if label, p := trace.predictIsland(w); label == ClassSQLi && p > .5 {
					emit(islandDecision{
						family: label, strength: p,
						start: g.Head.RawStart, end: g.Head.RawEnd,
						decoded: true, recover: true, contextual: true,
					}, morphemeBitControlDelim)
				}
			}
		}
		return
	}

	seen, balanced := w.DocumentFences()
	if !balanced {
		return
	}

	// 1. Primary semantic island decisions (SQLi / XSS / CMDi / etc.).
	if lit.HasAny(PredicateLampsMask | LampBit(LampNoSQLOp) | LampBit(LampBracketOverflow)) {
		if d := trace.islandDecisionFor(w); d.recover {
			emit(d, 0)
			return
		}
	}

	if seen {
		return
	}

	// 2. Active attribute XSS corroborated by TrackRaw attributeEnd register.
	if attrEnd := int(c.Reg(spec.regs.attributeEnd)); attrEnd > 0 {
		attrStart := int(c.Reg(spec.regs.attributeStart))
		if attrStart >= 0 && attrEnd > attrStart && attrEnd <= n {
			for _, b := range w.EffectiveLiteralBindings() {
				if attrStart == int(b.RawStart) && attrEnd > int(b.ValueStart) && attrEnd < int(b.RawEnd) && executableAttribute(&b) {
					if label, p := trace.predictRelation(w); label == ClassXSS && p > .5 {
						emit(islandDecision{
							start: b.RawStart, end: b.RawEnd,
							decoded: b.View != morpheme.ViewRaw,
							recover: true, family: label, strength: p,
						}, 0)
						return
					}
					break
				}
			}
		}
	}

	// 3. Structural / relational productions.
	if relay {
		if d := scriptRelay(w); d.recover {
			emit(d, morphemeBitRelation)
			return
		}
	}
	if networkFile {
		if d := networkLibrary(w); d.recover {
			emit(d, morphemeBitRelation|morphemeBitNeedsFileKey)
			return
		}
	}
	if markup {
		if d := stylesheetReference(w); d.recover {
			emit(d, morphemeBitRelation)
			return
		}
	}
	if tagged {
		if d := taggedCallableDecision(w); d.recover {
			emit(d, morphemeBitRelation)
			return
		}
	}
	if mapping {
		if d := mappedExtension(w); d.recover {
			emit(d, morphemeBitRelation|morphemeBitNeedsUploadPair)
			return
		}
	}
	if binding {
		if d := routeReference(w, nil); d.recover {
			emit(d, morphemeBitRelation)
			return
		}
	}
	if indexed {
		if d := assignmentDecision(w); d.recover {
			emit(d, 0)
			return
		}
	}
	if memberWrite || prop {
		if d := memberWriteDecision(w); d.recover {
			emit(d, morphemeBitRelation|morphemeBitFromMemberWrite)
			return
		}
	}
	if relative {
		if d := relativeDecision(w, 0); d.recover {
			emit(d, morphemeBitRelation)
			return
		}
	}
	if linePair {
		if binding || escaped {
			w.ReduceField(buf, mode, morpheme.FieldRequest{
				Words:          &words,
				Pair:           true,
				ActiveGrammars: LampsToActiveGrammars(LampBit(LampEscapedLinePair), false),
			})
		}
		if d := splitReference(w); d.recover {
			emit(d, morphemeBitRelation)
			return
		}
	}
	if members {
		if d := recordConflict(w); d.recover {
			emit(d, 0)
			return
		}
	}
	if message {
		if d := messageConflict(w); d.recover {
			emit(d, morphemeBitRelation|morphemeBitFromMessage)
			return
		}
	}
	if interp {
		if d := trace.interpolationDecision(w); d.recover {
			emit(d, morphemeBitRelation|morphemeBitFromInterp)
			return
		}
	}
	if lit.HasAny(LampBit(LampTemplateExpr) | LampBit(LampTemplateTag) | LampBit(LampJSMemberCall)) {
		if d := trace.applicationDecision(w); d.recover {
			emit(d, morphemeBitRelation|morphemeBitFromInterp)
			return
		}
	}
	if escaped {
		if d := trace.requestRelation(w); d.recover {
			emit(d, morphemeBitRelation|morphemeBitFromMessage)
			return
		}
	}
	// Transfer runs last because ReduceTextTransfer reuses workspace lanes.
	if transfer {
		if d := trace.transferDecision(w, uint32(n)); d.recover {
			emit(d, 0)
			return
		}
	}
}

func (m *docContextModule) morphemeStreamRules(b *ragel.Builder) {
	f := &m.spec.flags
	f.morphemeTmplCue = b.ObservationFlag()
	f.morphemeProtoCue = b.ObservationFlag()

	trMask := ragel.TrackMaskRaw | ragel.TrackMaskDecoded
	// Exact 2-byte template transitions.
	b.RuleFlag(f.morphemeTmplCue, b.GuardTrack(trMask, b.GuardOffsetBelow(4096, ciLitGroup(b,
		"{{", "{%", "${", "#{", "%{", "<%", "<#",
	))))
	// Exact member-write / property-binding receiver stems.
	b.RuleFlag(f.morphemeProtoCue, b.GuardTrack(trMask, b.GuardOffsetBelow(4096, ciLitGroup(b,
		"__proto__",
		"prototype.", "prototype[", "prototype]", `prototype"`, "prototype'", "prototype:",
		"constructor.", "constructor[", "constructor]", `constructor"`, "constructor'", "constructor:",
		"classloader.", "classloader[", "classloader]",
	))))

	m.spec.regs.morphemeDecision = b.Reg("morpheme_decision")
	m.spec.regs.morphemeSpanStart = b.Reg("morpheme_span_start")
	m.spec.regs.morphemeSpanEnd = b.Reg("morpheme_span_end")
	m.spec.subs.morphemeIsland = b.RegisterTrackState("morpheme_island", true, func() ragel.TrackState {
		return &morphemeStreamState{spec: m.spec}
	})
}
