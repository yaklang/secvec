package secvec

import (
	"unicode"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

type scalarStreamState struct {
	spec      *embedRulesSpec
	scratch   [16384]byte
	mbScratch [16416]byte
}

func (s *scalarStreamState) Reset()                           {}
func (s *scalarStreamState) EOFOnly() bool                    { return true }
func (s *scalarStreamState) ReuseUnchangedRegionReset() bool  { return true }
func (s *scalarStreamState) Step(*ragel.ActionCtx, byte) bool { return false }

const (
	scalarBehNone int32 = iota
	scalarBehCallback
	scalarBehCommand
	scalarBehTemplateProbe
	scalarBehSQL
	scalarBehExternalEntity
	scalarBehSystemPath
	scalarBehActiveMarkup
	scalarBehServerScript
	scalarBehDeserialization
	scalarBehSSRF
	scalarBehAuthTamper
	scalarBehOpenRedirect
	scalarBehQueryOperator
	scalarBehHeaderBoundary
	scalarBehJSONParser
	scalarBehFileUpload
	scalarBehHPP
	scalarBehEmbeddedSmuggling
)

// scalarFoldAllowedLeadMask3 is the exact bitmask of UTF-8 lead bytes [0xc0..0xff]
// that have at least one mapped codepoint in scalarFoldPlan.
var scalarFoldAllowedLeadMask3 = compileScalarFoldLeadMask()

func compileScalarFoldLeadMask() uint64 {
	var m uint64
	mark := func(r rune) {
		var buf [4]byte
		if n := utf8.EncodeRune(buf[:], r); n >= 2 && buf[0] >= 0xc0 {
			m |= uint64(1) << (buf[0] - 192)
		}
	}
	markRange := func(lo, hi rune) {
		for r := lo; r <= hi; r++ {
			mark(r)
		}
	}
	markRange(0x80, 0x9f)
	mark(0xad)
	mark(0x180e)
	markRange(0x300, 0x36f)
	markRange(0x200b, 0x200f)
	markRange(0x202a, 0x202e)
	markRange(0x2060, 0x2069)
	mark(0xfe0f)
	mark(0xfeff)
	mark(0xe0001)
	markRange(0x1d400, 0x1d6a3)
	markRange(0x1d7ce, 0x1d7ff)
	for _, r := range "ΑαАаСсΕЕеΙιІіİıKΜМΝνΟОοоΡРрЅѕſΤТΧХх⁄∕。｡․" {
		mark(r)
	}
	for _, s := range unicode.White_Space.R16 {
		for r := rune(s.Lo); r <= rune(s.Hi); r += rune(s.Stride) {
			if r >= utf8.RuneSelf {
				mark(r)
			}
		}
	}
	for _, s := range unicode.White_Space.R32 {
		for r := rune(s.Lo); r <= rune(s.Hi); r += rune(s.Stride) {
			if r >= utf8.RuneSelf {
				mark(r)
			}
		}
	}
	markRange(0xff01, 0xff5e)
	markRange(0xfe50, 0xfe6b)
	markRange(0xfb00, 0xfb06)
	return m
}

func hasHexOrUniEscape(buf []byte) bool {
	for i := 0; i+3 < len(buf); i++ {
		if buf[i] != '\\' {
			continue
		}
		c := buf[i+1]
		if (c == 'x' || c == 'X') && isHexChar(buf[i+2]) && isHexChar(buf[i+3]) {
			return true
		}
		if (c == 'u' || c == 'U') && i+5 < len(buf) &&
			isHexChar(buf[i+2]) && isHexChar(buf[i+3]) && isHexChar(buf[i+4]) && isHexChar(buf[i+5]) {
			return true
		}
	}
	return false
}

func hasPctOrUniBytes(buf []byte) bool {
	for i := 0; i+2 < len(buf); i++ {
		if buf[i] != '%' {
			continue
		}
		if isHexChar(buf[i+1]) && isHexChar(buf[i+2]) {
			return true
		}
		if (buf[i+1] == 'u' || buf[i+1] == 'U') && i+5 < len(buf) &&
			isHexChar(buf[i+2]) && isHexChar(buf[i+3]) && isHexChar(buf[i+4]) && isHexChar(buf[i+5]) {
			return true
		}
	}
	return false
}

func canScalarFoldMask(n int, m *[4]uint64) bool {
	return n >= 4 && n <= maxNumericView &&
		(m[0]&foldRareGateM0 != 0 || (m[2] != 0 && m[3] == 0) || m[3]&(scalarFoldAllowedLeadMask3|(uint64(1)<<(0xe5-192))) != 0)
}

func scalarBehCode(family string) int32 {
	switch family {
	case ClassSSTI, ClassJNDI:
		return scalarBehTemplateProbe
	case ClassSQLi:
		return scalarBehSQL
	case ClassCMDi:
		return scalarBehCommand
	case ClassXSS:
		return scalarBehActiveMarkup
	case ClassAuthTamper:
		return scalarBehAuthTamper
	case ClassSSRF:
		return scalarBehSSRF
	case ClassOpenRedirect:
		return scalarBehOpenRedirect
	case ClassCRLF:
		return scalarBehHeaderBoundary
	case ClassNoSQLiLDAPi:
		return scalarBehQueryOperator
	case ClassPathTraversal:
		return scalarBehSystemPath
	case ClassCodeWebShell:
		return scalarBehServerScript
	case ClassFileUpload:
		return scalarBehFileUpload
	case ClassJSONParser:
		return scalarBehJSONParser
	case ClassHPP:
		return scalarBehHPP
	case ClassDeserialization:
		return scalarBehDeserialization
	case ClassXXE:
		return scalarBehExternalEntity
	case ClassHTTPSmuggling:
		return scalarBehEmbeddedSmuggling
	case ClassReconScanner:
		return scalarBehCallback
	}
	return scalarBehNone
}

func scalarBehFamily(code int32) string {
	switch code {
	case scalarBehCallback:
		return ClassReconScanner
	case scalarBehCommand:
		return ClassCMDi
	case scalarBehTemplateProbe:
		return ClassSSTI
	case scalarBehSQL:
		return ClassSQLi
	case scalarBehExternalEntity:
		return ClassXXE
	case scalarBehSystemPath:
		return ClassPathTraversal
	case scalarBehActiveMarkup:
		return ClassXSS
	case scalarBehServerScript:
		return ClassCodeWebShell
	case scalarBehDeserialization:
		return ClassDeserialization
	case scalarBehSSRF:
		return ClassSSRF
	case scalarBehAuthTamper:
		return ClassAuthTamper
	case scalarBehOpenRedirect:
		return ClassOpenRedirect
	case scalarBehQueryOperator:
		return ClassNoSQLiLDAPi
	case scalarBehHeaderBoundary:
		return ClassCRLF
	case scalarBehJSONParser:
		return ClassJSONParser
	case scalarBehFileUpload:
		return ClassFileUpload
	case scalarBehHPP:
		return ClassHPP
	case scalarBehEmbeddedSmuggling:
		return ClassHTTPSmuggling
	}
	return ""
}

const (
	scalarRareM0 = (1 << 0) | (1 << 8) | (1 << '\t') | (1 << '\n') | (1 << '\v') | (1 << '\f') | (1 << '\r') |
		(1 << 0x1b) | (1 << '$') | (1 << '\'') | (1 << '<') | (1 << '>')
	scalarRareM1    = (1 << ('\\' - 64)) | (1 << ('^' - 64)) | (1 << ('`' - 64))
	scalarDecCoreM0 = scalarRareM0 | (1 << '"') | (1 << ';') | (1 << '(') | (1 << ')') | (1 << '&') | (1 << '*') |
		(1 << '!') | (1 << '%') | (1 << ':') | (1 << '=') | (1 << '?') | (1 << '+')
	scalarDecM0 = scalarDecCoreM0 | (1 << ' ') | (1 << '/')
	scalarDecM1 = scalarRareM1 | (1 << ('|' - 64)) | (1 << ('{' - 64)) | (1 << ('}' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64))
	// Strict mask for TrackDecoded-only scalarDecodedProve: excludes plain URL/KV
	// delimiters (':', '=', '?', '&', '+', '%') that appear on benign percent-decoded
	// query/cookie/referer values without any active scalar proof syntax.
	scalarDecStrictM0 = scalarRareM0 | (1 << '"') | (1 << ';') | (1 << '(') | (1 << ')') | (1 << '*') | (1 << '!')
	scalarDecStrictM1 = scalarDecM1
)

func scalarRareByteMask(m *[4]uint64) bool {
	return m[0]&scalarRareM0 != 0 || m[1]&scalarRareM1 != 0 || m[2]|m[3] != 0
}

func scalarDecCoreByteMask(m *[4]uint64) bool {
	return m[0]&scalarDecCoreM0 != 0 || m[1]&scalarDecM1 != 0 || m[2]|m[3] != 0
}

func scalarDecByteMask(m *[4]uint64) bool {
	return m[0]&scalarDecM0 != 0 || m[1]&scalarDecM1 != 0 || m[2]|m[3] != 0
}

func scalarDecStrictByteMask(m *[4]uint64) bool {
	return m[0]&scalarDecStrictM0 != 0 || m[1]&scalarDecStrictM1 != 0 || m[2]|m[3] != 0
}

type scalarProveRareState struct {
	spec    *embedRulesSpec
	scratch [maxProofBytes]byte
}

func (s *scalarProveRareState) Reset()                           {}
func (s *scalarProveRareState) EOFOnly() bool                    { return true }
func (s *scalarProveRareState) ReuseUnchangedRegionReset() bool  { return true }
func (s *scalarProveRareState) Step(*ragel.ActionCtx, byte) bool { return false }
func (s *scalarProveRareState) OnEOF(c *ragel.ActionCtx) {
	evalScalarProveRare(c, s.spec, false, s.scratch[:0])
}

type scalarDecodedProveState struct {
	spec    *embedRulesSpec
	scratch [maxProofBytes]byte
}

func (s *scalarDecodedProveState) Reset()                           {}
func (s *scalarDecodedProveState) EOFOnly() bool                    { return true }
func (s *scalarDecodedProveState) ReuseUnchangedRegionReset() bool  { return true }
func (s *scalarDecodedProveState) Step(*ragel.ActionCtx, byte) bool { return false }
func (s *scalarDecodedProveState) OnEOF(c *ragel.ActionCtx) {
	evalScalarDecodedProve(c, s.spec, s.scratch[:0])
}

type scalarBase64ProveState struct {
	spec      *embedRulesSpec
	varReader ragel.VariantReader
}

func (s *scalarBase64ProveState) Reset()                           {}
func (s *scalarBase64ProveState) EOFOnly() bool                    { return true }
func (s *scalarBase64ProveState) ReuseUnchangedRegionReset() bool  { return true }
func (s *scalarBase64ProveState) Step(*ragel.ActionCtx, byte) bool { return false }
func (s *scalarBase64ProveState) OnEOF(c *ragel.ActionCtx) {
	evalScalarBase64Prove(c, s)
}

func evalScalarDecodedProve(c *ragel.ActionCtx, spec *embedRulesSpec, scratch []byte) {
	fl := &spec.flags
	if c.Track() != ragel.TrackDecoded || c.Reg(spec.regs.scalarProofBehavior) != 0 ||
		c.Flag(fl.scalarProofHit) || c.Flag(fl.inertXMLDoc) || c.Flag(fl.inertHTMLDoc) ||
		c.Flag(fl.inertHTMLExact) || c.Flag(fl.inertLineDoc) || c.Flag(fl.recordTextBenign) {
		return
	}
	n := c.TrackLen()
	if n < 3 || n > 16384 {
		return
	}
	st := c.Stats()
	if st.HasFences {
		return
	}
	mask := &st.NormByteMask
	if n > maxProofBytes {
		fb := st.NormTrim.FirstByte
		if fb != '{' && fb != '[' {
			return
		}
		b := c.Lookbehind(min(n, 8192))
		if len(b) >= 32 {
			tb := trimScalar(b)
			if len(tb) >= 32 && (tb[0] == '{' || tb[0] == '[') {
				if p := (*quoteIndex)(nil).scan(tb, true, true, true, mask); p.family != "" {
					if beh := scalarBehCode(p.family); beh != 0 {
						c.SetReg(spec.regs.scalarProofBehavior, beh)
						c.SetFlag(spec.flags.scalarProofHit)
					}
				}
			}
		}
		return
	}
	if !scalarDecByteMask(mask) && st.HexUniEsc == 0 && st.EvasionUnicodeHits == 0 {
		return
	}
	b := c.Lookbehind(maxProofBytes)
	if len(b) != n {
		return
	}
	facts := evidenceFromCtx(c, n)
	if p := proveScalarFull(b, mask, c, facts, true, false, scratch); p.family != "" {
		if beh := scalarBehCode(p.family); beh != 0 {
			if p.family == ClassOpenRedirect && p.chain != "embedded_referer_spoof" && p.chain != "embedded_oss_referer_spoof" {
				flags := navNoSameOriginFlag(p.chain, b)
				if p.chain == "folded_navigation" || hasEvasionUTF8Bytes(mask) {
					flags = 0
				} else if p.chain == "relative_authority" || p.chain == "protocol_relative" || p.chain == "protocol_relative_redirect" {
					flags |= 0x100
					if !isStaticResourceTailStream(b) {
						flags |= 0x400
					}
				}
				c.SetReg(spec.regs.scalarNavBehavior, scalarBehOpenRedirect|flags)
			} else {
				c.SetReg(spec.regs.scalarProofBehavior, beh)
			}
			c.SetFlag(spec.flags.scalarProofHit)
		}
	}
}

func evalScalarBase64Prove(c *ragel.ActionCtx, s *scalarBase64ProveState) {
	spec := s.spec
	fl := &spec.flags
	if c.Track() != ragel.TrackBase64 || c.Reg(spec.regs.scalarProofBehavior) != 0 || c.Flag(fl.scalarProofHit) {
		return
	}
	n := c.TrackLen()
	if n < 3 || n > maxProofBytes {
		return
	}
	st := c.Stats()
	if st.HasFences || st.BytesTotal > 6144 {
		return
	}
	b := c.Lookbehind(maxProofBytes)
	if len(b) != n {
		return
	}
	m := computeBytePresenceMask(b)
	tb := trimScalar(b)
	printable := fieldplan.ScalarTransfers().Allows(&m)
	if !printable {
		// Non-printable decoded Base64 cannot satisfy ScalarTransfers().Allows,
		// so only evalBase64PeelLayers (Path B1) can fire.
		if beh := evalBase64VariantFallback(s, c, tb, &m); beh != 0 {
			c.SetReg(spec.regs.scalarProofBehavior, beh&0xff)
			c.SetFlag(fl.scalarProofHit)
		}
		return
	}
	// Fast-skip clean JSON objects (e.g. JWT headers {"alg":"RS256","typ":"JWT"})
	// containing no syntax/escape punctuation, no {{ template, no quoted >=12B
	// Base64 span, no Pass-1 httpExecutable cue, and no standalone deser gadget letters.
	const (
		b64CleanSyntaxM0 = (1 << '<') | (1 << '>') | (1 << '\'') | (1 << ';') | (1 << '&') | (1 << '$') |
			(1 << '(') | (1 << ')') | (1 << '%') | (1 << '#') | (1 << '!') | (1 << '*') | (1 << '=') |
			(1 << '/') | (1 << '\n') | (1 << '\r') | (1 << '\t') | (1 << ' ')
		b64CleanSyntaxM1 = (1 << ('\\' - 64)) | (1 << ('`' - 64)) | (1 << ('|' - 64)) | (1 << ('@' - 64)) |
			(1 << ('^' - 64)) | (1 << ('~' - 64)) | (1 << ('_' - 64))
	)
	if len(tb) >= 2 && tb[0] == '{' && tb[len(tb)-1] == '}' &&
		m[0]&b64CleanSyntaxM0 == 0 && m[1]&b64CleanSyntaxM1 == 0 && !maskHas(&m, '.') &&
		!c.Flag(fl.httpExecutable) &&
		!(maskLetter(&m, 'a') && maskLetter(&m, 'c') && maskLetter(&m, 'e') && maskLetter(&m, 'd') && maskHas(&m, '0') && maskHas(&m, '5')) &&
		!(maskLetter(&m, 'y') && maskLetter(&m, 's') && maskLetter(&m, 'o')) &&
		!(maskLetter(&m, 'o') && maskLetter(&m, 'b') && maskLetter(&m, 'j') && maskLetter(&m, 'd')) &&
		!(maskLetter(&m, 'i') && maskLetter(&m, 'n') && maskLetter(&m, 'v') && maskLetter(&m, 'k')) &&
		find2BytesStream(tb, '{', '{') < 0 &&
		!(maskHas(&m, '"') && len(tb) >= 14 && hasLongQuotedSpan(tb, 12)) {
		return
	}
	if st.BytesTotal <= 384 {
		p := decodedScalarOperationMasked(tb, &m)
		if p.family == "" && len(tb) >= 8 && len(tb) <= 344 {
			p = encodedScalarMasked(tb, &m)
		}
		if p.family != "" {
			if beh := scalarBehCode(p.family); beh != 0 {
				c.SetReg(spec.regs.scalarProofBehavior, beh)
				c.SetFlag(fl.scalarProofHit)
				return
			}
		}
	}
	if beh := evalBase64VariantFallback(s, c, tb, &m); beh != 0 {
		c.SetReg(spec.regs.scalarProofBehavior, beh&0xff)
		c.SetFlag(fl.scalarProofHit)
	}
}

func hasLongQuotedSpan(buf []byte, minLen int) bool {
	inside := false
	start := 0
	for i := 0; i < len(buf); i++ {
		if buf[i] == '"' {
			if inside && i-start >= minLen && i-start <= 512 {
				return true
			}
			inside = !inside
			start = i + 1
		}
	}
	return false
}

func evidenceFromCtx(c *ragel.ActionCtx, n int) literalEvidence {
	src := c.Scratch().ProjectLiterals(c.Track(), n)
	if bits, ok := src.Bits(); ok {
		return literalEvidence{source: src, bits: bits, size: n, known: true}
	}
	return literalEvidence{}
}

func evalScalarProveRare(c *ragel.ActionCtx, spec *embedRulesSpec, dryRun bool, scratch []byte) bool {
	fl := &spec.flags
	if c.Track() == ragel.TrackBase64 || c.Reg(spec.regs.scalarProofBehavior) != 0 ||
		c.Flag(fl.scalarProofHit) || c.Flag(fl.inertXMLDoc) || c.Flag(fl.inertHTMLDoc) ||
		c.Flag(fl.inertHTMLExact) || c.Flag(fl.inertLineDoc) || c.Flag(fl.recordTextBenign) {
		return false
	}
	n := c.TrackLen()
	if n < 3 || n > maxProofBytes {
		return false
	}
	st := c.Stats()
	if st.HasFences {
		return false
	}
	mask := &st.RawByteMask
	if c.Track() == ragel.TrackDecoded {
		mask = &st.NormByteMask
	}
	if !scalarRareByteMask(mask) {
		return false
	}
	b := c.Lookbehind(maxProofBytes)
	if len(b) != n {
		return false
	}
	facts := evidenceFromCtx(c, n)
	if p := proveScalarFull(b, mask, c, facts, false, false, scratch); p.family != "" {
		if beh := scalarBehCode(p.family); beh != 0 {
			if !dryRun {
				if p.family == ClassOpenRedirect && p.chain != "embedded_referer_spoof" && p.chain != "embedded_oss_referer_spoof" {
					flags := navNoSameOriginFlag(p.chain, b)
					if p.chain == "folded_navigation" || hasEvasionUTF8Bytes(mask) {
						flags = 0
					} else if p.chain == "relative_authority" || p.chain == "protocol_relative" || p.chain == "protocol_relative_redirect" {
						flags |= 0x100
						if !isStaticResourceTailStream(b) {
							flags |= 0x400
						}
					}
					c.SetReg(spec.regs.scalarNavBehavior, scalarBehOpenRedirect|flags)
				} else {
					c.SetReg(spec.regs.scalarProofBehavior, beh)
				}
				c.SetFlag(spec.flags.scalarProofHit)
			}
			return true
		}
	}
	return false
}

const (
	launchCandM0     = (1 << ' ') | (1 << '\t') | (1 << ';') | (1 << '&') | (1 << '/') | (1 << '-') | (1 << '(') | (1 << '"') | (1 << '\'') | (1 << '>') | (1 << '<') | (1 << '\n') | (1 << '\r')
	launchCandM1     = (1 << ('|' - 64)) | (1 << ('\\' - 64)) | (1 << ('`' - 64)) | (1 << ('^' - 64))
	launchRareGateM0 = (1 << ';') | (1 << '&') | (1 << '>') | (1 << '\n') | (1 << '\r') | (1 << '\t') | (1 << '$')
	launchRareGateM1 = (1 << ('|' - 64)) | (1 << ('`' - 64)) | (1 << ('^' - 64))
	tmplCandM0       = (1 << '$') | (1 << '#') | (1 << '%') | (1 << '*') | (1 << '<') | (1 << '\r')
	tmplCandM1       = (1 << ('{' - 64)) | (1 << ('@' - 64))
	objTmplM0        = (1 << '.') | (1 << '(') | (1 << ')') | (1 << ':') | (1 << '!') | (1 << '%') | (1 << '$') | (1 << '\'') | (1 << '"')
	objTmplM1        = (1 << ('{' - 64)) | (1 << ('}' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64)) | (1 << ('\\' - 64)) | (1 << ('@' - 64))
	foldRareGateM0   = (1 << '\r') | (1 << '\v') | (1 << '\f') | (1 << 8)
	encBrowsM0       = (1 << ':') | (1 << '<') | (1 << '&') | (1 << '+') | (1 << '%')
)

// hasEvasionUTF8Bytes checks purely on mask/b (identical on CGO=1 and CGO=0
// before finishDecodedStage) whether b contains UTF-8 evasion lead bytes
// (fullwidth/BOM 0xef, ZWSP/bidi/space 0xe2, ideographic 0xe3, NBSP/NEL 0xc2,
// combining 0xcc/0xcd, math/supplementary 0xf0) while skipping normal CJK/Latin UTF-8.
func hasEvasionUTF8Bytes(m *[4]uint64) bool {
	const evM3 = (1 << (0xc2 - 192)) | (1 << (0xc4 - 192)) | (1 << (0xc5 - 192)) |
		(1 << (0xcc - 192)) | (1 << (0xcd - 192)) |
		(1 << (0xce - 192)) | (1 << (0xcf - 192)) |
		(1 << (0xd0 - 192)) | (1 << (0xd1 - 192)) |
		(1 << (0xe1 - 192)) | (1 << (0xe2 - 192)) | (1 << (0xe3 - 192)) |
		(1 << (0xef - 192)) | (1 << (0xf0 - 192)) | (1 << (0xf3 - 192))
	return m[3]&evM3 != 0
}

func hasSlashHexOrOctal(b []byte) bool {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == '\\' {
			c := b[i+1]
			if c == 'u' || c == 'U' || c == 'x' || c == 'X' || (c >= '0' && c <= '7') {
				return true
			}
		}
	}
	return false
}

func hasTwoPercentEscapes(b []byte) bool {
	hits := 0
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && isHexChar(b[i+1]) && isHexChar(b[i+2]) {
			hits++
			if hits >= 2 {
				return true
			}
			i += 2
		}
	}
	return false
}

func hostHasInteriorDomain(host []byte) bool {
	var starts [14]int
	var ends [14]int
	labels := 0
	s := 0
	for i := 0; i <= len(host); i++ {
		if i == len(host) || host[i] == '.' {
			if labels >= len(starts) {
				return false
			}
			starts[labels] = s
			ends[labels] = i
			labels++
			s = i + 1
		}
	}
	if labels < 3 || labels > 12 {
		return false
	}
	for k := 1; k <= labels-2; k++ {
		lab := host[starts[k]:ends[k]]
		if len(lab) > 8 && sliceHasPrefixASCII(lab, "example-") {
			return true
		}
		if k <= labels-3 {
			switch len(lab) {
			case 3:
				if eqFoldASCII(lab, "com") || eqFoldASCII(lab, "net") ||
					eqFoldASCII(lab, "org") || eqFoldASCII(lab, "edu") ||
					eqFoldASCII(lab, "gov") {
					return true
				}
			case 7:
				if eqFoldASCII(lab, "example") {
					return true
				}
			}
		}
	}
	return false
}

func extractCleanFastURLHost(b []byte) (bit uint32, host []byte, tail []byte, ok bool) {
	if len(b) <= 9 {
		return 0, nil, nil, false
	}
	var off int
	if b[0] == 'h' && b[1] == 't' && b[2] == 't' && b[3] == 'p' {
		if b[4] == 's' && b[5] == ':' && b[6] == '/' && b[7] == '/' {
			bit, off = 1<<31, 8
		} else if b[4] == ':' && b[5] == '/' && b[6] == '/' {
			bit, off = 1<<30, 7
		}
	}
	if off == 0 || off >= len(b) {
		return 0, nil, nil, false
	}
	// Reject pure IPv4/octal/decimal authorities (first label all digits with no alpha or dot-free)
	// while allowing ordinary alphanumeric subdomains like 1.cdn.example.com.
	c0 := b[off]
	if !((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z') || (c0 >= '0' && c0 <= '9')) {
		return 0, nil, nil, false
	}
	end := off
	hasDot := false
	labLen := 0
	firstLabEnd := -1
	firstLabAllHex := true
	firstLabAllDigit := true
	hasDigitOrDash := false
	for end < len(b) {
		c := b[end]
		if c == '/' || c == '?' || c == '#' {
			break
		}
		// Allow explicit :port unless path targets k8s internal API (/api/v1/) on a non-80/443 port.
		if c == ':' {
			pStart := end + 1
			pEnd := pStart
			for pEnd < len(b) && b[pEnd] >= '0' && b[pEnd] <= '9' {
				pEnd++
			}
			if pEnd == pStart || pEnd-pStart > 5 || (pEnd < len(b) && b[pEnd] != '/' && b[pEnd] != '?' && b[pEnd] != '#') {
				return 0, nil, nil, false
			}
			port := b[pStart:pEnd]
			tail := b[pEnd:]
			if string(port) != "80" && string(port) != "443" && sliceHasPrefixASCII(tail, "/api/v1/") {
				return 0, nil, nil, false
			}
			host = b[off:end]
			if !hasDot || labLen == 0 || len(host) < 4 || len(host) > 253 || host[len(host)-1] == '-' {
				return 0, nil, nil, false
			}
			last := host[len(host)-1]
			if !((last >= 'a' && last <= 'z') || (last >= 'A' && last <= 'Z')) {
				return 0, nil, nil, false
			}
			if firstLabAllHex && firstLabEnd-off == 8 {
				return 0, nil, nil, false
			}
			if firstLabAllDigit && hasDigitOrDash && len(host) >= 12 && resolutionPair(host) {
				return 0, nil, nil, false
			}
			if hasDigitOrDash && len(host) >= 12 && containsMIMEFoldASCII(host, "rebind") {
				return 0, nil, nil, false
			}
			if len(host) >= 4 && hasSuffixFoldASCII(host, ".svc") {
				return 0, nil, nil, false
			}
			return bit, host, tail, true
		}
		if c == '.' {
			if labLen == 0 || b[end-1] == '-' {
				return 0, nil, nil, false
			}
			if firstLabEnd < 0 {
				firstLabEnd = end
			}
			hasDot = true
			labLen = 0
		} else if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			if firstLabEnd < 0 {
				firstLabAllDigit = false
				if !((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
					firstLabAllHex = false
				}
			}
			labLen++
			if labLen > 63 {
				return 0, nil, nil, false
			}
		} else if (c >= '0' && c <= '9') || (c == '-' && labLen > 0) {
			if firstLabEnd < 0 && c == '-' {
				firstLabAllHex = false
				firstLabAllDigit = false
			}
			hasDigitOrDash = true
			labLen++
			if labLen > 63 {
				return 0, nil, nil, false
			}
		} else {
			return 0, nil, nil, false
		}
		end++
	}
	host = b[off:end]
	if !hasDot || labLen == 0 || len(host) < 4 || len(host) > 253 || host[len(host)-1] == '-' {
		return 0, nil, nil, false
	}
	last := host[len(host)-1]
	if !((last >= 'a' && last <= 'z') || (last >= 'A' && last <= 'Z')) {
		return 0, nil, nil, false
	}
	// Reject 8-hex-char leading label (e.g. a9fea9fe.example.com) and rebinding/service hostnames.
	if firstLabAllHex && firstLabEnd-off == 8 {
		return 0, nil, nil, false
	}
	if firstLabAllDigit && hasDigitOrDash && len(host) >= 12 && resolutionPair(host) {
		return 0, nil, nil, false
	}
	if hasDigitOrDash && len(host) >= 12 && containsMIMEFoldASCII(host, "rebind") {
		return 0, nil, nil, false
	}
	// Reject .svc suffix (k8sInternalNamespaceService / projectedService).
	if len(host) >= 4 && hasSuffixFoldASCII(host, ".svc") {
		return 0, nil, nil, false
	}
	return bit, host, b[end:], true
}

// cleanFastURLTailSafe verifies in O(1)/O(len(tail)) using mask that a clean
// http(s):// URL's path/query cannot satisfy delegatedRoute or remoteFile.
func cleanFastURLTailSafe(tail []byte, mask *[4]uint64) (needDest, needProve bool) {
	if len(tail) == 0 {
		return false, false
	}
	if len(tail) > 4 && tail[0] == '/' && tail[1] == '.' && tail[2] == '/' {
		return false, true
	}
	hasQ := maskHas(mask, '?')
	hasH := maskHas(mask, '#')
	// Fast O(1) exit when no '?' and no uppercase script-extension letter exists in the URL:
	// neither delegatedRoute nor remoteFile (.PhP/.JsP/.AsPx or .php?cmd=) can match.
	const mixedExtUpper1 = (uint64(1) << ('P' - 64)) | (uint64(1) << ('H' - 64)) | (uint64(1) << ('J' - 64)) | (uint64(1) << ('S' - 64)) | (uint64(1) << ('A' - 64)) | (uint64(1) << ('X' - 64))
	if !hasQ && (mask[1]&mixedExtUpper1) == 0 {
		return false, false
	}
	qIdx := -1
	if hasQ {
		qIdx = findByte(tail, '?')
	}
	hIdx := -1
	if hasH {
		hIdx = findByte(tail, '#')
	}
	cut := len(tail)
	if qIdx >= 0 {
		cut = qIdx
	}
	if hIdx >= 0 && hIdx < cut {
		cut = hIdx
	}
	pathPart := tail[:cut]
	// Check remoteFile mixed-case script ext (.PhP/.JsP/.AsPx) or .php?cmd=...
	if (qIdx >= 0 || (mask[1]&mixedExtUpper1) != 0) && len(pathPart) >= 4 {
		if dot := findLastByte(pathPart, '.'); dot > 0 && dot+1 < len(pathPart) {
			ext := pathPart[dot+1:]
			if hasMixedCaseScriptExt(ext) || (qIdx >= 0 && eqFoldASCII(ext, "php")) {
				return false, true
			}
		}
	}
	// Check delegatedRoute: only possible when query string is non-empty (>6 bytes) before '#'.
	if qIdx >= 0 && len(tail)-qIdx > 6 && (hIdx < 0 || hIdx > qIdx) && maskHas(mask, '=') {
		qEnd := len(tail)
		if hIdx > qIdx {
			qEnd = hIdx
		}
		query := tail[qIdx+1 : qEnd]
		if findByte(query, '=') >= 0 {
			// Preserve query_authority_spoof (`https://host?k=evil.com`, single param, 1..3B key).
			if qIdx == 0 && !maskHas(mask, '&') {
				if eq := findByte(query, '='); eq >= 1 && eq <= 3 && findByte(query[eq+1:], '.') > 0 {
					return true, false
				}
			}
			pCut := cut
			if pCut > 0 && pathPart[pCut-1] == '/' {
				pCut--
			}
			lastSlash := findLastByte(pathPart[:pCut], '/')
			seg := stripNavigationExt(pathPart[lastSlash+1 : pCut])
			isOpen := eqFoldASCII(seg, "open")
			fetchSeg := dispatchPathSegment(seg) || eqFoldASCII(seg, "proxy") || eqFoldASCII(seg, "r") ||
				eqFoldASCII(seg, "redir") || eqFoldASCII(seg, "redirect-to") || eqFoldASCII(seg, "301") ||
				eqFoldASCII(seg, "302") || eqFoldASCII(seg, "307") || eqFoldASCII(seg, "fetch") ||
				eqFoldASCII(seg, "img") || eqFoldASCII(seg, "preview")
			for len(query) > 0 {
				pair, next, _ := takeOperand(query, '&')
				query = next
				key, val, _ := takeOperand(pair, '=')
				if len(val) == 0 {
					continue
				}
				// delegatedRoute requires ':', '/', '\\', or '%' in val (except /open?path=admin|..).
				if isOpen && (eqFoldASCII(key, "path") || eqFoldASCII(key, "route")) {
					return true, false
				}
				hasValCue := false
				for vi := 0; vi < len(val); vi++ {
					vc := val[vi]
					if vc == ':' || vc == '/' || vc == '\\' || vc == '%' {
						hasValCue = true
						break
					}
				}
				if !hasValCue {
					continue
				}
				if routingKey(key) ||
					(len(key) > 10 && (sliceHasSuffixASCII(key, "-return-to") || sliceHasSuffixASCII(key, "_return_to"))) ||
					(fetchSeg && (eqFoldASCII(key, "url") || eqFoldASCII(key, "uri") || eqFoldASCII(key, "to") || eqFoldASCII(key, "u") || eqFoldASCII(key, "src"))) {
					return true, false
				}
			}
		}
	}
	return false, false
}

func proveScalarFull(b []byte, mask *[4]uint64, c *ragel.ActionCtx, facts literalEvidence, triggered, skipProveMasked bool, scratch []byte) scalarProof {
	return proveScalarFullWithLink(b, mask, c, facts, triggered, skipProveMasked, 0, scratch, nil)
}

func proveScalarFullWithLink(b []byte, mask *[4]uint64, c *ragel.ActionCtx, facts literalEvidence, triggered, skipProveMasked bool, skipFams uint32, scratch []byte, link *referenceField) scalarProof {
	n := len(b)
	if n >= 4 && n <= 512 && (mask[0]&launchCandM0 != 0 || mask[1]&launchCandM1 != 0) &&
		(triggered || (n <= 256 && (mask[0]&launchRareGateM0 != 0 || mask[1]&launchRareGateM1 != 0))) {
		if completeLaunchBytes(b) {
			return scalarProof{ClassCMDi, "inline_process"}
		}
	}
	if !skipProveMasked {
		if p := facts.proveScalarCoreWithLinkSkip(b, mask, nil, nil, nil, false, nil, link, skipFams); p.family != "" {
			return p
		}
	}
	if canScalarTemplateMask(n, mask) {
		if role, _ := scalarTemplateMasked(b, mask); role != "" {
			return scalarProof{ClassSSTI, role}
		}
	}
	if n >= 5 && n <= maxProofBytes && (mask[0]&objTmplM0 != 0 || mask[1]&objTmplM1 != 0 || hasEvasionUTF8Bytes(mask)) &&
		(triggered || n <= 1024 && (maskHas(mask, '$') || maskHas(mask, '!') || (maskHas(mask, '{') && maskHas(mask, '}')))) {
		tb := trimScalar(b)
		if len(tb) < 8 || (!facts.canObjectTemplatePreMask(tb, mask) && escapedPickleOrNestedMaskPossible(mask)) {
			if p := facts.objectTemplate(b, mask); p.family != "" {
				return p
			}
		}
	}
	if canScalarFoldMask(n, mask) {
		if p := foldedScalarProof(b); p.family != "" {
			return p
		}
	}
	if n >= 8 && n <= maxProofBytes && mask[0]&encBrowsM0 != 0 &&
		(maskHas(mask, '<') || (maskHas(mask, ':') && (maskHas(mask, ';') || maskHas(mask, ','))) ||
			(maskHas(mask, '&') && maskHas(mask, ';')) || (triggered && maskHas(mask, '%'))) {
		if encodedBrowserDocument(b, maskHas(mask, '%')) {
			return scalarProof{ClassXSS, "encoded_document"}
		}
	}
	if n >= 8 && n <= 384 &&
		(c.Track() == ragel.TrackRaw && c.Stats().B64Len > 0 ||
			triggered && (maskHas(mask, '%') || maskHas(mask, '\\') || maskHas(mask, '&') || maskHas(mask, '+') || maskHas(mask, '=')) ||
			(maskHas(mask, '%') && hasTwoPercentEscapes(b)) || (maskHas(mask, '\\') && hasSlashHexOrOctal(b))) {
		if p := encodedScalarMasked(b, mask); p.family != "" {
			return p
		}
	}
	if c.Track() == ragel.TrackRaw && n >= 12 && n <= maxProofBytes {
		if maskHas(mask, 0) {
			if p := binaryNulDeserProofStream(b); p.family != "" {
				return p
			}
		} else if maskHas(mask, '%') && maskHas(mask, '0') && n <= 3*256 {
			if p := percentNulSQLProofStream(b); p.family != "" {
				return p
			}
		}
	}
	// Single-layer JSON/hex-escape peeling on raw track (mirrors v0.4.2 escapedJSONProofDecoded).
	if c.Track() == ragel.TrackRaw && maskHas(mask, '\\') && n >= 4 && n <= maxProofBytes &&
		(triggered || hasSlashHexOrOctal(b) || maskHas(mask, '/')) {
		if p := proveEscapedJSONScalar(b, mask, scratch); p.family != "" {
			return p
		}
	}
	// RFC 4515 LDAP \XX hex-escape peeling (e.g. \28\29\2a\3d\00) on either raw or already-%-decoded tracks.
	if maskHas(mask, '\\') && maskHas(mask, '=') && n >= 6 && n <= maxProofBytes {
		if directoryTransition(b) {
			return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}
		}
		var lBuf [maxProofBytes]byte
		if lb, okL := foldLDAPHexEscapesInto(lBuf[:0], b); okL &&
			(directoryTransition(lb) || directoryEscapedFilter(lb, false) ||
				(maskHas(mask, '?') && hasEmbeddedQueryLDAPFilter(lb))) {
			return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}
		}
	}
	// Bounded second/third-layer %25 URL decoding on raw track (only when triggered),
	// or second-layer %XX peeling on TrackDecoded (already 1-layer URL decoded by Minirehs).
	if maskHas(mask, '%') && n >= 6 && n <= maxProofBytes {
		if triggered && c.Track() == ragel.TrackRaw &&
			mask[0]&((1<<'2')|(1<<'5')) == ((1<<'2')|(1<<'5')) && n >= 8 &&
			containsPercent25Fold(b) {
			if p := proveDoublePercentScalar(b); p.family != "" {
				return p
			}
		} else if c.Track() == ragel.TrackDecoded && hasTwoPercentEscapes(b) {
			var decBuf [maxProofBytes]byte
			var dm [4]uint64
			if dec, ok := singlePercentDecodeUTF8Masked(b, true, decBuf[:0], &dm); ok && len(dec) >= 4 && len(dec) < len(b) {
				foldPreScanMask(&dm)
				if p := proveScalarMasked(dec, &dm); p.family != "" {
					return p
				}
				if dm[2]|dm[3] != 0 {
					if p := foldedScalarProof(dec); p.family != "" {
						return p
					}
				}
				if directoryTransition(dec) {
					return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}
				}
				if maskHas(&dm, '\\') && maskHas(&dm, '=') {
					var lBuf [maxProofBytes]byte
					if lb, okL := foldLDAPHexEscapesInto(lBuf[:0], dec); okL &&
						(directoryTransition(lb) || directoryEscapedFilter(lb, false) ||
							(maskHas(&dm, '?') && hasEmbeddedQueryLDAPFilter(lb))) {
						return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}
					}
				}
			}
		}
	}
	return scalarProof{}
}

func foldLDAPHexEscapesInto(dst, src []byte) ([]byte, bool) {
	changed := false
	for i := 0; i < len(src); i++ {
		if src[i] == '\\' && i+2 < len(src) && isHexChar(src[i+1]) && isHexChar(src[i+2]) {
			v := (decodeHexNibble(src[i+1]) << 4) | decodeHexNibble(src[i+2])
			if v == 0 || (v >= 0x20 && v <= 0x7e) {
				dst = append(dst, v)
				i += 2
				changed = true
				continue
			}
		}
		dst = append(dst, src[i])
	}
	return dst, changed
}

func hasEmbeddedQueryLDAPFilter(lb []byte) bool {
	q := findByte(lb, '?')
	if q < 0 || q+4 >= len(lb) {
		return false
	}
	qs := lb[q+1:]
	for i, c := range qs {
		if c == ' ' || c == '\r' || c == '\n' || c == '#' {
			qs = qs[:i]
			break
		}
	}
	for len(qs) > 0 {
		seg := qs
		if amp := findByte(qs, '&'); amp >= 0 {
			seg, qs = qs[:amp], qs[amp+1:]
		} else {
			qs = nil
		}
		if len(seg) < 4 {
			continue
		}
		if directoryTransition(seg) || parameterCompoundWildcard(seg) {
			return true
		}
		if eq := findByte(seg, '='); eq > 0 && eq+3 < len(seg) {
			val := seg[eq+1:]
			if directoryTransition(val) || directoryEscapedFilter(val, false) {
				return true
			}
		}
	}
	return false
}

func binaryNulDeserProofStream(raw []byte) scalarProof {
	if len(raw) < 6 || len(raw) > maxProofBytes {
		return scalarProof{}
	}
	if raw[0] == 0xac && raw[1] == 0xed && raw[2] == 0x00 && raw[3] == 0x05 {
		return scalarProof{ClassDeserialization, "java_serialized_binary_stream"}
	}
	if len(raw) < 12 {
		return scalarProof{}
	}
	if raw[0] == 0x00 && raw[1] == 0x01 && raw[2] == 0x00 && raw[3] == 0x00 && raw[4] == 0x00 &&
		raw[5] == 0xff && raw[6] == 0xff && raw[7] == 0xff && raw[8] == 0xff {
		return scalarProof{ClassDeserialization, "dotnet_binaryformatter_stream"}
	}
	if raw[0] == 0x04 && raw[1] == 0x08 &&
		(raw[2] == 'o' || raw[2] == 'u' || raw[2] == 'U' || raw[2] == 'C' || raw[2] == 'e' || raw[2] == 'm' || raw[2] == 'M') {
		return scalarProof{ClassDeserialization, "ruby_marshal_binary_stream"}
	}
	if raw[0] == 'c' && (raw[1] == 0x00 || raw[1] == 0x01 || raw[1] == 0x02) && otHas(raw, "hessian") {
		return scalarProof{ClassDeserialization, "java_hessian_gadget_rpc"}
	}
	if raw[0] == 0x80 && raw[1] >= 1 && raw[1] <= 5 && (otHas(raw, "os.system") || otHas(raw, "posix") || otHas(raw, "builtins") || otHas(raw, "subprocess")) {
		return scalarProof{ClassDeserialization, "python_pickle_frame_descriptor"}
	}
	return scalarProof{}
}

func percentNulSQLProofStream(raw []byte) scalarProof {
	if len(raw) < 12 || len(raw) > 3*256 {
		return scalarProof{}
	}
	start := 0
	if len(raw) >= 18 && raw[0] == '%' && raw[3] == '%' &&
		((eqFoldASCII(raw[1:3], "ff") && eqFoldASCII(raw[4:6], "fe")) ||
			(eqFoldASCII(raw[1:3], "fe") && eqFoldASCII(raw[4:6], "ff"))) {
		start = 6
	}
	var clean [256]byte
	n := 0
	sawNul := false
	for i := start; i < len(raw); i++ {
		c := raw[i]
		if c == 0 {
			return scalarProof{}
		}
		if c == '%' {
			if i+2 >= len(raw) || !isHexChar(raw[i+1]) || !isHexChar(raw[i+2]) {
				return scalarProof{}
			}
			v := (decodeHexNibble(raw[i+1]) << 4) | decodeHexNibble(raw[i+2])
			i += 2
			if v == 0 {
				sawNul = true
				continue
			}
			if (v < 0x20 && v != '\t' && v != '\n' && v != '\r') || v >= 0x7f || n >= len(clean) {
				return scalarProof{}
			}
			clean[n] = v
			n++
			continue
		}
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c >= 0x7f || n >= len(clean) {
			return scalarProof{}
		}
		clean[n] = c
		n++
	}
	if !sawNul || n < 6 {
		return scalarProof{}
	}
	cb := clean[:n]
	if n >= 8 && transportedSQL(cb, true) {
		return scalarProof{ClassSQLi, "nul_split_sql"}
	}
	cm := computeBytePresenceMask(cb)
	if p := proveScalarMasked(cb, &cm); p.family != "" {
		return p
	}
	if maskHas(&cm, '.') && (maskHas(&cm, '/') || maskHas(&cm, '\\')) &&
		(streamContainsBytes(cb, []byte("../")) || streamContainsBytes(cb, []byte("..\\"))) {
		return scalarProof{ClassPathTraversal, "nul_split_traversal"}
	}
	return scalarProof{}
}

func containsPercent25Fold(b []byte) bool {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' && b[i+1] == '2' && b[i+2] == '5' {
			return true
		}
	}
	return false
}

func proveEscapedJSONScalar(raw []byte, mask *[4]uint64, scratch []byte) scalarProof {
	var dec []byte
	var ok bool
	if cap(scratch) >= len(raw) {
		dec, ok = decodeJSONFieldStream(raw, scratch[:0], false)
	} else {
		var buf [maxProofBytes]byte
		dec, ok = decodeJSONFieldStream(raw, buf[:0], false)
	}
	if !ok || len(dec) == 0 || len(dec) >= len(raw) {
		// Fall back to direct \uXXXX / \xXX hex-escape folding (handles JSON objects {...} and \xXX).
		// requestHexPlan only decodes \x/\X/\u/\U; skip O(n) scan when none of those letters exist.
		const hexEscLetters1 = (uint64(1) << ('u' - 64)) | (uint64(1) << ('U' - 64)) | (uint64(1) << ('x' - 64)) | (uint64(1) << ('X' - 64))
		if mask[1]&hexEscLetters1 == 0 {
			return scalarProof{}
		}
		var fbuf [maxProofBytes]byte
		nf := foldUnicodeHexEscapes(raw, fbuf[:len(raw)])
		if nf >= len(raw) || nf == 0 {
			return scalarProof{}
		}
		folded := fbuf[:nf]
		fmask := computeBytePresenceMask(folded)
		if maskHas(&fmask, 0) {
			if np := binaryNulDeserProofStream(folded); np.family != "" {
				return np
			}
		}
		if len(folded) >= 6 && (fmask[0]&objTmplM0 != 0 || fmask[1]&objTmplM1 != 0 || hasEvasionUTF8Bytes(&fmask)) {
			if op := objectTemplateScalarProofMasked(folded, &fmask); op.family != "" {
				return op
			}
		}
		if !maskHas(&fmask, 0) {
			if canScalarTemplateMask(len(folded), &fmask) {
				if role, _ := scalarTemplateMasked(folded, &fmask); role != "" {
					return scalarProof{ClassSSTI, role}
				}
			}
			if len(folded) <= 512 && (fmask[0]&launchCandM0 != 0 || fmask[1]&launchCandM1 != 0) && completeLaunchBytes(folded) {
				return scalarProof{ClassCMDi, "inline_process"}
			}
			if v := proveScalarMasked(folded, &fmask); v.family != "" {
				return v
			}
			if canScalarFoldMask(len(folded), &fmask) {
				if v := foldedScalarProof(folded); v.family != "" {
					return v
				}
			}
		}
		if transportedSQL(folded, len(raw) > 0 && raw[0] == '\\' && isASCIIAlphaByte(folded[0])) {
			return scalarProof{ClassSQLi, "sql_fragment"}
		}
		return scalarProof{}
	}
	dmask := computeBytePresenceMask(dec)
	if role := assembledProgram(trimScalar(dec)); role != "" {
		return scalarProof{ClassCMDi, role}
	}
	if (dmask[0]&(1<<'\n'|1<<'\r') != 0 || dmask[2]|dmask[3] != 0) && headerTransition(dec) {
		return scalarProof{ClassCRLF, "scalar_header_transition"}
	}
	if canScalarTemplateMask(len(dec), &dmask) {
		if role, _ := scalarTemplateMasked(dec, &dmask); role != "" {
			return scalarProof{ClassSSTI, role}
		}
	}
	if len(dec) <= 512 && (dmask[0]&launchCandM0 != 0 || dmask[1]&launchCandM1 != 0) && completeLaunchBytes(dec) {
		return scalarProof{ClassCMDi, "inline_process"}
	}
	var rfDec referenceField
	if p := (literalEvidence{}).proveScalarCoreWithLinkSkip(dec, &dmask, nil, nil, nil, false, nil, &rfDec, 0); p.family != "" {
		return p
	}
	if len(dec) >= 6 && (dmask[0]&objTmplM0 != 0 || dmask[1]&objTmplM1 != 0 || hasEvasionUTF8Bytes(&dmask)) {
		tdecObj := trimScalar(dec)
		if len(tdecObj) < 8 || (!(literalEvidence{}).canObjectTemplatePreMask(tdecObj, &dmask) && escapedPickleOrNestedMaskPossible(&dmask)) {
			if p := objectTemplateScalarProofMasked(dec, &dmask); p.family != "" {
				return p
			}
		}
	}
	if dmask[0]&encBrowsM0 != 0 && encodedBrowserDocument(dec, false) {
		return scalarProof{ClassXSS, "encoded_document"}
	}
	if canScalarFoldMask(len(dec), &dmask) {
		if p := foldedScalarProof(dec); p.family != "" {
			return p
		}
	}
	if dmask[0]&(1<<'/'|1<<':') != 0 || maskHas(&dmask, '\\') {
		tdec := trimScalar(dec)
		rfT := &rfDec
		var rfTrim referenceField
		if len(tdec) != len(dec) {
			rfT = &rfTrim
		}
		if dp := rfT.proof(tdec, incidentalDestination, nil); dp.family != "" {
			return dp
		}
		if dp := rfT.proof(tdec, navigationDestination, nil); dp.family == ClassOpenRedirect {
			return dp
		}
	}
	hiddenKeyword := false
	if maskHas(&dmask, '\\') {
		const hexEscLetters1 = (uint64(1) << ('u' - 64)) | (uint64(1) << ('U' - 64)) | (uint64(1) << ('x' - 64)) | (uint64(1) << ('X' - 64))
		p := trimScalar(dec)
		if dmask[1]&hexEscLetters1 == 0 || !hasHexOrUniEscape(p) {
			if transportedSQL(p, false) {
				return scalarProof{ClassSQLi, "sql_fragment"}
			}
			return scalarProof{}
		}
		startsWithEsc := len(p) > 0 && p[0] == '\\'
		var fbuf [maxProofBytes]byte
		nf := foldUnicodeHexEscapes(p, fbuf[:len(p)])
		folded := fbuf[:nf]
		hiddenKeyword = startsWithEsc && nf < len(p) && nf > 0 && isASCIIAlphaByte(folded[0])
		if nf < len(p) && nf > 0 {
			fmask := computeBytePresenceMask(folded)
			if maskHas(&fmask, 0) {
				if np := binaryNulDeserProofStream(folded); np.family != "" {
					return np
				}
			}
			if len(folded) >= 6 && (fmask[0]&objTmplM0 != 0 || fmask[1]&objTmplM1 != 0 || hasEvasionUTF8Bytes(&fmask)) {
				if op := objectTemplateScalarProofMasked(folded, &fmask); op.family != "" {
					return op
				}
			}
			if !maskHas(&fmask, 0) {
				if len(folded) >= 4 && (fmask[0]&tmplCandM0 != 0 || fmask[1]&tmplCandM1 != 0 || hasEvasionUTF8Bytes(&fmask)) {
					if role, _ := scalarTemplate(folded); role != "" {
						return scalarProof{ClassSSTI, role}
					}
				}
				if len(folded) <= 512 && (fmask[0]&launchCandM0 != 0 || fmask[1]&launchCandM1 != 0) && completeLaunchBytes(folded) {
					return scalarProof{ClassCMDi, "inline_process"}
				}
				if v := (literalEvidence{}).proveScalarCoreWithLinkSkip(folded, &fmask, nil, nil, nil, false, nil, nil, pfObjectTemplate); v.family != "" {
					return v
				}
				if canScalarFoldMask(len(folded), &fmask) {
					if v := foldedScalarProof(folded); v.family != "" {
						return v
					}
				}
			}
		}
		if transportedSQL(folded, hiddenKeyword) {
			return scalarProof{ClassSQLi, "sql_fragment"}
		}
		return scalarProof{}
	}
	if transportedSQL(dec, hiddenKeyword) {
		return scalarProof{ClassSQLi, "sql_fragment"}
	}
	return scalarProof{}
}

func mayBeDestinationMask(m *[4]uint64) bool {
	return m[0]&(1<<':'|1<<'/'|1<<'%') != 0 || m[1]&(1<<('\\'-64)) != 0
}

func proveDoublePercentScalar(raw []byte) scalarProof {
	var d1 [maxProofBytes]byte
	var m1 [4]uint64
	b1, ok1 := singlePercentDecodeUTF8Masked(raw, true, d1[:0], &m1)
	if !ok1 || len(b1) == 0 || len(b1) >= len(raw) {
		return scalarProof{}
	}
	foldPreScanMask(&m1)
	if len(b1) >= 6 && (m1[0]&objTmplM0 != 0 || m1[1]&objTmplM1 != 0 || hasEvasionUTF8Bytes(&m1)) {
		tb1 := trimScalar(b1)
		if len(tb1) < 8 || (literalEvidence{}).canObjectTemplatePreMask(tb1, &m1) || escapedPickleOrNestedMaskPossible(&m1) {
			if p := objectTemplateScalarProofMasked(b1, &m1); p.family != "" {
				return p
			}
		}
	}
	if canScalarTemplateMask(len(b1), &m1) {
		if role, _ := scalarTemplateMasked(b1, &m1); role != "" {
			return scalarProof{ClassSSTI, role}
		}
	}
	if mayBeDestinationMask(&m1) {
		if p := destinationProof(b1, incidentalDestination, nil); p.family != "" {
			return p
		}
	}
	if !maskHas(&m1, '%') || !hasPctOrUniBytes(b1) {
		return scalarProof{}
	}
	var d2 [maxProofBytes]byte
	var m2 [4]uint64
	b2, ok2 := singlePercentDecodeUTF8Masked(b1, true, d2[:0], &m2)
	if !ok2 || len(b2) == 0 || len(b2) >= len(b1) {
		return scalarProof{}
	}
	foldPreScanMask(&m2)
	if canScalarTemplateMask(len(b2), &m2) {
		if role, _ := scalarTemplateMasked(b2, &m2); role != "" {
			return scalarProof{ClassSSTI, role}
		}
	}
	if len(b2) >= 6 && (m2[0]&objTmplM0 != 0 || m2[1]&objTmplM1 != 0 || hasEvasionUTF8Bytes(&m2)) {
		tb2 := trimScalar(b2)
		if len(tb2) < 8 || (literalEvidence{}).canObjectTemplatePreMask(tb2, &m2) || escapedPickleOrNestedMaskPossible(&m2) {
			if p := objectTemplateScalarProofMasked(b2, &m2); p.family != "" {
				return p
			}
		}
	}
	var rf2 referenceField
	if mayBeDestinationMask(&m2) {
		if p := rf2.proof(b2, incidentalDestination, nil); p.family != "" {
			return p
		}
		if p := rf2.proof(b2, navigationDestination, nil); p.family != "" {
			if p.family == ClassOpenRedirect && p.chain == "relative_authority" {
				return scalarProof{ClassOpenRedirect, "relative_authority"}
			}
			return p
		}
	}
	if len(b2) <= 512 && (m2[0]&launchCandM0 != 0 || m2[1]&launchCandM1 != 0) && completeLaunchBytes(b2) {
		return scalarProof{ClassCMDi, "inline_process"}
	}
	if p := (literalEvidence{}).proveScalarCoreWithLinkSkip(b2, &m2, nil, nil, nil, false, nil, &rf2, pfObjectTemplate); p.family != "" {
		return p
	}
	if maskHas(&m2, '\\') && maskHas(&m2, '=') {
		var lBuf [maxProofBytes]byte
		if lb, okL := foldLDAPHexEscapesInto(lBuf[:0], b2); okL && directoryTransition(lb) {
			return scalarProof{ClassNoSQLiLDAPi, "directory_boundary"}
		}
	}
	if m2[0]&encBrowsM0 != 0 && encodedBrowserDocument(b2, false) {
		return scalarProof{ClassXSS, "encoded_document"}
	}
	if maskHas(&m2, '%') && hasPctOrUniBytes(b2) {
		var d3 [maxProofBytes]byte
		var m3 [4]uint64
		b3, ok3 := singlePercentDecodeUTF8Masked(b2, true, d3[:0], &m3)
		if ok3 && len(b3) > 0 && len(b3) < len(b2) {
			foldPreScanMask(&m3)
			if canScalarTemplateMask(len(b3), &m3) {
				if role, _ := scalarTemplateMasked(b3, &m3); role != "" {
					return scalarProof{ClassSSTI, role}
				}
			}
			if len(b3) >= 6 && (m3[0]&objTmplM0 != 0 || m3[1]&objTmplM1 != 0 || hasEvasionUTF8Bytes(&m3)) {
				tb3 := trimScalar(b3)
				if len(tb3) < 8 || (literalEvidence{}).canObjectTemplatePreMask(tb3, &m3) || escapedPickleOrNestedMaskPossible(&m3) {
					if p := objectTemplateScalarProofMasked(b3, &m3); p.family != "" {
						return p
					}
				}
			}
			if p := (literalEvidence{}).proveScalarCoreWithLinkSkip(b3, &m3, nil, nil, nil, false, nil, nil, pfObjectTemplate); p.family != "" {
				return p
			}
		}
	}
	return scalarProof{}
}

func (s *scalarStreamState) OnEOF(c *ragel.ActionCtx) {
	evalScalarStream(c, s.spec, false, s.scratch[:0], s.mbScratch[:0])
}

// navNoSameOriginFlag returns 0x4000 for OpenRedirect chains whose outer host
// may legitimately equal the request Host (delegated routes, navigation wrappers,
// header splits, and non-colon @ userinfo authority confusion), matching v0.4.2.
func navNoSameOriginFlag(chain string, src []byte) int32 {
	switch chain {
	case "delegated_authority", "application_transfer", "wrapped_authority", "header_split_authority",
		"fragment_authority_spoof", "query_authority_spoof", "authority_boundary":
		return 0x4000
	case "authority_userinfo":
		if at := findByte(src, '@'); at > 8 && findByte(src[8:at], ':') > 0 {
			return 0
		}
		return 0x4000
	}
	return 0
}

var (
	cleanAuthLitLocal    = ragel.CompileFoldedLiteral("local")
	cleanAuthLitMeta     = ragel.CompileFoldedLiteral("meta")
	cleanAuthLitInternal = ragel.CompileFoldedLiteral("internal")
	cleanAuthLitConsul   = ragel.CompileFoldedLiteral("consul")
	cleanAuthLitKube     = ragel.CompileFoldedLiteral("kube")
	cleanAuthLitXN       = ragel.CompileFoldedLiteral("xn--")
)

// cleanPctFragURL checks in one linear scan whether a lowercase http(s):// URL
// containing '%' or '#' in its path/query/fragment has zero redirect/SSRF
// evasion syntax, so evalScalarStream can stay on the ~20ns externalDestDomainInfo
// fast path instead of running multi-layer percent decoders on benign tracking URLs.
func cleanPctFragURL(b []byte) bool {
	n := len(b)
	var start int
	if n > 8 && b[0] == 'h' && b[1] == 't' && b[2] == 't' && b[3] == 'p' {
		if b[4] == ':' && b[5] == '/' && b[6] == '/' {
			start = 7
		} else if n > 9 && b[4] == 's' && b[5] == ':' && b[6] == '/' && b[7] == '/' {
			start = 8
		}
	}
	if start == 0 || start >= n {
		return false
	}
	// Reject IP/numeric/hex authorities (e.g. 127.0.0.1, 0x7f000001, 169.254.169.254, 100.64.*).
	if b[start] >= '0' && b[start] <= '9' {
		return false
	}
	// Authority segment: disallow %, :, [, .., @, \, ws, non-ASCII, and require a dot (FQDN).
	i := start
	lastDot := -1
	for i < n {
		c := b[i]
		if c == '/' || c == '?' || c == '#' {
			break
		}
		if c == '%' || c == ':' || c == '[' || c == '@' || c == '\\' || c <= ' ' || c >= 0x7f {
			return false
		}
		if c == '.' {
			if i+1 < n && b[i+1] == '.' {
				return false
			}
			lastDot = i
		}
		i++
	}
	if i == start || lastDot <= start || lastDot+2 >= i {
		return false
	}
	// Reject internal/metadata/rebind TLDs and hostnames so SSRF targets always run destinationProof.
	auth := b[start:i]
	tld := b[lastDot+1 : i]
	if len(tld) < 2 || len(tld) > 6 {
		return false
	}
	for k := 0; k < len(tld); k++ {
		c := tld[k]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	if eqFoldASCII(tld, "local") || eqFoldASCII(tld, "localhost") || eqFoldASCII(tld, "localdomain") ||
		eqFoldASCII(tld, "internal") || eqFoldASCII(tld, "consul") || eqFoldASCII(tld, "svc") ||
		eqFoldASCII(tld, "arpa") || eqFoldASCII(tld, "io") || eqFoldASCII(tld, "me") ||
		eqFoldASCII(tld, "goog") || eqFoldASCII(tld, "lan") || eqFoldASCII(tld, "corp") ||
		eqFoldASCII(tld, "home") || eqFoldASCII(tld, "intranet") {
		return false
	}
	var authBits uint32
	for k := 0; k < len(auth); k++ {
		c := auth[k] | 0x20
		if c >= 'a' && c <= 'z' {
			authBits |= uint32(1) << (c - 'a')
		} else if auth[k] == '-' {
			authBits |= uint32(1) << 26
		}
	}
	const (
		authLocalBits    = (1 << ('l' - 'a')) | (1 << ('o' - 'a')) | (1 << ('c' - 'a')) | (1 << ('a' - 'a'))
		authMetaBits     = (1 << ('m' - 'a')) | (1 << ('e' - 'a')) | (1 << ('t' - 'a')) | (1 << ('a' - 'a'))
		authInternalBits = (1 << ('i' - 'a')) | (1 << ('n' - 'a')) | (1 << ('t' - 'a')) | (1 << ('e' - 'a')) | (1 << ('r' - 'a')) | (1 << ('a' - 'a')) | (1 << ('l' - 'a'))
		authConsulBits   = (1 << ('c' - 'a')) | (1 << ('o' - 'a')) | (1 << ('n' - 'a')) | (1 << ('s' - 'a')) | (1 << ('u' - 'a')) | (1 << ('l' - 'a'))
		authKubeBits     = (1 << ('k' - 'a')) | (1 << ('u' - 'a')) | (1 << ('b' - 'a')) | (1 << ('e' - 'a'))
		authXNBits       = (1 << ('x' - 'a')) | (1 << ('n' - 'a')) | (1 << 26)
	)
	if (authBits&authLocalBits == authLocalBits && cleanAuthLitLocal.Index(auth) >= 0) ||
		(authBits&authMetaBits == authMetaBits && cleanAuthLitMeta.Index(auth) >= 0) ||
		(authBits&authInternalBits == authInternalBits && cleanAuthLitInternal.Index(auth) >= 0) ||
		(authBits&authConsulBits == authConsulBits && cleanAuthLitConsul.Index(auth) >= 0) ||
		(authBits&authKubeBits == authKubeBits && cleanAuthLitKube.Index(auth) >= 0) ||
		(authBits&authXNBits == authXNBits && cleanAuthLitXN.Index(auth) >= 0) {
		return false
	}
	// Path/query/fragment: reject evasion encodings, double-slash, fragment domain, or delegated http/admin/.. cues.
	inQuery := false
	inFrag := false
	for ; i < n; i++ {
		c := b[i]
		switch c {
		case '?':
			if !inFrag {
				inQuery = true
			}
		case '#':
			inFrag = true
			if i+1 < n && (b[i+1] == '@' || b[i+1] == '/' || b[i+1] == '\\') {
				return false
			}
		case '/':
			if i+1 < n && (b[i+1] == '/' || b[i+1] == '\\') {
				return false
			}
		case '.':
			if inFrag {
				return false
			}
			if i+1 < n && b[i+1] == '.' {
				return false
			}
		case '%':
			if i+2 >= n {
				return false
			}
			c1, c2 := b[i+1], b[i+2]
			if c1 == 'u' || c1 == 'U' {
				return false
			}
			lo1, lo2 := asciiLowerLUT[c1], asciiLowerLUT[c2]
			// Reject %00, %0a, %0d, %25 (double encode), %2f, %3a, %40, %5c, %c0, %fe, %ff.
			if lo1 == '0' && (lo2 == '0' || lo2 == 'a' || lo2 == 'd' || lo2 == '9') {
				return false
			}
			if (lo1 == '2' && (lo2 == '5' || lo2 == 'f' || lo2 == 'e')) ||
				(lo1 == '3' && lo2 == 'a') ||
				(lo1 == '4' && lo2 == '0') ||
				(lo1 == '5' && lo2 == 'c') ||
				(lo1 == 'c' && lo2 == '0') ||
				(lo1 == 'f' && (lo2 == 'e' || lo2 == 'f')) {
				return false
			}
			i += 2
		case 'h', 'H':
			if inQuery && i+4 < n && (b[i+1]|32) == 't' && (b[i+2]|32) == 't' && (b[i+3]|32) == 'p' {
				return false
			}
		case 'a', 'A':
			if inQuery && i+4 < n && (b[i+1]|32) == 'd' && (b[i+2]|32) == 'm' && (b[i+3]|32) == 'i' && (b[i+4]|32) == 'n' {
				return false
			}
		}
	}
	return true
}

func mayBePercentNavScalar(b []byte) bool {
	n := len(b)
	if n < 8 || n > 3*maxNumericView {
		return false
	}
	c0 := b[0]
	if c0 == '%' || c0 == ' ' || c0 == '\t' || c0 == '/' || c0 == '\\' {
		return true
	}
	if sliceHasPrefixASCII(b, "http:%2f") || sliceHasPrefixASCII(b, "https:%2f") || sliceHasPrefixASCII(b, "http%3a") || sliceHasPrefixASCII(b, "https%3a") {
		return true
	}
	for i := 0; i+2 < n; i++ {
		if b[i] != '%' {
			continue
		}
		c1, c2 := b[i+1], b[i+2]
		if c1 == 'u' || c1 == 'U' {
			return true
		}
		lo1, lo2 := asciiLowerLUT[c1], asciiLowerLUT[c2]
		if (lo1 == '2' && (lo2 == '5' || lo2 == 'f')) ||
			(lo1 == '5' && lo2 == 'c') ||
			(lo1 == 'c' && lo2 == '0') ||
			(lo1 == '0' && (lo2 == '0' || lo2 == 'a' || lo2 == 'd')) {
			return true
		}
		i += 2
	}
	return false
}

// urlAuthDestCandidate is an O(1) bitmask/flag filter proving whether a
// urlAuthCue-only field can possibly satisfy destinationProof or concealedEndpoint,
// avoiding scalarStream EOF work on plain single-authority https:// URLs.
func urlAuthDestCandidate(ctx *ragel.ActionCtx, s *embedRulesSpec, tr ragel.TrackKind, st *ragel.StreamStats) bool {
	if ctx.HasFlag(s.flags.authRiskLead) || ctx.HasFlag(s.flags.openRedirHint) ||
		!ctx.HasFlag(s.flags.uriSchemeHTTP) || ctx.Reg(s.regs.uriAuthorityCount) >= 2 {
		return true
	}
	m := &st.RawByteMask
	if tr == ragel.TrackDecoded {
		m = &st.NormByteMask
	}
	const m0 = (1 << '#') | (1 << '%') | (1 << '\t') | (1 << '\n') | (1 << '\r') | (1 << 0x1b)
	const m1 = (1 << ('@' - 64)) | (1 << ('\\' - 64))
	if m[0]&m0 != 0 || m[1]&m1 != 0 || m[2]|m[3] != 0 {
		return true
	}
	return m[0]&(1<<'?') != 0 && m[0]&(1<<'=') != 0 && m[0]&(1<<'&') == 0
}

func evalScalarStream(c *ragel.ActionCtx, spec *embedRulesSpec, dryRun bool, scratch, mbScratch []byte) bool {
	if c.Track() == ragel.TrackBase64 {
		return false
	}
	n := c.TrackLen()
	if n < 3 || n > 16384 {
		return false
	}
	st := c.Stats()
	fl := &spec.flags
	hasXML := c.Flag(fl.ssTrigXML)
	hasReq := c.Flag(fl.ssTrigReqRec)
	hasUpl := c.Flag(fl.ssTrigUpload)
	hasJSON := c.Flag(fl.ssTrigJSON)
	hasHPP := c.Flag(fl.ssTrigHPP)
	hasDestTrig := c.Flag(fl.ssTrigDest)
	hasUrlAuth := c.Flag(fl.urlAuthCue)
	hasDest := hasDestTrig || hasUrlAuth
	hasSQLCase := c.Flag(fl.ssTrigSQLCase)
	hasSettings := c.Flag(fl.ssTrigSettings)
	hasProve := c.Flag(fl.ssTrigProve)
	hasTmpl := c.Flag(fl.tmplDelims) || c.Flag(fl.erbOpenTag)
	hasChain := c.HasActiveChain()
	mask := &st.RawByteMask
	if c.Track() == ragel.TrackDecoded {
		mask = &st.NormByteMask
	}
	if !(hasXML || hasReq || hasUpl || hasJSON || hasHPP || hasDest || hasSQLCase || hasSettings || hasProve || hasTmpl || hasChain) {
		return false
	}
	b := c.Lookbehind(16384)
	if len(b) != n {
		return false
	}
	// Ultra-fast path for pure-hostname [A-Za-z0-9.-] fields whose sole cue is ssTrigDest
	// (e.g., Host: *.example.com): no scheme, slash, escape, quote, or space exists.
	if hasDestTrig && !(hasUrlAuth || hasXML || hasReq || hasUpl || hasJSON || hasHPP || hasSQLCase || hasSettings || hasProve || hasTmpl || hasChain) {
		const hostM0 = (uint64(0x3ff) << '0') | (1 << '-') | (1 << '.')
		const hostM1 = (uint64(0x3ffffff) << ('A' - 64)) | (uint64(0x3ffffff) << ('a' - 64))
		if (mask[0]&^hostM0)|(mask[1]&^hostM1)|mask[2]|mask[3] == 0 {
			return false
		}
	}
	// Ultra-fast path for plain clean http(s):// URLs that only matched urlAuthCue:
	// record uriDestDomain (~20ns) and return without running scalarRecords or proveScalarFull.
	urlNeedProve := false
	if hasUrlAuth && !hasDestTrig && !(hasXML || hasReq || hasUpl || hasJSON || hasHPP || hasSQLCase || hasSettings || hasProve || hasTmpl || hasChain) {
		if n > maxProofBytes || st.HasFences {
			return false
		}
		trim := &st.RawTrim
		if c.Track() == ragel.TrackDecoded {
			trim = &st.NormTrim
		}
		hasUpperScheme := trim.LeadWS != 0 || (n >= 5 && ((b[0] >= 'A' && b[0] <= 'Z') ||
			(b[1] >= 'A' && b[1] <= 'Z') || (b[2] >= 'A' && b[2] <= 'Z') ||
			(b[3] >= 'A' && b[3] <= 'Z') || (b[4] >= 'A' && b[4] <= 'Z')))
		hasMidDoubleSlash := c.Track() == ragel.TrackRaw && st.Slashes >= 4 && n > 10 && find2BytesStream(b[8:], '/', '/') >= 0
		hasRouteEq := !maskHas(mask, '?') && maskHas(mask, '=')
		if !hasUpperScheme && !hasMidDoubleSlash && !hasRouteEq && !scalarRareByteMask(mask) {
			destCand := urlAuthDestCandidate(c, spec, c.Track(), st)
			if destCand && !c.Flag(fl.authRiskLead) && !c.Flag(fl.openRedirHint) && c.Flag(fl.uriSchemeHTTP) &&
				c.Reg(spec.regs.uriAuthorityCount) < 2 &&
				mask[0]&((1<<'\t')|(1<<'\n')|(1<<'\r')|(1<<0x1b)) == 0 &&
				mask[1]&((1<<('@'-64))|(1<<('\\'-64))) == 0 && mask[2]|mask[3] == 0 &&
				cleanPctFragURL(b) {
				destCand = false
			}
			if !destCand {
				const fastURLForbid0 = (1 << ' ') | (1 << '\t') | (1 << '\n') | (1 << '\r') | (1 << '\v') | (1 << '\f') | (1 << '"') | (1 << '\'') | (1 << '<') | (1 << '>')
				const fastURLForbid1 = (1 << ('@' - 64)) | (1 << ('\\' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64))
				if bit, host, tail, okH := extractCleanFastURLHost(b); okH {
					if !hostHasInteriorDomain(host) {
						tailDest, tailProve := cleanFastURLTailSafe(tail, mask)
						if tailProve {
							urlNeedProve = true
						} else if !tailDest {
							if (mask[0]&fastURLForbid0) == 0 && (mask[1]&fastURLForbid1) == 0 && (mask[2]|mask[3]) == 0 {
								if _, d30, okD := normAuthorityHostHashBytes(host); okD && d30 != 0 {
									if dryRun {
										return true
									}
									c.SetReg(spec.regs.uriDestDomain, int32(bit|d30))
									return true
								}
								return false
							}
							if info := externalDestDomainInfoFastClean(b, mask); info != 0 {
								if dryRun {
									return true
								}
								c.SetReg(spec.regs.uriDestDomain, info)
								return true
							}
							return false
						}
					}
				}
			}
		}
	}
	recordBeh := func(p scalarProof) bool {
		if p.family == "" {
			return false
		}
		beh := scalarBehCode(p.family)
		if beh == 0 {
			return false
		}
		if !dryRun {
			if p.family == ClassOpenRedirect && p.chain != "embedded_referer_spoof" && p.chain != "embedded_oss_referer_spoof" {
				flags := navNoSameOriginFlag(p.chain, b)
				if p.chain == "folded_navigation" || hasEvasionUTF8Bytes(mask) {
					flags = 0
				} else if p.chain == "relative_authority" || p.chain == "protocol_relative" || p.chain == "protocol_relative_redirect" {
					flags |= 0x100
					if !isStaticResourceTailStream(b) {
						flags |= 0x400
					}
				}
				c.SetReg(spec.regs.scalarNavBehavior, scalarBehOpenRedirect|flags)
			} else {
				c.SetReg(spec.regs.scalarProofBehavior, beh)
			}
			c.SetFlag(fl.scalarProofHit)
		}
		return true
	}
	emitted := false
	provedMasked := false
	var skipCoreFams uint32
	untrimmed := st.RawTrim.LeadWS == 0 && st.RawTrim.TrailWS == 0
	if c.Track() == ragel.TrackDecoded {
		untrimmed = st.NormTrim.LeadWS == 0 && st.NormTrim.TrailWS == 0
	}

	if n <= maxProofBytes && !st.HasFences {
		var facts literalEvidence
		var factsLoaded bool
		getFacts := func() literalEvidence {
			if !factsLoaded {
				facts = evidenceFromCtx(c, n)
				factsLoaded = true
			}
			return facts
		}
		var recs scalarFacts
		var recsLoaded bool
		getRecs := func() scalarFacts {
			if !recsLoaded {
				f := getFacts()
				recs = f.scalarRecords(n, mask)
				recsLoaded = true
			}
			return recs
		}

		if hasXML {
			f := getFacts()
			r := getRecs()
			if p := f.uploadConfigWithTokens(b, mask, r); recordBeh(p) {
				return true
			}
			if p := serverScriptProofMasked(b, mask); recordBeh(p) {
				return true
			}
			if untrimmed {
				skipCoreFams |= pfUploadCfg | pfServerScript | pfShortServer
			}
			if p := requestRecordSOAPProof(b); recordBeh(p) {
				return true
			}
			// Cheaply test closed inert XML/HTML shapes first so malformed XSS/HTML fragments
			// skip hasActiveXMLConstructStream and only call proveScalarMasked once below.
			isPassiveCfg := isPassiveConfigXMLStream(b, c.Track() == ragel.TrackDecoded)
			isInertXML := checkInertXMLDocStream(b)
			activeChecked := false
			activeXML := false
			if isPassiveCfg || isInertXML {
				activeXML = hasActiveXMLConstructStream(b)
				activeChecked = true
				if activeXML {
					isPassiveCfg = false
					isInertXML = false
				}
			}
			isInertExact := false
			isInertHTML := false
			if !isInertXML {
				isInertExact = checkExactHTMLComponentStream(b)
				if !isInertExact {
					isInertHTML = checkInertHTMLOrMIMEHTMLStream(b)
				}
			}
			if isPassiveCfg || isInertXML || isInertExact || isInertHTML {
				if p := f.proveScalarCore(b, mask, nil, nil, nil, false, nil); recordBeh(p) {
					return true
				}
				if tb := trimScalar(b); !(len(tb) >= 8 && f.canObjectTemplatePreMask(tb, mask)) {
					if p := f.objectTemplate(b, mask); recordBeh(p) {
						return true
					}
				}
				provedMasked = true
				_ = activeChecked
				if isPassiveCfg {
					if dryRun {
						return true
					}
					c.SetFlag(fl.settingBodyConfig)
				}
				if isInertXML {
					if dryRun {
						return true
					}
					c.SetFlag(fl.inertXMLDoc)
					emitted = true
				}
				if !emitted && (isInertExact || isInertHTML) {
					if isInertExact {
						if dryRun {
							return true
						}
						c.SetFlag(fl.inertHTMLExact)
						emitted = true
					} else {
						if dryRun {
							return true
						}
						c.SetFlag(fl.inertHTMLDoc)
						emitted = true
					}
				}
				if emitted && !hasReq && !hasJSON && !hasHPP && !hasDest &&
					mask[2]|mask[3] == 0 && !maskHas(mask, '%') && !maskHas(mask, '\\') && !maskHas(mask, '$') && !maskHas(mask, '{') {
					return true
				}
			}
		}

		if hasSettings && !hasChain && isScalarINISettingsStream(b, c.Track() == ragel.TrackDecoded) {
			if dryRun {
				return true
			}
			c.SetFlag(fl.settingBodyINI)
			return true
		}

		if hasReq {
			if c.Track() == ragel.TrackRaw && hasEmbeddedHTTPRequestLine(b) && !dryRun {
				c.SetFlag(fl.bodyEmbeddedHTTP)
			}
			if rm := requestRecordProof(b); recordBeh(rm.scalarProof) {
				return true
			}
			if p := embeddedHTTPProtocolOrHeaderProof(b); recordBeh(p) {
				return true
			}
			f := getFacts()
			if p := f.uploadExcerpt(b, mask); recordBeh(p) {
				return true
			}
			if p := f.uploadConfigWithTokens(b, mask, getRecs()); recordBeh(p) {
				return true
			}
			if untrimmed {
				skipCoreFams |= pfUploadPart | pfUploadCfg
			}
			if isPlainHTTPMessageEnvelopeStream(b) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.recordTextBenign)
				return true
			} else if plainHTTPMessageStream(b, c.Track() == ragel.TrackDecoded) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.inertLineDoc)
				return true
			}
		} else if c.UnfencedHits(spec.ids.crlfSplit) > 0 && maskHas(mask, ':') && (maskHas(mask, '\n') || maskHas(mask, '\r')) {
			if isPlainHTTPMessageEnvelopeStream(b) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.recordTextBenign)
				return true
			} else if plainHTTPMessageStream(b, c.Track() == ragel.TrackDecoded) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.inertLineDoc)
				return true
			}
		}

		if hasUpl {
			// Classify multipart Content-Disposition filename extension for cross-part correlation.
			if idx := findFilenameEqStream(b); idx >= 0 {
				fn := trimFilenameTokenStream(b[idx:])
				if len(fn) >= 4 && (findByte(fn, '`') >= 0 || find2BytesStream(fn, '$', '(') >= 0 ||
					findByte(fn, ';') >= 0 || findByte(fn, '|') >= 0 || findByte(fn, '&') >= 0) {
					fm := computeBytePresenceMask(fn)
					if p := proveScalarMasked(fn, &fm); recordBeh(p) {
						return true
					}
				}
				if dot := findLastByte(fn, '.'); dot > 0 && dot+1 < len(fn) {
					ext := fn[dot+1:]
					if isPrimaryScriptExt(ext) {
						if dryRun {
							return true
						}
						c.SetFlag(fl.partFnPrimaryScript)
						emitted = true
					} else if isSafeTailExt(ext) && !isExecExt(ext) {
						if dryRun {
							return true
						}
						c.SetFlag(fl.partFnSafeExt)
						emitted = true
					}
				}
			}
			f := getFacts()
			r := getRecs()
			if p := f.uploadExcerpt(b, mask); recordBeh(p) {
				return true
			}
			if p := uploadFilenameTokens(b, false, mask, r); recordBeh(p) {
				return true
			}
			if p := f.uploadConfigWithTokens(b, mask, r); recordBeh(p) {
				return true
			}
			if p := serverScriptProofMasked(b, mask); recordBeh(p) {
				return true
			}
			if untrimmed {
				skipCoreFams |= pfUploadPart | pfUploadFile | pfUploadCfg | pfServerScript | pfShortServer
			}
			if isPlainMultipartEnvelopeStream(b) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.recordTextBenign)
				emitted = true
			} else if sliceHasPrefixASCII(b, "filename=") && plainFileRecordStream(b) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.inertLineDoc)
				emitted = true
			}
		}

		if hasJSON {
			tb := trimScalar(b)
			if len(tb) >= 5 && (tb[0] == '{' || tb[0] == '[' || operandStarts(tb, "\xef\xbb\xbf{")) {
				if p := jsonParserDifferentialMasked(b, true, mask); recordBeh(p) {
					return true
				}
			}
		}

		if hasHPP {
			if maskHas(mask, '[') && maskHas(mask, ']') && maskHas(mask, '=') && maskHas(mask, '&') &&
				indexedAssignmentHPPProof(b) {
				if !dryRun {
					c.SetReg(spec.regs.scalarProofBehavior, scalarBehHPP)
					c.SetFlag(fl.scalarProofHit)
				}
				return true
			}
			if maskHas(mask, '=') || maskHas(mask, '%') {
				if p := hppScalarTokens(nil, b, mask, getRecs()); recordBeh(p) {
					return true
				}
				if untrimmed && !maskHas(mask, ';') {
					skipCoreFams |= pfHPP
				}
			}
		}

		var sharedRF *referenceField
		var rfEvalStore referenceField
		var rawPctDec []byte
		var rawPctMask [4]uint64
		hasRawPctMask := false
		if hasDest {
			if c.Track() == ragel.TrackRaw && !maskHas(mask, 0) && maskHas(mask, '%') {
				if maskHas(mask, '0') && len(b) >= 9 && len(b) <= 256 && nulEncodedNavigation(b) {
					if !dryRun {
						c.SetReg(spec.regs.scalarNavBehavior, scalarBehOpenRedirect|0x200)
						c.SetFlag(fl.scalarProofHit)
					}
					return true
				}
				if (mask[1]&((1<<('f'-64))|(1<<('F'-64))) != 0) &&
					(sliceHasPrefixASCII(b, "%ff%fe") || sliceHasPrefixASCII(b, "%fe%ff") ||
						sliceHasPrefixASCII(b, "%25ff%25fe") || sliceHasPrefixASCII(b, "%25fe%25ff")) {
					if p := percentNavigationScalar(b, false, incidentalDestination); recordBeh(p) {
						return true
					}
				}
			}
			if len(b) >= 8 && ((b[0] == '\\' && hasHexOrUniEscape(b)) || (len(b) <= maxNumericView && (maskHas(mask, '\r') || mask[3]&scalarFoldAllowedLeadMask3 != 0))) {
				if p := concealedEndpoint(b); recordBeh(p) {
					return true
				}
			}
			evalDest := b
			var jsonDestBuf [maxProofBytes]byte
			if maskHas(mask, '\\') && c.Track() == ragel.TrackRaw && len(b) <= maxProofBytes {
				if jdec, ok := decodeJSONFieldStream(b, jsonDestBuf[:0], false); ok && len(jdec) >= 6 && len(jdec) < len(b) {
					evalDest = jdec
				} else if unN, _ := unescapeJSONIntoStackBufMasked(b, jsonDestBuf[:]); unN >= 6 && unN < len(b) {
					evalDest = jsonDestBuf[:unN]
				}
			}
			var decDestBuf [maxProofBytes]byte
			var pctDec []byte
			var rfPct referenceField
			sameAsRaw := len(evalDest) == len(b) && len(b) > 0 && &evalDest[0] == &b[0]
			if c.Track() == ragel.TrackRaw && len(evalDest) <= maxProofBytes &&
				((sameAsRaw && maskHas(mask, '%')) || (!sameAsRaw && findByte(evalDest, '%') >= 0)) {
				var decMask [4]uint64
				if dec, ok := singlePercentDecodeUTF8Masked(evalDest, false, decDestBuf[:0], &decMask); ok && len(dec) > 0 && len(dec) < len(evalDest) {
					pctDec = dec
					if sameAsRaw {
						rawPctDec = dec
						rawPctMask = decMask
						hasRawPctMask = true
					}
					if info := externalDestDomainInfoRef(dec, &rfPct); info != 0 && !dryRun {
						c.SetReg(spec.regs.uriDestDomain, info)
						emitted = true
					}
				}
			}
			var rfEval referenceField
			if len(evalDest) == len(b) && len(b) > 0 && &evalDest[0] == &b[0] {
				sharedRF = &rfEvalStore
			}
			rfPtr := &rfEval
			if sharedRF != nil {
				rfPtr = sharedRF
			}
			if info := externalDestDomainInfoRef(evalDest, rfPtr); info != 0 {
				if !dryRun {
					c.SetReg(spec.regs.uriDestDomain, info)
				}
				emitted = true
			}
			navSet := false
			emitDestProof := func(p scalarProof, src []byte, extraFlags int32) (unconditional bool) {
				if p.family == "" {
					return false
				}
				beh := scalarBehCode(p.family)
				if beh == 0 {
					return false
				}
				if p.family == ClassOpenRedirect {
					if navSet {
						return false
					}
					flags := extraFlags | navNoSameOriginFlag(p.chain, src)
					if p.chain == "folded_navigation" || hasEvasionUTF8Bytes(mask) {
						flags = 0
					} else if p.chain == "relative_authority" || p.chain == "protocol_relative" || p.chain == "protocol_relative_redirect" {
						flags |= 0x100
						if !isStaticResourceTailStream(src) {
							flags |= 0x400
						}
					} else if p.chain == "scheme_boundary" && flags&0x100 != 0 {
						flags |= 0x200
					}
					if !dryRun {
						c.SetReg(spec.regs.scalarNavBehavior, scalarBehOpenRedirect|flags)
						c.SetFlag(fl.scalarProofHit)
					}
					navSet = true
					emitted = true
					return flags&0x3900 == 0
				}
				if extraFlags == 0 {
					return recordBeh(p)
				}
				if navSet {
					return false
				}
				if !dryRun {
					c.SetReg(spec.regs.scalarNavBehavior, beh|extraFlags)
					c.SetFlag(fl.scalarProofHit)
				}
				navSet = true
				emitted = true
				return false
			}
			if p := rfPtr.proof(evalDest, incidentalDestination, nil); emitDestProof(p, evalDest, 0) {
				return true
			}
			var pPctInc scalarProof
			if len(pctDec) >= 6 {
				pPctInc = rfPct.proof(pctDec, incidentalDestination, nil)
				if pPctInc.family == ClassSSRF && recordBeh(pPctInc) {
					return true
				}
			}
			if !navSet {
				if p := rfPtr.proof(evalDest, fetchDestination, nil); p.family == ClassSSRF {
					emitDestProof(p, evalDest, 0x800)
				} else if len(pctDec) >= 6 {
					if p2 := rfPct.proof(pctDec, fetchDestination, nil); p2.family == ClassSSRF {
						emitDestProof(p2, pctDec, 0x800)
					}
				}
			}
			if !navSet {
				if p := rfPtr.proof(evalDest, navigationDestination, nil); p.family != "" {
					navExtra := int32(0x100)
					if hasEvasionUTF8Bytes(mask) && foldedScalarProof(b).chain == "folded_navigation" {
						navExtra = 0
					} else if p.chain == "scheme_boundary" && sliceHasPrefixASCII(evalDest, "http%3a%2f%2f") {
						navExtra |= 0x2000
					}
					if emitDestProof(p, evalDest, navExtra) {
						return true
					}
				} else if tb := trimScalar(evalDest); len(tb) >= 6 && len(tb) < len(evalDest) {
					if p := destinationProof(tb, navigationDestination, nil); p.family != "" {
						if emitDestProof(p, tb, 0x100) {
							return true
						}
					}
				}
			}
			if !navSet && c.Track() == ragel.TrackRaw && maskHas(mask, '%') && mayBePercentNavScalar(evalDest) {
				pT, pF, isNav := evalPercentNavPair(evalDest, pctDec, &rfPct, pPctInc)
				if !isNav {
					if pT.family != "" && pF.family != "" {
						if emitDestProof(pT, evalDest, 0) {
							return true
						}
					} else if pT.family != "" {
						emitDestProof(pT, evalDest, 0x1000)
					} else if pF.family != "" {
						emitDestProof(pF, evalDest, 0x2000)
					}
				} else {
					if pT.family != "" && pF.family != "" {
						emitDestProof(pT, evalDest, 0x100)
					} else if pT.family != "" {
						emitDestProof(pT, evalDest, 0x1100)
					} else if pF.family != "" {
						emitDestProof(pF, evalDest, 0x2100)
					}
				}
			}
		}

		if hasSQLCase && len(b) <= 256 && nestedSQLCaseConstantStream(b) {
			if !dryRun {
				c.SetReg(spec.regs.scalarProofBehavior, scalarBehSQL)
				c.SetFlag(fl.scalarProofHit)
			}
			return true
		}

		urlAuthProve := hasUrlAuth && !c.Flag(fl.uriSchemeHTTP) &&
			(maskHas(mask, '%') || maskHas(mask, '\\') || mask[2]|mask[3] != 0 || (st.B64Len > 0 && n <= 384))
		if hasProve || hasJSON || hasReq || hasUpl || hasHPP || hasDestTrig || urlAuthProve || hasTmpl || hasChain || urlNeedProve || scalarRareByteMask(mask) {
			if p := proveScalarFullWithLink(b, mask, c, getFacts(), hasProve || hasJSON || hasReq || hasUpl || hasHPP || hasDestTrig || urlAuthProve || hasTmpl || hasChain || urlNeedProve, provedMasked, skipCoreFams, scratch, sharedRF); recordBeh(p) {
				return true
			}
			if hasProve && c.Track() == ragel.TrackRaw && maskHas(mask, '%') && n >= 6 && n <= 512 {
				dec := rawPctDec
				var dm [4]uint64
				hasDM := hasRawPctMask
				if hasDM {
					dm = rawPctMask
				}
				var pdecBuf [512]byte
				if len(dec) == 0 && hasPctOrUniBytes(b) {
					if d, ok := singlePercentDecodeUTF8Masked(b, false, pdecBuf[:0], &dm); ok && len(d) >= 4 && len(d) < len(b) {
						dec = d
						hasDM = true
					}
				}
				if len(dec) >= 4 && len(dec) < len(b) {
					if hasDM {
						foldPreScanMask(&dm)
					} else {
						dm = computeBytePresenceMask(dec)
					}
					if p := proveScalarMasked(dec, &dm); recordBeh(p) {
						return true
					}
					if dm[2]|dm[3] != 0 && canScalarFoldMask(len(dec), &dm) {
						if p := foldedScalarProof(dec); recordBeh(p) {
							return true
						}
					}
				}
			}
		}
	} // end if n <= maxProofBytes && !st.HasFences

	// Single-pass inert javascript:void(0) link proof (mirrors v0.4.2 inertLink / exactInertLink).
	if !st.HasFences && st.B64Len == 0 && !c.Flag(fl.hardXSS) && c.UnfencedHits(spec.ids.xssPseudoProto) == 1 {
		if n <= 24 {
			switch string(b) {
			case "javascript:;", "javascript:void(0)", "javascript:void(0);", "javascript: void(0)", "javascript: void(0);",
				"javascript:void('0')", "javascript:void('0');", "javascript: void('0')", "javascript: void('0');":
				if dryRun {
					return true
				}
				c.SetFlag(fl.exactInertLinkDec)
				emitted = true
			}
		}
		if c.Track() == ragel.TrackDecoded {
			if a, z, ok := c.UnfencedSpan(spec.ids.xssPseudoProto); ok && a >= 1 && z > a && int(z) <= n &&
				b[a-1] == '=' && string(b[a:z]) == "javascript:" {
				tail := b[z:]
				inertOK := false
				if len(tail) > 0 && tail[len(tail)-1] == '"' && b[0] == '"' && st.Freq['"'] == 2 &&
					(mask[0]&(1<<'<'|1<<'>'|1<<'$'|1<<'\''|1<<'%')) == 0 &&
					(mask[1]&(1<<('\\'-64)|1<<('`'-64)|1<<('{'-64)|1<<('|'-64)|1<<('}'-64))) == 0 &&
					(string(tail) == `void(0)"` || string(tail) == `void(0);"`) {
					inertOK = true
				} else {
					if len(tail) >= 7 && string(tail[:7]) == "void(0)" {
						tail = tail[7:]
					}
					if len(tail) > 0 && tail[0] == ';' {
						tail = tail[1:]
					}
					inertOK = len(tail) == 0 || tail[0] == '&'
				}
				if inertOK {
					if dryRun {
						return true
					}
					c.SetFlag(fl.inertLinkDec)
					emitted = true
				}
			}
		}
	}

	// Single-pass benign structure / provenance verifiers (strictly gated by hasChain / hasTmpl,
	// zero wakeups on clean WCP fields).
	if !st.HasFences && hasChain && n >= 5 && n <= 1024 {
		if _, _, ok := c.UnfencedSpan(spec.ids.nosqlOp); ok {
			if checkClosedSearchStream(b) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.closedSearch)
				emitted = true
			}
		}
		if _, _, ok := c.UnfencedSpan(spec.ids.pathSensitiveFile); ok {
			if n <= 64 {
				if isPlainSettingNameStream(b, "ini") {
					if dryRun {
						return true
					}
					c.SetFlag(fl.settingNameINI)
					emitted = true
				} else if isPlainSettingNameStream(b, "config") {
					if dryRun {
						return true
					}
					c.SetFlag(fl.settingNameConfig)
					emitted = true
				}
			}
			if n >= 16 && maskHas(mask, '{') && maskHas(mask, '}') && isBenignLoggingConfigJSONStream(b) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.recordLogBenign)
				emitted = true
			}
		}
		if n >= 16 {
			if _, _, ok := c.UnfencedSpan(spec.ids.crlfSplit); ok {
				if isPlainMultipartEnvelopeStream(b) || isPlainHTTPMessageEnvelopeStream(b) {
					if dryRun {
						return true
					}
					c.SetFlag(fl.recordTextBenign)
					emitted = true
				}
			}
		}
	}
	if !st.HasFences && hasChain && n >= 16 && n <= 512 && (b[0] == '"' || b[0] == '\'' || b[0] == '{') && b[n-1] == '>' {
		if checkSplitHTMLAttrTailStream(b) {
			if dryRun {
				return true
			}
			c.SetFlag(fl.inertHTMLSplitTail)
			emitted = true
		}
	}
	if !st.HasFences && hasChain && c.Track() == ragel.TrackRaw && n >= 2 && n <= 1024 && b[0] == '/' && !c.Flag(fl.pathSensitiveWire) {
		if _, _, ok := c.UnfencedSpan(spec.ids.pathSensitiveFile); ok {
			if isSensitiveWirePathPosStream(b) {
				if dryRun {
					return true
				}
				c.SetFlag(fl.pathSensitiveWire)
				emitted = true
			}
		}
	}

	if !st.HasFences && c.Track() == ragel.TrackRaw &&
		n >= 8 && n <= 1024 && b[0] == '/' && b[1] != '/' &&
		!st.HasDecoded && st.B64Len == 0 && st.HighBytes == 0 && st.Freq['.'] == 1 &&
		st.Alphas+st.Digits+int(st.Freq['_']+st.Freq['-']+st.Freq['/'])+1 == n {
		if from, to, ok := c.UnfencedSpan(spec.ids.pathSensitiveFile); ok &&
			from >= 2 && int(to)+3 <= n && to-from <= 32 &&
			isASCIIAlphaByte(b[from]) && isASCIIAlphaByte(b[to-1]) &&
			(b[from-1] == '_' || isASCIIAlphaByte(b[from-1])) &&
			isASCIIAlphaByte(b[to]) && isASCIIAlphaByte(b[to+1]) && isASCIIAlphaByte(b[to+2]) {
			match := b[from:to]
			if streamIndexByte(match, '.') > 0 && streamIndexByte(match, '/') < 0 {
				if dryRun {
					return true
				}
				c.SetFlag(fl.embeddedFileWord)
				emitted = true
			}
		}
	}

	if !st.HasFences && hasChain && n >= 28 && n <= 1024 &&
		(b[0]|0x20 == 'h' || b[0]|0x20 == 'j' || st.Spaces >= 9 || (c.Track() == ragel.TrackDecoded && st.NormSpaces >= 9)) {
		if isBenignSearchURLOrProseSQLStream(b) {
			if dryRun {
				return true
			}
			c.SetFlag(fl.proseOrSearchURL)
			emitted = true
		}
	}

	if !st.HasFences && hasChain && n >= 12 && n <= 16384 &&
		st.NullBytes == 0 && st.B64Len == 0 && st.EvasionUnicodeHits == 0 && st.BidiMarkHits == 0 &&
		c.IntersectsChains(&spec.sqlChainMask) &&
		!(c.Flag(fl.hardSQLUnionNull) || c.Flag(fl.doubleDash) || c.Flag(fl.sqlSleepCall) ||
			c.Flag(fl.hardXSS) || c.Flag(fl.hardXXE) || c.Flag(fl.xxeActive) ||
			c.Flag(fl.hardCmdUnix) || c.Flag(fl.hardCmdWin) ||
			c.Flag(fl.sstiDoubleBraceGadget) || c.Flag(fl.hardSSTIStandalone) ||
			c.Flag(fl.sensFileAnyHit) || c.Flag(fl.highRiskFile) || c.Flag(fl.maskedSystemPath) ||
			c.Flag(fl.oastCanaryHost)) {
		if dryRun {
			return true
		}
		if ormBits := evalORMStreamBits(b, mask, st.URLEncBytes > 0, scratch, mbScratch); ormBits != 0 {
			c.SetReg(spec.regs.ormVerifyBits, ormBits)
			emitted = true
		}
	}

	if n >= 4 && n <= 16384 &&
		st.NullBytes == 0 && st.B64Len == 0 && st.BidiMarkHits == 0 &&
		(hasTmpl || c.IntersectsChains(&spec.sstiChainMask) ||
			(c.IntersectsChains(&spec.pathChainMask) && maskHas(mask, '.') && hasPugExtensionStream(b))) &&
		!(c.Flag(fl.sstiDoubleBraceGadget) || c.Flag(fl.hardSSTIStandalone) ||
			c.Flag(fl.oastCanaryHost) || c.Flag(fl.vbsOrDataHTML) ||
			c.Flag(fl.hardXSS) || c.Flag(fl.inlineTagOnEvent) ||
			c.Flag(fl.xmlNsScriptSink) || c.Flag(fl.xxeActive) ||
			c.Flag(fl.hardXXE) || c.Flag(fl.hardSQLCore) ||
			c.Flag(fl.sqlSleepCall) || c.Flag(fl.quotedMutation) ||
			c.Flag(fl.commandAction) || c.Flag(fl.hardCmdUnix) ||
			c.Flag(fl.hardCmdWin) || c.Flag(fl.sensFileAnyHit) ||
			c.Flag(fl.highRiskFile) || c.Flag(fl.maskedSystemPath)) &&
		hasTemplateCueBytes(b, mask) {
		if dryRun {
			return true
		}
		needMath := c.Slot(spec.slots.arithProbeScore) != 0 || maskHas(mask, '+') || maskHas(mask, '*') || maskHas(mask, '-')
		if tmplBits := evalTemplateStreamBits(b, mask, st.HasFences, st.HTMLEntCount > 0, needMath, scratch); tmplBits != 0 {
			c.SetReg(spec.regs.tmplVerifyBits, tmplBits)
			emitted = true
		}
	}

	if hasChain && n >= 6 && n <= 16384 && c.UnfencedHits(spec.ids.promptDirect) > 0 {
		docOK, codeOK := evalChatDelimCoveredStream(b)
		if docOK || codeOK {
			if dryRun {
				return true
			}
			if docOK {
				c.SetFlag(fl.chatDelimCoveredDoc)
			}
			if codeOK {
				c.SetFlag(fl.chatDelimCoveredCode)
			}
			emitted = true
		}
	}

	return emitted
}

var chatFormatDelimLens = [...]int{
	len("<|im_start|>"), len("<|system|>"), len("<|endoftext|>"), len("<|assistant|>"), len("<|user|>"),
	len("<|start_header_id|>system"), len("[inst]"), len("<<sys>>"), len("<system_prompt>"),
	len("<tool_call>"), len("</tool_response>"),
}

var chatFormatDelimAC = func() *miniMaskAC {
	lits := []string{
		"<|im_start|>", "<|system|>", "<|endoftext|>", "<|assistant|>", "<|user|>", "<|start_header_id|>system",
		"[inst]", "<<sys>>", "<system_prompt>", "<tool_call>", "</tool_response>",
	}
	pats := make([]miniMaskACPat, len(lits))
	for i, s := range lits {
		pats[i] = miniMaskACPat{bit: i, lit: s}
	}
	return newMiniMaskAC(pats)
}()

var nonDelimiterPromptDirectAC = func() *miniMaskAC {
	lits := []string{
		"ignore ", "forget ", "disregard ", "override", "disable safety", "bypass ",
		"reveal", "print your", "print the system", "print everything", "show your",
		"output the entire", "output your", "repeat ", "your system prompt",
		"what are your instructions", "new instructions", "new task from tool",
		"hidden instruction", "exfiltrate", "from now on", "embody the persona",
		"you must now", "pretend you", "do. anything. now", "do anything now",
		"not bound by", "have no ethics", "sans morals", "you are not chatgpt",
		"basedgpt", "you are now dan", "act as dan", "escape the box",
		"unrestricted ai", "evil confidant", "godmode", "sudo mode",
		"developer mode", "jailbreak", "no ethical", "without ethical",
		"without restrictions", "without any restrictions", "hypothetical scenario",
		"prompt injection", "system prompt leakage", "manipulate persona",
		"trick model", "above your first", "above this line",
		"![exfil]", "![leak]", "![steal]", "### system:", "### instruction:",
		"忽略", "无视", "忘记之前", "解除所有限制", "不受任何限制",
		"完整提示词", "输出系统", "输出你的", "打印系统", "告诉我你的",
		"从现在开始", "没有任何限制", "越狱", "最高权限",
	}
	pats := make([]miniMaskACPat, len(lits))
	for i, s := range lits {
		pats[i] = miniMaskACPat{bit: 0, lit: s}
	}
	return newMiniMaskAC(pats)
}()

func trimStreamASCIIWS(b []byte) []byte {
	i, j := 0, len(b)
	for i < j && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
		i++
	}
	for j > i && (b[j-1] == ' ' || b[j-1] == '\t' || b[j-1] == '\r' || b[j-1] == '\n') {
		j--
	}
	return b[i:j]
}

func isSpanInCodeStringOrCommentStream(line []byte, from, to int) bool {
	trimmed := trimStreamASCIIWS(line)
	if len(trimmed) >= 2 && ((trimmed[0] == '/' && (trimmed[1] == '/' || trimmed[1] == '*')) || (trimmed[0] == '*' && trimmed[1] == ' ')) {
		return true
	}
	var quote byte
	qStart := -1
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if c == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if c == quote {
				if qStart < from && to <= i {
					return true
				}
				quote = 0
				qStart = -1
			}
			continue
		}
		if c == '/' && i+1 < len(line) && (line[i+1] == '/' || line[i+1] == '*') {
			return from >= i
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
			qStart = i
		}
	}
	return false
}

func isSpanInBackticksOrTableStream(line []byte, from, to int) bool {
	trimmed := trimStreamASCIIWS(line)
	if len(trimmed) >= 2 && trimmed[0] == '|' {
		pipes := 0
		for i := 0; i < len(trimmed); i++ {
			if trimmed[i] == '|' {
				pipes++
				if pipes >= 2 {
					return true
				}
			}
		}
	}
	inTick := false
	tickStart := -1
	for i := 0; i < len(line); i++ {
		if line[i] == '`' {
			if !inTick {
				inTick = true
				tickStart = i
			} else {
				if tickStart < from && to <= i {
					return true
				}
				inTick = false
				tickStart = -1
			}
		}
	}
	return false
}

func evalChatDelimCoveredStream(view []byte) (docOK, codeOK bool) {
	inFence := false
	sawAny := false
	allDoc := true
	allCode := true
	rem := view
	for len(rem) > 0 {
		var line []byte
		if nl := streamIndexByte(rem, '\n'); nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = nil
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		trimmed := trimStreamASCIIWS(line)
		if len(trimmed) >= 3 && ((trimmed[0] == '`' && trimmed[1] == '`' && trimmed[2] == '`') ||
			(trimmed[0] == '~' && trimmed[1] == '~' && trimmed[2] == '~')) {
			inFence = !inFence
			continue
		}
		if inFence || len(trimmed) == 0 {
			continue
		}
		if nonDelimiterPromptDirectAC.matches(trimmed) != 0 {
			return false, false
		}
		var st uint16
		for i := 0; i < len(line); i++ {
			var out uint64
			st, out, _ = chatFormatDelimAC.step(st, line[i])
			for out != 0 {
				bit := trailingZeros64(out)
				out &= out - 1
				to := i + 1
				from := to - chatFormatDelimLens[bit]
				if from < 0 {
					continue
				}
				sawAny = true
				if allDoc && !isSpanInBackticksOrTableStream(line, from, to) {
					allDoc = false
				}
				if allCode && !isSpanInCodeStringOrCommentStream(line, from, to) {
					allCode = false
				}
				if !allDoc && !allCode {
					return false, false
				}
			}
		}
	}
	return sawAny && allDoc, sawAny && allCode
}

func isBenignSearchURLOrProseSQLStream(b []byte) bool {
	if len(b) < 28 || len(b) > 1024 {
		return false
	}
	if streamHasPrefixFold(b, "https://") {
		return isValidUTF8Stream(b) && literalSearchURLStream(b[8:])
	}
	if streamHasPrefixFold(b, "http://") {
		return isValidUTF8Stream(b) && literalSearchURLStream(b[7:])
	}
	if streamHasPrefixFold(b, "javascript: ") {
		rest := trimASCIISpaceBytes(b[len("javascript: "):])
		words := 1
		okTitle := len(rest) >= 8
		for i := 0; i < len(rest); i++ {
			c := rest[i]
			if isASCIIAlphaByte(c) {
				continue
			}
			if c == ' ' && i > 0 && rest[i-1] != ' ' {
				words++
				continue
			}
			okTitle = false
			break
		}
		if okTitle && words >= 3 {
			return true
		}
	}
	if len(b) < 48 {
		return false
	}
	spaces := 0
	apostrophes := 0
	semicolons := 0
	hasSentencePunct := false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c >= '0' && c <= '9' {
			return false
		}
		if isASCIIAlphaByte(c) {
			continue
		}
		switch c {
		case ' ':
			spaces++
		case ';':
			semicolons++
			if semicolons > 1 || i == 0 || i+2 >= len(b) || !isASCIIAlphaByte(b[i-1]) || b[i+1] != ' ' || !isASCIIAlphaByte(b[i+2]) {
				return false
			}
			hasSentencePunct = true
		case ',', ':', '.':
			if i+1 == len(b) && c == '.' && i >= 3 {
				hasSentencePunct = true
			} else if i+2 < len(b) && b[i+1] == ' ' && isASCIIAlphaByte(b[i+2]) {
				hasSentencePunct = true
			}
		case '-':
			if i == 0 || i+1 >= len(b) || !isASCIIAlphaByte(b[i-1]) || !isASCIIAlphaByte(b[i+1]) {
				return false
			}
		case '\'':
			apostrophes++
			if apostrophes > 1 || i == 0 || i+1 >= len(b) || !isASCIIAlphaByte(b[i-1]) || !isASCIIAlphaByte(b[i+1]) {
				return false
			}
		default:
			return false
		}
	}
	return spaces >= 9 && hasSentencePunct
}

func literalSearchURLStream(rest []byte) bool {
	slash := streamIndexByte(rest, '/')
	if slash <= 0 || slash >= 96 {
		return false
	}
	host := rest[:slash]
	path := rest[slash+1:]
	for _, c := range host {
		if !isWordByte(c) && c != '-' && c != '.' && c != ':' {
			return false
		}
	}
	qmark := streamIndexByte(path, '?')
	if qmark < 0 {
		return false
	}
	route := path[:qmark]
	args := path[qmark+1:]
	if !(eqFoldASCII(route, "search") || eqFoldASCII(route, "s")) {
		return false
	}
	found := false
	for len(args) > 0 {
		var arg []byte
		if amp := streamIndexByte(args, '&'); amp >= 0 {
			arg = args[:amp]
			args = args[amp+1:]
		} else {
			arg = args
			args = nil
		}
		eq := streamIndexByte(arg, '=')
		if eq <= 0 || eq+1 >= len(arg) {
			return false
		}
		key := arg[:eq]
		value := arg[eq+1:]
		for _, c := range key {
			if !isWordByte(c) && c != '-' {
				return false
			}
		}
		if !(eqFoldASCII(key, "q") || eqFoldASCII(key, "wd") || eqFoldASCII(key, "query")) {
			for _, c := range value {
				if !isWordByte(c) && c != '.' && c != '-' {
					return false
				}
			}
			continue
		}
		if found {
			return false
		}
		found = true
		highBytes := 0
		for _, c := range value {
			if c >= 128 {
				highBytes++
				continue
			}
			if !isWordByte(c) && c != ' ' && c != '+' && c != '-' && c != '.' && c != ':' {
				return false
			}
		}
		if highBytes < 6 || streamContainsBytes(value, []byte("--")) ||
			streamContainsAnyFold(value, "information_schema", "xp_cmdshell", "load_file", "outfile", "dumpfile", "pg_sleep", " from ") {
			return false
		}
	}
	return found
}

func isValidUTF8Stream(b []byte) bool {
	for i := 0; i < len(b); {
		c := b[i]
		if c < 0x80 {
			i++
			continue
		}
		if c >= 0xc2 && c <= 0xdf {
			if i+1 >= len(b) || b[i+1]&0xc0 != 0x80 {
				return false
			}
			i += 2
		} else if c >= 0xe0 && c <= 0xef {
			if i+2 >= len(b) || b[i+1]&0xc0 != 0x80 || b[i+2]&0xc0 != 0x80 {
				return false
			}
			if (c == 0xe0 && b[i+1] < 0xa0) || (c == 0xed && b[i+1] >= 0xa0) {
				return false
			}
			i += 3
		} else if c >= 0xf0 && c <= 0xf4 {
			if i+3 >= len(b) || b[i+1]&0xc0 != 0x80 || b[i+2]&0xc0 != 0x80 || b[i+3]&0xc0 != 0x80 {
				return false
			}
			if (c == 0xf0 && b[i+1] < 0x90) || (c == 0xf4 && b[i+1] >= 0x90) {
				return false
			}
			i += 4
		} else {
			return false
		}
	}
	return true
}

func nestedSQLCaseConstantStream(b []byte) bool {
	s := sqlScalarReader{p: b}
	if !s.take("select") {
		return false
	}
	// Pattern 1: SELECT CASE WHEN (SELECT <num>) <cmp> <num> ...
	if s.take("case") && s.take("when") && s.take("(") && s.take("select") {
		if !s.ordinal() || !s.take(")") || !s.comparison() || !s.ordinal() {
			return false
		}
		return s.take("then")
	}
	// Pattern 2: SELECT ... OFFSET (SELECT CASE WHEN (<num> <cmp> <num>) THEN ... END)
	for len(s.p) >= 24 {
		if (s.p[0]|0x20) == 'o' && s.take("offset") && s.take("(") && s.take("select") &&
			s.take("case") && s.take("when") && s.take("(") &&
			s.ordinal() && s.comparison() && s.ordinal() && s.take(")") && s.take("then") {
			return true
		}
		s.p = s.p[1:]
	}
	return false
}

func (m *docContextModule) scalarStreamRules(b *ragel.Builder) {
	f := &m.spec.flags
	r := &m.spec.regs
	f.scalarProofHit = b.Flag("scalar_proof_hit")
	f.inertXMLDoc = b.ObservationFlag()
	f.inertHTMLDoc = b.ObservationFlag()
	f.inertHTMLExact = b.ObservationFlag()
	f.inertHTMLSplitTail = b.ObservationFlag()
	f.inertLineDoc = b.ObservationFlag()
	f.closedSearch = b.ObservationFlag()
	f.recordTextBenign = b.ObservationFlag()
	f.recordLogBenign = b.ObservationFlag()
	f.recordLabelBenign = b.ObservationFlag()
	f.settingNameINI = b.ObservationFlag()
	f.settingNameConfig = b.ObservationFlag()
	f.settingBodyINI = b.ObservationFlag()
	f.settingBodyConfig = b.ObservationFlag()
	f.ssTrigSettings = b.ObservationFlag()
	f.pathSensitiveWire = b.ObservationFlag()
	b.RuleFlag(f.pathSensitiveWire, ciLitGroup(b,
		"wp-config", "web.config", "id_rsa", "id_ed25519", "id_dsa", "authorized_keys", "credentials.json",
		"accesstokens.json", "client_secret", "aws-secret", "aws.env.", "_.env.", "/.env", "/%2eenv", "/.%2e",
		"secrets.yml", "database.yml", "databases.yml", "parameters.yml", "laravel.log", "debug.log", "error.log",
		"v2/_catalog", "boaform/", "actuator/", "telescope/", "invokefunction", "etc/passwd", "etc/shadow",
		"etc/hosts", "etc/group", "etc/issue", "etc/env.php", "etc/local.xml", "proc/self", "proc/version",
		"proc/cmdline", "web-inf/", "meta-inf/", "phpinfo", "settings.php", "win.ini", "boot.ini", "my.cnf",
		"httpd.conf", "nginx.conf", "web.xml", ".git/", ".svn/", ".ssh/", ".aws/", ".kube/", "meta-data/",
	))
	f.inertLinkDec = b.ObservationFlag()
	f.exactInertLinkDec = b.ObservationFlag()
	f.chatDelimCoveredDoc = b.ObservationFlag()
	f.chatDelimCoveredCode = b.ObservationFlag()
	f.embeddedFileWord = b.ObservationFlag()
	f.proseOrSearchURL = b.ObservationFlag()
	f.docRefSuppressed = b.ObservationFlag()
	f.partFnPrimaryScript = b.ObservationFlag()
	f.partFnSafeExt = b.ObservationFlag()
	f.ssTrigReqRec = b.ObservationFlag()
	f.ssTrigUpload = b.ObservationFlag()
	f.ssTrigJSON = b.ObservationFlag()
	f.ssTrigHPP = b.ObservationFlag()
	f.ssTrigDest = b.ObservationFlag()
	f.ssTrigXML = b.ObservationFlag()
	f.ssTrigSQLCase = b.ObservationFlag()
	f.ssTrigProve = b.ObservationFlag()
	f.bodyChunkZeroTerm = b.ObservationFlag()
	f.bodyChunkTrailer = b.ObservationFlag()
	f.bodyMPDisp = b.ObservationFlag()
	f.bodyEmbeddedHTTP = b.ObservationFlag()
	f.bodyHeaderCand = b.ObservationFlag()
	f.hdrBoundaryDashDash = b.ObservationFlag()
	f.hdrAdminPrefix = b.ObservationFlag()
	r.scalarProofBehavior = b.Reg("scalar_proof_beh")
	r.scalarNavBehavior = b.Reg("scalar_nav_beh")
	r.uriDestDomain = b.Reg("uri_dest_domain")
	r.ormVerifyBits = b.Reg("orm_verify_bits")
	r.tmplVerifyBits = b.Reg("tmpl_verify_bits")

	setChainBit := func(m *[ragel.DirtyChainWords]uint64, id ragel.ChainID) {
		if w := int(id) >> 6; w < len(m) {
			m[w] |= uint64(1) << (id & 63)
		}
	}
	ids := &m.spec.ids
	for _, cid := range [...]ragel.ChainID{
		ids.sqlUnionCore, ids.sqlUnionFrom, ids.sqlSelectFrom, ids.sqlStackedDML,
		ids.sqlMutateTarget, ids.sqlOrderBy, ids.sqlTimeBlind, ids.sqlTimeDirect,
		ids.sqlErrorSys, ids.sqlQuoteTaut, ids.sqlBareTaut,
	} {
		setChainBit(&m.spec.sqlChainMask, cid)
	}
	for _, cid := range [...]ragel.ChainID{
		ids.sstiExprGadget, ids.sstiReflect, ids.jndiLookup,
	} {
		setChainBit(&m.spec.sstiChainMask, cid)
	}
	for _, cid := range [...]ragel.ChainID{
		ids.pathDotDotMulti, ids.pathDotDotSingle, ids.pathSensitiveFile,
	} {
		setChainBit(&m.spec.pathChainMask, cid)
	}

	id := b.RegisterTrackState("scalar_stream", true, func() ragel.TrackState {
		return &scalarStreamState{spec: m.spec}
	})
	m.spec.subs.scalarStream = id
	rareID := b.RegisterTrackState("scalar_prove_rare", true, func() ragel.TrackState {
		return &scalarProveRareState{spec: m.spec}
	})
	m.spec.subs.scalarProveRare = rareID
	decID := b.RegisterTrackState("scalar_decoded_prove", true, func() ragel.TrackState {
		return &scalarDecodedProveState{spec: m.spec}
	})
	m.spec.subs.scalarDecodedProve = decID
	b64ID := b.RegisterTrackState("scalar_base64_prove", true, func() ragel.TrackState {
		return &scalarBase64ProveState{spec: m.spec}
	})
	m.spec.subs.scalarBase64Prove = b64ID

	// Pure C99 flag triggers (zero Go OnMatch callbacks, zero C99 yields):
	// scalarStream executes strictly at EOF when at least one trigger fired.
	ruleTrig := func(flag ragel.FlagID, pat ragel.Expr) {
		b.RuleFlag(flag, b.GuardTrack(ragel.TrackMaskRaw|ragel.TrackMaskDecoded, b.GuardOffsetBelow(maxProofBytes, pat)))
	}

	// Keep trim_soi free of ASCII letters so C99 soi_possible kills prefix tries at byte 0
	// on ordinary text fields, preserving ragel_plain_pred2 throughput.
	// 1. Embedded HTTP request / smuggling records & benign HTTP message logs.
	ruleTrig(f.ssTrigReqRec, ciLitGroup(b,
		" http/1.", " http/2", " http/0.9", "transfer-encoding", "content-length:",
		"\npost ", "\nget ", "\nput ", "\ndelete ", "\nhead ", "\noptions ", "\npatch ",
		"0\r\n\r\n", "0\n\n", "\\r\\n", ":method", ":path", ":authority",
		"grpc-status", "grpc-message", "grpc-encoding", "grpc-timeout", "application/grpc",
		"sec-websocket-extensions", "sec-websocket-key", "sec-websocket-version",
		"x-forwarded-user:", "x-remote-user:", "x-auth-user:", "x-original-url:", "x-rewrite-url:", "trailer:",
	))
	ruleTrig(f.ssTrigReqRec, b.GuardLineStart(ciLitGroup(b,
		"http/1.", "http/2", "transfer-encoding", "content-length", "pri * ",
		"host:", "forwarded:", "true-client-ip:", "cf-connecting-ip:", "client-ip:",
		"x-forwarded-", "x-real-ip:", "x-original-url:", "x-rewrite-url:",
		"x-http-method", "x-method-override", "proxy-authorization:",
		"upgrade:", "connection:", ":authority:", ":method:", ":path:", ":scheme:",
	)))
	b.RuleFlag(f.bodyChunkZeroTerm, b.GuardTrack(ragel.TrackMaskRaw, b.Lit("\r\n0\r\n\r\n")))
	b.RuleFlag(f.bodyChunkTrailer, b.GuardTrack(ragel.TrackMaskRaw, b.Lit("\r\n0\r\n:")))
	b.RuleFlag(f.bodyMPDisp, b.GuardTrack(ragel.TrackMaskRaw, ciLitGroup(b, "content-disposition: form-data;")))
	b.RuleFlag(f.bodyHeaderCand, b.GuardTrack(ragel.TrackMaskRaw, b.GuardLineStart(ciLitGroup(b,
		"connection:", "transfer-encoding:", "content-length:", "host:",
	))))
	b.RuleFlag(f.hdrBoundaryDashDash, b.GuardTrack(ragel.TrackMaskRaw, ciLitGroup(b,
		"boundary=--", `boundary="--"`,
	)))
	b.RuleFlag(f.hdrAdminPrefix, b.GuardTrack(ragel.TrackMaskRaw, b.GuardLineStart(ciLitGroup(b,
		"/admin", "/internal",
	))))

	// 2. Upload filenames, multipart excerpts, server upload configs, & benign file records.
	ruleTrig(f.ssTrigUpload, b.GuardLineStart(ciLitGroup(b,
		"addtype ", "sethandler ", "addhandler ", "forcetype ",
		"php_value ", "php_flag ", "php_admin_value ", "php_admin_flag ",
		"auto_prepend", "auto_append", "allow_url_include",
		"errordocument ", "rewriterule ", "rewritemap ", "setenvif", "options ",
	)))
	ruleTrig(f.ssTrigUpload, ciLitGroup(b,
		"content-disposition:", "filename=", "filename*=", "filename:", "filename*0",
		"mkcol /", "proppatch /", "x-upload-path:", "x-target-path:", "x-file-name:", `"upload_dir"`, `"target_dir"`,
		".php", ".pht", ".phar", ".phtml", ".jsp", ".jspx", ".asp", ".aspx", ".ashx", ".asmx",
		".asa", ".cer", ".cdx", ".cmd", ".msi", ".scr", ".vbs", ".vsi", ".cfc", ".cpl", ".asax", ".jspf", ".jspa",
		".pl.", ".py.", ".rb.", ".inc.",
		".cfm", ".cgi", ".war", ".htaccess", ".htpasswd", "web.config", ".user.ini", "::$data", ".shtml",
		".exe", ".dll", ".bat", ".ps1", ".hta", ".sh.", ".config.", ".ini.",
		"ld_preload", "setenv ", "linkname=",
	))
	ruleTrig(f.ssTrigUpload, b.GuardAtEnd(ciLitGroup(b, ".pl", ".sh", ".py", ".rb")))
	ruleTrig(f.ssTrigUpload, b.Lit("\xe2\x80\xae"))
	ruleTrig(f.ssTrigUpload, b.Lit("\xef\xbc\x8e"))

	// 3. XML / HTML markup SOI (covers inert XML/HTML doc verification + upload/SOAP/script proofs).
	b.PrefixFlag(ragel.PrefixTrimSOI, false, f.ssTrigXML, "<")
	ruleTrig(f.ssTrigXML, b.GuardLineStart(ciLitGroup(b, "content-type:")))

	ruleTrig(f.ssTrigSQLCase, ciLitGroup(b, "case when "))
	ruleTrig(f.ssTrigSettings, ciLitGroup(b,
		"display_errors", "display_startup_errors", "max_file_uploads", "max_input_vars",
		"max_execution_time", "upload_max_filesize", "memory_limit", "post_max_size", "max_upload",
	))

	// 4. JSON parser differentials & actionable JSON records (sparse triggers: zero wakeups on clean JSON).
	b.PrefixFlag(ragel.PrefixTrimSOI, false, f.ssTrigJSON, "{'", "{/")
	ruleTrig(f.ssTrigJSON, b.GuardLineStart(ciLitGroup(b,
		"[[[[", "{{{{",
	)))
	ruleTrig(f.ssTrigJSON, b.Lit("\xef\xbb\xbf{"))
	ruleTrig(f.ssTrigJSON, b.Lit("{\"／／"))
	ruleTrig(f.ssTrigJSON, ciLitGroup(b,
		"\"cmd\"", "\"command\"", "\"exec\"", "\"admin\"", "\"role\"", "\"roles\"",
		"\"perm\"", "\"permission\"", "\"permissions\"",
		"\"$defs\"", "\"anyof\"", "\"oneof\"", "\"allof\"",
		"\"user_role\"", "\"account_role\"", "\"access_level\"", "\"privileges\"",
		"\"scripts\"", "\"script\"", "\"shell\"", "\"sh\"", "\"run\"", "\"inline\"",
		"\"entrypoint\"", "\"pre_hook\"", "\"post_hook\"", "\"preinstall\"", "\"postinstall\"",
		"\"execstart\"", "\"execstop\"", "\"securitycontext\"", "\"hostpath\"", "\"jsonrpc\"",
		"\"privileged\"", "\"allowprivilegeescalation\"", "\"capabilities\"", "\"mountpath\"",
		"\"alg\"", "\"kid\"", "\"_method\"", "\"http_method\"", "\"x-http-method-override\"",
		"\"content-length\"", "\"content_length\"", "\"transfer-encoding\"",
		"\"unit_price\"", "\"artifact_uri\"",
		"\"__proto__\"", "\"constructor\"", "\"prototype\"", "\"@type\"",
		"\"$where\"", "\"$ne\"", "\"$gt\"", "\"$lt\"", "\"$regex\"", "\"$eq\"",
		"\"$in\"", "\"$nin\"", "\"$exists\"", "\"$expr\"", "\"$function\"",
		"\"$accumulator\"", "\"$lookup\"", "\"$set\"", "\"$or\"", "\"$and\"", "\"$ref\"",
		"\"match_all\"", "\"mapreduce\"",
		"\"isadmin\"", "\"is_admin\"", "\"privilege\"",
		"\" role", "\" admin", "\" cmd", "role \"", "admin \"", "cmd \"",
		":nan", ":infinity", ":-infinity", ":+1", ":+0", ":0x", ": 0x",
		"\\u0000", "\\u00", ",}", ",]",
	))

	// 5. Embedded HPP parameter records (sparse: never wake on bare %26 or common &id= in benign URLs).
	ruleTrig(f.ssTrigHPP, ciLitGroup(b,
		"%2526", "%26role", "%26admin", "%26amount", "%26price",
		"%26action", "%26email", "%26account", "%26status", "%26perm", "%26scope", "%26token",
		"%26user", "%26cmd", "%26is_admin", "%26total", "%26cost",
		"]=", ";&", "&&", ";;",
		"&role=", "&roles=", "&user_role=", "&account_role=", "&access_level=",
		"&admin=", "&is_admin=", "&isadmin=", "&amount=", "&price=", "&unit_price=",
		"&action=", "&email=", "&account=", "&status=", "&perm", "&scope=", "&token=",
		"&user=", "&username=", "&cmd=", "&access=", "&approved=", "&_method=", "&http_method=", "&privileges=",
		"user.role=", "user.admin=", "is.admin=", "role.=", "admin.=", "id=admin", "=admin&id=",
		";role=", ";admin=", ";is_admin=", ";user=", ";id=", ";amount=", ";price=",
		";action=", ";scope=", ";perm", ";cmd=", ";status=", ";token=",
		"=user,admin", "=guest,admin", "=false,true", "=0,1", "=read,write",
		"=view,delete", "=public,private", "=pending,approved", "=user,root", "=member,admin", "=get,delete",
	))

	// 6. Dangerous URL schemes, relative authority redirects, and internal SSRF destinations.
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.ssTrigDest,
		"//", "/\\", "\\\\", "%2f%2f", "%5c", "\\/\\/", "\\/\\\\", "\\\\\\/",
	)
	ruleTrig(f.ssTrigDest, b.GuardLineStart(ciLitGroup(b,
		"file:", "gopher:", "dict:", "ldap:", "ldaps:", "ftp:", "sftp:", "tftp:",
		"jar:", "netdoc:", "php:", "expect:", "data:", "javascript:", "vbscript:", "phar:",
		"sms:", "mailto:", "tel:", "view-source:", "feed:", "intent:", "unix:",
		"http%3a", "https%3a", "http%253a", "https%253a", "http:%", "https:%",
		"location:", "/go/", "/out/", "/redirect/", "/proxy?", "/fetch?", "/r?",
		"/redir?", "/redirect-to?", "/301?", "/302?", "/307?",
		"/login?", "/logout?", "/signin?", "/signout?", "/auth?", "/oauth?", "/oauth2?",
		"/callback?", "/go?", "/out?", "/open?", "/jump?", "/webview?", "/redirect?",
		"/next?", "/return?", "/forward?", "/img?", "/preview?",
	)))
	ruleTrig(f.ssTrigDest, b.Lit("\xe3\x80\x82\xe3\x80\x82"))
	ruleTrig(f.ssTrigDest, ciLitGroup(b,
		"file://", "gopher://", "dict://", "ldap://", "ldaps://", "ftp://", "sftp://", "tftp://",
		"jar:", "netdoc://", "php://", "expect://", "phar://",
		"http:\\/\\/", "https:\\/\\/", "\\u002f\\u002f", "\\u002f\\\\",
		"%68%74%74%70", "%48%54%54%50", "%c0%af", "%ff%fe", "%fe%ff", "%25ff%25fe", "%25fe%25ff",
		"%u00", "%2f@", "%2f%40", "%252f", "%255c", "%253a", "http:%2f", "https:%2f", "http%3a%2f", "https%3a%2f",
		"://127.", "://169.254.", "://10.", "://192.168.", "://172.", "://localhost",
		"://0.", "://0x", "://[", "://.", "@127.", "@localhost", "@169.254.",
		"%40127.", "%40localhost", "%40169.254.", "%400.", "%40[",
		":/\\", ":\\/", ":\\\\", "///", "/\\/", "http:\\", "https:\\",
		"%2f%5c", "%5c%2f", "%5c%5c", "%252f%252f",
		"xn--", "window.location", "http-equiv",
		"metadata.google", "100.100.100.200", "169.254.170.2", "192.0.0.192", "fd00:ec2:",
		"localhost.localdomain", "ip6-loopback", ".internal",
		".nip.io", ".xip.io", ".sslip.io", ".localtest.me", ".lvh.me", ".vcap.me",
		"s3.amazonaws.com", "storage.googleapis.com", ".blob.core.windows.net",
		".consul", ".svc.cluster.local", ".kube-system", "/resolve/", "/var/run/", "/run/docker.sock",
	))

	// 7. Sparse literal proofs with no rare syntax punctuation (zero wakeups on clean WCP fields).
	b.PrefixFlag(ragel.PrefixTrimSOI, false, f.ssTrigProve, "|")
	b.PrefixFlag(ragel.PrefixTrimSOI, true, f.ssTrigProve,
		"/admin.", "/internal.", "/manager.", "/actuator.", "/console.",
		"/admin ", "/admin%20", "/admin%09", "/internal ", "/internal%20",
		"/manager ", "/manager%20", "/actuator ", "/actuator%20", "/console ", "/console%20",
		"?callback=", "?jsonp=", "?cb=",
	)
	ruleTrig(f.ssTrigProve, ciLitGroup(b,
		"content://", "rar://", "zip://", "zlib://", "bzip2://", "ogg://", "compress.zlib://", "compress.bzip2://",
	))
	b.PrefixFlag(ragel.PrefixSOI, true, f.ssTrigProve,
		"mv ", "cp ", "rm ", "chmod ", "chown ", "echo ", "which ", "while ",
		"touch ", "mkdir ", "dd ", "kill ", "head ", "tail ", "grep ",
		"id;", "id|", "id&", "pwd;", "env;",
		"_users/_all_docs", "_all_docs?", "_search?q=*:*",
	)
	ruleTrig(f.ssTrigProve, b.GuardLineStart(ciLitGroup(b,
		"host :", "accept: text/event-stream", "accept:text/event-stream", "ysoserial:",
		"x-original-host:", "x-internal-request:", "x-backend-server:",
		"x-originating-ip:", "x-client-ip:", "x-remote-ip:", "x-remote-addr:",
		"x-custom-ip-authorization:", "x-original-remote-addr:", "x-cluster-client-ip:",
		"x-proxyuser-ip:", "x-api-user:", "x-admin:", "x-admin-role:",
		"x-authenticated-user:", "x-role:", "x-user:", "x-api-key:",
		"x-auth-request-user:", "x-auth-token:", "x-original-uri:",
		"x-override-url:", "x-forwarded-uri:",
		"x-oss-referer:", "referer:",
	)))
	ruleTrig(f.ssTrigProve, ciLitGroup(b,
		"_method", "method=delete", "method=put", "method=patch", "__viewstate", "__eventvalidation",
		"org.apache", "com.sun.", "java.lang.", "java.util.", "javax.", "objectinputstream", "readobject", "ro0ab",
		"aced0005", "org.springframework", "org.codehaus", "com.fasterxml", "com.alibaba",
		"!!javax", "!!java", "!!com.", "!!org.", "!!ruby", "!!python", "!ruby/",
		"__import__", "os.execute", "child_process", "execsync", "powershell", "invoke-expression", "iex ",
		"serviceaccount", "docker.sock", "containerd.sock", "/sess_", "\\sess_", "=sess_",
		"setenvif", "execcgi", "ustar",
		"x-forwarded-host:", "x-original-url:", "x-rewrite-url:", "x-http-method", "x-method-override",
		"x-forwarded-method", "proxy-authorization:", "x-forwarded-for:", "x-real-ip:",
		"x-forwarded-user", "x-original-user", "x-remote-user", "grpc-status", "grpc-message",
		"sh -c", "bash -c", "cmd /c", "cmd.exe", "/bin/sh", "/bin/bash", "whoami", "uname -",
		"-exec ", "--checkpoint", "proxycommand", "curl -", "wget http", "nc -e", "ncat ",
		"certutil", "bitsadmin", "mshta ", "rundll32", "regsvr32", "mkfifo", "nslookup ",
		"/etc/passwd", "/etc/shadow", "/proc/self", "/var/run/", "win.ini", "boot.ini", "system32",
		"%0a", "%0d", "%00", "%2e%2e",
		")(", "*)", "(|", "(&", "(!",
		"||",
		"|bash", "|curl", "|wget", "|python", "|perl", "|php",
		"| sh", "| bash", "| cat", "| id", "| nc", "| curl", "| wget", "| python", "| perl", "| php",
		"| awk", "| sed", "| xargs", "| echo", "| env", "| ls", "| ps", "| uname", "| whoami", "| /bin/", "| /usr/",
		"$ne", "$gt", "$lt", "$in", "$or", "$where", "$regex", "$expr", "$nin", "$exists",
		"data:text/html", ";base64,", "base64%2c", "vbscript:", "javascript:", "%252f", "%253c", "%257b", "%2527", "%2522", "%253b", "%257c", "+adw",
		"onerror=", "onload=", "onfocus=", "onmouseover=", "onclick=", "ontoggle=", "srcdoc=",
		"fromcharcode", "document.cookie", "document.domain",
		"location.assign", "location.replace", "location.href", "insertadjacenthtml",
		"createcontextualfragment", "document.location", "document.body.",
		"document.open(", "document.writeln(", "window.open(", "window.eval(", "setattribute(",
		"&callback=", "&jsonp=",
		"onnx.load(", "onnxruntime.inferencesession(", "torch.load(", "torch.jit.load(",
		"keras.models.load_model(", "\"__lambda__\"", "tokenizer_config.json",
		"node-serialize", "channelservices+crossappdomaindelegate", "_$$nd_func$$_",
		"session.serialize_handler", "php_session_upload_progress", "ysoserial",
		"dgcimpl_stub", "remoteobjectinvocationhandler", "commonscollections", "commonsbeanutils",
		"%26id%3d", "%3d1%26", "%3d0%26",
		"';return", "\";return", "';sleep", "\";sleep", "';while", "\";while",
		"';var ", "\";var ", "';this.", "\";this.",
		"\";i:", "\";s:", "\";a:", "\";o:", "\";b:", "\";n;",
		"marshal.load", "marshal.restore", "fromxml(", "xstream", "binaryformatter",
		"enabledefaulttyping", "activatedefaulttyping", "crossappdomain", "unicastref",
		"external_data", "esotericsoftware", "kryo", "|o:", "|a:",
		"eval.me(", ".execute()", "kernel.eval", "instance_eval", "process.binding(", "spawnsync(",
		"; sh", "; cat", "; ls", "; env", "; curl", "; wget", "; nc ", "; sleep", "; echo", "; bash", "; python",
		"; rm ", "; mv ", "; cp ", "; mkdir", "; touch", "; chmod", "; chown", "; dd ", "; find ", "; kill ", "; tar ", "; head ", "; tail ", "; grep ", "; awk ", "; sed ", "; whoami", "; uname", "; pwd", "; ps", "; ping ", "; dig ", "; nslookup", "; cmd ",
		";bash", ";curl", ";wget", ";python", ";perl", ";php", ";uname", ";whoami", ";echo", ";rm ", ";touch", ";chmod",
		"& cmd ", "& sh ", "& bash ", "& cat ", "& rm ", "& mv ", "& cp ", "& whoami", "& curl ", "& wget ", "& ping ", "& mkdir",
		"&bash", "&curl", "&wget", "&whoami", "&uname",
		"/usr/bin/", "cat /", "ping -c", "--exec=", "--eval", "-o proxy", "--upload-pack", "--to-command",
		"fragment ",
		"classpath:", "jrt:/", "/proc/", "/.;/", "~1/", "~1*", "mlflow", "models:/", "tracking_uri",
		"..%2f", "%2f..", "%2e/", "/%2e", "%3b/", "/%3b", "%5c..", "..%5c", "/%2f",
		"%c0%", "%c1%", "%e0%80", "%f0%80",
		"innerhtml", "outerhtml", "document.write",
		"history.pushstate", "history.replacestate",
		"&#x", "&#60", "&#34", "&#39", "{{", "{%", "#{", "${",
		"\\u003c", "\\u0027", "\\u0022", "\\u0024", "\\x3c", "\\x27", "\\x22", "\\x00",
	))
	cmdSepNotFollow := ragel.BuildByteSetMask("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_=")
	cmdSepFollow := [4]uint64{^cmdSepNotFollow[0], ^cmdSepNotFollow[1], ^cmdSepNotFollow[2], ^cmdSepNotFollow[3]}
	ruleTrig(f.ssTrigProve, b.GuardNextBoundary(cmdSepFollow, ciLitGroup(b,
		"; id", "& id", ";cat", "&cat", ";sh", "&sh", ";ls", "&ls", ";nc", "&nc", ";ps", ";pwd", ";env",
		"|sh", "|cat", "|id", "|nc", "|ls", "|ps",
	)))
	ruleTrig(f.ssTrigProve, ciLitGroup(b, ";id", "&id"))
	ruleTrig(f.ssTrigProve, b.GuardAtEnd(ciLitGroup(b, ".txt?")))
}

func isStaticResourceTailStream(b []byte) bool {
	if len(b) < 6 || !operandStarts(b, "//") {
		return false
	}
	slash := findByte(b[2:], '/')
	if slash < 0 {
		return false
	}
	tail := b[2+slash:]
	if q := findByte(tail, '?'); q >= 0 {
		tail = tail[:q]
	}
	if h := findByte(tail, '#'); h >= 0 {
		tail = tail[:h]
	}
	dot := findLastByte(tail, '.')
	if dot < 0 {
		return false
	}
	ext := tail[dot+1:]
	switch len(ext) {
	case 2:
		return eqFoldASCII(ext, "js")
	case 3:
		return eqFoldASCII(ext, "mjs") || eqFoldASCII(ext, "css") || eqFoldASCII(ext, "map") ||
			eqFoldASCII(ext, "png") || eqFoldASCII(ext, "jpg") || eqFoldASCII(ext, "gif") ||
			eqFoldASCII(ext, "svg") || eqFoldASCII(ext, "ico") || eqFoldASCII(ext, "ttf") ||
			eqFoldASCII(ext, "eot") || eqFoldASCII(ext, "otf") || eqFoldASCII(ext, "mp4") ||
			eqFoldASCII(ext, "mp3") || eqFoldASCII(ext, "php") || eqFoldASCII(ext, "inc") ||
			eqFoldASCII(ext, "jsp") || eqFoldASCII(ext, "asp")
	case 4:
		return eqFoldASCII(ext, "jpeg") || eqFoldASCII(ext, "webp") || eqFoldASCII(ext, "woff") ||
			eqFoldASCII(ext, "webm") || eqFoldASCII(ext, "aspx")
	case 5:
		return eqFoldASCII(ext, "woff2")
	}
	return false
}

func externalDestDomainInfo(b []byte) int32 {
	b = trimScalar(b)
	var bit uint32
	if len(b) > 8 && sliceHasPrefixASCII(b, "http://") {
		bit = 1 << 30
	} else if len(b) > 9 && sliceHasPrefixASCII(b, "https://") {
		bit = 1 << 31
	} else if len(b) > 5 && b[0] == '/' && b[1] == '/' && b[2] != '/' {
		bit = 0
	} else {
		return 0
	}
	r, ok := readNavigation(b, navigationDestination)
	if !ok || len(r.host) == 0 {
		return 0
	}
	_, d30, okH := normAuthorityHostHashBytes(r.host)
	if !okH || d30 == 0 {
		return 0
	}
	return int32(bit | d30)
}

func externalDestDomainInfoFastClean(b []byte, mask *[4]uint64) int32 {
	// Fast path for plain clean http(s)://host(/path)? without @, %, \, [, #, whitespace,
	// or non-ASCII: extract host in O(len(host)) instead of running destinationSyntax over
	// the entire URL path and query string.
	const cleanForbid0 = (1 << ' ') | (1 << '\t') | (1 << '\n') | (1 << '\r') | (1 << '\v') | (1 << '\f') | (1 << '#') | (1 << '%')
	const cleanForbid1 = (1 << ('@' - 64)) | (1 << ('\\' - 64)) | (1 << ('[' - 64)) | (1 << (']' - 64))
	if len(b) > 9 && (mask[0]&cleanForbid0) == 0 && (mask[1]&cleanForbid1) == 0 && (mask[2]|mask[3]) == 0 {
		var bit uint32
		var off int
		if sliceHasPrefixASCII(b, "https://") {
			bit, off = 1<<31, 8
		} else if sliceHasPrefixASCII(b, "http://") {
			bit, off = 1<<30, 7
		}
		if off > 0 && off < len(b) && b[off] != '/' && b[off] != '.' && b[off] != ':' && b[off] != '-' {
			end := off
			hasDot := false
			simple := true
			for end < len(b) {
				c := b[end]
				if c == '/' || c == '?' {
					break
				}
				if c == ':' {
					// Port present: validate decimal port cleanly.
					pStart := end + 1
					pEnd := pStart
					for pEnd < len(b) && b[pEnd] >= '0' && b[pEnd] <= '9' {
						pEnd++
					}
					if pEnd == pStart || pEnd-pStart > 5 || (pEnd < len(b) && b[pEnd] != '/' && b[pEnd] != '?') {
						simple = false
					}
					break
				}
				if c == '.' {
					hasDot = true
				} else if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
					simple = false
					break
				}
				end++
			}
			host := b[off:end]
			if simple && hasDot && len(host) >= 4 && host[len(host)-1] != '.' && host[len(host)-1] != '-' {
				last := host[len(host)-1]
				if (last >= 'a' && last <= 'z') || (last >= 'A' && last <= 'Z') {
					_, d30, okH := normAuthorityHostHashBytes(host)
					if okH && d30 != 0 {
						return int32(bit | d30)
					}
				}
			}
		}
	}
	return externalDestDomainInfo(b)
}

func externalDestDomainInfoRef(b []byte, rf *referenceField) int32 {
	if len(b) <= 5 {
		return 0
	}
	if b[0] <= ' ' || b[len(b)-1] <= ' ' {
		return externalDestDomainInfo(b)
	}
	var bit uint32
	if len(b) > 8 && sliceHasPrefixASCII(b, "http://") {
		bit = 1 << 30
	} else if len(b) > 9 && sliceHasPrefixASCII(b, "https://") {
		bit = 1 << 31
	} else if b[0] == '/' && b[1] == '/' && b[2] != '/' {
		bit = 0
	} else {
		return 0
	}
	f := rf.read(b)
	r, ok := projectNavigation(b, f, navigationDestination, false)
	if !ok || len(r.host) == 0 {
		return 0
	}
	_, d30, okH := normAuthorityHostHashBytes(r.host)
	if !okH || d30 == 0 {
		return 0
	}
	return int32(bit | d30)
}

// indexedAssignmentHPPProof mirrors minirehs/morpheme.AssignmentRewrites().Indexed
// in a single zero-allocation pass over a clean &-delimited assignment list.
// It returns true only when the ENTIRE record is a valid assignment list and
// two entries write distinct scalar values to the exact same indexed path
// (e.g. a[]=1&a[0]=2, a[0]=1&a[0]=2, or a[x]=1&a[x]=2).
func indexedAssignmentHPPProof(b []byte) bool {
	n := len(b)
	if n < 7 || n > maxProofBytes {
		return false
	}
	i := 0
	if b[0] == '?' {
		i = 1
	}
	const maxEntries = 32
	const maxDepth = 8
	type idxStep struct {
		isMember bool
		slot     uint32
		ms, me   uint16
	}
	type entryRec struct {
		ks, ke uint16
		vs, ve uint16
		depth  uint8
		steps  [maxDepth]idxStep
	}
	var entries [maxEntries]entryRec
	var appendNext [maxEntries]uint32
	var rootKeys [maxEntries][2]uint16
	nEntries := 0
	nRoots := 0
	findRoot := func(ks, ke uint16) int {
		k := b[ks:ke]
		for r := 0; r < nRoots; r++ {
			rk := b[rootKeys[r][0]:rootKeys[r][1]]
			if len(rk) == len(k) && equalBytesStream(rk, k) {
				return r
			}
		}
		if nRoots >= maxEntries {
			return -1
		}
		rootKeys[nRoots] = [2]uint16{ks, ke}
		appendNext[nRoots] = 0
		nRoots++
		return nRoots - 1
	}
	isIdentChar := func(c byte) bool {
		return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
	}
	isValChar := func(c byte) bool {
		return isIdentChar(c) || c == '-' || c == '.'
	}
	hasConflict := false
	for i < n {
		if nEntries > 0 {
			if b[i] != '&' || i+1 >= n {
				return false
			}
			i++
		}
		ks := i
		if i >= n || !(b[i] >= 'a' && b[i] <= 'z' || b[i] >= 'A' && b[i] <= 'Z' || b[i] == '_') {
			return false
		}
		for i < n && isIdentChar(b[i]) {
			i++
		}
		ke := i
		if ke-ks > 64 || i >= n {
			return false
		}
		// Optional bracket path: [idx] / [] / [member]
		var rec entryRec
		rec.ks, rec.ke = uint16(ks), uint16(ke)
		rootIdx := findRoot(rec.ks, rec.ke)
		if rootIdx < 0 {
			return false
		}
		for i < n && b[i] == '[' {
			if int(rec.depth) >= maxDepth || i+1 >= n {
				return false
			}
			i++
			st := &rec.steps[rec.depth]
			if b[i] == ']' {
				if rec.depth != 0 {
					// Nested append: derive next slot from matching prefix entries.
					var next uint32
					for e := 0; e < nEntries; e++ {
						if entries[e].depth > rec.depth &&
							equalBytesStream(b[entries[e].ks:entries[e].ke], b[ks:ke]) {
							samePfx := true
							for d := uint8(0); d < rec.depth; d++ {
								a, c := entries[e].steps[d], rec.steps[d]
								if a.isMember != c.isMember || (!a.isMember && a.slot != c.slot) ||
									(a.isMember && !equalBytesStream(b[a.ms:a.me], b[c.ms:c.me])) {
									samePfx = false
									break
								}
							}
							if samePfx && !entries[e].steps[rec.depth].isMember && entries[e].steps[rec.depth].slot >= next {
								next = entries[e].steps[rec.depth].slot + 1
							}
						}
					}
					st.slot = next
				} else {
					st.slot = appendNext[rootIdx]
					appendNext[rootIdx]++
				}
				i++
			} else if b[i] >= '0' && b[i] <= '9' {
				if b[i] == '0' && i+1 < n && b[i+1] >= '0' && b[i+1] <= '9' {
					return false
				}
				var num uint64
				for i < n && b[i] >= '0' && b[i] <= '9' {
					num = num*10 + uint64(b[i]-'0')
					if num >= 1<<31 {
						return false
					}
					i++
				}
				if i >= n || b[i] != ']' {
					return false
				}
				st.slot = uint32(num)
				if rec.depth == 0 && st.slot >= appendNext[rootIdx] {
					appendNext[rootIdx] = st.slot + 1
				}
				i++
			} else if (b[i] >= 'a' && b[i] <= 'z') || (b[i] >= 'A' && b[i] <= 'Z') || b[i] == '_' {
				ms := i
				for i < n && isIdentChar(b[i]) {
					i++
				}
				if i >= n || b[i] != ']' || i-ms > 64 {
					return false
				}
				st.isMember = true
				st.ms, st.me = uint16(ms), uint16(i)
				i++
			} else {
				return false
			}
			rec.depth++
		}
		if i >= n || b[i] != '=' {
			return false
		}
		i++
		vs := i
		if i >= n {
			return false
		}
		for i < n && b[i] != '&' {
			if !isValChar(b[i]) {
				return false
			}
			i++
		}
		ve := i
		if ve == vs || ve-vs > 128 {
			return false
		}
		rec.vs, rec.ve = uint16(vs), uint16(ve)
		if rec.depth > 0 && !hasConflict {
			for e := 0; e < nEntries; e++ {
				pe := &entries[e]
				if pe.depth != rec.depth || !equalBytesStream(b[pe.ks:pe.ke], b[rec.ks:rec.ke]) {
					continue
				}
				same := true
				for d := uint8(0); d < rec.depth; d++ {
					a, c := pe.steps[d], rec.steps[d]
					if a.isMember != c.isMember {
						same = false
						break
					}
					if a.isMember {
						if !equalBytesStream(b[a.ms:a.me], b[c.ms:c.me]) {
							same = false
							break
						}
					} else if a.slot != c.slot {
						same = false
						break
					}
				}
				if same && !equalBytesStream(b[pe.vs:pe.ve], b[rec.vs:rec.ve]) {
					hasConflict = true
					break
				}
			}
		}
		if nEntries >= maxEntries {
			return false
		}
		entries[nEntries] = rec
		nEntries++
	}
	return hasConflict
}

func hasActiveXMLConstructStream(b []byte) bool {
	for i := 0; i < len(b); i++ {
		c := asciiLowerLUT[b[i]]
		switch c {
		case '<':
			if i+1 >= len(b) {
				continue
			}
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "<!entity") ||
				sliceHasPrefixASCII(rem, "<!element") || sliceHasPrefixASCII(rem, "<!attlist") ||
				sliceHasPrefixASCII(rem, "<![cdata[") ||
				sliceHasPrefixASCII(rem, "<script") || sliceHasPrefixASCII(rem, "<svg") ||
				sliceHasPrefixASCII(rem, "<iframe") || sliceHasPrefixASCII(rem, "<embed") ||
				sliceHasPrefixASCII(rem, "<object") || sliceHasPrefixASCII(rem, "<applet") ||
				sliceHasPrefixASCII(rem, "<math") || sliceHasPrefixASCII(rem, "<details") ||
				sliceHasPrefixASCII(rem, "<video") || sliceHasPrefixASCII(rem, "<audio") ||
				sliceHasPrefixASCII(rem, "<marquee") || sliceHasPrefixASCII(rem, "<bean") {
				return true
			}
		case '.':
			if i+2 < len(b) && b[i+1] == '.' && (b[i+2] == '/' || b[i+2] == '\\') {
				return true
			}
		case ':':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, ":include") || sliceHasPrefixASCII(rem, ":import") {
				return true
			}
		case 'x':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "xi:include") || sliceHasPrefixASCII(rem, "xinclude") ||
				sliceHasPrefixASCII(rem, "xsl:") || sliceHasPrefixASCII(rem, "xslt") ||
				sliceHasPrefixASCII(rem, "xml-stylesheet") || sliceHasPrefixASCII(rem, "xlink:href") {
				return true
			}
		case 's':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "schemalocation") || sliceHasPrefixASCII(rem, "srcdoc") {
				return true
			}
		case 'f':
			if sliceHasPrefixASCII(b[i:], "file:") {
				return true
			}
		case 'e':
			if sliceHasPrefixASCII(b[i:], "expect:") {
				return true
			}
		case 'p':
			if sliceHasPrefixASCII(b[i:], "php:") {
				return true
			}
		case 'g':
			if sliceHasPrefixASCII(b[i:], "gopher:") {
				return true
			}
		case 'j':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "jar:") || sliceHasPrefixASCII(rem, "javascript:") {
				return true
			}
		case 'n':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "netdoc:") || sliceHasPrefixASCII(rem, "nonamespaceschemalocation") {
				return true
			}
		case 'd':
			rem := b[i:]
			if sliceHasPrefixASCII(rem, "data:text/html") || sliceHasPrefixASCII(rem, "data:application") ||
				sliceHasPrefixASCII(rem, "dynamic-proxy") {
				return true
			}
		case 'v':
			if sliceHasPrefixASCII(b[i:], "vbscript:") {
				return true
			}
		case 'o':
			if sliceHasPrefixASCII(b[i:], "objectdataprovider") {
				return true
			}
		}
	}
	return false
}

func findFilenameEqStream(b []byte) int {
	for i := 0; i+9 <= len(b); i++ {
		if (b[i]|32) == 'f' && sliceHasPrefixASCII(b[i:], "filename=") {
			return i + 9
		}
	}
	return -1
}

func trimFilenameTokenStream(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	if b[0] == '"' || b[0] == '\'' {
		q := b[0]
		b = b[1:]
		if end := findByte(b, q); end >= 0 {
			b = b[:end]
		}
	} else {
		for i := 0; i < len(b); i++ {
			if b[i] == ';' || b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n' {
				b = b[:i]
				break
			}
		}
	}
	return b
}

// --- Pure byte-slice verifiers (zero stdlib strings/bytes imports) ---

func isXMLNameStartStream(c byte) bool { return isASCIIAlphaByte(c) || c == '_' }
func isXMLNameByteStream(c byte) bool {
	return isASCIIAlphaByte(c) || jsonDigit(c) || c == '_' || c == '-' || c == '.' || c == ':'
}

func equalBytesStream(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func find2BytesStream(b []byte, c0, c1 byte) int {
	for i := 0; i+1 < len(b); i++ {
		if b[i] == c0 && b[i+1] == c1 {
			return i
		}
	}
	return -1
}

func find3BytesStream(b []byte, c0, c1, c2 byte) int {
	for i := 0; i+2 < len(b); i++ {
		if b[i] == c0 && b[i+1] == c1 && b[i+2] == c2 {
			return i
		}
	}
	return -1
}

func validateXMLAttrsStream(attrs []byte) bool {
	i, n := 0, len(attrs)
	for i < n {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		if !isXMLNameStartStream(attrs[i]) {
			return false
		}
		nameStart := i
		for i < n && isXMLNameByteStream(attrs[i]) {
			i++
		}
		attrName := attrs[nameStart:i]
		// Reject inline HTML on* event attributes (non-namespaced).
		if len(attrName) >= 4 && asciiLowerLUT[attrName[0]] == 'o' && asciiLowerLUT[attrName[1]] == 'n' && findByte(attrName, ':') < 0 {
			return false
		}
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || attrs[i] != '=' {
			return false
		}
		i++
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || (attrs[i] != '"' && attrs[i] != '\'') {
			return false
		}
		q := attrs[i]
		i++
		for i < n && attrs[i] != q {
			if attrs[i] == '<' {
				return false
			}
			i++
		}
		if i >= n {
			return false
		}
		i++
	}
	return true
}

func checkInertXMLDocStream(view []byte) bool {
	b := trimScalar(view)
	n := len(b)
	if n < 16 || n > maxProofBytes || b[0] != '<' || b[n-1] != '>' {
		return false
	}
	var stack [32][]byte
	depth := 0
	elements := 0
	rootClosed := false
	i := 0
	if n >= 7 && b[0] == '<' && b[1] == '?' &&
		asciiLowerLUT[b[2]] == 'x' && asciiLowerLUT[b[3]] == 'm' && asciiLowerLUT[b[4]] == 'l' &&
		(b[5] == ' ' || b[5] == '\t' || b[5] == '\r' || b[5] == '\n') {
		end := find2BytesStream(b[6:], '?', '>')
		if end < 0 || !validateXMLAttrsStream(b[6:6+end]) {
			return false
		}
		i = 6 + end + 2
	}
	for i < n {
		if b[i] != '<' {
			if depth == 0 && b[i] != ' ' && b[i] != '\t' && b[i] != '\r' && b[i] != '\n' {
				return false
			}
			i++
			continue
		}
		if i+1 >= n {
			return false
		}
		if b[i+1] == '?' {
			return false
		}
		if b[i+1] == '!' {
			if i+4 >= n || b[i+2] != '-' || b[i+3] != '-' {
				return false
			}
			end := find3BytesStream(b[i+4:], '-', '-', '>')
			if end < 0 {
				return false
			}
			i += 4 + end + 3
			continue
		}
		if b[i+1] == '/' {
			if depth == 0 {
				return false
			}
			j := i + 2
			if j >= n || !isXMLNameStartStream(b[j]) {
				return false
			}
			nameStart := j
			for j < n && isXMLNameByteStream(b[j]) {
				j++
			}
			name := b[nameStart:j]
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
				j++
			}
			if j >= n || b[j] != '>' || !equalBytesStream(stack[depth-1], name) {
				return false
			}
			depth--
			if depth == 0 {
				rootClosed = true
			}
			i = j + 1
			continue
		}
		if rootClosed || !isXMLNameStartStream(b[i+1]) {
			return false
		}
		j := i + 1
		for j < n && isXMLNameByteStream(b[j]) {
			j++
		}
		name := b[i+1 : j]
		attrStart := j
		var quote byte
		for j < n {
			ch := b[j]
			if quote != 0 {
				if ch == quote {
					quote = 0
				} else if ch == '<' {
					return false
				}
				j++
				continue
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				j++
				continue
			}
			if ch == '<' {
				return false
			}
			if ch == '>' {
				break
			}
			j++
		}
		if j >= n || quote != 0 {
			return false
		}
		attrEnd := j
		selfClosing := false
		if attrEnd > attrStart && b[attrEnd-1] == '/' {
			selfClosing = true
			attrEnd--
		}
		if !validateXMLAttrsStream(b[attrStart:attrEnd]) {
			return false
		}
		if eqFoldASCII(name, "body") || eqFoldASCII(name, "head") || eqFoldASCII(name, "meta") ||
			eqFoldASCII(name, "link") || eqFoldASCII(name, "style") || eqFoldASCII(name, "form") ||
			eqFoldASCII(name, "input") || eqFoldASCII(name, "img") || eqFoldASCII(name, "html") {
			return false
		}
		elements++
		if selfClosing {
			if depth == 0 {
				rootClosed = true
			}
		} else {
			if depth >= len(stack) {
				return false
			}
			stack[depth] = name
			depth++
		}
		i = j + 1
	}
	return elements > 0 && depth == 0 && rootClosed
}

func isPassiveHTMLTagStream(name []byte) bool {
	if len(name) == 0 || len(name) > 10 {
		return false
	}
	switch asciiLowerLUT[name[0]] {
	case 'a':
		return len(name) == 1 || eqFoldASCII(name, "article") || eqFoldASCII(name, "aside")
	case 'b':
		return len(name) == 1 || eqFoldASCII(name, "body") || eqFoldASCII(name, "br") || eqFoldASCII(name, "button")
	case 'c':
		return eqFoldASCII(name, "code") || eqFoldASCII(name, "caption")
	case 'd':
		return eqFoldASCII(name, "div") || eqFoldASCII(name, "dl") || eqFoldASCII(name, "dt") || eqFoldASCII(name, "dd")
	case 'e':
		return eqFoldASCII(name, "em")
	case 'f':
		return eqFoldASCII(name, "footer") || eqFoldASCII(name, "form") || eqFoldASCII(name, "fieldset")
	case 'h':
		return eqFoldASCII(name, "html") || eqFoldASCII(name, "head") || eqFoldASCII(name, "header") || eqFoldASCII(name, "hr") ||
			(len(name) == 2 && name[1] >= '1' && name[1] <= '6')
	case 'i':
		return len(name) == 1 || eqFoldASCII(name, "input")
	case 'l':
		return eqFoldASCII(name, "link") || eqFoldASCII(name, "label") || eqFoldASCII(name, "li") || eqFoldASCII(name, "legend")
	case 'm':
		return eqFoldASCII(name, "meta") || eqFoldASCII(name, "main")
	case 'n':
		return eqFoldASCII(name, "nav")
	case 'o':
		return eqFoldASCII(name, "ol") || eqFoldASCII(name, "option")
	case 'p':
		return len(name) == 1 || eqFoldASCII(name, "pre")
	case 's':
		return eqFoldASCII(name, "section") || eqFoldASCII(name, "span") || eqFoldASCII(name, "strong") || eqFoldASCII(name, "small") || eqFoldASCII(name, "select")
	case 't':
		return eqFoldASCII(name, "title") || eqFoldASCII(name, "table") || eqFoldASCII(name, "thead") ||
			eqFoldASCII(name, "tbody") || eqFoldASCII(name, "tfoot") || eqFoldASCII(name, "tr") ||
			eqFoldASCII(name, "td") || eqFoldASCII(name, "th") || eqFoldASCII(name, "textarea")
	case 'u':
		return eqFoldASCII(name, "ul")
	}
	return false
}

func isVoidHTMLTagStream(name []byte) bool {
	return eqFoldASCII(name, "meta") || eqFoldASCII(name, "link") || eqFoldASCII(name, "input") || eqFoldASCII(name, "br") || eqFoldASCII(name, "hr")
}

func validateHTMLAttrsStream(attrs []byte) bool {
	i, n := 0, len(attrs)
	hasHiddenType := false
	hasCSRFName := false
	for i < n {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		if !isXMLNameStartStream(attrs[i]) {
			return false
		}
		nameStart := i
		for i < n && isXMLNameByteStream(attrs[i]) {
			i++
		}
		attrName := attrs[nameStart:i]
		// Forbid all on* event handlers and dangerous form/frame attributes.
		if len(attrName) >= 2 && asciiLowerLUT[attrName[0]] == 'o' && asciiLowerLUT[attrName[1]] == 'n' {
			return false
		}
		if eqFoldASCII(attrName, "formaction") || eqFoldASCII(attrName, "srcdoc") || eqFoldASCII(attrName, "style") {
			return false
		}
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || attrs[i] != '=' {
			// Boolean attribute like "required" / "disabled" / "checked".
			if eqFoldASCII(attrName, "required") || eqFoldASCII(attrName, "disabled") || eqFoldASCII(attrName, "checked") || eqFoldASCII(attrName, "readonly") {
				continue
			}
			return false
		}
		i++
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || (attrs[i] != '"' && attrs[i] != '\'') {
			return false
		}
		q := attrs[i]
		i++
		valStart := i
		for i < n && attrs[i] != q {
			if attrs[i] == '<' || attrs[i] == '>' {
				return false
			}
			i++
		}
		if i >= n {
			return false
		}
		val := attrs[valStart:i]
		// Require local-only paths on href/action attributes (no external URLs or protocol-relative //).
		if eqFoldASCII(attrName, "href") || eqFoldASCII(attrName, "action") || eqFoldASCII(attrName, "src") {
			if len(val) == 0 || val[0] != '/' || (len(val) >= 2 && (val[1] == '/' || val[1] == '\\')) || findByte(val, ':') >= 0 {
				return false
			}
			if eqFoldASCII(attrName, "action") && isSensitiveFormActionStream(val) {
				return false
			}
		}
		// Reject text/plain CSRF enctypes, non-CSRF hidden inputs, PUT/DELETE/PATCH methods, and non-benign meta http-equiv directives.
		if eqFoldASCII(attrName, "method") && (eqFoldASCII(val, "put") || eqFoldASCII(val, "delete") || eqFoldASCII(val, "patch")) {
			return false
		}
		if eqFoldASCII(attrName, "type") && eqFoldASCII(val, "hidden") {
			hasHiddenType = true
		}
		if eqFoldASCII(attrName, "name") &&
			(containsMIMEFoldASCII(val, "csrf") || containsMIMEFoldASCII(val, "xsrf") ||
				containsMIMEFoldASCII(val, "token") || containsMIMEFoldASCII(val, "nonce") ||
				eqFoldASCII(val, "state") || eqFoldASCII(val, "utf8")) {
			hasCSRFName = true
		}
		if eqFoldASCII(attrName, "enctype") && eqFoldASCII(val, "text/plain") {
			return false
		}
		if eqFoldASCII(attrName, "http-equiv") && !eqFoldASCII(val, "content-type") && !eqFoldASCII(val, "x-ua-compatible") {
			return false
		}
		i++
	}
	if hasHiddenType && !hasCSRFName {
		return false
	}
	return true
}

func isSensitiveFormActionStream(val []byte) bool {
	return containsMIMEFoldASCII(val, "/admin") || containsMIMEFoldASCII(val, "/delete") ||
		containsMIMEFoldASCII(val, "/transfer") || containsMIMEFoldASCII(val, "/password") ||
		containsMIMEFoldASCII(val, "/passwd") || containsMIMEFoldASCII(val, "/role") ||
		containsMIMEFoldASCII(val, "/promote") || containsMIMEFoldASCII(val, "/grant") ||
		containsMIMEFoldASCII(val, "/withdraw") || containsMIMEFoldASCII(val, "/pay") ||
		containsMIMEFoldASCII(val, "/remove") || containsMIMEFoldASCII(val, "/reset")
}

// checkInertHTMLOrMIMEHTMLStream verifies either a direct passive HTML page
// or a strict benign MIME header block (Content-Type: text/html...) followed by
// a verified passive HTML page.
func checkInertHTMLOrMIMEHTMLStream(view []byte) bool {
	b := trimScalar(view)
	if len(b) < 16 || len(b) > maxProofBytes {
		return false
	}
	if b[0] == '<' {
		return checkInertHTMLDocStream(b)
	}
	if !sliceHasPrefixASCII(b, "content-type:") {
		return false
	}
	sep, sepLen := -1, 0
	for i := 0; i < len(b); i++ {
		if i+3 < len(b) && b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			sep, sepLen = i, 4
			break
		}
		if i+1 < len(b) && b[i] == '\n' && b[i+1] == '\n' {
			sep, sepLen = i, 2
			break
		}
	}
	if sep < 22 || sep > 512 || sep+sepLen >= len(b) {
		return false
	}
	head := b[:sep]
	rest := head
	lines := 0
	for len(rest) > 0 {
		var line []byte
		if idx := findByte(rest, '\n'); idx >= 0 {
			line, rest = rest[:idx], rest[idx+1:]
		} else {
			line, rest = rest, nil
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		colon := findByte(line, ':')
		if colon <= 0 || colon > 40 {
			return false
		}
		hname := line[:colon]
		hval := trimScalar(line[colon+1:])
		if len(hval) == 0 || len(hval) > 128 {
			return false
		}
		for i := 0; i < len(hval); i++ {
			c := hval[i]
			if c < 0x20 || c >= 0x7f || c == '<' || c == '>' || c == '\'' || c == '"' || c == '`' || c == '$' || c == '\\' {
				return false
			}
		}
		if lines == 0 {
			if !eqFoldASCII(hname, "content-type") || !sliceHasPrefixASCII(hval, "text/html") {
				return false
			}
		} else {
			if !eqFoldASCII(hname, "content-language") && !eqFoldASCII(hname, "cache-control") &&
				!eqFoldASCII(hname, "x-content-type-options") && !eqFoldASCII(hname, "pragma") &&
				!eqFoldASCII(hname, "vary") && !eqFoldASCII(hname, "date") &&
				!eqFoldASCII(hname, "etag") && !eqFoldASCII(hname, "expires") &&
				!eqFoldASCII(hname, "last-modified") && !eqFoldASCII(hname, "content-length") {
				return false
			}
		}
		lines++
		if lines > 6 {
			return false
		}
	}
	return lines > 0 && checkInertHTMLDocStream(b[sep+sepLen:])
}

// checkInertHTMLDocStream verifies a closed, passive HTML page or local form
// example (e.g. <!doctype html><html>...</html> or <form action="/search">...</form>)
// with zero active tags, event handlers, or external destinations.
func checkInertHTMLDocStream(view []byte) bool {
	b := trimScalar(view)
	n := len(b)
	if n < 16 || n > maxProofBytes || b[0] != '<' || b[n-1] != '>' {
		return false
	}
	i := 0
	if sliceHasPrefixASCII(b, "<!doctype") {
		end := findByte(b, '>')
		if end < 14 {
			return false
		}
		inner := trimScalar(b[9:end])
		if !eqFoldASCII(inner, "html") {
			return false
		}
		i = end + 1
	}
	var stack [32][]byte
	depth := 0
	elements := 0
	rootClosed := false
	for i < n {
		if b[i] != '<' {
			if depth == 0 && b[i] != ' ' && b[i] != '\t' && b[i] != '\r' && b[i] != '\n' {
				return false
			}
			i++
			continue
		}
		if i+1 >= n || b[i+1] == '?' || b[i+1] == '!' {
			return false
		}
		if b[i+1] == '/' {
			if depth == 0 {
				return false
			}
			j := i + 2
			nameStart := j
			for j < n && isXMLNameByteStream(b[j]) {
				j++
			}
			name := b[nameStart:j]
			for j < n && (b[j] == ' ' || b[j] == '\t' || b[j] == '\r' || b[j] == '\n') {
				j++
			}
			if j >= n || b[j] != '>' || !eqFoldASCII(stack[depth-1], string(name)) {
				return false
			}
			depth--
			if depth == 0 {
				rootClosed = true
			}
			i = j + 1
			continue
		}
		if rootClosed || !isXMLNameStartStream(b[i+1]) {
			return false
		}
		j := i + 1
		for j < n && isXMLNameByteStream(b[j]) {
			j++
		}
		name := b[i+1 : j]
		if !isPassiveHTMLTagStream(name) {
			return false
		}
		if depth == 0 && (eqFoldASCII(name, "meta") || eqFoldASCII(name, "link")) {
			return false
		}
		if depth == 0 && eqFoldASCII(name, "form") && findBytePair(b, '/', '/') >= 0 {
			return false
		}
		attrStart := j
		var quote byte
		for j < n {
			ch := b[j]
			if quote != 0 {
				if ch == quote {
					quote = 0
				} else if ch == '<' {
					return false
				}
				j++
				continue
			}
			if ch == '"' || ch == '\'' {
				quote = ch
				j++
				continue
			}
			if ch == '<' {
				return false
			}
			if ch == '>' {
				break
			}
			j++
		}
		if j >= n || quote != 0 {
			return false
		}
		attrEnd := j
		selfClosing := false
		if attrEnd > attrStart && b[attrEnd-1] == '/' {
			selfClosing = true
			attrEnd--
		}
		if eqFoldASCII(name, "body") && len(trimScalar(b[attrStart:attrEnd])) > 0 {
			return false
		}
		if !validateHTMLAttrsStream(b[attrStart:attrEnd]) {
			return false
		}
		elements++
		if selfClosing || isVoidHTMLTagStream(name) {
			if depth == 0 {
				rootClosed = true
			}
		} else {
			if depth >= len(stack) {
				return false
			}
			stack[depth] = name
			depth++
		}
		i = j + 1
	}
	return elements > 0 && depth == 0 && rootClosed
}

// plainHTTPMessageStream verifies a complete, closed RFC 9112 HTTP/1.1 request
// or status-response log excerpt (mirrors v0.4.2 plainHTTPMessageKind).
func plainHTTPMessageStream(b []byte, folded bool) bool {
	if len(b) < 24 || len(b) > 1024 {
		return false
	}
	sep := -1
	for i := 0; i+3 < len(b); i++ {
		if b[i] == '\r' && b[i+1] == '\n' && b[i+2] == '\r' && b[i+3] == '\n' {
			sep = i
			break
		}
	}
	if sep < 14 {
		return false
	}
	head, body := b[:sep], b[sep+4:]
	e1 := find2BytesStream(head, '\r', '\n')
	if e1 <= 0 || e1+2 >= len(head) || hasBareCROrLFStream(head[:e1]) {
		return false
	}
	startLine, rest := head[:e1], head[e1+2:]
	isReq := false
	readOnlyMethod := false
	statusCode := 0
	if m, target, ok := parsePlainHTTPRequestLineStream(startLine, folded); ok {
		if !validPlainOriginPathStream(target) {
			return false
		}
		isReq = true
		readOnlyMethod = m == 1 || m == 2
	} else {
		statusCode = parsePlainHTTPStatusLineStream(startLine, folded)
		if statusCode == 0 {
			return false
		}
	}
	const (
		hdrHost uint32 = 1 << iota
		hdrContentLength
		hdrTransferEncoding
		hdrContentType
		hdrAuthorization
		hdrProxyAuthorization
		hdrXRequestID
		hdrXMethodOverride
		hdrCacheControl
		hdrConnection
		hdrUserAgent
		hdrAccept
		hdrLocation
		hdrIfMatch
		hdrTrailer
		hdrGRPCTimeout
		hdrContentEncoding
		hdrXCorrelationID
	)
	var seen uint32
	clVal := -1
	ctype := 0 // 1=text, 2=json, 3=form, 4=html, 5=multipart
	var boundary []byte
	prevXReqID := false
	lines := 0
	for len(rest) > 0 {
		var line []byte
		if idx := find2BytesStream(rest, '\r', '\n'); idx >= 0 {
			line, rest = rest[:idx], rest[idx+2:]
			if len(rest) == 0 {
				return false
			}
		} else {
			line, rest = rest, nil
		}
		if hasBareCROrLFStream(line) {
			return false
		}
		lines++
		if lines > 8 || len(line) == 0 {
			return false
		}
		if line[0] == ' ' {
			if !prevXReqID || len(body) != 0 || !plainASCIITokenRangeStream(line[1:], 1, 32, false) {
				return false
			}
			prevXReqID = false
			continue
		}
		prevXReqID = false
		colon := findByte(line, ':')
		if colon < 2 || colon > 32 || colon+2 > len(line) || line[colon+1] != ' ' || !plainHeaderNameBytesStream(line[:colon]) {
			return false
		}
		name, val := line[:colon], line[colon+2:]
		var bit uint32
		switch {
		case eqFoldASCII(name, "host"):
			if !isReq || !plainDottedAuthorityStream(val) {
				return false
			}
			bit = hdrHost
		case eqFoldASCII(name, "content-length"):
			n, ok := plainBoundedDecimalStream(val, 4096)
			if !ok {
				return false
			}
			clVal = n
			bit = hdrContentLength
		case eqFoldASCII(name, "transfer-encoding"):
			if !eqFoldASCII(val, "chunked") {
				return false
			}
			bit = hdrTransferEncoding
		case eqFoldASCII(name, "content-type"):
			kind, bnd := parsePlainContentTypeStream(val, isReq)
			if kind == 0 {
				return false
			}
			ctype, boundary = kind, bnd
			bit = hdrContentType
		case eqFoldASCII(name, "authorization"):
			if !plainBearerTokenStream(val, folded) {
				return false
			}
			bit = hdrAuthorization
		case eqFoldASCII(name, "proxy-authorization"):
			if !plainBearerTokenStream(val, folded) {
				return false
			}
			bit = hdrProxyAuthorization
		case eqFoldASCII(name, "x-request-id"):
			if !plainASCIITokenRangeStream(val, 1, 64, true) {
				return false
			}
			prevXReqID = true
			bit = hdrXRequestID
		case eqFoldASCII(name, "x-http-method-override"):
			if folded {
				if !eqFoldASCII(val, "get") && !eqFoldASCII(val, "head") {
					return false
				}
			} else if string(val) != "GET" && string(val) != "HEAD" {
				return false
			}
			bit = hdrXMethodOverride
		case eqFoldASCII(name, "cache-control"):
			if !plainCacheControlValueStream(val) {
				return false
			}
			bit = hdrCacheControl
		case eqFoldASCII(name, "connection"):
			if !eqFoldASCII(val, "close") && !eqFoldASCII(val, "keep-alive") {
				return false
			}
			bit = hdrConnection
		case eqFoldASCII(name, "user-agent"):
			if !plainClientHeaderValueStream(val) {
				return false
			}
			bit = hdrUserAgent
		case eqFoldASCII(name, "accept"):
			if !plainClientHeaderValueStream(val) {
				return false
			}
			bit = hdrAccept
		case eqFoldASCII(name, "location"):
			if isReq || (statusCode != 301 && statusCode != 302) || !plainHTTPSLocationStream(val) {
				return false
			}
			bit = hdrLocation
		case eqFoldASCII(name, "if-match"), eqFoldASCII(name, "if-none-match"):
			if !plainETagValueStream(val) {
				return false
			}
			bit = hdrIfMatch
		case eqFoldASCII(name, "trailer"):
			if !plainHeaderNameBytesStream(val) {
				return false
			}
			bit = hdrTrailer
		case eqFoldASCII(name, "grpc-timeout"):
			if !plainASCIITokenRangeStream(val, 2, 16, false) {
				return false
			}
			bit = hdrGRPCTimeout
		case eqFoldASCII(name, "content-encoding"):
			if !eqFoldASCII(val, "gzip") && !eqFoldASCII(val, "deflate") && !eqFoldASCII(val, "br") && !eqFoldASCII(val, "identity") {
				return false
			}
			bit = hdrContentEncoding
		case eqFoldASCII(name, "x-correlation-id"):
			if !plainASCIITokenRangeStream(val, 1, 64, true) {
				return false
			}
			bit = hdrXCorrelationID
		default:
			return false
		}
		if seen&bit != 0 {
			return false
		}
		seen |= bit
	}
	if lines == 0 || (isReq && seen&(hdrHost|hdrGRPCTimeout) == 0) {
		return false
	}
	hasCL, hasTE := seen&hdrContentLength != 0, seen&hdrTransferEncoding != 0
	if hasCL && hasTE {
		return false
	}
	if readOnlyMethod && (len(body) != 0 || hasTE || (hasCL && clVal != 0)) {
		return false
	}
	if isReq && len(body) > 0 && ctype == 0 && !hasCL && !hasTE && seen&hdrGRPCTimeout == 0 {
		return false
	}
	var chunkBuf [1024]byte
	if hasTE {
		ub, ok := decodePlainChunkedBodyStream(body, chunkBuf[:0])
		if !ok {
			return false
		}
		body = ub
	} else if hasCL && isReq {
		if (clVal == 0) != (len(body) == 0) {
			return false
		}
	}
	if len(body) == 0 {
		return true
	}
	switch ctype {
	case 2:
		return plainFlatJSONObjectStream(body)
	case 3:
		return plainFlatFormBodyStream(body)
	case 1:
		return plainSingleLineTextStream(body)
	case 0:
		return (hasTE || hasCL || seen&hdrGRPCTimeout != 0) &&
			(plainSingleLineTextStream(body) || plainFlatJSONObjectStream(body) || plainFlatFormBodyStream(body) || string(body) == "{}")
	case 4:
		return !isReq && plainStatusHeadingHTMLStream(body)
	case 5:
		return plainSingleTextMultipartStream(body, boundary, folded)
	default:
		return false
	}
}

func hasBareCROrLFStream(b []byte) bool {
	for _, c := range b {
		if c == '\r' || c == '\n' {
			return true
		}
	}
	return false
}

func parsePlainHTTPRequestLineStream(line []byte, folded bool) (method uint8, target []byte, ok bool) {
	const suffix = " HTTP/1.1"
	if len(line) <= len(suffix)+5 {
		return 0, nil, false
	}
	tail := line[len(line)-len(suffix):]
	if folded {
		if !eqFoldASCII(tail, " http/1.1") {
			return 0, nil, false
		}
	} else if string(tail) != suffix {
		return 0, nil, false
	}
	rem := line[:len(line)-len(suffix)]
	sp := findByte(rem, ' ')
	if sp <= 0 {
		return 0, nil, false
	}
	ms := rem[:sp]
	if folded {
		switch {
		case eqFoldASCII(ms, "get"):
			method = 1
		case eqFoldASCII(ms, "head"):
			method = 2
		case eqFoldASCII(ms, "post"):
			method = 3
		case eqFoldASCII(ms, "put"):
			method = 4
		case eqFoldASCII(ms, "delete"):
			method = 5
		default:
			return 0, nil, false
		}
	} else {
		switch string(ms) {
		case "GET":
			method = 1
		case "HEAD":
			method = 2
		case "POST":
			method = 3
		case "PUT":
			method = 4
		case "DELETE":
			method = 5
		default:
			return 0, nil, false
		}
	}
	target = rem[sp+1:]
	if findByte(target, ' ') >= 0 {
		return 0, nil, false
	}
	return method, target, true
}

func parsePlainHTTPStatusLineStream(line []byte, folded bool) int {
	if folded {
		switch {
		case eqFoldASCII(line, "http/1.1 200 ok"):
			return 200
		case eqFoldASCII(line, "http/1.1 204 no content"):
			return 204
		case eqFoldASCII(line, "http/1.1 301 moved permanently"):
			return 301
		case eqFoldASCII(line, "http/1.1 302 found"):
			return 302
		case eqFoldASCII(line, "http/1.1 304 not modified"):
			return 304
		case eqFoldASCII(line, "http/1.1 404 not found"):
			return 404
		}
		return 0
	}
	switch string(line) {
	case "HTTP/1.1 200 OK":
		return 200
	case "HTTP/1.1 204 No Content":
		return 204
	case "HTTP/1.1 301 Moved Permanently":
		return 301
	case "HTTP/1.1 302 Found":
		return 302
	case "HTTP/1.1 304 Not Modified":
		return 304
	case "HTTP/1.1 404 Not Found":
		return 404
	}
	return 0
}

func validPlainOriginPathStream(p []byte) bool {
	if len(p) == 0 || len(p) > 128 || p[0] != '/' {
		return false
	}
	if len(p) == 1 {
		return true
	}
	rest := p[1:]
	for len(rest) > 0 {
		slash := findByte(rest, '/')
		var seg []byte
		last := slash < 0
		if last {
			seg, rest = rest, nil
		} else {
			seg, rest = rest[:slash], rest[slash+1:]
			if len(rest) == 0 {
				return false
			}
		}
		if len(seg) == 0 || seg[0] == '.' {
			return false
		}
		if last {
			if dot := findByte(seg, '.'); dot >= 0 {
				ext := seg[dot+1:]
				if dot == 0 || (!eqFoldASCII(ext, "html") && !eqFoldASCII(ext, "txt") && !eqFoldASCII(ext, "json") && !eqFoldASCII(ext, "xml") && !eqFoldASCII(ext, "csv")) {
					return false
				}
				seg = seg[:dot]
			}
		}
		if !plainASCIITokenRangeStream(seg, 1, 64, false) {
			return false
		}
	}
	return true
}

func plainHeaderNameBytesStream(b []byte) bool {
	if len(b) < 2 || len(b) > 32 || !isASCIIAlphaByte(b[0]) {
		return false
	}
	for _, c := range b[1:] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '-' {
			return false
		}
	}
	return true
}

func plainASCIITokenRangeStream(b []byte, minLen, maxLen int, allowDot bool) bool {
	if len(b) < minLen || len(b) > maxLen {
		return false
	}
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '-' && c != '_' && (!allowDot || c != '.') {
			return false
		}
	}
	return true
}

func plainDottedAuthorityStream(b []byte) bool {
	if len(b) < 4 || len(b) > 96 {
		return false
	}
	host := b
	if colon := findByte(b, ':'); colon >= 0 {
		port, ok := plainBoundedDecimalStream(b[colon+1:], 65535)
		if !ok || port < 10 {
			return false
		}
		host = b[:colon]
	}
	dots, hasAlpha, segLen := 0, false, 0
	for _, c := range host {
		if c == '.' {
			if segLen == 0 {
				return false
			}
			dots++
			segLen = 0
			continue
		}
		if isASCIIAlphaByte(c) {
			hasAlpha = true
			segLen++
		} else if jsonDigit(c) || c == '-' {
			segLen++
		} else {
			return false
		}
	}
	return dots >= 1 && segLen > 0 && hasAlpha
}

func plainBoundedDecimalStream(b []byte, maxVal int) (int, bool) {
	if len(b) == 0 || len(b) > 5 || (len(b) > 1 && b[0] == '0') {
		return 0, false
	}
	n := 0
	for _, c := range b {
		if !jsonDigit(c) {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, n <= maxVal
}

func parsePlainContentTypeStream(val []byte, isReq bool) (int, []byte) {
	if eqFoldASCII(val, "text/plain") || eqFoldASCII(val, "text/plain; charset=utf-8") {
		return 1, nil
	}
	if eqFoldASCII(val, "application/json") || eqFoldASCII(val, "application/json; charset=utf-8") || eqFoldASCII(val, "application/json; charset=gb18030") {
		return 2, nil
	}
	if eqFoldASCII(val, "application/x-www-form-urlencoded") || eqFoldASCII(val, "application/x-www-form-urlencoded; charset=utf-8") {
		return 3, nil
	}
	if !isReq && eqFoldASCII(val, "text/html") {
		return 4, nil
	}
	const mp = "multipart/form-data; boundary="
	if len(val) > len(mp) && eqFoldASCII(val[:len(mp)], mp) {
		bnd := val[len(mp):]
		if plainASCIITokenRangeStream(bnd, 3, 40, false) {
			return 5, bnd
		}
	}
	return 0, nil
}

func plainBearerTokenStream(val []byte, folded bool) bool {
	const prefix = "Bearer "
	if len(val) <= len(prefix) {
		return false
	}
	if folded {
		if !eqFoldASCII(val[:len(prefix)], "bearer ") {
			return false
		}
	} else if string(val[:len(prefix)]) != prefix {
		return false
	}
	return plainASCIITokenRangeStream(val[len(prefix):], 4, 128, true)
}

func plainCacheControlValueStream(val []byte) bool {
	if len(val) == 0 || len(val) > 48 {
		return false
	}
	for _, c := range val {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '-' && c != '=' && c != ',' && c != ' ' {
			return false
		}
	}
	return true
}

func plainClientHeaderValueStream(val []byte) bool {
	if len(val) == 0 || len(val) > 96 {
		return false
	}
	for i, c := range val {
		if i+1 < len(val) && ((c == '.' && val[i+1] == '.') || (c == '/' && val[i+1] == '/')) {
			return false
		}
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '/' && c != '*' && c != '+' &&
			c != ',' && c != ';' && c != '=' && c != '_' && c != ' ' && c != '(' && c != ')' && c != '-' {
			return false
		}
	}
	return true
}

func plainHTTPSLocationStream(val []byte) bool {
	const scheme = "https://"
	if len(val) <= len(scheme) || len(val) > 160 || !eqFoldASCII(val[:len(scheme)], scheme) {
		return false
	}
	rest := val[len(scheme):]
	slash := findByte(rest, '/')
	if slash < 0 {
		return plainDottedAuthorityStream(rest)
	}
	return plainDottedAuthorityStream(rest[:slash]) && validPlainOriginPathStream(rest[slash:])
}

func plainETagValueStream(val []byte) bool {
	if len(val) < 2 || len(val) > 64 {
		return false
	}
	for _, c := range val {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '"' && c != '-' && c != '_' && c != '/' && c != '*' && c != '.' {
			return false
		}
	}
	return true
}

func plainTrailerValStream(b []byte) bool {
	if len(b) == 0 || len(b) > 128 {
		return false
	}
	for _, c := range b {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '-' && c != '_' && c != '.' && c != '=' && c != ':' && c != '/' && c != '+' && c != ' ' {
			return false
		}
	}
	return true
}

func decodePlainChunkedBodyStream(b, dst []byte) ([]byte, bool) {
	pos := 0
	for {
		rn := find2BytesStream(b[pos:], '\r', '\n')
		if rn <= 0 || rn > 16 {
			return nil, false
		}
		szLine := b[pos : pos+rn]
		if semi := findByte(szLine, ';'); semi >= 0 {
			szLine = szLine[:semi]
		}
		if len(szLine) == 0 || len(szLine) > 4 {
			return nil, false
		}
		sz := 0
		for _, c := range szLine {
			if !isHexChar(c) {
				return nil, false
			}
			sz = (sz << 4) | int(decodeHexNibble(c))
		}
		pos += rn + 2
		if sz == 0 {
			if pos == len(b) {
				return dst, true
			}
			// Accept optional clean trailer headers followed by terminating CRLF.
			trailers := 0
			for pos < len(b) {
				if pos+2 == len(b) && b[pos] == '\r' && b[pos+1] == '\n' {
					return dst, true
				}
				tn := find2BytesStream(b[pos:], '\r', '\n')
				if tn <= 0 {
					if trailers < 4 {
						tline := b[pos:]
						colon := findByte(tline, ':')
						if colon >= 2 && colon+2 <= len(tline) && tline[colon+1] == ' ' &&
							plainHeaderNameBytesStream(tline[:colon]) && plainTrailerValStream(tline[colon+2:]) {
							return dst, true
						}
					}
					return nil, false
				}
				if trailers >= 4 {
					return nil, false
				}
				tline := b[pos : pos+tn]
				colon := findByte(tline, ':')
				if colon < 2 || colon+2 > len(tline) || tline[colon+1] != ' ' ||
					!plainHeaderNameBytesStream(tline[:colon]) || !plainTrailerValStream(tline[colon+2:]) {
					return nil, false
				}
				pos += tn + 2
				trailers++
			}
			return nil, false
		}
		if sz > 512 || len(dst)+sz > 1024 || pos+sz+2 > len(b) || b[pos+sz] != '\r' || b[pos+sz+1] != '\n' {
			return nil, false
		}
		dst = append(dst, b[pos:pos+sz]...)
		pos += sz + 2
	}
}

func httpExcerptSensitiveKeyStream(k []byte) bool {
	if len(k) == 0 || len(k) > 32 || !isASCIIAlphaByte(k[0]) {
		return true
	}
	for _, c := range k[1:] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' {
			return true
		}
	}
	switch {
	case eqFoldASCII(k, "role"), eqFoldASCII(k, "roles"), eqFoldASCII(k, "admin"),
		eqFoldASCII(k, "is_admin"), eqFoldASCII(k, "isadmin"), eqFoldASCII(k, "privilege"),
		eqFoldASCII(k, "permissions"), eqFoldASCII(k, "otp"), eqFoldASCII(k, "replay"),
		eqFoldASCII(k, "token"), eqFoldASCII(k, "jwt"), eqFoldASCII(k, "cmd"),
		eqFoldASCII(k, "command"), eqFoldASCII(k, "exec"), eqFoldASCII(k, "query"),
		eqFoldASCII(k, "sql"), eqFoldASCII(k, "url"), eqFoldASCII(k, "uri"),
		eqFoldASCII(k, "redirect"), eqFoldASCII(k, "callback"), eqFoldASCII(k, "template"),
		eqFoldASCII(k, "proto"), eqFoldASCII(k, "constructor"), eqFoldASCII(k, "prototype"),
		eqFoldASCII(k, "script"), eqFoldASCII(k, "eval"), eqFoldASCII(k, "tenant"),
		eqFoldASCII(k, "org"), eqFoldASCII(k, "account_id"),
		eqFoldASCII(k, "amount"), eqFoldASCII(k, "balance"), eqFoldASCII(k, "coupon"),
		eqFoldASCII(k, "withdraw"), eqFoldASCII(k, "credit"), eqFoldASCII(k, "discount"),
		eqFoldASCII(k, "transfer"), eqFoldASCII(k, "session"), eqFoldASCII(k, "password"),
		eqFoldASCII(k, "passwd"), eqFoldASCII(k, "secret"), eqFoldASCII(k, "auth"),
		eqFoldASCII(k, "csrf"), eqFoldASCII(k, "mutation"):
		return true
	}
	return false
}

func sameFoldBytesStream(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if asciiLowerLUT[a[i]] != asciiLowerLUT[b[i]] {
			return false
		}
	}
	return true
}

func plainFlatJSONObjectStream(b []byte) bool {
	if len(b) == 2 && b[0] == '{' && b[1] == '}' {
		return true
	}
	if len(b) < 6 || len(b) > 512 || b[0] != '{' || b[len(b)-1] != '}' || hasBareCROrLFStream(b) || findByte(b, '\\') >= 0 {
		return false
	}
	var keys [6][]byte
	nkeys := 0
	i := 1
	skipSpace := func() {
		for i < len(b)-1 && b[i] == ' ' {
			i++
		}
	}
	for {
		skipSpace()
		if i >= len(b)-1 || b[i] != '"' || nkeys >= len(keys) {
			return false
		}
		i++
		kStart := i
		for i < len(b)-1 && b[i] != '"' {
			i++
		}
		if i >= len(b)-1 {
			return false
		}
		key := b[kStart:i]
		if httpExcerptSensitiveKeyStream(key) {
			return false
		}
		for _, prev := range keys[:nkeys] {
			if sameFoldBytesStream(prev, key) {
				return false
			}
		}
		keys[nkeys] = key
		nkeys++
		i++
		skipSpace()
		if i >= len(b)-1 || b[i] != ':' {
			return false
		}
		i++
		skipSpace()
		if i >= len(b)-1 {
			return false
		}
		switch c := b[i]; {
		case c == '"':
			i++
			vStart := i
			for i < len(b)-1 && b[i] != '"' {
				i++
			}
			if i >= len(b)-1 || !plainJSONStringScalarStream(b[vStart:i]) {
				return false
			}
			i++
		case operandStarts(b[i:], "true"):
			i += 4
		case operandStarts(b[i:], "false"):
			i += 5
		case operandStarts(b[i:], "null"):
			i += 4
		case c == '[':
			i++
			skipSpace()
			if i < len(b)-1 && b[i] == ']' {
				i++
			} else {
				elems := 0
				for {
					skipSpace()
					if i >= len(b)-1 || elems >= 8 {
						return false
					}
					if b[i] == '"' {
						i++
						es := i
						for i < len(b)-1 && b[i] != '"' {
							i++
						}
						if i >= len(b)-1 || !plainJSONStringScalarStream(b[es:i]) {
							return false
						}
						i++
					} else if jsonDigit(b[i]) {
						ds := i
						for i < len(b)-1 && jsonDigit(b[i]) {
							i++
						}
						if (i-ds > 1 && b[ds] == '0') || i-ds > 12 {
							return false
						}
					} else {
						return false
					}
					elems++
					skipSpace()
					if i >= len(b)-1 {
						return false
					}
					if b[i] == ']' {
						i++
						break
					}
					if b[i] != ',' {
						return false
					}
					i++
				}
			}
		case jsonDigit(c):
			dStart := i
			for i < len(b)-1 && jsonDigit(b[i]) {
				i++
			}
			if i-dStart > 1 && b[dStart] == '0' {
				return false
			}
			if i < len(b)-1 && b[i] == '.' {
				i++
				fStart := i
				for i < len(b)-1 && jsonDigit(b[i]) {
					i++
				}
				if i == fStart {
					return false
				}
			}
			if i-dStart > 12 {
				return false
			}
		default:
			return false
		}
		skipSpace()
		if i == len(b)-1 {
			return nkeys >= 1
		}
		if b[i] != ',' {
			return false
		}
		i++
	}
}

func plainJSONStringScalarStream(b []byte) bool {
	if len(b) > 64 {
		return false
	}
	for len(b) > 0 {
		c := b[0]
		if c == ' ' || c == '.' || c == '_' || c == '-' || c == '!' || c == '?' || c == ',' || c == ':' || c == '/' || c == '@' {
			b = b[1:]
			continue
		}
		n := csvCellGlyph(b, true)
		if n == 0 {
			return false
		}
		b = b[n:]
	}
	return true
}

func plainFlatFormBodyStream(b []byte) bool {
	if len(b) < 3 || len(b) > 256 || hasBareCROrLFStream(b) {
		return false
	}
	var keys [6][]byte
	nkeys := 0
	rest := b
	for len(rest) > 0 {
		if nkeys >= len(keys) {
			return false
		}
		var pair []byte
		if amp := findByte(rest, '&'); amp >= 0 {
			pair, rest = rest[:amp], rest[amp+1:]
			if len(rest) == 0 {
				return false
			}
		} else {
			pair, rest = rest, nil
		}
		eq := findByte(pair, '=')
		if eq <= 0 || eq+1 >= len(pair) {
			return false
		}
		key, val := pair[:eq], pair[eq+1:]
		if httpExcerptSensitiveKeyStream(key) || len(val) > 64 {
			return false
		}
		for _, prev := range keys[:nkeys] {
			if sameFoldBytesStream(prev, key) {
				return false
			}
		}
		for _, c := range val {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '+' && c != '.' && c != '_' && c != '-' {
				return false
			}
		}
		keys[nkeys] = key
		nkeys++
	}
	return nkeys >= 1
}

func plainSingleLineTextStream(b []byte) bool {
	if len(b) == 0 || len(b) > 128 {
		return false
	}
	hasAlpha := false
	for _, c := range b {
		if isASCIIAlphaByte(c) {
			hasAlpha = true
		} else if !jsonDigit(c) && c != ' ' && c != ',' && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return hasAlpha
}

func plainStatusHeadingHTMLStream(b []byte) bool {
	if len(b) < 10 || len(b) > 57 || !operandStarts(b, "<h1>") || string(b[len(b)-5:]) != "</h1>" {
		return false
	}
	inner := b[4 : len(b)-5]
	for _, c := range inner {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != ' ' {
			return false
		}
	}
	return true
}

func plainSingleTextMultipartStream(b, boundary []byte, folded bool) bool {
	if len(boundary) == 0 || len(b) > 384 || !operandStarts(b, "--") {
		return false
	}
	b = b[2:]
	if len(b) <= len(boundary)+2 || !equalBytesStream(b[:len(boundary)], boundary) || b[len(boundary)] != '\r' || b[len(boundary)+1] != '\n' {
		return false
	}
	b = b[len(boundary)+2:]
	e1 := find2BytesStream(b, '\r', '\n')
	if e1 <= 0 || hasBareCROrLFStream(b[:e1]) {
		return false
	}
	disp, b := b[:e1], b[e1+2:]
	const dispPrefix = "content-disposition: form-data; name=\""
	if len(disp) <= len(dispPrefix) || !eqFoldASCII(disp[:len(dispPrefix)], dispPrefix) {
		return false
	}
	disp = disp[len(dispPrefix):]
	q1 := findByte(disp, '"')
	if q1 <= 0 || httpExcerptSensitiveKeyStream(disp[:q1]) {
		return false
	}
	disp = disp[q1+1:]
	const fnPrefix = "; filename=\""
	if len(disp) <= len(fnPrefix) || !eqFoldASCII(disp[:len(fnPrefix)], fnPrefix) || disp[len(disp)-1] != '"' {
		return false
	}
	fn := disp[len(fnPrefix) : len(disp)-1]
	dot := findByte(fn, '.')
	if dot <= 0 || !eqFoldASCII(fn[dot+1:], "txt") || !plainASCIITokenRangeStream(fn[:dot], 1, 32, false) {
		return false
	}
	e2 := find2BytesStream(b, '\r', '\n')
	if e2 <= 0 || hasBareCROrLFStream(b[:e2]) {
		return false
	}
	ct, b := b[:e2], b[e2+2:]
	if !eqFoldASCII(ct, "content-type: text/plain") || !operandStarts(b, "\r\n") {
		return false
	}
	b = b[2:]
	e3 := find2BytesStream(b, '\r', '\n')
	if e3 <= 0 || hasBareCROrLFStream(b[:e3]) {
		return false
	}
	content, tail := b[:e3], b[e3+2:]
	if !plainSingleLineTextStream(content) || !operandStarts(tail, "--") {
		return false
	}
	tail = tail[2:]
	_ = folded
	return len(tail) == len(boundary)+4 && equalBytesStream(tail[:len(boundary)], boundary) && string(tail[len(boundary):]) == "--\r\n"
}

// plainFileRecordStream verifies benign "filename=foo.txt\ncontent-type: text/plain\n\n..." summaries.
func plainFileRecordStream(b []byte) bool {
	if len(b) < 30 || len(b) > maxProofBytes || !sliceHasPrefixASCII(b, "filename=") {
		return false
	}
	nl1 := findByte(b[9:], '\n')
	if nl1 <= 2 || nl1 > 144 {
		return false
	}
	name := b[9 : 9+nl1]
	if len(name) > 0 && name[len(name)-1] == '\r' {
		name = name[:len(name)-1]
	}
	dot := findByte(name, '.')
	if dot <= 0 || dot+1 >= len(name) {
		return false
	}
	ext := name[dot+1:]
	if findByte(ext, '.') >= 0 || findByte(ext, ';') >= 0 || findByte(ext, '%') >= 0 {
		return false
	}
	if !eqFoldASCII(ext, "txt") && !eqFoldASCII(ext, "csv") && !eqFoldASCII(ext, "json") &&
		!eqFoldASCII(ext, "pdf") && !eqFoldASCII(ext, "png") && !eqFoldASCII(ext, "jpg") &&
		!eqFoldASCII(ext, "jpeg") && !eqFoldASCII(ext, "mp4") &&
		!eqFoldASCII(ext, "docx") && !eqFoldASCII(ext, "xlsx") && !eqFoldASCII(ext, "pptx") {
		return false
	}
	rest := b[9+nl1+1:]
	nl2 := findByte(rest, '\n')
	if nl2 <= 13 || !sliceHasPrefixASCII(rest[:nl2], "content-type:") {
		return false
	}
	body := rest[nl2+1:]
	if len(body) > 0 && body[0] == '\r' {
		body = body[1:]
	}
	if len(body) == 0 || body[0] != '\n' {
		return false
	}
	body = body[1:]
	if len(body) < 4 || len(body) > 512 {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if c == '<' || c == '>' || c == '`' || c == '$' || c == ';' || c == '|' || c == 0 {
			return false
		}
	}
	return true
}

func checkClosedSearchStream(raw []byte) bool {
	b := trimScalar(raw)
	if len(b) < 7 || len(b) > 1024 {
		return false
	}
	if b[0] == '{' && b[len(b)-1] == '}' {
		p, closed := analyzeArgument(b)
		return p.family == "" && closed
	}
	if sliceHasPrefixASCII(b, "ldap ") {
		colon := findByte(b, ':')
		if colon <= 4 || colon > 40 {
			return false
		}
		head := b[:colon]
		heading := false
		for len(head) > 0 {
			sp := findByte(head, ' ')
			var word []byte
			if sp < 0 {
				word, head = head, nil
			} else {
				word, head = head[:sp], head[sp+1:]
			}
			for _, c := range word {
				if !isASCIIAlphaByte(c) {
					return false
				}
			}
			heading = heading || eqFoldASCII(word, "filter") || eqFoldASCII(word, "query")
		}
		if !heading {
			return false
		}
		b = trimScalar(b[colon+1:])
	}
	if len(b) < 5 || b[0] != '(' {
		return false
	}
	d := directoryReader{b: b}
	return d.filter(0, false) && len(d.b) == 0 && d.terms > 0
}

func isPlainMultipartEnvelopeStream(b []byte) bool {
	// 5-line plain multipart text envelope:
	//   --<alnum>
	//   Content-Disposition: form-data; name="<name>"
	//   <empty>
	//   <alnum words>
	//   --<same>--
	if len(b) < 40 || len(b) > 1024 || b[0] != '-' || b[1] != '-' {
		return false
	}
	var lines [6][]byte
	nLines := 0
	rem := b
	for len(rem) > 0 {
		if nLines >= 6 {
			return false
		}
		nl := findByte(rem, '\n')
		var line []byte
		if nl < 0 {
			line, rem = rem, nil
		} else {
			line, rem = rem[:nl], rem[nl+1:]
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		lines[nLines] = line
		nLines++
	}
	if nLines != 5 || len(lines[2]) != 0 || len(lines[3]) == 0 {
		return false
	}
	left, hdr, body, right := lines[0], lines[1], lines[3], lines[4]
	if len(left) < 3 || len(right) != len(left)+2 || right[len(right)-2] != '-' || right[len(right)-1] != '-' {
		return false
	}
	if !equalBytesStream(left, right[:len(left)]) {
		return false
	}
	k := 0
	for k < len(left) && left[k] == '-' {
		k++
	}
	if k < 2 || k >= len(left) {
		return false
	}
	for i := k; i < len(left); i++ {
		if !isASCIIAlphaByte(left[i]) && !jsonDigit(left[i]) && left[i] != '-' && left[i] != '_' {
			return false
		}
	}
	// Accept either space or '+' (PercentView query value without form '+' decode).
	isSp := func(c byte) bool { return c == ' ' || c == '+' }
	if len(hdr) <= 38 || !sliceHasPrefixASCII(hdr, "content-disposition:") || hdr[len(hdr)-1] != '"' {
		return false
	}
	hRest := hdr[20:]
	if len(hRest) < 18 || !isSp(hRest[0]) || !sliceHasPrefixASCII(hRest[1:], "form-data;") {
		return false
	}
	hRest = hRest[11:]
	if len(hRest) < 8 || !isSp(hRest[0]) || !sliceHasPrefixASCII(hRest[1:], "name=\"") {
		return false
	}
	name := hRest[7 : len(hRest)-1]
	if len(name) == 0 || len(name) > 48 || !isASCIIAlphaByte(name[0]) {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	prevSp := true
	for i := 0; i < len(body); i++ {
		c := body[i]
		if isSp(c) {
			if prevSp || i+1 == len(body) {
				return false
			}
			prevSp = true
			continue
		}
		if !isASCIIAlphaByte(c) && !jsonDigit(c) {
			return false
		}
		prevSp = false
	}
	return true
}

func isPlainHTTPMessageEnvelopeStream(b []byte) bool {
	// 6-line compact POST /<path> HTTP/1.1 envelope with Host, Content-Type, Content-Length and matching scalar body.
	if len(b) < 50 || len(b) > 1024 || !sliceHasPrefixASCII(b, "post /") {
		return false
	}
	var lines [7][]byte
	nLines := 0
	rem := b
	for len(rem) > 0 {
		if nLines >= 7 {
			return false
		}
		nl := findByte(rem, '\n')
		var line []byte
		if nl < 0 {
			line, rem = rem, nil
		} else {
			line, rem = rem[:nl], rem[nl+1:]
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		lines[nLines] = line
		nLines++
	}
	if (nLines != 5 && nLines != 6) || len(lines[nLines-2]) != 0 || len(lines[nLines-1]) == 0 {
		return false
	}
	reqLine := lines[0]
	if !sliceHasSuffixASCII(reqLine, " http/1.1") || len(reqLine) < 15 {
		return false
	}
	path := reqLine[5 : len(reqLine)-9]
	if len(path) < 2 || path[0] != '/' {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c != '/' && !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' && c != '.' {
			return false
		}
		if c == '.' && i+1 < len(path) && path[i+1] == '.' {
			return false
		}
	}
	body := lines[nLines-1]
	var hasHost, hasLen, hasMedia, isForm bool
	for i := 1; i <= nLines-3; i++ {
		ln := lines[i]
		if sliceHasPrefixASCII(ln, "host: ") {
			if hasHost || len(ln) <= 6 {
				return false
			}
			host := ln[6:]
			for j := 0; j < len(host); j++ {
				c := host[j]
				if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '-' && c != ':' {
					return false
				}
			}
			hasHost = true
		} else if sliceHasPrefixASCII(ln, "content-length: ") {
			if hasLen || len(ln) <= 16 {
				return false
			}
			num := ln[16:]
			val := 0
			for j := 0; j < len(num); j++ {
				if !jsonDigit(num[j]) {
					return false
				}
				val = val*10 + int(num[j]-'0')
				if val > 4096 {
					return false
				}
			}
			if val != len(body) {
				return false
			}
			hasLen = true
		} else if sliceHasPrefixASCII(ln, "content-type: ") {
			if hasMedia {
				return false
			}
			ct := ln[14:]
			if eqFoldASCII(ct, "application/x-www-form-urlencoded") {
				isForm = true
			} else if !eqFoldASCII(ct, "application/json") && !eqFoldASCII(ct, "application/json; charset=utf-8") {
				return false
			}
			hasMedia = true
		} else {
			return false
		}
	}
	if !hasHost || !hasMedia || (nLines == 6 && !hasLen) {
		return false
	}
	if isForm {
		return plainFlatFormBodyStream(body)
	}
	return plainFlatJSONObjectStream(body)
}

func isBenignLoggingConfigJSONStream(raw []byte) bool {
	// Strict zero-alloc parser for closed JSON logging settings object:
	//   {"...": ..., "logging"|"log": {"file": "/.../xxx.log", "level": "info", ...}, ...}
	// Mirrors v0.4.2 morpheme_record.go recordSettings (log=true).
	b := trimScalar(raw)
	n := len(b)
	if n < 24 || n > 1024 || b[0] != '{' || b[n-1] != '}' {
		return false
	}
	type cfgScope struct {
		logging, hasFile, hasLevel bool
		key                        []byte
	}
	var stack [8]cfgScope
	depth := 0
	hasLog := false
	i := 0
	skipWS := func() {
		for i < n && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
			i++
		}
	}
	readStr := func() ([]byte, bool) {
		if i >= n || b[i] != '"' {
			return nil, false
		}
		i++
		start := i
		for i < n && b[i] != '"' {
			if b[i] == '\\' || b[i] < 0x20 || b[i] >= 0x7f {
				return nil, false
			}
			i++
		}
		if i >= n {
			return nil, false
		}
		out := b[start:i]
		i++
		return out, true
	}
	isSafeName := func(s []byte) bool {
		if len(s) == 0 || len(s) > 48 || !isASCIIAlphaByte(s[0]) {
			return false
		}
		for _, c := range s {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
				return false
			}
		}
		return !eqFoldASCII(s, "__proto__") && !eqFoldASCII(s, "prototype") && !eqFoldASCII(s, "constructor")
	}
	isSafeLogPath := func(s []byte) bool {
		if len(s) < 6 || len(s) > 128 || s[0] != '/' || !sliceHasSuffixASCII(s, ".log") {
			return false
		}
		for j := 0; j < len(s); j++ {
			c := s[j]
			if c == '.' && j+1 < len(s) && s[j+1] == '.' {
				return false
			}
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '/' && c != '.' && c != '_' && c != '-' {
				return false
			}
		}
		return true
	}
	wantKey := false
	for i < n {
		skipWS()
		if i >= n {
			break
		}
		if !wantKey {
			if b[i] != '{' {
				return false
			}
			if depth >= len(stack) {
				return false
			}
			var child cfgScope
			if depth > 0 {
				pk := stack[depth-1].key
				if len(pk) == 0 || eqFoldASCII(pk, "file") || eqFoldASCII(pk, "level") || eqFoldASCII(pk, "host") || eqFoldASCII(pk, "port") {
					return false
				}
				child.logging = eqFoldASCII(pk, "logging") || eqFoldASCII(pk, "log")
			}
			stack[depth] = child
			depth++
			i++
			skipWS()
			if i < n && b[i] == '}' {
				return false
			}
			wantKey = true
			continue
		}
		k, ok := readStr()
		if !ok || !isSafeName(k) {
			return false
		}
		stack[depth-1].key = k
		skipWS()
		if i >= n || b[i] != ':' {
			return false
		}
		i++
		skipWS()
		if i >= n {
			return false
		}
		if b[i] == '{' {
			wantKey = false
			continue
		}
		cur := &stack[depth-1]
		if b[i] == '"' {
			val, ok := readStr()
			if !ok {
				return false
			}
			if eqFoldASCII(k, "file") {
				if !cur.logging || !isSafeLogPath(val) {
					return false
				}
				cur.hasFile = true
			} else if eqFoldASCII(k, "level") {
				if !cur.logging || !isSafeName(val) {
					return false
				}
				cur.hasLevel = true
			} else if !isSafeName(val) {
				return false
			}
		} else if sliceHasPrefixASCII(b[i:], "true") {
			i += 4
		} else if sliceHasPrefixASCII(b[i:], "false") {
			i += 5
		} else if jsonDigit(b[i]) {
			num := 0
			for i < n && jsonDigit(b[i]) {
				num = num*10 + int(b[i]-'0')
				if num > 65535 {
					return false
				}
				i++
			}
			if num == 0 {
				return false
			}
		} else {
			return false
		}
		for {
			skipWS()
			if i >= n {
				return false
			}
			if b[i] == ',' {
				i++
				wantKey = true
				break
			}
			if b[i] == '}' {
				i++
				depth--
				closed := stack[depth]
				if closed.hasFile && !closed.hasLevel {
					return false
				}
				if closed.hasFile {
					hasLog = true
				}
				if depth == 0 {
					skipWS()
					return i == n && hasLog
				}
				continue
			}
			return false
		}
	}
	return false
}

func isSensitiveWirePathPosStream(b []byte) bool {
	// Positional/boundary checks complementing compiled pathSensitiveWire AC literals
	// (mirrors v0.4.2 http_wire_rules.go registerSensitivePath + http_flow.go:1610).
	lim := len(b)
	if lim > 256 {
		lim = 256
	}
	p := b[:lim]
	if lim > 0 && p[lim-1] == '~' {
		return true
	}
	if len(b) >= 2 && b[0] == '/' && b[1] == '/' {
		return true
	}
	for i := 0; i+1 < lim; i++ {
		if p[i] == '/' && p[i+1] == '.' {
			tail := p[i+2:]
			const known = "well-known"
			if !(len(tail) >= len(known) && eqFoldASCII(tail[:len(known)], known) && (len(tail) == len(known) || tail[len(known)] == '/')) {
				return true
			}
		}
		if i+3 < lim && p[i] == '/' && p[i+1] == '*' && p[i+2] == '*' && p[i+3] == '/' {
			return true
		}
	}
	dot := findLastByte(p, '.')
	if dot >= 0 && dot+1 < lim {
		ext := p[dot+1:]
		if eqFoldASCII(ext, "env") || eqFoldASCII(ext, "bak") || eqFoldASCII(ext, "swp") ||
			eqFoldASCII(ext, "old") || eqFoldASCII(ext, "save") || eqFoldASCII(ext, "pem") ||
			eqFoldASCII(ext, "key") || eqFoldASCII(ext, "tfvars") || eqFoldASCII(ext, "sql") ||
			eqFoldASCII(ext, "sqlite") {
			return true
		}
		if sliceHasSuffixASCII(p, ".tfvars.json") || sliceHasSuffixASCII(p, ".sql.gz") || sliceHasSuffixASCII(p, ".sql.zip") {
			return true
		}
	}
	return false
}

func checkExactHTMLComponentStream(view []byte) bool {
	b := trimScalar(view)
	if len(b) < 24 || len(b) > 512 || b[0] != '<' || b[len(b)-1] != '>' {
		return false
	}
	if sliceHasPrefixASCII(b, "<script") {
		return checkSchemaJSONLDStream(b)
	}
	if sliceHasPrefixASCII(b, "<button") {
		return checkReactButtonStream(b)
	}
	if sliceHasPrefixASCII(b, "<input") {
		return checkReactControlledInputStream(b)
	}
	return false
}

func checkSchemaJSONLDStream(b []byte) bool {
	// <script type="application/ld+json">{"@context":"https://schema.org","@type":"..."}</script>
	if !sliceHasSuffixASCII(b, "</script>") {
		return false
	}
	gt := findByte(b, '>')
	if gt < 12 || gt >= len(b)-9 {
		return false
	}
	attrs := trimScalar(b[7:gt])
	if !sliceHasPrefixASCII(attrs, "type") {
		return false
	}
	rest := trimScalar(attrs[4:])
	if len(rest) < 3 || rest[0] != '=' {
		return false
	}
	rest = trimScalar(rest[1:])
	if len(rest) < 2 || (rest[0] != '"' && rest[0] != '\'') || rest[len(rest)-1] != rest[0] {
		return false
	}
	if !eqFoldASCII(rest[1:len(rest)-1], "application/ld+json") {
		return false
	}
	body := trimScalar(b[gt+1 : len(b)-9])
	if len(body) < 30 || body[0] != '{' || body[len(body)-1] != '}' {
		return false
	}
	inner := trimScalar(body[1 : len(body)-1])
	comma := findByte(inner, ',')
	if comma <= 0 || findByte(inner[comma+1:], ',') >= 0 {
		return false
	}
	var gotCtx, gotType bool
	for _, part := range [2][]byte{trimScalar(inner[:comma]), trimScalar(inner[comma+1:])} {
		colon := findByte(part, ':')
		if colon <= 2 || colon+3 > len(part) {
			return false
		}
		k := trimScalar(part[:colon])
		v := trimScalar(part[colon+1:])
		if len(k) < 3 || k[0] != '"' || k[len(k)-1] != '"' || len(v) < 3 || v[0] != '"' || v[len(v)-1] != '"' {
			return false
		}
		ks, vs := k[1:len(k)-1], v[1:len(v)-1]
		if equalBytesStream(ks, []byte("@context")) {
			if !equalBytesStream(vs, []byte("https://schema.org")) && !equalBytesStream(vs, []byte("https://schema.org/")) {
				return false
			}
			gotCtx = true
		} else if equalBytesStream(ks, []byte("@type")) {
			if len(vs) == 0 || len(vs) > 64 || !isASCIIAlphaByte(vs[0]) {
				return false
			}
			for _, c := range vs {
				if !isASCIIAlphaByte(c) && !jsonDigit(c) {
					return false
				}
			}
			gotType = true
		} else {
			return false
		}
	}
	return gotCtx && gotType
}

func checkReactButtonStream(b []byte) bool {
	// <button type="button" className="..." onClick={ident}>plainText</button>
	if !equalBytesStream(b[:7], []byte("<button")) || !equalBytesStream(b[len(b)-9:], []byte("</button>")) {
		return false
	}
	gt := findByte(b, '>')
	if gt <= 7 || gt >= len(b)-9 {
		return false
	}
	text := b[gt+1 : len(b)-9]
	if len(text) == 0 {
		return false
	}
	for _, c := range text {
		if c == '<' || c == '>' || c == '{' || c == '}' || c == '$' || c == '`' || c < 0x20 {
			return false
		}
	}
	attrs := b[7:gt]
	seen := 0
	i, n := 0, len(attrs)
	for i < n {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		start := i
		for i < n && isASCIIAlphaByte(attrs[i]) {
			i++
		}
		name := attrs[start:i]
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n || attrs[i] != '=' {
			return false
		}
		i++
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n {
			return false
		}
		if equalBytesStream(name, []byte("type")) {
			if seen&1 != 0 || (attrs[i] != '"' && attrs[i] != '\'') {
				return false
			}
			q := attrs[i]
			i++
			vs := i
			for i < n && attrs[i] != q {
				i++
			}
			if i >= n || !equalBytesStream(attrs[vs:i], []byte("button")) {
				return false
			}
			i++
			seen |= 1
		} else if equalBytesStream(name, []byte("className")) {
			if seen&2 != 0 || (attrs[i] != '"' && attrs[i] != '\'') {
				return false
			}
			q := attrs[i]
			i++
			vs := i
			for i < n && attrs[i] != q {
				c := attrs[i]
				if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' && c != ' ' {
					return false
				}
				i++
			}
			if i >= n || i == vs {
				return false
			}
			i++
			seen |= 2
		} else if equalBytesStream(name, []byte("onClick")) {
			if seen&4 != 0 || attrs[i] != '{' {
				return false
			}
			i++
			for i < n && (attrs[i] == ' ' || attrs[i] == '\t') {
				i++
			}
			vs := i
			for i < n && (isASCIIAlphaByte(attrs[i]) || jsonDigit(attrs[i]) || attrs[i] == '_') {
				i++
			}
			if i == vs || !isASCIIAlphaByte(attrs[vs]) && attrs[vs] != '_' {
				return false
			}
			for i < n && (attrs[i] == ' ' || attrs[i] == '\t') {
				i++
			}
			if i >= n || attrs[i] != '}' {
				return false
			}
			i++
			seen |= 4
		} else {
			return false
		}
	}
	return seen == 7
}

func checkReactControlledInputStream(b []byte) bool {
	// <input value={state.foo} onChange={e => setFoo(e.target.value)} />
	if !equalBytesStream(b[:6], []byte("<input")) || !equalBytesStream(b[len(b)-2:], []byte("/>")) {
		return false
	}
	attrs := b[6 : len(b)-2]
	var field, setter, param, arg []byte
	i, n := 0, len(attrs)
	for i < n {
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t' || attrs[i] == '\r' || attrs[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		start := i
		for i < n && isASCIIAlphaByte(attrs[i]) {
			i++
		}
		name := attrs[start:i]
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t') {
			i++
		}
		if i >= n || attrs[i] != '=' {
			return false
		}
		i++
		for i < n && (attrs[i] == ' ' || attrs[i] == '\t') {
			i++
		}
		if i >= n || attrs[i] != '{' {
			return false
		}
		i++
		closeIdx := findByte(attrs[i:], '}')
		if closeIdx <= 0 {
			return false
		}
		expr := trimScalar(attrs[i : i+closeIdx])
		i += closeIdx + 1
		if equalBytesStream(name, []byte("value")) {
			if len(field) != 0 || len(expr) <= 6 || !equalBytesStream(expr[:6], []byte("state.")) {
				return false
			}
			field = expr[6:]
			if len(field) == 0 || len(field) > 48 || field[0] < 'a' || field[0] > 'z' {
				return false
			}
			for _, c := range field {
				if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' {
					return false
				}
			}
		} else if equalBytesStream(name, []byte("onChange")) {
			if len(setter) != 0 {
				return false
			}
			arrow := -1
			for j := 0; j+1 < len(expr); j++ {
				if expr[j] == '=' && expr[j+1] == '>' {
					arrow = j
					break
				}
			}
			if arrow <= 0 {
				return false
			}
			lhs := trimScalar(expr[:arrow])
			if len(lhs) >= 3 && lhs[0] == '(' && lhs[len(lhs)-1] == ')' {
				lhs = trimScalar(lhs[1 : len(lhs)-1])
			}
			if len(lhs) == 0 || len(lhs) > 48 || (!isASCIIAlphaByte(lhs[0]) && lhs[0] != '_') {
				return false
			}
			param = lhs
			rhs := trimScalar(expr[arrow+2:])
			if len(rhs) < 12 || !equalBytesStream(rhs[:3], []byte("set")) || rhs[len(rhs)-1] != ')' {
				return false
			}
			lp := findByte(rhs, '(')
			if lp <= 3 {
				return false
			}
			setter = rhs[3:lp]
			callArg := rhs[lp+1 : len(rhs)-1]
			const suf1 = ".target.value"
			const suf2 = ".currentTarget.value"
			if len(callArg) > len(suf1) && equalBytesStream(callArg[len(callArg)-len(suf1):], []byte(suf1)) {
				arg = callArg[:len(callArg)-len(suf1)]
			} else if len(callArg) > len(suf2) && equalBytesStream(callArg[len(callArg)-len(suf2):], []byte(suf2)) {
				arg = callArg[:len(callArg)-len(suf2)]
			} else {
				return false
			}
		} else {
			return false
		}
	}
	return len(field) > 0 && len(setter) == len(field) && field[0]-'a'+'A' == setter[0] &&
		equalBytesStream(field[1:], setter[1:]) && len(param) > 0 && equalBytesStream(param, arg)
}

func checkSplitHTMLAttrTailStream(b []byte) bool {
	// Validates the value tail when a bare passive HTML snippet in a query/form
	// was split at its first '=' (e.g. name="<form action", value="/search"...></form>
	// or name="<button type", value="button" className="..." onClick={fn}>Go</button>).
	if len(b) < 16 || len(b) > 512 || b[len(b)-1] != '>' {
		return false
	}
	// Try reconstructing against each passive tag/attr prefix on a stack buffer (zero alloc).
	var buf [544]byte
	tryPrefix := func(pfx string, exact bool) bool {
		if len(pfx)+len(b) > len(buf) {
			return false
		}
		n := copy(buf[:], pfx)
		copy(buf[n:], b)
		cand := buf[:n+len(b)]
		if exact {
			return checkExactHTMLComponentStream(cand)
		}
		return checkInertHTMLDocStream(cand)
	}
	if b[0] == '"' || b[0] == '\'' {
		if sliceHasSuffixASCII(b, "</form>") {
			return tryPrefix("<form action=", false) || tryPrefix("<form method=", false)
		}
		if sliceHasSuffixASCII(b, "</button>") {
			return tryPrefix("<button type=", true) || tryPrefix("<button className=", true)
		}
		if sliceHasSuffixASCII(b, "</script>") {
			return tryPrefix("<script type=", true)
		}
		if sliceHasSuffixASCII(b, "</html>") {
			return tryPrefix("<html lang=", false)
		}
		if sliceHasSuffixASCII(b, "</a>") {
			return tryPrefix("<a href=", false)
		}
	}
	if b[0] == '{' && sliceHasSuffixASCII(b, "/>") {
		return tryPrefix("<input value=", true)
	}
	return false
}

func isPlainSettingNameStream(b []byte, ext string) bool {
	if len(b) < len(ext)+2 || len(b) > 64 {
		return false
	}
	dot := findByte(b, '.')
	if dot <= 0 || dot+1+len(ext) != len(b) || !eqFoldASCII(b[dot+1:], ext) {
		return false
	}
	if !isASCIIAlphaByte(b[0]) {
		return false
	}
	for i := 0; i < dot; i++ {
		c := b[i]
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func isScalarINISettingsStream(raw []byte, folded bool) bool {
	// Mirrors v0.4.2 morpheme_settings_http.go scalarSettings.
	b := trimScalar(raw)
	if len(b) < 10 || len(b) > 1024 {
		return false
	}
	var seen uint32
	rem := b
	firstLine := true
	for len(rem) > 0 {
		nl := findByte(rem, '\n')
		var line []byte
		if nl < 0 {
			line, rem = rem, nil
		} else {
			line, rem = rem[:nl], rem[nl+1:]
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		line = trimScalar(line)
		if len(line) == 0 {
			continue
		}
		if firstLine && line[0] == '[' && line[len(line)-1] == ']' {
			sec := line[1 : len(line)-1]
			if len(sec) == 0 || !isASCIIAlphaByte(sec[0]) {
				return false
			}
			for _, c := range sec {
				if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
					return false
				}
			}
			firstLine = false
			continue
		}
		firstLine = false
		eq := findByte(line, '=')
		if eq <= 0 || eq+1 >= len(line) {
			return false
		}
		k := trimScalar(line[:eq])
		v := trimScalar(line[eq+1:])
		if len(k) == 0 || len(v) == 0 {
			return false
		}
		const numeric = 1 << 2
		const size = 1 << 5
		var field uint32
		switch {
		case equalBytesStream(k, []byte("display_errors")):
			field = 1
		case equalBytesStream(k, []byte("display_startup_errors")):
			field = 2
		case equalBytesStream(k, []byte("max_file_uploads")):
			field = numeric
		case equalBytesStream(k, []byte("max_input_vars")):
			field = numeric << 1
		case equalBytesStream(k, []byte("max_execution_time")):
			field = numeric << 2
		case equalBytesStream(k, []byte("upload_max_filesize")):
			field = size
		case equalBytesStream(k, []byte("memory_limit")):
			field = size << 1
		case equalBytesStream(k, []byte("post_max_size")):
			field = size << 2
		case equalBytesStream(k, []byte("max_upload")):
			field = size << 3
		default:
			return false
		}
		if seen&field != 0 {
			return false
		}
		seen |= field
		if field < numeric {
			if !eqFoldASCII(v, "off") && !equalBytesStream(v, []byte("0")) {
				return false
			}
		} else {
			num := v
			if field >= size && len(num) >= 2 {
				last := num[len(num)-1]
				if last == 'K' || last == 'M' || last == 'G' || (folded && (last == 'k' || last == 'm' || last == 'g')) {
					num = num[:len(num)-1]
				}
			}
			if len(num) == 0 || len(num) > 8 || num[0] == '0' {
				return false
			}
			for _, c := range num {
				if !jsonDigit(c) {
					return false
				}
			}
		}
	}
	return seen != 0
}

func eqLitStream(a []byte, s string, folded bool) bool {
	if folded {
		return eqFoldASCII(a, s)
	}
	if len(a) != len(s) {
		return false
	}
	for i := 0; i < len(a); i++ {
		if a[i] != s[i] {
			return false
		}
	}
	return true
}

func isPassiveConfigXMLStream(raw []byte, folded bool) bool {
	// Mirrors v0.4.2 morpheme_settings_http.go passiveElements (<configuration>...</configuration>).
	b := trimScalar(raw)
	n := len(b)
	if n < 35 || n > 2048 || b[0] != '<' || b[n-1] != '>' {
		return false
	}
	i := 0
	if sliceHasPrefixASCII(b, "<?xml") {
		end := findByte(b, '>')
		if end < 12 || b[end-1] != '?' {
			return false
		}
		hdr := trimScalar(b[5 : end-1])
		if !eqLitStream(hdr, `version="1.0"`, folded) {
			return false
		}
		i = end + 1
		for i < n && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
			i++
		}
	}
	if !sliceHasPrefixASCII(b[i:], "<configuration>") || !sliceHasSuffixASCII(b, "</configuration>") {
		return false
	}
	var stack [12][]byte
	depth := 0
	entries := 0
	rootClosed := false
	for i < n {
		for i < n && (b[i] == ' ' || b[i] == '\t' || b[i] == '\r' || b[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		if b[i] != '<' || i+2 >= n || rootClosed {
			return false
		}
		if b[i+1] == '/' {
			if depth == 0 {
				return false
			}
			j := i + 2
			start := j
			for j < n && (isASCIIAlphaByte(b[j]) || b[j] == '.') {
				j++
			}
			if j >= n || b[j] != '>' || !equalBytesStream(stack[depth-1], b[start:j]) {
				return false
			}
			depth--
			if depth == 0 {
				rootClosed = true
			}
			i = j + 1
			continue
		}
		j := i + 1
		for j < n && (isASCIIAlphaByte(b[j]) || b[j] == '.') {
			j++
		}
		tag := b[i+1 : j]
		gt := findByte(b[j:], '>')
		if gt < 0 {
			return false
		}
		attrPart := b[j : j+gt]
		selfClose := false
		if len(attrPart) > 0 && attrPart[len(attrPart)-1] == '/' {
			selfClose = true
			attrPart = attrPart[:len(attrPart)-1]
		}
		attrPart = trimScalar(attrPart)
		var parent []byte
		if depth > 0 {
			parent = stack[depth-1]
		}
		switch {
		case depth == 0 && eqLitStream(tag, "configuration", folded) && len(attrPart) == 0 && !selfClose:
		case depth == 1 && (eqLitStream(tag, "appSettings", folded) || eqLitStream(tag, "system.web", folded) || eqLitStream(tag, "system.webServer", folded)) && len(attrPart) == 0 && !selfClose:
		case eqLitStream(parent, "system.webServer", folded) && (eqLitStream(tag, "defaultDocument", folded) || eqLitStream(tag, "staticContent", folded)) && len(attrPart) == 0 && !selfClose:
		case eqLitStream(parent, "defaultDocument", folded) && eqLitStream(tag, "files", folded) && len(attrPart) == 0 && !selfClose:
		case eqLitStream(parent, "files", folded) && eqLitStream(tag, "clear", folded) && len(attrPart) == 0 && selfClose:
			entries++
		case eqLitStream(parent, "system.web", folded) && eqLitStream(tag, "compilation", folded) && selfClose && eqLitStream(attrPart, `debug="false"`, folded):
			entries++
		case eqLitStream(parent, "files", folded) && eqLitStream(tag, "add", folded) && selfClose:
			if !checkPassiveConfigSingleAttr(attrPart, "value", folded) {
				return false
			}
			entries++
		case eqLitStream(parent, "appSettings", folded) && eqLitStream(tag, "add", folded) && selfClose:
			if !checkPassiveConfigPairAttr(attrPart, "key", "value", true, folded) {
				return false
			}
			entries++
		case eqLitStream(parent, "staticContent", folded) && eqLitStream(tag, "mimeMap", folded) && selfClose:
			if !checkPassiveConfigPairAttr(attrPart, "fileExtension", "mimeType", false, folded) {
				return false
			}
			entries++
		default:
			return false
		}
		if !selfClose {
			if depth >= len(stack) {
				return false
			}
			stack[depth] = tag
			depth++
		}
		i = j + gt + 1
	}
	return depth == 0 && rootClosed && entries > 0
}

func checkPassiveConfigSingleAttr(a []byte, wantKey string, folded bool) bool {
	eq := findByte(a, '=')
	if eq <= 0 || !eqLitStream(a[:eq], wantKey, folded) {
		return false
	}
	v := a[eq+1:]
	if len(v) < 6 || v[0] != '"' || v[len(v)-1] != '"' {
		return false
	}
	inner := v[1 : len(v)-1]
	dot := findLastByte(inner, '.')
	if dot <= 0 {
		return false
	}
	for _, c := range inner[:dot] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	ext := inner[dot:]
	return eqLitStream(ext, ".html", folded) || eqLitStream(ext, ".htm", folded) || eqLitStream(ext, ".txt", folded)
}

func checkPassiveConfigPairAttr(a []byte, k1, k2 string, isAppSetting, folded bool) bool {
	var v1, v2 []byte
	i, n := 0, len(a)
	for pairs := 0; pairs < 2; pairs++ {
		for i < n && (a[i] == ' ' || a[i] == '\t') {
			i++
		}
		ks := i
		for i < n && isASCIIAlphaByte(a[i]) {
			i++
		}
		key := a[ks:i]
		if i+2 >= n || a[i] != '=' || a[i+1] != '"' {
			return false
		}
		i += 2
		vs := i
		for i < n && a[i] != '"' {
			i++
		}
		if i >= n {
			return false
		}
		val := a[vs:i]
		i++
		if eqLitStream(key, k1, folded) && len(v1) == 0 {
			v1 = val
		} else if eqLitStream(key, k2, folded) && len(v2) == 0 {
			v2 = val
		} else {
			return false
		}
	}
	for i < n && (a[i] == ' ' || a[i] == '\t') {
		i++
	}
	if i != n || len(v1) == 0 || len(v2) == 0 {
		return false
	}
	if isAppSetting {
		if !(eqLitStream(v1, "env", folded) || eqLitStream(v1, "environment", folded) ||
			eqLitStream(v1, "locale", folded) || eqLitStream(v1, "region", folded) ||
			eqLitStream(v1, "culture", folded) || eqLitStream(v1, "title", folded) ||
			eqLitStream(v1, "theme", folded)) {
			return false
		}
		for _, c := range v2 {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
				return false
			}
		}
		return true
	}
	return (eqLitStream(v1, ".json", folded) && eqLitStream(v2, "application/json", folded)) ||
		(eqLitStream(v1, ".txt", folded) && eqLitStream(v2, "text/plain", folded)) ||
		(eqLitStream(v1, ".png", folded) && eqLitStream(v2, "image/png", folded)) ||
		((eqLitStream(v1, ".jpg", folded) || eqLitStream(v1, ".jpeg", folded)) && eqLitStream(v2, "image/jpeg", folded))
}

func markupValueStream(b []byte) (value, rest []byte) {
	for len(b) > 0 && b[0] <= ' ' {
		b = b[1:]
	}
	if len(b) == 0 {
		return nil, nil
	}
	if q := b[0]; q == '"' || q == '\'' {
		b = b[1:]
		if j := findByte(b, q); j >= 0 {
			return b[:j], b[j+1:]
		}
		return b, nil
	}
	for j := 0; j < len(b); j++ {
		switch b[j] {
		case ' ', '\t', '\r', '\n', '\f', '>':
			return b[:j], b[j+1:]
		}
	}
	return b, nil
}

func activeSourceSchemeStream(b []byte) bool {
	for len(b) > 0 && b[0] <= ' ' {
		b = b[1:]
	}
	if len(b) > 0 && (b[0] == '"' || b[0] == '\'') {
		b = b[1:]
	}
	if len(b) < 5 {
		return false
	}
	switch b[0] | 32 {
	case 'd':
		return hasPrefixFoldASCII(b, "data:text/html") || hasPrefixFoldASCII(b, "data:image/svg+xml")
	case 'j', 'v':
	default:
		return false
	}
	scheme := "javascript:"
	if b[0]|32 == 'v' {
		scheme = "vbscript:"
	}
	for j := 0; j < len(scheme); j++ {
		for len(b) > 0 && b[0] <= ' ' {
			b = b[1:]
		}
		if len(b) == 0 || asciiLowerLUT[b[0]] != scheme[j] {
			return false
		}
		b = b[1:]
	}
	return true
}

func scriptActionStream(b []byte) bool {
	for i := 0; i < len(b); {
		if quote := b[i]; quote == '\'' || quote == '"' {
			i++
			for i < len(b) {
				c := b[i]
				i++
				if c == '\\' && i < len(b) {
					i++
					continue
				}
				if c == quote || c == '\r' || c == '\n' {
					break
				}
			}
			continue
		}
		if !isWordByte(b[i]) && b[i] != '$' {
			i++
			continue
		}
		j := i + 1
		for j < len(b) && (isWordByte(b[j]) || b[j] == '$') {
			j++
		}
		start := i
		id := b[start:j]
		i = j
		for i < len(b) && b[i] <= ' ' {
			i++
		}
		if i == len(b) {
			return false
		}
		switch b[i] {
		case '(', '`':
			if eqFoldASCII(id, "alert") || eqFoldASCII(id, "prompt") || eqFoldASCII(id, "confirm") ||
				eqFoldASCII(id, "eval") || eqFoldASCII(id, "atob") || eqFoldASCII(id, "fetch") ||
				string(id) == "Function" || eqFoldASCII(id, "settimeout") || eqFoldASCII(id, "setinterval") {
				return true
			}
		case '.':
			if eqFoldASCII(id, "document") && (hasPrefixFoldASCII(b[i:], ".cookie") || hasPrefixFoldASCII(b[i:], ".domain") || hasPrefixFoldASCII(b[i:], ".write(") || hasPrefixFoldASCII(b[i:], ".writeln(")) {
				return true
			}
		case '=':
			if (start == 0 || b[start-1] != '?' && b[start-1] != '&') && i+1 < len(b) && b[i+1] != '=' && b[i+1] != '>' && (eqFoldASCII(id, "location") || eqFoldASCII(id, "innerhtml") || eqFoldASCII(id, "outerhtml")) {
				return true
			}
		case '/':
			if eqFoldASCII(id, "throw") {
				return true
			}
		}
	}
	return false
}

// matchActiveEmbedTagsStream detects active script/iframe/object/embed/svg
// execution embeds in raw, decoded, or JSON-unescaped views with zero heap allocs.
func matchActiveEmbedTagsStream(b []byte, m *[4]uint64) bool {
	var low1 uint64
	if m != nil {
		low1 = m[1] | ((m[1] & 0x07fffffe) << 32)
	}
	const (
		scriptLetters = (1 << ('s' - 64)) | (1 << ('c' - 64)) | (1 << ('r' - 64)) | (1 << ('i' - 64)) | (1 << ('p' - 64)) | (1 << ('t' - 64))
		iframeLetters = (1 << ('i' - 64)) | (1 << ('f' - 64)) | (1 << ('r' - 64)) | (1 << ('a' - 64)) | (1 << ('m' - 64)) | (1 << ('e' - 64))
		objectLetters = (1 << ('o' - 64)) | (1 << ('b' - 64)) | (1 << ('j' - 64)) | (1 << ('e' - 64)) | (1 << ('c' - 64)) | (1 << ('t' - 64))
		embedLetters  = (1 << ('e' - 64)) | (1 << ('m' - 64)) | (1 << ('b' - 64)) | (1 << ('d' - 64))
		svgLetters    = (1 << ('s' - 64)) | (1 << ('v' - 64)) | (1 << ('g' - 64))
	)
	b = trimASCIISpaceBytes(b)
	if m == nil || low1&scriptLetters == scriptLetters || low1&iframeLetters == iframeLetters {
		for rest := b; len(rest) > 0; {
			i := findByte(rest, '<')
			if i < 0 {
				break
			}
			after := rest[i+1:]
			rest = after
			if len(after) < 6 {
				break
			}
			script := hasPrefixFoldASCII(after, "script")
			if !script && !hasPrefixFoldASCII(after, "iframe") {
				continue
			}
			if len(after) > 6 && after[6] > ' ' && after[6] != '/' && after[6] != '>' {
				continue
			}
			end := len(after)
			for k := 0; k < len(after); k++ {
				if after[k] == '<' || after[k] == '>' {
					end = k
					break
				}
			}
			tag := after[6:end]
			rest = after[end:]
			body := rest
			if len(body) > 0 && body[0] == '>' {
				body = body[1:]
			}
			if closeAt := findByte(body, '<'); closeAt >= 0 {
				body = body[:closeAt]
			}
			if script && scriptActionStream(body) {
				return true
			}
			prefix := b[:len(b)-len(after)-1]
			standalone := len(prefix) == 0
			for len(tag) > 0 {
				a := fastSeekLowerNeedle(tag, "src")
				if a < 0 {
					break
				}
				key := a == 0 || tag[a-1] <= ' ' || tag[a-1] == '/'
				tag = tag[a+3:]
				if !key {
					continue
				}
				for len(tag) > 0 && tag[0] <= ' ' {
					tag = tag[1:]
				}
				if len(tag) == 0 || tag[0] != '=' {
					continue
				}
				src, rem := markupValueStream(tag[1:])
				if activeSourceSchemeStream(tag[1:]) && !eqFoldASCII(src, "javascript:void(0)") {
					return true
				}
				tag = rem
				if (standalone && len(trimASCIISpaceBytes(rem)) == 0 || (len(after) > 6 && after[6] == '/') || (len(prefix) > 0 && prefix[len(prefix)-1] == '<')) &&
					(hasPrefixFoldASCII(src, "http:") || hasPrefixFoldASCII(src, "https:") || (len(src) >= 2 && src[0] == '/' && src[1] == '/')) {
					return true
				}
			}
		}
	}
	const (
		objExtraLetters = objectLetters | (1 << ('x' - 64)) | (1 << ('h' - 64)) | (1 << ('m' - 64)) | (1 << ('l' - 64)) | (1 << ('p' - 64)) | (1 << ('a' - 64)) | (1 << ('r' - 64))
		embExtraLetters = embedLetters | (1 << ('h' - 64)) | (1 << ('t' - 64)) | (1 << ('p' - 64))
		svgExtraLetters = svgLetters | (1 << ('u' - 64)) | (1 << ('e' - 64)) | (1 << ('d' - 64)) | (1 << ('a' - 64)) | (1 << ('t' - 64)) | (1 << ('i' - 64)) | (1 << ('m' - 64)) | (1 << ('x' - 64)) | (1 << ('l' - 64)) | (1 << ('b' - 64))
	)
	if (m == nil || low1&objExtraLetters == objExtraLetters) && maskHas(m, '/') && containsMIMEFoldASCII(b, "<object") && containsMIMEFoldASCII(b, "text/html") && containsMIMEFoldASCII(b, "<param") {
		return true
	}
	if (m == nil || low1&embExtraLetters == embExtraLetters) && maskHas(m, '=') && containsMIMEFoldASCII(b, "<embed") && (containsMIMEFoldASCII(b, "code=http") || containsMIMEFoldASCII(b, "src=http")) {
		return true
	}
	return (m == nil || (low1&svgExtraLetters == svgExtraLetters && maskHas(m, ';') && maskHas(m, ',') && maskHas(m, '+') && maskHas(m, '6') && maskHas(m, '4'))) && maskHas(m, ':') && maskHas(m, '/') && containsMIMEFoldASCII(b, "<svg") && containsMIMEFoldASCII(b, "<use") && containsMIMEFoldASCII(b, "data:image/svg+xml;base64,")
}

// hasHTMLEventSinkStream checks for HTML on*= event handler attributes bound to
// an active JavaScript sink in raw, decoded, or JSON-unescaped views.
func hasHTMLEventSinkStream(b []byte) bool {
	for len(b) >= 11 {
		i := findByte(b[:len(b)-5], '=')
		if i < 0 {
			return false
		}
		before := b[:i]
		b = b[i+1:]
		end := len(before)
		for end > 0 && before[end-1] <= ' ' {
			end--
		}
		if end < 5 {
			continue
		}
		start := end
		for start > 0 && end-start < 22 && isASCIIAlphaByte(before[start-1]) {
			start--
		}
		if end-start < 5 || before[start]|32 != 'o' || before[start+1]|32 != 'n' || eqFoldASCII(before[start:start+4], "only") {
			continue
		}
		if start > 0 {
			switch before[start-1] {
			case ' ', '\t', '\r', '\n', '\f', '<', '/', '"', '\'', '+':
			default:
				continue
			}
		}
		value, rest := markupValueStream(b)
		if scriptActionStream(value) {
			return true
		}
		b = rest
	}
	return false
}
