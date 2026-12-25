package secvec

// A view owns one set of literal facts, including its record separators.
// A hit only admits the corresponding grammar. Subranges, other tracks and
// private decodes cannot borrow its negative results.
type scalarFacts uint64

const unknownScalarFacts scalarFacts = ^scalarFacts(0)
const (
	sfJWT = hppDoubleAmp + 1 + iota
	sfPrepend
	sfInclude
	sfFastCGI
	sfSymlink
	sfDisposition
	sfType
	sfLF
	sfWideDot
	sfSplit
	sfZero
	sfEncodedControl
)

func (f scalarFacts) has(bit int) bool { return f&(1<<bit) != 0 }

var scalarRecords = func() *literalSet {
	pats := []miniMaskACPat{
		{sfJWT, "eyj"}, {sfPrepend, uploadPrepend.text}, {sfPrepend, uploadAppend.text},
		{sfInclude, uploadInclude.text}, {sfFastCGI, uploadFastCGI.text}, {sfSymlink, "symlink"},
		{sfDisposition, uploadDisposition.text}, {sfType, uploadContentType.text}, {sfLF, "%0a"},
		{sfWideDot, "\xe2\x80\x8b"}, {sfWideDot, "%e2%80%8b"}, {sfWideDot, `\u200b`},
	}
	pats = append(pats, hppPercentPatterns...)
	pats = append(pats, []miniMaskACPat{
		{hppAmp, "&"}, {hppSemi, ";"}, {hppComma, ","}, {hppEq, "="},
		{hppBreak, "\n"}, {hppBreak, "\r"}, {hppBreak, "<"},
	}...)
	for _, p := range encodedFilenamePatterns {
		pats = append(pats, miniMaskACPat{sfEncodedControl, p.lit})
	}
	for _, t := range uploadDotTokens {
		pats = append(pats, miniMaskACPat{sfWideDot, t.text})
	}
	for _, t := range uploadSplitTokens {
		pats = append(pats, miniMaskACPat{sfSplit, t.text})
	}
	for _, t := range uploadNulTokens {
		pats = append(pats, miniMaskACPat{sfZero, t.text})
	}
	return newLiteralSet(pats)
}()

func classifyScalarLiterals(b []byte, m *[4]uint64) scalarFacts {
	// Without a percent, all list separators are single bytes in the
	// current mask. A CR or LF may have been trimmed, so fall back when
	// either is present. The non-list bits are only admission hints:
	// leave the independent token checks enabled.
	if m[0]&(1<<'%'|1<<'\r'|1<<'\n') == 0 {
		f := unknownScalarFacts &^ ((1 << sfJWT) - 1)
		if maskHas(m, '&') {
			f |= 1 << hppAmp
		}
		if maskHas(m, ';') {
			f |= 1 << hppSemi
		}
		if maskHas(m, ',') {
			f |= 1 << hppComma
		}
		if maskHas(m, '=') {
			f |= 1 << hppEq
		}
		if maskHas(m, '<') {
			f |= 1 << hppBreak
		}
		return f
	}
	if len(b) < 36 || len(b) > maxProofBytes || (m[0]&(1<<'%'|1<<'=') == 0 && !maskHas(m, '_')) {
		return unknownScalarFacts
	}
	return scalarFacts(scalarRecords.matches(b))
}
