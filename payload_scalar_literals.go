package secvec

// A view owns one set of literal facts, including its record separators.
// A hit only admits the corresponding grammar. Subranges, other tracks and
// private decodes cannot borrow its negative results.
type scalarFacts uint64

const unknownScalarFacts scalarFacts = ^scalarFacts(0)
const (
	sfFastCGI = hppDoubleAmp + 1 + iota
	sfDisposition
	sfLF
	sfEncodedControl
	sfRawTag
	sfTokenLead
	sfMultiUpgrade
	sfRegistry
	sfCount
)

const scalarListMask = 1<<(hppDoubleAmp+1) - 1

func (f scalarFacts) has(bit int) bool { return f&(1<<bit) != 0 }

// An unobserved bit is set for admission only. Only a completed
// projection is evidence of presence.
func (f scalarFacts) exact() bool { return f>>sfCount == 0 }

// All spellings start and end in non-whitespace. Outer whitespace
// cannot create a match or move it across the original field boundary.
const (
	upgradeWSFirst      = "upgrade: websocket, h2c"
	upgradeH2First      = "upgrade: h2c, websocket"
	registryModelKey    = "models:/"
	registryArtifactKey = "artifact_uri="
)

var multiUpgradeTerms = compileTerms(upgradeWSFirst, upgradeH2First)

var scalarRecordSpecs = func() []miniMaskACPat {
	pats := []miniMaskACPat{
		{sfFastCGI, uploadFastCGI.text}, {sfDisposition, uploadDisposition.text}, {sfLF, "%0a"},
		// Every accepted compact or embedded form requires one of
		// these spellings. A hit alone is not a token.
		{sfTokenLead, "eyj"}, {sfTokenLead, "header={"},
		{sfMultiUpgrade, upgradeWSFirst}, {sfMultiUpgrade, upgradeH2First},
		{sfRegistry, registryModelKey}, {sfRegistry, registryArtifactKey},
	}
	pats = append(pats, hppPercentPatterns...)
	return append(pats, encodedFilenamePatterns...)
}()

// Single-byte delimiters are already paid for by the stream's alphabet.
// Include them in the independent matcher only for unstreamed spans.
var scalarRecords = newMiniMaskAC(append([]miniMaskACPat{
	{hppAmp, "&"}, {hppSemi, ";"}, {hppComma, ","}, {hppEq, "="},
	{hppBreak, "\n"}, {hppBreak, "\r"}, {hppBreak, "<"},
}, scalarRecordSpecs...))

func scalarDelimiters(m *[4]uint64) (f scalarFacts) {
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
	if m[0]&(1<<'<'|1<<'\n'|1<<'\r') != 0 {
		f |= 1 << hppBreak
	}
	return
}

func (f literalEvidence) scalarRecords(n int, m *[4]uint64) scalarFacts {
	if !f.known || f.size != n || m == nil {
		return unknownScalarFacts
	}
	return scalarFacts(f.bits>>factRecordBase&(1<<sfCount-1)) | scalarDelimiters(m)
}

func classifyScalarLiterals(b []byte, m *[4]uint64) scalarFacts {
	// Without a percent, all list separators are single bytes in the
	// current mask. A CR or LF may have been trimmed, so fall back when
	// either is present. The non-list bits are only admission hints:
	// leave the independent token checks enabled.
	if m[0]&(1<<'%'|1<<'\r'|1<<'\n') == 0 {
		return unknownScalarFacts&^scalarListMask | scalarDelimiters(m)
	}
	if len(b) < 36 || len(b) > maxProofBytes || (m[0]&(1<<'%'|1<<'=') == 0 && !maskHas(m, '_')) {
		return unknownScalarFacts
	}
	return scalarFacts(scalarRecords.matches(b))
}

// The two alternatives have the same meaning. A private substring
// needs its own reader when its parent field has not been committed.
func (f scalarFacts) multiUpgrade(b []byte) bool {
	if f.exact() {
		return f.has(sfMultiUpgrade)
	}
	return multiUpgradeTerms.ContainsAny(b)
}
