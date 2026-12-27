package secvec

import "github.com/yaklang/minirehs/ragel"

// Compile shared field grammars once. A match is only a description of
// syntax. Field role, fragmentation, transform limits and evidence checks
// still decide whether a fast path is allowed.
func compileWireForms(exprs ...string) *ragel.ASCIIClassifier {
	return compileBoundedWireForms(512, exprs...)
}

func compileBoundedWireForms(maxStates int, exprs ...string) *ragel.ASCIIClassifier {
	c, err := ragel.CompileASCIIClassifier(exprs, maxStates)
	if err != nil {
		panic(err)
	}
	return c
}

// A fact is passive. It cannot provide an alert, a rank, or a family
// without the rule's independent structure and field-role checks.
const (
	factPrototype = iota
	factClassLoader
	factClassBinding
	factRMI
	factRMISink
	factFile
	factDisposition
	factPath
	factConfig
	factLocation
	factImage
	factObjectBase
	factRecordBase    = factObjectBase + deserBitGadget + 1
	factFastCGI       = factRecordBase + sfFastCGI
	factHeadBase      = factRecordBase + sfCount
	factSchema        = factHeadBase + len(islandHeadClasses)
	factLineBase      = factSchema + 1
	factLineLookup    = factLineBase + 5
	factExcerptBase   = factLineLookup + 1
	factEscapedEquals = factExcerptBase + upExcerptCount
	factObjectSeries  = factEscapedEquals + 1
	factObjectCall    = factObjectSeries + 1
	factObjectMarshal = factObjectCall + 1
	factReferenceJoin = factObjectMarshal + 1
	factEscapedAmp    = factRecordBase + hppEscAmp
)

var prototypeLiterals = []ragel.LiteralBit{
	{Bit: factPrototype, Text: "__proto__"},
	{Bit: factPrototype, Text: "prototype"},
	{Bit: factPrototype, Text: "constructor"},
	{Bit: factPrototype, Text: "classloader"},
	{Bit: factPrototype, Text: "class."},
}

// All spellings in this set start and end in a non-space byte.
// Trimming outer whitespace does not invalidate their presence.
var coreLiterals = append(prototypeLiterals[:len(prototypeLiterals):len(prototypeLiterals)], []ragel.LiteralBit{
	{Bit: factClassLoader, Text: "classloader"},
	{Bit: factClassBinding, Text: "class.module.classloader."},
	{Bit: factClassBinding, Text: "class.module.classloader["},
	{Bit: factClassBinding, Text: "class.module.classloader%"},
	{Bit: factRMI, Text: "unicastref"},
	{Bit: factRMISink, Text: "dgcimpl_stub"},
	{Bit: factRMISink, Text: "remoteobjectinvocationhandler"},
	{Bit: factFile, Text: "file"},
	{Bit: factDisposition, Text: "disp"},
	{Bit: factPath, Text: ":path"},
	{Bit: factConfig, Text: uploadPrepend.text},
	{Bit: factConfig, Text: uploadAppend.text},
	{Bit: factConfig, Text: uploadURLInclude.text},
	{Bit: factConfig, Text: uploadOpenBasedir.text},
	{Bit: factConfig, Text: uploadInclude.text},
	{Bit: factLocation, Text: "location"},
	{Bit: factImage, Text: "png"},
	{Bit: factImage, Text: "jpg"},
}...)

var objectSeries = []ragel.LiteralBit{{Bit: factObjectSeries, Text: "ysoserial"}}
var objectCall = []ragel.LiteralBit{
	{Bit: factObjectCall, Text: "ad("}, {Bit: factObjectCall, Text: "ed("},
	{Bit: factObjectCall, Text: "ze("}, {Bit: factObjectCall, Text: "ng("},
	{Bit: factObjectCall, Text: "ml("}, {Bit: factObjectCall, Text: "el("},
	{Bit: factObjectCall, Text: "am("}, {Bit: factObjectCall, Text: "on("},
	{Bit: factObjectCall, Text: "ct("},
}
var objectMarshal = []ragel.LiteralBit{{Bit: factObjectMarshal, Text: "marshal.load"}}
var scalarEscapes = []ragel.LiteralBit{
	{Bit: factEscapedEquals, Text: "%3d"},
	{Bit: factEscapedAmp, Text: "%26"}, // already declared in scalarRecordSpecs
}

var fieldLiterals = func() []ragel.LiteralBit {
	v := append(coreLiterals[:len(coreLiterals):len(coreLiterals)], objectSeries...)
	v = append(v, objectCall...)
	v = append(v, objectMarshal...)
	for _, s := range [...]string{"=http:", "=https:", "=//", "=/\\"} {
		v = append(v, ragel.LiteralBit{Bit: factReferenceJoin, Text: s})
	}
	v = append(v, scalarEscapes[0])
	for _, p := range deserLiteralSpecs {
		v = append(v, ragel.LiteralBit{Bit: factObjectBase + p.bit, Text: p.lit})
	}
	for _, p := range scalarRecordSpecs {
		v = append(v, ragel.LiteralBit{Bit: factRecordBase + p.bit, Text: p.lit})
	}
	for _, idx := range []int{termAny, termOne, termAll, termProperties, termRef} {
		v = append(v, ragel.LiteralBit{Bit: factSchema, Text: schemaTerms[idx]})
	}
	for i, words := range islandHeadClasses {
		for _, word := range words {
			v = append(v, ragel.LiteralBit{Bit: factHeadBase + i, Text: word})
		}
	}
	v = append(v, lineDictionary...)
	for _, p := range uploadExcerptSpecs {
		v = append(v, ragel.LiteralBit{Bit: factExcerptBase + p.bit, Text: p.lit})
	}
	return v
}()

// A zero value means this is a separate span or transform. It cannot
// inherit a negative result from a different view or a partial scan.
type literalEvidence struct {
	octets *octetTrack
	record *recordProjection
	source ragel.LiteralProjection
	bits   uint64
	size   int
	known  bool
}

func trackLiterals(sc *ragel.Scratch, tr ragel.TrackKind, n int) literalEvidence {
	if sc == nil || tr == ragel.TrackRaw && n != sc.Stats.BytesTotal || tr == ragel.TrackDecoded && n != sc.Stats.NormLen {
		return literalEvidence{}
	}
	projection := sc.ProjectLiterals(tr, n)
	bits, ok := projection.Bits()
	return literalEvidence{bits: bits, known: ok, size: n, source: projection}
}

// Only the complete spelling owns its positional facts. Independent
// transforms and unbound readers share one pass over both margins.
func (f literalEvidence) literalMargins(plan *ragel.LiteralBoundsPlan, full []byte, head, tail int) ragel.LiteralBounds {
	if f.size == len(full) {
		if m, ok := f.source.Bounds(plan); ok {
			return m
		}
	}
	return plan.ReadMargins(full, head, tail)
}

// For a value that was never streamed, defer the whole projection until
// the first rule actually needs it. Subsequent queries read the same word.
func (f *literalEvidence) resolve(b []byte) uint64 {
	if !f.known {
		if len(b) != f.size {
			f.source = ragel.LiteralProjection{}
		}
		f.bits, _ = fragmentLiterals.Matches(b)
		f.known, f.size = true, len(b)
	}
	return f.bits
}

func (f *literalEvidence) contains(b []byte, bits uint64) bool {
	return f.resolve(b)&bits == bits
}

func (f *literalEvidence) objectHits(b []byte, m *[4]uint64) uint64 {
	hits := f.resolve(b) >> factObjectBase & (1<<(deserBitGadget+1) - 1)
	// Two declarations have trailing whitespace. If a match might have
	// been lost to outer trimming, verify the smaller span independently.
	const sensitive = 1<<deserBitProtoPollution | 1<<deserBitGadget
	if hits&sensitive != 0 && len(b) != f.size {
		return deserScalarLiterals.matchesMasked(b, m)
	}
	return hits
}

func compileFieldLiterals(spec []ragel.LiteralBit) *ragel.LiteralMask {
	m, err := ragel.CompileLiteralMask(spec)
	if err != nil {
		panic(err)
	}
	return m
}

var (
	fragmentLiterals = compileFieldLiterals(fieldLiterals)
	seriesOnly       = compileFieldLiterals(objectSeries)
	callOnly         = compileFieldLiterals(objectCall)
	marshalOnly      = compileFieldLiterals(objectMarshal)
	escapeOnly       = compileFieldLiterals(scalarEscapes)
	prototypeOnly    = compileFieldLiterals(prototypeLiterals)
)

func fieldPrototype(sc *ragel.Scratch, decoded bool, b []byte, m *[4]uint64) bool {
	if len(b) < 5 {
		return false
	}
	if maskHas(m, '[') || maskHas(m, ']') {
		return true
	}
	if sc != nil {
		tr, n := ragel.TrackRaw, sc.Stats.BytesTotal
		if decoded {
			tr, n = ragel.TrackDecoded, sc.Stats.NormLen
		}
		if len(b) == n {
			if facts, ok := sc.LiteralFacts(tr); ok {
				return facts&(1<<factPrototype) != 0
			}
		}
	}
	bits, _ := prototypeOnly.MatchesMasked(b, m)
	return bits&(1<<factPrototype) != 0
}

// A submitted alphabet can include bytes removed by outer trimming.
// Bind the exact window to the checked slice when positions matter.
func (f literalEvidence) objectBoundary(b []byte, series, calls bool) bool {
	if len(b) < 10 {
		return false
	}
	complete := f.known && f.size == len(b)
	return series && seriesOnly.ContainsWithin(b, 0, 1, complete, f.bits&(1<<factObjectSeries) != 0) ||
		calls && callOnly.ContainsWithin(b, 7, 0, complete, f.bits&(1<<factObjectCall) != 0)
}

func (f literalEvidence) marshalToken(b []byte) bool {
	if f.known && len(b) == f.size {
		return f.bits&(1<<factObjectMarshal) != 0
	}
	return marshalOnly.ContainsAny(b)
}

func (f literalEvidence) escapedSeparator(b []byte, m *[4]uint64) bool {
	if f.known && len(b) == f.size {
		return f.bits&(1<<factEscapedAmp|1<<factEscapedEquals) != 0
	}
	return (maskHas(m, '2') && maskHas(m, '6') || maskHas(m, '3') && maskLetter(m, 'd')) && escapeOnly.ContainsAny(b)
}

// Group spellings at initialization. A query on an independent span
// visits it once, including when several classes share suffixes.
type termDictionary struct{ *ragel.LiteralMask }
type matchedTerms uint64

func compileTermGroups(groups [][]string) termDictionary {
	if len(groups) > 64 {
		panic("secvec: too many field term classes")
	}
	m, err := ragel.CompileLiteralGroups(groups)
	if err != nil {
		panic(err)
	}
	return termDictionary{m}
}

func compileTerms(terms ...string) *ragel.LiteralMask {
	return compileTermGroups([][]string{terms}).LiteralMask
}

func (d termDictionary) read(b []byte) matchedTerms {
	lo, _ := d.Matches(b)
	return matchedTerms(lo)
}

func (m matchedTerms) has(bit int) bool { return m&(1<<bit) != 0 }

// A pass through the main automaton commits all bound families together.
// A separate span or a private spelling has no stream evidence to borrow.
func (f literalEvidence) terms(d termDictionary, b []byte) matchedTerms {
	return f.maskedTerms(d, b, nil)
}

// Masks supplied by scalar consumers may also contain surrounding
// whitespace. They can only rule out a term. The passive bank is exact
// on the original spelling or an aligned ASCII-folded equivalent.
func (f literalEvidence) maskedTerms(d termDictionary, b []byte, mask *[4]uint64) matchedTerms {
	if len(b) == f.size {
		if bits, ok := f.source.Mask(d.LiteralMask); ok {
			return matchedTerms(bits[0])
		}
	}
	lo, _ := d.MatchesMasked(b, mask)
	return matchedTerms(lo)
}
