package secvec

import "github.com/yaklang/minirehs/ragel"

// A fact is passive. It cannot provide an alert, a rank, or a family
// without the rule's independent structure and field-role checks.
const (
	factPrototype = iota
	factClassLoader
	factClassBinding
	factRMI
	factRMISink
	factHessian
	factMap
	factFile
	factDisposition
	factPath
	factConfig
	factLocation
	factImage
	factObjectBase
	factRecordBase  = factObjectBase + deserBitGadget + 1
	factFastCGI     = factRecordBase + sfFastCGI
	factHeadBase    = factRecordBase + sfCount
	factSchema      = factHeadBase + len(islandHeadClasses)
	factLineBase    = factSchema + 1
	factLineLookup  = factLineBase + 4
	factExcerptBase = factLineLookup + 1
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
	{Bit: factHessian, Text: "hessian 1.0"},
	{Bit: factMap, Text: "java.util.priorityqueue"},
	{Bit: factMap, Text: "java.util.hashmap"},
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

var fieldLiterals = func() []ragel.LiteralBit {
	v := coreLiterals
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
	v = append(v, ragel.LiteralBit{Bit: factLineLookup, Text: lineLookup})
	for _, p := range encodedBreakSpecs {
		v = append(v, ragel.LiteralBit{Bit: factLineBase + p.bit, Text: p.lit})
	}
	for _, p := range uploadExcerptSpecs {
		v = append(v, ragel.LiteralBit{Bit: factExcerptBase + p.bit, Text: p.lit})
	}
	return v
}()

// A zero value means this is a separate span or transform. It cannot
// inherit a negative result from a different view or a partial scan.
type literalEvidence struct {
	octets *octetTrack
	bits   uint64
	known  bool
	size   int
}

func trackLiterals(sc *ragel.Scratch, tr ragel.TrackKind, n int) literalEvidence {
	if sc == nil || tr == ragel.TrackRaw && n != sc.Stats.BytesTotal || tr == ragel.TrackDecoded && n != sc.Stats.NormLen {
		return literalEvidence{}
	}
	bits, ok := sc.LiteralFacts(tr)
	return literalEvidence{bits: bits, known: ok, size: n}
}

// For a value that was never streamed, defer the whole projection until
// the first rule actually needs it. Subsequent queries read the same word.
func (f *literalEvidence) resolve(b []byte) uint64 {
	if !f.known {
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
