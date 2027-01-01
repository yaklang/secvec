package secvec

import (
	"math"
	"math/bits"
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// The base projection is restricted to the finite protocol vocabulary.
// Whether these facts can be used depends on the binding at the call site.
// This function has no field reader, raw spelling or detector.
func projectProtocolFacts(c ragel.ColumnFacts) (v PVec2x) {
	d := &c.Distribution
	n := d.Width
	if !d.Complete || n <= 0 || n >= len(scalarLenLog) {
		return
	}
	projectColumnSpectrum(&v, d, false)
	finishFactSketch((*[SketchDimCount]float32)(v[SketchDimStart:SketchDimStart+SketchDimCount]), d.Sketch, n)
	a := int(d.Groups[fieldplan.SyntaxAlpha].Total)
	num := int(d.Groups[fieldplan.SyntaxDigit].Total)
	spaces := int(d.Groups[fieldplan.SyntaxSpace].Total)
	syms := n - a - num - spaces
	vowels := int(d.Counts[fieldplan.LaneVowels])
	fn := float64(n)
	v[DimNumericPurity] = numericDensity(num, a, syms, n)
	if a > 0 {
		switch {
		case c.Forms&fieldplan.ProtocolAlpha != 0:
			v[DimAlphaIdentPurity] = 1
		case c.Forms&fieldplan.ProtocolIdent != 0:
			v[DimAlphaIdentPurity] = .85
			if n >= 16 && num*2 >= n {
				v[DimAlphaIdentPurity] = .35
			}
		default:
			v[DimAlphaIdentPurity] = clamp01(.35 * float64(a) / fn)
		}
	}
	if c.Forms&fieldplan.ProtocolContainer != 0 {
		v[DimStructuredLike] = .65
		v[DimBracketNesting] = .14
	} else if n >= 4 && n <= 96 && c.Forms&fieldplan.ProtocolKeyValue != 0 {
		v[DimStructuredLike] = .88
		v[Dim2xSuppressCleanStruct] = .9
	}
	if d.Counts[fieldplan.LaneSlashes] >= 2 && spaces == 0 {
		v[DimURIPathLike] = .72
	}
	v[DimNaturalTextLike] = computeNaturalTextLike(n, true, 0, a, vowels, spaces, syms)
	v[DimPayloadLenLog] = scalarLenLog[n]
	v[DimEntropyJump] = clampScalar01(d.Spread / 5)
	// All protocol literals are printable ASCII. Exclude letters, digits
	// and the single allowed whitespace code from the symbol alphabet.
	const digits = uint64(0x3ff) << '0'
	const letters = uint64(0x3ffffff)<<1 | uint64(0x3ffffff)<<33
	distinct := bits.OnesCount64(d.Alphabet[0]&^(digits|1<<' ')) + bits.OnesCount64(d.Alphabet[1]&^letters)
	v[DimSymbolRichness] = clampScalar01(float64(distinct) / float64(min(n, 20)))
	v[DimSymbolDensity] = clampScalar01(float64(syms) / fn)
	if v[DimNaturalTextLike] >= .68 && v[DimSymbolDensity] < .14 {
		v[Dim2xSuppressProse] = .94
	}
	if x := d.Counts[fieldplan.LaneAlphaPairs]; x > 0 {
		v[DimCaseFlipRate] = clampScalar01(float64(d.Counts[fieldplan.LaneFlips]) / float64(x) * 1.6)
	}
	if n > 2 {
		v[DimRepeatRunRatio] = clampScalar01(math.Max(float64(d.Adjacent)/float64(n-1), .75*float64(d.Periodic)/float64(n-1)))
		v[DimTokenSwitchRate] = clampScalar01(float64(d.Counts[fieldplan.LaneSwitches]) / float64(n-1) * 1.4)
	}
	v[DimQuoteImbalance] = clamp01(min(.42, float64(d.Groups[fieldplan.SyntaxQuote].Total)/max(fn, 8)*2.4))
	if half := n / 2; half >= 4 {
		var sum float64
		for _, g := range d.Groups {
			sum += math.Abs(float64(g.Head)/float64(half) - float64(g.Total-g.Head)/float64(n-half))
		}
		v[DimHeadTailDiverge] = clampScalar01(sum * .5)
	}
	return
}

func numericDensity(digits, letters, symbols, width int) float32 {
	if digits == 0 || letters > 0 || symbols > 1 {
		return clamp01(.25 * float64(digits) / float64(width))
	}
	return clamp01(.42 * float64(digits) / float64(width))
}

type httpConstHeaderEntry struct {
	prefix      PVec2x
	window      ragel.SyntaxWindow
	rawByteMask [4]uint64
}

// Projection and selection are separate. IDs are emitted by the
// declared dictionaries. Unknown and out-of-range IDs have no vector.
var protocolVectors = sync.OnceValue(func() []httpConstHeaderEntry {
	b := fieldplan.ProtocolBook()
	entries := make([]httpConstHeaderEntry, b.Len())
	for i := range entries {
		c := b.Column(i + 1)
		entries[i] = httpConstHeaderEntry{
			prefix:      projectProtocolFacts(c),
			window:      c.Distribution.Syntax,
			rawByteMask: [4]uint64{c.Distribution.Alphabet[0], c.Distribution.Alphabet[1], 0, 0},
		}
	}
	return entries
})

func protocolEntry(id int) (*httpConstHeaderEntry, bool) {
	if id <= 0 {
		return nil, false
	}
	entries := protocolVectors()
	if id > len(entries) {
		return nil, false
	}
	return &entries[id-1], true
}
