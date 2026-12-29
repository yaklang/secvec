package secvec

import (
	"errors"
	"math"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// ContentVector v1 describes a single scanned region, independent of attack
// evidence. Nothing in this vector is a permission to pass. The first four
// 16-wide blocks describe text, complexity, syntax and lexical context. The
// last 32 slots add word lengths, literal structure and normalization.
// Legacy payload and request vectors do not change.
type ContentVector [96]float32

// EmbedContent describes one non-empty byte region. The raw track covers
// the full input. The auxiliary normalized view is bounded to 8192 bytes,
// as in one DetectPayload segment. This is not a detection operation.
func EmbedContent(raw []byte) (ContentVector, error) {
	return embedContent(raw, nil)
}

// EmbedContentViews returns a detailed raw profile and, when available,
// a second vector for the normalized track of the same scan.
func EmbedContentViews(raw []byte) (ContentViews, error) {
	var out ContentViews
	_, err := embedContent(raw, &out)
	return out, err
}

func embedContent(raw []byte, out *ContentViews) (ContentVector, error) {
	if len(raw) == 0 || len(raw) > math.MaxInt32 {
		return ContentVector{}, errors.New("secvec: content region length outside 1..2^31-1")
	}
	e := getRulesEngine()
	w := e.acquireWorkspace()
	defer e.releaseWorkspace(w)
	opt := summaryStreamOptions(e, len(raw))
	opt.ContentMinBytes = 1
	if _, err := e.prog.ScanStream(raw, 0, opt, w.sc); err != nil {
		return ContentVector{}, err
	}
	if out != nil {
		*out = describeViews(e, w.sc, summaryDecodeBytes, ContentDetailed)
		return out.Raw.Vector, nil
	}
	return projectContent(e, w.sc, summaryDecodeBytes), nil
}

func contentLog(n int) float64 {
	if n < len(entropyLog2LUT) {
		return entropyLog2LUT[n]
	}
	return math.Log2(float64(n))
}

func countCost(n int) float64 {
	if n < len(entropyCLog2CLUT) {
		return entropyCLog2CLUT[n]
	}
	return float64(n) * math.Log2(float64(n))
}

func histogramEntropy(freq *[256]uint32, mask [4]uint64, n int) (float64, int) {
	var sum float64
	distinct := 0
	for i, z := range mask {
		distinct += bits.OnesCount64(z)
		for ; z != 0; z &= z - 1 {
			sum += countCost(int(freq[64*i+bits.TrailingZeros64(z)]))
		}
	}
	return max(0, contentLog(n)-sum/float64(n)), distinct
}

func separation(a, b *[256]uint32, s *ragel.StreamStats) float32 {
	x, y := 1/float64(s.BytesTotal), 1/float64(s.NormLen)
	var total float64
	for i, m := range s.RawByteMask {
		for z := m | s.NormByteMask[i]; z != 0; z &= z - 1 {
			j := 64*i + bits.TrailingZeros64(z)
			total += math.Abs(float64(a[j])*x - float64(b[j])*y)
		}
	}
	return float32(total / 2)
}

func contentBit(b bool) float32 {
	if b {
		return 1
	}
	return 0
}

// projectContent only reads counters and first-pass recognizers while
// the lane is live. In particular it never reads raw, NormBytes or a
// classifier verdict. Invalid UTF-8 has no inferred script proportions.
func projectContent(e *payloadRulesEngine, sc *ragel.Scratch, decodeLimit int) ContentVector {
	return projectContentWithFacts(e, &sc.Stats, sc.ContentStats(), sc.ContentHistogram(ragel.TrackRaw), sc.ContentHistogram(ragel.TrackDecoded), sc.Actions(), decodeLimit)
}

func projectContentOutput(e *payloadRulesEngine, out ragel.RegionOutput, s *ragel.StreamStats, decodeLimit int) ContentVector {
	var cs *ragel.ContentStats
	var csVal ragel.ContentStats
	if stats, ok := out.Facts().ContentStats(); ok {
		csVal = stats
		cs = &csVal
	}
	var rawBuf, decBuf [256]uint32
	var rawHist, decHist *[256]uint32
	if out.Facts().ContentHistogram(ragel.TrackRaw, &rawBuf) {
		rawHist = &rawBuf
	}
	if out.Facts().ContentHistogram(ragel.TrackDecoded, &decBuf) {
		decHist = &decBuf
	}
	return projectContentWithFacts(e, s, cs, rawHist, decHist, out.Actions(), decodeLimit)
}

func projectContentWithFacts(e *payloadRulesEngine, s *ragel.StreamStats, c *ragel.ContentStats, f, nf *[256]uint32, acts ragel.ActionFacts, decodeLimit int) (v ContentVector) {
	if f == nil || s == nil {
		return
	}
	// On the compact path recover the scalar count from the UTF-8
	// leading bytes in the existing histogram. No byte stream is read.
	// Only the shared coordinates are used by the compact classifier.
	if c == nil {
		c = &ragel.ContentStats{}
		if s.ValidUTF8 && s.HighBytes > 0 {
			for m := s.RawByteMask[3]; m != 0; m &= m - 1 {
				c.NonASCII += f[192+bits.TrailingZeros64(m)]
			}
		}
	}
	n := s.BytesTotal
	inv := 1 / float32(n)
	chars := n
	if s.ValidUTF8 {
		chars = n - s.HighBytes + int(c.NonASCII)
	}
	unit := 1 / float32(max(1, chars))
	words := 1 / float32(max(1, c.Words))
	v[0] = 31.0 / 32
	if n < math.MaxInt32 {
		v[0] = float32(contentLog(n+1) / 32)
	}
	v[1] = contentBit(s.ValidUTF8)
	v[2] = float32(s.Alphas) * unit
	v[3] = float32(s.Digits) * unit
	v[4] = float32(c.NonASCII) * unit
	v[5] = float32(c.Han) * unit
	v[6] = float32(c.MaxHan) * unit
	v[7] = float32(c.LatinExtended) * unit
	v[8] = float32(s.Spaces) * unit
	v[9] = float32(f['\n']) * unit
	v[10] = float32(c.SentenceMarks) * unit
	v[11] = float32(c.WidePunctuation) * unit
	v[12] = float32(c.Words) * unit
	if c.Words != 0 {
		mean := float64(s.Alphas) / float64(c.Words)
		variance := max(0, float64(c.WordSquares)/float64(c.Words)-mean*mean)
		v[13] = float32(mean / (8 + mean))
		sd := math.Sqrt(variance)
		v[14] = float32(sd / (1 + mean + sd))
		v[15] = float32(c.MaxWord) / float32(s.Alphas)
	}

	h, k := histogramEntropy(f, s.RawByteMask, n)
	v[16] = float32(h / 8)
	// Normalize to the attainable upper bound on this byte length.
	maxH := min(8., contentLog(n))
	if n > 1 {
		v[17] = float32(h / maxH)
		// Miller-Madow correction capped by alphabet capacity.
		v[18] = float32(min(8., h+float64(k-1)*(math.Log2E/2)/float64(n)) / 8)
	}
	v[19] = float32(k) * inv
	r := s.RoleComplexity()
	const log6 = 2.584962500721156
	v[20] = float32(r.Entropy / log6)
	v[21] = float32(r.Bigram / (2 * log6))
	v[22] = float32(r.Conditional / log6)
	v[23] = float32(r.Prediction)
	v[24] = float32(r.HeadTailDistance)
	if c.Words > 1 {
		var sum float64
		for _, a := range c.WordLengths {
			sum += countCost(int(a))
		}
		v[25] = float32(max(0, contentLog(int(c.Words))-sum/float64(c.Words)) / 3)
	}
	var cost float64
	var total int
	for _, b := range [...]byte{'.', ',', ':', ';', '/', '\\', '|', '&', '=', '-', '_', '?', '#', '@', '%', '+'} {
		x := int(f[b])
		cost += countCost(x)
		total += x
	}
	if total > 1 {
		v[26] = float32(max(0, contentLog(total)-cost/float64(total)) / 4)
	}
	if c.Windows > 0 {
		m := float64(c.WindowSum) / float64(c.Windows)
		v[27] = float32(m / (4096 * 5))
		v[28] = float32(math.Sqrt(max(0, float64(c.WindowSquares)/float64(c.Windows)-m*m)) / (4096 * 5))
		v[31] = float32(int(c.LastWindow)-int(c.FirstWindow)) / (4096 * 5)
	}
	if s.HasWinEntropy {
		v[29] = float32(s.MaxWinEntropy / 5)
		v[30] = float32((s.MaxWinEntropy - s.MinWinEntropy) / 5)
	}

	// Identifier, code, indentation and punctuation structure. Preserve
	// the intensity even in malformed or independently suspicious inputs.
	v[32] = float32(c.Camel) * inv
	v[33] = float32(c.Underscore) * inv
	v[34] = float32(c.AlphaDigit) * inv
	v[35] = float32(c.CallStarts) * inv
	v[36] = float32(c.OperatorPairs) * inv
	v[37] = float32(c.CommentPairs) * inv
	v[38] = float32(c.Indented) / float32(1+f['\n'])
	v[39] = float32(c.Quoted) * inv
	v[40] = float32(f[';']) * inv
	v[41] = float32(f[',']) * inv
	v[42] = float32(f['=']) * inv
	v[43] = float32(f[':']) * inv
	v[44] = float32(f['(']+f[')']+f['{']+f['}']+f['[']+f[']']) * inv
	v[45] = float32(s.RawMaxBracketNest) / (4 + float32(s.RawMaxBracketNest))
	v[46] = float32(s.RawBracketImb) * inv
	v[47] = float32(f['<']+f['>']) * inv

	// Raw lexical counters are collected before the genre suppressors.
	contentLexical((*[16]float32)(v[48:64]), e, acts, ragel.TrackRaw)
	for i, cnt := range c.WordLengths {
		v[64+i] = float32(cnt) * words
	}
	v[72] = float32(s.Symbols) * inv
	v[73] = float32(s.DistinctSyms) * inv
	v[74] = float32(s.QuotesSingle+s.QuotesDouble+s.QuotesTick) * inv
	v[75] = float32(s.Slashes) * inv
	v[76] = float32(s.Backslashes) * inv
	v[77] = float32(f['.']) * inv
	v[78] = float32(f['#']+f['*']+f[96]) * inv
	v[79] = float32(f['$']+f['|']+f['&']+f['!']+f['+']+f['-']) * inv
	v[80] = float32(s.Ctrls) * inv
	v[81] = float32(s.HighBytes) * inv
	v[82] = float32(s.HexChars) * inv
	v[83] = float32(s.B64Chars) * inv
	v[84] = float32(s.RepeatAdj) * inv
	v[85] = float32(s.PeriodicAdj) * inv
	v[86] = float32(s.Uppers) / float32(max(1, s.Alphas))
	v[87] = float32(s.Vowels) / float32(max(1, s.Alphas))
	v[88] = contentBit(s.HasDecoded)
	v[89] = contentBit(n > decodeLimit)
	v[90] = float32(s.URLEncBytes) * inv
	v[91] = float32(s.HTMLEntCount+s.HexUniEsc) * inv
	if nf != nil && n <= decodeLimit {
		d, _ := histogramEntropy(nf, s.NormByteMask, s.NormLen)
		v[92] = float32(d / 8)
		v[93] = float32((d - h) / 8)
		v[94] = separation(f, nf, s)
		v[95] = float32(n-s.NormLen) * inv
	}
	return
}

func contentLexical(v *[16]float32, e *payloadRulesEngine, acts ragel.ActionFacts, tr ragel.TrackKind) {
	sl, g := &e.slots, &e.flags
	for i, id := range [...]ragel.SlotID{sl.jsModuleHdr, sl.jsIdioms, sl.js0xRefs, sl.srcDecls, sl.srcKeywords, sl.mdMarkers, sl.htmlBlocks, sl.proseWords} {
		x := float32(max(0, acts.Slot(tr, id)))
		v[i] = x / (2 + x)
	}
	for i, id := range [...]ragel.FlagID{g.standaloneSQL, g.leadingCode, g.leadingComment, g.leadingMarkup, g.morphOuterJSON, g.xmlCloseTag, g.uriSchemeHTTP, g.morphCleanEmail} {
		v[8+i] = contentBit(acts.Flag(tr, id))
	}
}
