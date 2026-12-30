//go:build minirehs_regions

package secvec

import "github.com/yaklang/minirehs/ragel"

// HTTPValueFacts is a snapshot of the inputs to the local 160-coordinate
// model. Its only upstream vector is the independent payload prefix. It
// owns the measured counts and category differences, never a retained
// result, histogram pointer, scanner or spelling. The zero value is absent.
type HTTPValueFacts struct {
	prefix [DimValuePath]float32
	source valueOrigin
	shape  valueMeasures
	index  int
}

// Index identifies the field before ranking. A missing snapshot has no field.
func (f *HTTPValueFacts) Index() (int, bool) {
	if f == nil || f.source.kind == 0 {
		return 0, false
	}
	return f.index, true
}

// ProjectInto reconstructs every coordinate after the packet and workspace
// have been released. Missing observations leave the destination unchanged.
func (f *HTTPValueFacts) ProjectInto(v *HTTPValueVector) bool {
	if f == nil || v == nil || f.source.kind == 0 {
		return false
	}
	*v = HTTPValueVector{}
	f.source.project(v, &f.prefix, &f.shape, nil)
	return true
}

// InspectValueFactsInto subscribes to the exact observations used by
// InspectValuesInto. Facts follow the retained field order. Copy the
// elements before reusing w to retain them beyond the call.
func (m *HTTPMultiModel) InspectValueFactsInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPValueReport, []HTTPValueFacts, error) {
	if w == nil {
		r, err := m.InspectValuesInto(raw, cfg, profile, w)
		return r, nil, err
	}
	s := &w.values
	s.snapshot = true
	s.retained = s.retained[:0]
	s.ordered = s.ordered[:0]
	defer func() { s.snapshot = false }()
	r, err := m.InspectValuesInto(raw, cfg, profile, w)
	if err != nil {
		return r, nil, err
	}
	for _, rank := range w.top.Finish() {
		s.ordered = append(s.ordered, s.retained[rank.Slot])
	}
	return r, s.ordered, nil
}

type valueOrigin struct {
	kind, location       uint8
	form, json, nonempty bool
}

const (
	valueScalar uint8 = iota + 1
	valueJoint
	valueDetailed
)

func (o valueOrigin) project(x *HTTPValueVector, prefix *[DimValuePath]float32, s *valueMeasures, lazy *httpValueCounts) {
	copy(x[:DimValuePath], prefix[:])
	x[DimValuePath+int(o.location)] = 1
	x[DimValueForm] = httpBit(o.form)
	x[DimValueJSON] = httpBit(o.json)
	switch o.kind {
	case valueJoint:
		// A prefix produced by a pair does not describe an independent value.
		x[DimValueMixed] = 1
	case valueScalar:
		x[DimValueDigits] = httpBit(prefix[DimNumericPurity] == 1)
		x[DimValueLetters] = httpBit(prefix[DimAlphaIdentPurity] == 1)
		x[DimValueURLSafe] = httpBit(o.nonempty)
	case valueDetailed:
		if s.width > 0 {
			s.structure(x, lazy)
			if s.norm.width > 0 {
				s.delta(x)
			}
		}
	}
}

// Measurement precedes projection. These counts preserve integer sums,
// saturated punctuation frequencies and both masks in their native units.
type valueMeasures struct {
	width                                        int
	rates                                        [DimValueDot - DimValueDigits]int
	freq                                         [DimValueQuotes - DimValueDot]uint16
	quotes, controls, braces, groups, separators int
	safe, padded                                 bool
	first, last                                  byte
	trim                                         int
	mask                                         [4]uint64
	slashes, symbols                             int
	valid, nul                                   bool
	norm                                         valueChanges
}
type valueChanges struct {
	width, digits, letters, spaces, slashes, high, symbols int
	mask                                                   [4]uint64
	valid, base64                                          bool
	first, last                                            byte
	trim                                                   int
	unicode, entities, hex, layers                         int
	common, lost, gained                                   int
}

const measuredPunctuation = valuePunctuation + "/\\%+@"

func (m *valueMeasures) raw(s *ragel.StreamStats) {
	m.width = s.BytesTotal
	m.rates = [...]int{s.Digits, s.Alphas, s.HexChars, s.B64Chars, s.Uppers, s.Lowers, s.Spaces, s.HighBytes}
	f := &s.Freq
	for i := range m.freq {
		m.freq[i] = f[measuredPunctuation[i]]
	}
	m.quotes = s.QuotesSingle + s.QuotesDouble + s.QuotesTick
	m.controls = s.Ctrls
	m.braces = int(f['{']) + int(f['}']) + int(f['[']) + int(f[']'])
	m.groups = int(f['(']) + int(f[')'])
	m.separators = int(f['|']) + int(f['$']) + int(f['&']) + int(f[':']) + int(f['~'])
	m.safe = s.Digits+s.Alphas+int(f['-'])+int(f['_'])+int(f['.'])+int(f['~']) == s.BytesTotal
	m.padded = s.RawTrim.LastByte == '=' && f['='] <= 2
	m.first, m.last, m.trim = s.RawTrim.FirstByte, s.RawTrim.LastByte, s.RawTrim.TrimLen
	m.mask = s.RawByteMask
	m.slashes, m.symbols = s.Slashes, s.Symbols
	m.valid, m.nul = s.ValidUTF8, s.NullBytes > 0
}
func (m *valueMeasures) normalized(s *ragel.StreamStats, acts ragel.ActionFacts) {
	d := &m.norm
	d.width, d.digits, d.letters, d.spaces = s.NormLen, s.NormDigits, s.NormAlphas, s.NormSpaces
	d.slashes, d.high, d.symbols = s.NormSlashes, s.NormHighBytes, s.NormSymbols
	d.valid, d.base64 = s.NormValidUTF8, s.B64Len > 0
	d.mask = s.NormByteMask
	d.first, d.last, d.trim = s.NormTrim.FirstByte, s.NormTrim.LastByte, s.NormTrim.TrimLen
	d.unicode, d.entities, d.hex, d.layers = s.EvasionUnicodeHits, s.HTMLEntCount, s.HexUniEsc, s.NestedLayers
	d.common, d.lost, d.gained, _ = acts.CategoryDelta(ragel.TrackRaw, ragel.TrackDecoded)
}
func (s *valueMeasures) structure(x *HTTPValueVector, counts *httpValueCounts) {
	inv := 1 / float32(s.width)
	if counts != nil {
		counts.inv = inv
		for i, n := range s.rates {
			counts.rates[i] = float32(n)
		}
		copy(counts.freq[:], s.freq[:])
	} else {
		for i, n := range s.rates {
			x[DimValueDigits+i] = float32(n) * inv
		}
		for i := 0; i < DimValueSlash-DimValueDot; i++ {
			x[DimValueDot+i] = float32(s.freq[i]) * inv
		}
	}
	for i := DimValueSlash - DimValueDot; i < len(s.freq); i++ {
		x[DimValueDot+i] = float32(s.freq[i]) * inv
	}
	x[DimValueQuotes] = float32(s.quotes) * inv
	x[DimValueControls] = float32(s.controls) * inv
	x[DimValueBraces] = float32(s.braces) * inv
	x[DimValueGrouping] = float32(s.groups) * inv
	x[DimValueDelimiters] = float32(min(8, s.separators)) / 8
	x[DimValueURLSafe] = httpBit(s.safe)
	x[DimValuePadded] = httpBit(s.padded)
	x[DimValueEnvelope] = valueEnvelope(s.first, s.last, s.trim)
	x[DimValueDistinct] = float32(httpValueByteCount(s.mask)) / 256
}

func valueEnvelope(a, b byte, n int) float32 {
	return httpBit(n >= 2 && ((a == '{' && b == '}') || (a == '[' && b == ']') || (a == '"' && b == '"')))
}

func (s *valueMeasures) delta(x *HTTPValueVector) {
	d := &s.norm
	a, b := 1/float32(s.width), 1/float32(d.width)
	x[DimValueDecoded] = 1
	x[DimValueCompression] = 1 - float32(d.width)*a
	x[DimValueDigitDelta] = float32(d.digits)*b - float32(s.rates[0])*a
	x[DimValueLetterDelta] = float32(d.letters)*b - float32(s.rates[1])*a
	x[DimValueSpaceDelta] = float32(d.spaces)*b - float32(s.rates[6])*a
	x[DimValueSlashDelta] = float32(d.slashes)*b - float32(s.slashes)*a
	x[DimValueHighDelta] = float32(d.high)*b - float32(s.rates[7])*a
	x[DimValueSymbolDelta] = float32(d.symbols)*b - float32(s.symbols)*a
	var added, lost [4]uint64
	m := d.mask
	for i, raw := range s.mask {
		added[i] = m[i] &^ raw
		lost[i] = raw &^ m[i]
	}
	x[DimValueAddedBytes] = float32(httpValueByteCount(added)) / 256
	x[DimValueLostBytes] = float32(httpValueByteCount(lost)) / 256
	for i, g := range httpValueCharGroups {
		x[DimValueNewSeparators+i] = httpBit(httpValueIntersects(added, g))
	}
	x[DimValueResidual] = httpBit(m[0]&(1<<'%') != 0)
	x[DimValueInvalidUTF8] = httpBit(!d.valid)
	x[DimValueUTF8Changed] = httpBit(d.valid != s.valid)
	x[DimValueNUL] = httpBit(s.nul || m[0]&1 != 0)
	x[DimValueUnicode] = float32(min(8, d.unicode)) / 8
	x[DimValueHTMLEntities] = float32(min(8, d.entities)) / 8
	x[DimValueHexEscapes] = float32(min(8, d.hex)) / 8
	x[DimValueLayers] = float32(min(4, d.layers)) / 4
	x[DimValueBase64Decoded] = httpBit(d.base64)
	x[DimValueDecodedGroups] = httpBit(httpValueIntersects(m, httpValueCharGroups[0]))
	x[DimValueDecodedPairs] = httpBit(m[0]&(1<<'=') != 0 && m[0]&(1<<'&') != 0)
	x[DimValueDecodedURL] = httpBit(m[0]&(1<<':') != 0 && d.slashes >= 2)
	x[DimValueDecodedEnvelope] = valueEnvelope(d.first, d.last, d.trim)
	common, lostCategories, gained := d.common, d.lost, d.gained
	x[DimValueCommonCategories] = float32(common)
	x[DimValueLostCategories] = float32(lostCategories)
	x[DimValueNewCategories] = float32(gained)
}

func (s *httpValueScratch) commit(slot, index int, v *PVec2x, loc ParamLocation, meta *httpFieldMeta, width int, mixed bool, measures *valueMeasures) {
	dst := &s.slots[slot]
	*dst = httpValueSlot{navigation: meta.keyFacts.uses&useNavigation != 0}
	o := valueOrigin{kind: valueScalar, location: uint8(locationIndex(loc)), form: meta.container == httpForm, json: meta.container == httpJSON, nonempty: width > 0}
	if mixed {
		o.kind = valueJoint
	} else if measures != nil {
		o.kind = valueDetailed
	}
	var lazy *httpValueCounts
	if s.lazyRatios {
		lazy = &dst.counts
	}
	prefix := (*[DimValuePath]float32)(v[:DimValuePath])
	o.project(&dst.vector, prefix, measures, lazy)
	if s.snapshot {
		for len(s.retained) <= slot {
			s.retained = append(s.retained, HTTPValueFacts{})
		}
		f := &s.retained[slot]
		*f = HTTPValueFacts{index: index, prefix: *prefix, source: o}
		if o.kind == valueDetailed {
			f.shape = *measures
		}
	}
}
func (vp *valueProjection) retain(s *httpValueScratch, slot, index int, v *PVec2x, st *ragel.StreamStats, loc ParamLocation, meta *httpFieldMeta, width int, mixed bool) {
	if mixed || st == nil {
		s.commit(slot, index, v, loc, meta, width, mixed, nil)
		return
	}
	var facts valueMeasures
	facts.raw(st)
	if st.BytesTotal > 0 && st.HasDecoded && st.NormLen > 0 && !meta.truncated {
		facts.normalized(st, vp.acts)
	}
	s.commit(slot, index, v, loc, meta, width, mixed, &facts)
}
