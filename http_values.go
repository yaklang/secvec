//go:build minirehs_regions

package secvec

import (
	"errors"
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// HTTPValueVector is a separate local schema. 0..87 retain the payload
// prefix, 88..95 describe the carrier, 96..127 the value structure, and
// 128..159 the changes from the scanner's raw to decoded track. There are
// no route, host, sibling-count or request-label inputs. Ordinary keys
// are excluded. DimValueMixed identifies the existing joint key/value
// scan of suspicious keys. Fast scalars only provide purity indicators.
type HTTPValueVector [160]float32

const (
	DimValuePath = 88 + iota
	DimValueQuery
	DimValueBody
	DimValueHeader
	DimValueCookie
	DimValueForm
	DimValueJSON
	DimValueMixed // a suspicious key is included in the payload prefix
	DimValueDigits
	DimValueLetters
	DimValueHex
	DimValueBase64
	DimValueUpper
	DimValueLower
	DimValueSpace
	DimValueNonASCII
	DimValueDot
	DimValueEqual
	DimValuePipe
	DimValueColon
	DimValueDollar
	DimValueAmp
	DimValueComma
	DimValueTilde
	DimValueDash
	DimValueUnderscore
	DimValueSlash
	DimValueBackslash
	DimValuePercent
	DimValuePlus
	DimValueAt
	DimValueQuotes
	DimValueControls
	DimValueBraces
	DimValueGrouping
	DimValueDelimiters
	DimValueURLSafe
	DimValuePadded
	DimValueEnvelope
	DimValueDistinct
	DimValueDecoded
	DimValueCompression
	DimValueDigitDelta
	DimValueLetterDelta
	DimValueSpaceDelta
	DimValueSlashDelta
	DimValueHighDelta
	DimValueSymbolDelta
	DimValueAddedBytes
	DimValueLostBytes
	DimValueNewSeparators
	DimValueNewOperators
	DimValueNewQuotes
	DimValueNewBrackets
	DimValueNewControls
	DimValueNewPath
	DimValueResidual
	DimValueInvalidUTF8
	DimValueUTF8Changed
	DimValueNUL
	DimValueUnicode
	DimValueHTMLEntities
	DimValueHexEscapes
	DimValueLayers
	DimValueBase64Decoded
	DimValueDecodedGroups
	DimValueDecodedPairs
	DimValueDecodedURL
	DimValueDecodedEnvelope
	DimValueNewCategories
	DimValueLostCategories
	DimValueCommonCategories
)

// HTTPValueReport borrows the workspace. Values[i] always corresponds to
// Regions.Fields[i], even when slots were replaced or processing was batched.
type HTTPValueReport struct {
	HTTPInspection
	Values []HTTPValueVector
}

type httpValueScratch struct {
	lazyRatios                              bool
	globalPeaks                             *httpPeakPlan
	active, filtering, reviewing, blockPass bool
	hardAnomaly                             bool
	requestHit, requestHigh                 bool // before protocol, profile and behavior overrides
	shadowing                               bool
	basis                                   HTTPBehaviorBasis
	edge                                    bool
	edgeContent                             []ContentProfile
	letterIndex                             int // one-based ordinal if the sole anomaly is a lossy JSON projection
	markerIndex                             int // one-based control marker, packedRPCPrefix, or zero
	slots                                   []httpValueSlot
	out                                     []HTTPValueVector
}

// InspectValuesInto runs the original model and captures the additional
// per-value features in the same payload pass. Results are valid until reuse.
func (m *HTTPMultiModel) InspectValuesInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPValueReport, error) {
	if w == nil {
		return HTTPValueReport{}, errors.New("secvec: HTTP region workspace required")
	}
	w.values.active = true
	defer func() { w.values.active = false }()
	r, err := m.InspectInto(raw, cfg, profile, w)
	if err != nil {
		return HTTPValueReport{}, err
	}
	for _, rank := range w.top.Finish() {
		w.values.out = append(w.values.out, w.values.slots[rank.Slot].vector)
	}
	return HTTPValueReport{HTTPInspection: r, Values: w.values.out}, nil
}

type httpValueSlot struct {
	counts                                                  httpValueCounts
	placement                                               labelPlacement
	tracks                                                  httpReviewTracks
	resolution, verified                                    HTTPResolution
	sqlEvidence, markupPair, passive, isolatedLink          bool
	computed, launch, eventLabel, clickCaption, history     bool
	timing                                                  bool
	uncorroborated, codeOrDocSuppressed, verifiedCodeDoc    bool
	proseOrSearchSuppressed                                 bool
	cleanBare, macroURL                                     bool
	verifiedTemplate, verifiedORM, verifiedStructuredDoc    bool
	activeTagSink, subshellCmd, hardSubshell, arithProbe    bool
	evidenceTier                                            uint8
	businessVeto                                            uint8
	vector                                                  HTTPValueVector
	redirect, obfuscated, bare, canary, template, eventAttr bool
	tripleSlash                                             bool
}

func (e *payloadRulesEngine) valuePlan() rankPlan {
	return rankPlan{&e.flags, &e.slots, &e.regs, &e.subs, &e.ids, &e.primitiveFlags, e.prog.NumChains()}
}

func (s *httpValueScratch) reserve(slot int, risk float32) int {
	if slot == len(s.slots) {
		s.slots = append(s.slots, httpValueSlot{})
	}
	// The filter never consumes a value without primitive evidence. A slot
	// reused for a low-risk field may retain old bytes, so check risk before
	// every read. The diagnostic path always emits all K vectors.
	if s.filtering && risk < minHTTPValueRisk {
		return -1
	}
	return slot
}

func (s *httpValueScratch) observeRetainedOutput(slot, index int, w *HTTPRegionWorkspace, out ragel.RegionOutput, v *PVec2x, st *ragel.StreamStats) {
	dst := &s.slots[slot]
	f, meta := w.frame.batch.slots[index], &w.views.fields[index]
	e := w.engine
	vp := valueProjection{}
	var acts ragel.ActionFacts
	if st != nil {
		acts = out.Actions()
		vp.plan = e.valuePlan()
		vp.acts = acts
		if m, ok := out.Literals(ragel.TrackRaw).Mask(businessVetoTerms.LiteralMask); ok {
			meta.businessVeto = uint8(m[0] & 0x7)
		} else {
			meta.businessVeto = 0
		}
	}
	dst.businessVeto = meta.businessVeto
	vp.vector(dst, v, st, f.loc, meta, len(f.value), meta.rawWidth != len(f.value), s.lazyRatios)
	if s.filtering && st != nil {
		x := &dst.vector
		framed := false
		if !st.HasFences && (v[DimPrimXSSEventProto] > 0 || v[DimPrimXSSTagDOM] > 0) {
			framed = frameTerm(out.Literals(ragel.TrackRaw)) ||
				x.decoded() && frameTerm(out.Literals(ragel.TrackDecoded))
		}
		vp.related(dst, v, st, framed)
		if v[Dim2xSubOpenRedirect] > 0 {
			anc := outAnchorBits(acts, ragel.TrackRaw)
			if anc&ancSlashSlashSlash != 0 {
				dst.tripleSlash = true
			} else if (f.loc == LocQuery || meta.container == httpForm) && anc&ancPct2F2F2F != 0 {
				dst.tripleSlash = true
			}
		}
		if s.reviewing {
			vp.review(dst)
			if s.edge && (v[Dim2xEvasionPackerObfusc] >= minHTTPValueRisk || v[DimPrimXSSEventProto] >= minHTTPValueRisk) {
				// Retain the optional counters while this lane is still live.
				// Other slots are never read by the edge gate.
				for len(s.edgeContent) <= slot {
					s.edgeContent = append(s.edgeContent, ContentProfile{})
				}
				s.edgeContent[slot] = describeContentOutput(e, out, st, w.decodeLimit(), ContentCompact)
			}
		}
		if w.context.screen {
			if v[Dim2xSubCMDiUnix] >= minHTTPValueRisk && x[DimValueMixed] == 0 {
				dst.launch = completeLaunchOutput(acts, st, f.loc, len(f.value), meta)
			}
			if v[DimPrimCmdShellMeta] >= minHTTPValueRisk && !meta.broken && !meta.conflict &&
				!meta.overflow && !meta.identifier && !meta.filename && !meta.truncated && !meta.noTrack &&
				meta.invalidEscapes == 0 && !meta.residual && !meta.literal && meta.component == httpValueOnly &&
				(f.loc == LocBody || f.loc == LocQuery) && !isNavigationTarget(f.name) && x[DimValueMixed] == 0 {
				active := payloadSignals(v).active
				if active == operandHints || active == operandHints|timerHints {
					dst.placement = operandPosition(&e.flags, &e.ids, st, acts, out.Facts().Coordinates(), out.Width(), active)
				}
			}
			dst.verified = w.verifyStructure(index, meta, out, st, acts, v, dst)
			if w.budget.timingSeen && w.timingHostHash != 0 && v[Dim2xEvasionPackerObfusc] == .92 {
				dst.timing = timingCookie(f, meta, out, st, acts, w.engine, v, w.timingHostHash)
			}
			if meta.historyURL && dst.bare && !dst.obfuscated && !dst.redirect {
				dst.history = recordedURLOutput(out, st, acts, f, meta, v)
			}
			if dst.verified == 0 && f.loc == LocCookie && v[DimPrimSQLFunc] >= minHTTPValueRisk {
				dst.clickCaption = clickCaption(f, meta, st, acts, e, v)
			}
			if dst.eventAttr && meta.argument == ragel.SyntaxJSON {
				dst.eventLabel = w.eventLabelOutput(index, out, st, acts, f, meta, v)
			}
			if meta.argument == ragel.SyntaxSQL && dst.verified == 0 {
				dst.computed = w.computedListOutput(f, meta, out, st, acts, v) && w.uniqueReportKey(index)
			}
			dst.context(f, meta, out, st, acts, e, v)
			dst.captureProvenance(&vp, out, st, acts, f, meta, e, v)
			dst.evidenceTier = uint8(vp.tier(dst, st, v))
		}
	}
}

func (s *httpValueSlot) isVerifiedBenignSyntax(r *HTTPRegion) bool {
	if s == nil || r == nil {
		return false
	}
	if !(s.verifiedTemplate || s.verifiedORM || s.verifiedStructuredDoc || s.proseOrSearchSuppressed ||
		(s.codeOrDocSuppressed && s.verifiedCodeDoc) ||
		((s.cleanBare || s.macroURL) && s.resolution == HTTPResolvedMetadataURL)) {
		return false
	}
	return r.Vector[DimHTTPParamRepeated] == 0 &&
		r.Vector[DimHTTPParamComplete] != 0 &&
		r.Vector[DimHTTPParamIncomplete] == 0 &&
		r.Vector[DimHTTPParamContainerConflict] == 0
}

func (x *HTTPValueVector) decoded() bool { return x[DimValueDecoded] != 0 }

func httpValueEnvelope(t ragel.TrackTrimStats) float32 {
	a, b := t.FirstByte, t.LastByte
	return httpBit(t.TrimLen >= 2 && ((a == '{' && b == '}') || (a == '[' && b == ']') || (a == '"' && b == '"')))
}

func httpValueByteCount(m [4]uint64) int {
	return bits.OnesCount64(m[0]) + bits.OnesCount64(m[1]) + bits.OnesCount64(m[2]) + bits.OnesCount64(m[3])
}

func (x *HTTPValueVector) structure(s *ragel.StreamStats, counts *httpValueCounts) {
	inv := 1 / float32(s.BytesTotal)
	f := &s.Freq
	if counts != nil {
		counts.capture(s, inv)
	} else {
		x[DimValueDigits] = float32(s.Digits) * inv
		x[DimValueLetters] = float32(s.Alphas) * inv
		x[DimValueHex] = float32(s.HexChars) * inv
		x[DimValueBase64] = float32(s.B64Chars) * inv
		x[DimValueUpper] = float32(s.Uppers) * inv
		x[DimValueLower] = float32(s.Lowers) * inv
		x[DimValueSpace] = float32(s.Spaces) * inv
		x[DimValueNonASCII] = float32(s.HighBytes) * inv
		for j := 0; j < len(valuePunctuation); j++ {
			x[DimValueDot+j] = float32(f[valuePunctuation[j]]) * inv
		}
	}
	for i, b := range [...]byte{'/', 0x5c, '%', '+', '@'} {
		x[DimValueSlash+i] = float32(f[b]) * inv
	}
	x[DimValueQuotes] = float32(s.QuotesSingle+s.QuotesDouble+s.QuotesTick) * inv
	x[DimValueControls] = float32(s.Ctrls) * inv
	x[DimValueBraces] = float32(int(f['{'])+int(f['}'])+int(f['['])+int(f[']'])) * inv
	x[DimValueGrouping] = float32(int(f['('])+int(f[')'])) * inv
	x[DimValueDelimiters] = float32(min(8, int(f['|'])+int(f['$'])+int(f['&'])+int(f[':'])+int(f['~']))) / 8
	x[DimValueURLSafe] = httpBit(s.Digits+s.Alphas+int(f['-'])+int(f['_'])+int(f['.'])+int(f['~']) == s.BytesTotal)
	x[DimValuePadded] = httpBit(s.RawTrim.LastByte == '=' && f['='] <= 2)
	x[DimValueEnvelope] = httpValueEnvelope(s.RawTrim)
	x[DimValueDistinct] = float32(httpValueByteCount(s.RawByteMask)) / 256
}

var httpValueCharGroups = [...][4]uint64{
	ragel.BuildByteSetMask("|&=,:$~"),
	ragel.BuildByteSetMask("<>!+*^;"),
	ragel.BuildByteSetMask("'\x22\x60"),
	ragel.BuildByteSetMask("[]{}()"),
	{0xffffffff, 1 << 63, 0, 0},
	ragel.BuildByteSetMask("./\\"),
}

func httpValueIntersects(m [4]uint64, b [4]uint64) bool {
	return m[0]&b[0]|m[1]&b[1]|m[2]&b[2]|m[3]&b[3] != 0
}
