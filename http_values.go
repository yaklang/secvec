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
	column                                  valueObservations
	captureColumn                           func(ragel.FlowOutput, bool)
	reader                                  *ragel.TerminalActions
	submitted                               []valueMeasures
	snapshot                                bool
	retained, ordered                       []HTTPValueFacts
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
	redirectWitness                                                  bool
	serviceReference                                                 bool
	counts                                                           httpValueCounts
	placement                                                        labelPlacement
	tracks                                                           httpReviewTracks
	resolution, verified                                             HTTPResolution
	sqlEvidence, markupPair, passive, isolatedLink                   bool
	computed, launch, eventLabel, clickCaption, history              bool
	timing                                                           bool
	uncorroborated, codeOrDocSuppressed, verifiedCodeDoc             bool
	proseOrSearchSuppressed                                          bool
	cleanBare, macroURL                                              bool
	closedPage, verifiedTemplate, verifiedORM, verifiedStructuredDoc bool
	activeTagSink, subshellCmd, hardSubshell, arithProbe             bool
	evidenceTier                                                     uint8
	businessVeto                                                     uint8
	vector                                                           HTTPValueVector
	redirect, obfuscated, bare, canary, template, eventAttr          bool
	tripleSlash, navigation                                          bool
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

func (s *httpValueSlot) hasVerifiedSyntax() bool {
	return s.verifiedTemplate || s.verifiedORM || s.verifiedStructuredDoc || s.proseOrSearchSuppressed ||
		(s.codeOrDocSuppressed && s.verifiedCodeDoc) ||
		((s.cleanBare || s.macroURL) && s.resolution == HTTPResolvedMetadataURL)
}
func (s *httpValueSlot) isVerifiedBenignSyntax(r *HTTPRegion) bool {
	return s != nil && r != nil && s.hasVerifiedSyntax() && verifiedField(&r.Vector)
}
func verifiedField(v *HTTPParamVector) bool {
	return v[DimHTTPParamRepeated] == 0 &&
		v[DimHTTPParamComplete] != 0 &&
		v[DimHTTPParamIncomplete] == 0 &&
		v[DimHTTPParamContainerConflict] == 0
}

func (x *HTTPValueVector) decoded() bool { return x[DimValueDecoded] != 0 }

func httpValueByteCount(m [4]uint64) int {
	return bits.OnesCount64(m[0]) + bits.OnesCount64(m[1]) + bits.OnesCount64(m[2]) + bits.OnesCount64(m[3])
}

func (x *HTTPValueVector) structure(s *ragel.StreamStats, counts *httpValueCounts) {
	var facts valueMeasures
	facts.raw(s)
	facts.structure(x, counts)
}

var httpValueCharGroups = [...][4]uint64{
	ragel.BuildByteSetMask("|&=,:$~"),
	ragel.BuildByteSetMask("<>!+*^;"),
	ragel.BuildByteSetMask("'\x22\x60"),
	ragel.BuildByteSetMask("[]{}()"),
	{0xffffffff, 1 << 63, 0, 0},
	ragel.BuildByteSetMask("./\\"),
}
