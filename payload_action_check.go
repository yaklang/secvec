package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/projector"
)

// NewPayloadActionCheck creates an independent reader for offline
// comparisons against the compiled payload declarations. Use pureGo
// to force the portable kernel. Call Close after use. During detection,
// subscribe with FieldSession.ObserveActions to use the current pass.
func NewPayloadActionCheck(pureGo bool) (*ragel.ClosedActions, error) {
	a, err := standaloneActions()
	if err != nil {
		return nil, err
	}
	return a.plan.NewClosedActions(pureGo)
}

// PayloadActionOptions selects independent measurements for an offline
// comparison. Omitted measurements stay inactive. The vocabulary, role
// table, decode budget and field limit belong to the payload declaration.
type PayloadActionOptions struct {
	InlineDecode, Base64, Morphology, Sketch12 bool
}

// Compile builds an immutable action view for differential checks. It
// does not change the subscribed production plan or expose scanner state.
func (o PayloadActionOptions) Compile() (*ragel.FlowActionPlan, error) {
	program, _ := declaredPayload()
	opts := ragel.StreamOptions{
		EnableInlineDecode: o.InlineDecode, MaxDecodeBytes: summaryDecodeBytes,
		EnableBase64Peek: o.Base64, CollectMorphology: o.Morphology, EnableSketch12: o.Sketch12,
	}
	if o.Morphology {
		opts.RoleLUT = &syntaxRoleLUT
	}
	return ragel.CompileFlowActions(program, ragel.FlowActionSpec{MaxBytes: 65536, Lookahead: 384, Options: opts})
}

// PayloadCompilation reports the immutable topology and both kernel
// capabilities. Names are copied in registration order. An index in
// ChainNames is the corresponding chain ID in this declaration.
type PayloadCompilation struct {
	Modules, ChainNames                    []string
	ProductDFAs, AlwaysOn, Patterns, Flags int
	Native, PortableNative                 bool
}

func inspectCompilation(p *ragel.Program) PayloadCompilation {
	c := PayloadCompilation{Modules: p.Modules(), ProductDFAs: p.NumProductDFAs(), AlwaysOn: int(p.Info().NumAlwaysOn), Patterns: p.NumPatterns(), Flags: p.NumFlags(), Native: p.HasC99Kernel(), PortableNative: p.PureGoView().HasC99Kernel()}
	c.ChainNames = make([]string, p.NumChains())
	for i := range c.ChainNames {
		c.ChainNames[i] = p.ChainName(ragel.ChainID(i))
	}
	return c
}

// InspectPayloadCompilation returns plan metadata without providing any
// access to the compiled program, its state, or field bytes.
func InspectPayloadCompilation() PayloadCompilation {
	p, _ := declaredPayload()
	return inspectCompilation(p)
}

// PayloadLiteralLayout describes the independent literal and decision
// channels. Bindings is a copy. Retained contains the word exclusions
// after removing all outputs reserved for passive facts.
type PayloadLiteralLayout struct {
	Bindings             []ragel.LiteralBit
	WordReject, Retained [ragel.FlagWords]uint64
}

// InspectPayloadLiterals returns metadata for comparing the compiled
// field tracks with a standalone literal matcher.
func InspectPayloadLiterals() PayloadLiteralLayout {
	p, spec := declaredPayload()
	rejected := p.DecisionFlags(wordRejectFlags(&spec.flags))
	return PayloadLiteralLayout{Bindings: append([]ragel.LiteralBit(nil), fieldLiterals...), WordReject: rejected, Retained: p.DecisionFlags(rejected)}
}

// GenreSignals contains the five outputs derived from a decoded track.
// All coordinates are owned. No action reader survives the delivery.
type GenreSignals struct {
	JavaScript, Source, Article, Prose float32
	UnfencedProseBytes                 int
}

// DecodedGenre projects the measured prefix of a committed payload track.
// A non-nil prefix supplies independent semicolon, delimiter, space and
// high-byte counts for an offline comparison. It never changes the reader.
func DecodedGenre(a ragel.FlowActions, prefix *[4]uint16) (GenreSignals, bool) {
	program, ids := declaredPayload()
	if !a.FromProgram(program) {
		return GenreSignals{}, false
	}
	st, acts := a.Statistics(), a.Results()
	if !st.HasDecoded || st.NormLen == 0 || !acts.Available(ragel.TrackDecoded) {
		return GenreSignals{}, false
	}
	in := genreInput{stats: &st, actions: acts, flags: &ids.flags, slots: &ids.slots}
	var out segmentSummary
	if prefix == nil {
		in.decoded(&out)
	} else {
		in.track(ragel.TrackDecoded, st.NormLen, int(prefix[0]), int(prefix[1]), int(prefix[2]), int(prefix[3]), prefix[3] == 0 || st.NormValidUTF8, &out)
	}
	return GenreSignals{JavaScript: out.minJSSignal, Source: out.sourceCodeSignal, Article: out.docArticleSignal, Prose: out.proseSignal, UnfencedProseBytes: out.unfencedProseByte}, true
}

// PayloadIntervalCheck is an offline projection check for a complete
// action interval. The two counters carry the prior field's measurements
// into the next check to verify that the projection resets them.
type PayloadIntervalCheck struct {
	UnicodeHits, NormalizedBytes int
}

// Project uses the full coordinate path, including for lexical terminals.
// reuseClean exercises the branch with an already-proved clean summary.
// An interval requiring a child view is incomplete. No reader is started.
func (c *PayloadIntervalCheck) Project(a ragel.FlowActions, width int, reuseClean bool) (PVec2x, projector.Requirement) {
	if c == nil {
		return PVec2x{}, projector.NeedAction
	}
	seed := segmentSeed{cv: canonicalView{normLen: c.NormalizedBytes, evasionUnicodeHits: c.UnicodeHits}}
	*c = PayloadIntervalCheck{}
	program, _ := declaredPayload()
	if width <= 0 || !a.FromProgram(program) {
		return PVec2x{}, projector.NeedAction
	}
	p, err := standaloneActions()
	if err != nil {
		return PVec2x{}, projector.NeedAction
	}
	st := a.Statistics()
	if st.BytesTotal != width {
		return PVec2x{}, projector.NeedSegment
	}
	d := segmentPolicy{sp: SegmentSpan{End: width}, whole: width, profile: SensitivityBalanced, reuse: reuseClean, focus: true}
	var sum segmentSummary
	if !reuseClean {
		sum, _ = p.inputs(&st, a.Results()).summarize(d.sp, 0, false, a.Coordinates())
	}
	window, ok := p.prepareInterval(&seed, a, d, sum)
	if !ok {
		return PVec2x{}, projector.NeedAction
	}
	if window.Anchor || window.Prefix {
		return PVec2x{}, projector.NeedFocus
	}
	v, missing := p.finishInterval(&seed, a, ragel.LocalWindow{})
	if missing != 0 {
		return PVec2x{}, missing
	}
	c.NormalizedBytes, c.UnicodeHits = seed.cv.normLen, seed.cv.evasionUnicodeHits
	return v, 0
}
