package secvec

import (
	"errors"
	"sync"

	"github.com/yaklang/minirehs/ragel"
)

// PayloadMatch uses half-open byte offsets in the original input, including
// when the winning chain was decoded. A matching chain or verified
// local expression is localized. Other spans cover the winning segment. No
// input bytes are retained. For an independently verified field behavior
// across a segment cut, Index identifies the opening delimiter's segment.
type PayloadMatch struct {
	Index         int    `json:"index"`
	ByteStart     int    `json:"byte_start"`
	ByteEnd       int    `json:"byte_end"`
	DominantChain string `json:"dominant_chain,omitempty"`
	Localized     bool   `json:"localized"`
	Decoded       bool   `json:"decoded"`
	InCodeFence   bool   `json:"in_code_fence"`
}

// PayloadSource identifies what decided the verdict.
type PayloadSource string

const (
	PayloadFromModel   PayloadSource = "model"
	PayloadFromChain   PayloadSource = "chain"
	PayloadFromContext PayloadSource = "context"
	// PayloadFromBehavior identifies an ordered syntax witness independent
	// of the winning segment's classifier label.
	PayloadFromBehavior PayloadSource = "behavior"
	// PayloadFromStructure denotes an exact, unscored structural
	// conflict. The application owns the binding semantics.
	PayloadFromStructure PayloadSource = "structure"
	// PayloadFromBinary means only an entropy/control-byte heuristic
	// supported the classification of opaque bytes. No container or
	// compression format is inferred or unpacked by DetectPayload.
	PayloadFromBinary PayloadSource = "binary"
)

// PayloadDetection is a document decision. Prediction is the unchanged
// classifier output for the winning segment. Its IsAttack and Tier describe
// that segment, not the entire document. Use Alert and Family for detections.
// Risk is evidence strength in [0,1], not a calibrated probability.
type PayloadDetection struct {
	// ContextRequired preserves a literal-only observation without
	// authorizing a block. A consuming route and field role are required.
	ContextRequired bool `json:"context_required,omitempty"`
	// ConfusableName marks an escaped mixed-script comparison only.
	ConfusableName    bool                   `json:"confusable_name,omitempty"`
	Alert             bool                   `json:"alert"`
	Review            bool                   `json:"review"`
	Incomplete        bool                   `json:"incomplete"`
	Source            PayloadSource          `json:"source,omitempty"`
	Family            string                 `json:"family,omitempty"`
	Risk              float32                `json:"risk"`
	Evidence          PayloadMatch           `json:"evidence"`
	Segments          int                    `json:"segments"`
	ScannedBytes      int                    `json:"scanned_bytes"`
	SerializedContent SerializedContentFlags `json:"serialized_content,omitempty"`
	Prediction        Prediction             `json:"prediction"`
}

// HasSerializedContent reports whether format-verified serialized data was observed.
func (r PayloadDetection) HasSerializedContent() bool {
	return r.SerializedContent != 0
}

// SerializedFormats returns stable format identifiers for any serialized content observed.
func (r PayloadDetection) SerializedFormats() []string {
	return r.SerializedContent.Formats()
}

// DetectPayload accepts arbitrary bytes and a 64d or 128d payload model.
// It partitions the input on syntax boundaries, then runs a single Ragel
// scan over each disjoint segment. The legacy classifier can also sample
// up to 96 lexical positions per segment. There is no document sampling,
// repeated-run collapse, early exit or second localization pass. Chains
// cannot span segment boundaries. A field behavior may verify a complete
// operand on the contiguous raw input. Empty input is explicitly incomplete.
func (m *Model) DetectPayload(raw []byte) (PayloadDetection, error) {
	return m.detectPayload(raw, ContentOff, nil, nil, nil)
}

// PayloadStructure is a detached observation of one contiguous segment.
// Offset and Length refer to the original document. Each track has its own
// local coordinates. The legacy embedding is included for paired studies.
type PayloadStructure struct {
	Offset, Length int
	Lexical        PVec2x
	Structure      StructureProjection
}

type payloadStructureObserver struct {
	facts           func(int, int, StructureFacts)
	options         ragel.SyntaxOptions
	visit           func(PayloadStructure)
	rank            *PayloadRankSelection
	interpretations func(PayloadInterpretation, *ragel.FieldGrams)
	// whole borrows the workspace before the native classifier can reuse it.
	// It is meaningful only when one scan covers the complete document.
	whole *wholePayloadRank
	// wholeFacts selects the same compiled view requirements without
	// applying a forest. Segment-only diagnostics do not set this flag.
	wholeFacts bool
}

// DetectPayloadWithStructure adds bounded projections to the same segment
// scans and leaves the legacy decision unchanged. There is no inference of a
// document-wide decoder. Set Field only for independently framed values.
func (m *Model) DetectPayloadWithStructure(raw []byte, options ragel.SyntaxOptions, visit func(PayloadStructure)) (PayloadDetection, error) {
	if options.Languages == 0 || visit == nil {
		return PayloadDetection{Review: true, Incomplete: true}, errors.New("secvec: syntax languages and visitor required")
	}
	return m.detectPayload(raw, ContentOff, nil, nil, &payloadStructureObserver{options: options, visit: visit})
}

var payloadDetectSessions = sync.Pool{New: func() any { return new(FieldSession) }}

func (m *Model) detectPayload(raw []byte, mode ContentMode, visit func(int, ContentProfile), views func(int, ContentViews), structure *payloadStructureObserver) (PayloadDetection, error) {
	return m.detectPayloadUsing(raw, mode, visit, views, structure, nil)
}

func (m *Model) detectPayloadUsing(raw []byte, mode ContentMode, visit func(int, ContentProfile), views func(int, ContentViews), structure *payloadStructureObserver, session *FieldSession) (decision PayloadDetection, detectErr error) {
	return m.detectPayloadObserved(raw, mode, visit, views, structure, session, nil)
}

func (m *Model) detectPayloadObserved(raw []byte, mode ContentMode, visit func(int, ContentProfile), views func(int, ContentViews), structure *payloadStructureObserver, session *FieldSession, trace *familyTrace) (decision PayloadDetection, detectErr error) {
	if m == nil || m.Space != SpacePayload || len(m.Classes) == 0 ||
		(m.effectiveDim() != DimPVec && m.effectiveDim() != DimPVec2x) ||
		len(m.FeatureWeights) != m.effectiveDim() {
		return PayloadDetection{Incomplete: true, Review: true}, errors.New("secvec: initialized 64d or 128d payload model required")
	}
	if len(raw) == 0 {
		if structure != nil {
			_, err := ragel.NewSyntaxState(structure.options, nil)
			return PayloadDetection{Incomplete: true, Review: true}, err
		}
		return PayloadDetection{Incomplete: true, Review: true}, nil
	}
	pooled := session == nil
	if pooled {
		session = payloadDetectSessions.Get().(*FieldSession)
		defer payloadDetectSessions.Put(session)
	}
	var ordered lexicalSignal
	var sig *lexicalSignal
	if m.usesOrderedKeys() {
		sig = &ordered
	}
	var (
		gotField    bool
		gotVec      bool
		vec         PVec2x
		fieldRes    FieldResult
		obs         PayloadObservation
		contentObs  ContentObservation
		gotContent  bool
		structBuf   *structureBuffers
		structFacts StructureFacts
		gotStruct   bool
	)
	if structure != nil {
		structBuf = new(structureBuffers)
	}
	emit := func(r FieldResult) {
		fieldRes = r
		gotField = true
		if v, ok := r.Vector(); ok {
			vec = v
			gotVec = true
		} else if r.State == FieldPartial {
			vec = PVec2x(r.Projection.Vector)
		}
	}
	if err := session.resetPayloadDetect(0, len(raw), sig, emit); err != nil {
		return PayloadDetection{Incomplete: true, Review: true}, err
	}
	if visit != nil || views != nil || structure != nil {
		if err := session.ObserveActions(func(fa FieldActionFacts) {
			obs.Capture(fa)
			if visit != nil || views != nil {
				gotContent = contentObs.Capture(fa.Actions, summaryDecodeBytes)
			}
			if structure != nil {
				gotStruct = true
				structFacts = StructureFacts{
					viewInputs: structure.wholeFacts,
					grid:       structure.options.Footprint,
				}
				if obs.ready && obs.segment.ids != nil {
					segCopy := obs.segment
					structFacts.lexical = &segCopy
				}
				fa.Actions.ReadSyntax(&structFacts.syntax)
				if structure.facts != nil || structure.whole != nil || structure.interpretations != nil {
					fa.Actions.ReadInterpretations(&structFacts.readings, false)
				}
			}
		}); err != nil {
			return PayloadDetection{Incomplete: true, Review: true}, err
		}
	}
	used, err := session.Feed(raw, true)
	if err != nil {
		return PayloadDetection{Incomplete: true, Review: true}, err
	}
	cov := session.Coverage()
	if !gotField || used != len(raw) || !cov.Done {
		return PayloadDetection{
			Incomplete:   true,
			Review:       true,
			ScannedBytes: used,
		}, nil
	}
	if structure != nil && gotStruct {
		if structure.whole != nil {
			structure.whole.observe(&structFacts.readings, &vec, structBuf.inputs())
		} else if structure.interpretations != nil {
			visitInterpretations(structBuf.viewStorage(), &structFacts.readings, structure.options.Field, false, func(v Interpretation, grams *ragel.FieldGrams) {
				structure.interpretations(PayloadInterpretation{
					Offset: fieldRes.Facts.RawStart, Length: fieldRes.Facts.RawEnd - fieldRes.Facts.RawStart,
					Lexical: vec, Interpretation: v,
				}, grams)
			})
		} else if structure.facts != nil {
			structure.facts(fieldRes.Facts.RawStart, fieldRes.Facts.RawEnd-fieldRes.Facts.RawStart, structFacts)
		} else {
			v := PayloadStructure{
				Offset:  fieldRes.Facts.RawStart,
				Length:  fieldRes.Facts.RawEnd - fieldRes.Facts.RawStart,
				Lexical: vec,
			}
			structFacts.projectWith(&structBuf.input, &v.Structure)
			if structure.rank != nil {
				structure.rank.Observe(0, &v)
				structure.rank.Retain(0, 0)
			} else if structure.visit != nil {
				structure.visit(v)
			}
		}
	}
	if gotContent {
		if visit != nil {
			visit(0, contentObs.Views().Raw)
		} else if views != nil {
			views(0, contentObs.Views())
		}
	}
	if !gotVec {
		return PayloadDetection{
			Incomplete:   true,
			Review:       true,
			Segments:     1,
			ScannedBytes: len(raw),
			Evidence:     PayloadMatch{Index: 0, ByteStart: fieldRes.Facts.RawStart, ByteEnd: fieldRes.Facts.RawEnd},
		}, nil
	}
	var evalSig *lexicalSignal
	if sig != nil {
		evalSig = sig
	} else if m.lexical != nil {
		evalSig = m.commitSignal(raw, &ordered)
	}
	p := m.predictAcquired(vec[:], evalSig, false, true, nil, trace)
	if trace != nil {
		trace.observeSignals(&vec, -1, "")
	}
	alert := p.IsAttack && !p.AllowlistVetoed && (p.Tier == TierHigh || p.Tier == TierCritical)
	review := !alert && p.IsAttack && !p.AllowlistVetoed
	incomplete := cov.Status&(ragel.Partial|ragel.Overflow|ragel.Truncated) != 0 || cov.Flow.Dropped != 0 || cov.Machine.Dropped != 0
	if incomplete && !alert {
		review = true
	}
	family := p.Label
	risk := p.Credibility
	if !alert && !review {
		family, risk = "", 0
	}
	return PayloadDetection{
		Alert:        alert,
		Review:       review,
		Incomplete:   incomplete,
		Source:       PayloadFromModel,
		Family:       family,
		Risk:         risk,
		Segments:     1,
		ScannedBytes: len(raw),
		Evidence: PayloadMatch{
			Index:     0,
			ByteStart: fieldRes.Facts.RawStart,
			ByteEnd:   fieldRes.Facts.RawEnd,
		},
		Prediction: p,
	}, nil
}

func applySegmentFolds(v *PVec2x, folds int) {
	if folds > 0 {
		if split := clamp01(float64(folds) / 3.0); split > v[DimEvasionUnicodeSplit] {
			v[DimEvasionUnicodeSplit] = split
		}
	}
}
