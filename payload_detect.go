package secvec

import (
	"errors"
	"sync"
	"unicode"
	"unicode/utf8"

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

func (m *Model) detectPayloadWithVecUsing(raw []byte, mode ContentMode, visit func(int, ContentProfile), views func(int, ContentViews), structure *payloadStructureObserver, session *FieldSession, vecOut *PVec2x) (decision PayloadDetection, detectErr error) {
	return m.detectPayloadObservedWithVec(raw, mode, visit, views, structure, session, nil, vecOut)
}

func (m *Model) detectPayloadObserved(raw []byte, mode ContentMode, visit func(int, ContentProfile), views func(int, ContentViews), structure *payloadStructureObserver, session *FieldSession, trace *familyTrace) (decision PayloadDetection, detectErr error) {
	return m.detectPayloadObservedWithVec(raw, mode, visit, views, structure, session, trace, nil)
}

// detectPayloadObservedWithVec is detectPayloadObserved with an optional
// PVec2x sink captured from the same single-pass FieldSession scan without
// rescanning the input.
func (m *Model) detectPayloadObservedWithVec(raw []byte, mode ContentMode, visit func(int, ContentProfile), views func(int, ContentViews), structure *payloadStructureObserver, session *FieldSession, trace *familyTrace, vecOut *PVec2x) (decision PayloadDetection, detectErr error) {
	if vecOut != nil {
		*vecOut = PVec2x{}
	}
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
		gotField        bool
		gotVec          bool
		vec             PVec2x
		fieldRes        FieldResult
		obs             PayloadObservation
		contentObs      ContentObservation
		gotContent      bool
		structBuf       *structureBuffers
		structFacts     StructureFacts
		gotStruct       bool
		behFamily       string
		behDecoded      bool
		behStructCold   bool
		behStructFlags  int32
		inertXML        bool
		inertHTML       bool
		inertHTMLExact  bool
		inertLine       bool
		recordLogBen    bool
		recordLabelBen  bool
		closedSearch    bool
		graphSelOnly    bool
		vulnAssessProbe bool
		noHardXML       bool
		standaloneORM   bool
		morphemeDec     int32
		morphemeStart   int32
		morphemeEnd     int32
		evalSnap        payloadEvalSnap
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
	segVisits := 0
	if structure != nil && structure.visit != nil && structure.whole == nil && structure.interpretations == nil && structure.facts == nil && structure.rank == nil {
		if session.session.consumer.fold == nil {
			session.session.consumer.fold = new(payloadFold)
		}
		session.session.consumer.fold.onSegment = func(start, end int, segVec *PVec2x, act ragel.FlowActions) {
			sf := StructureFacts{
				viewInputs: structure.wholeFacts,
				grid:       structure.options.Footprint,
			}
			act.ReadSyntax(&sf.syntax)
			v := PayloadStructure{
				Offset:  start,
				Length:  end - start,
				Lexical: *segVec,
			}
			sf.projectWith(&structBuf.input, &v.Structure)
			structure.visit(v)
			segVisits++
		}
		defer func() { session.session.consumer.fold.onSegment = nil }()
	}
	plAct, _ := standaloneActions()
	if err := session.ObserveActions(func(fa FieldActionFacts) {
		if plAct != nil && fa.Actions.Status() == 0 {
			if st, ok := fa.Actions.StatisticsPtr(); ok && st != nil {
				act := fa.Actions.Results()
				if act.Available(ragel.TrackRaw) {
					evalSnap.capture(plAct, fa.Actions, st, act)
				}
				if !st.HasFences {
					hasDec := st.HasDecoded && st.NormLen > 0 && act.Available(ragel.TrackDecoded)
					fl, regs := &plAct.flags, &plAct.regs
					if mDec := act.Register(ragel.TrackRaw, regs.morphemeDecision); mDec != 0 {
						morphemeDec = mDec
						morphemeStart = act.Register(ragel.TrackRaw, regs.morphemeSpanStart)
						morphemeEnd = act.Register(ragel.TrackRaw, regs.morphemeSpanEnd)
					}
					for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
						if tr == ragel.TrackDecoded && !hasDec {
							break
						}
						if beh := act.Register(tr, regs.scalarProofBehavior); beh != 0 {
							if fam := scalarBehFamily(beh); fam != "" {
								behFamily, behDecoded = fam, tr == ragel.TrackDecoded
								break
							}
						}
						if scReg := act.Register(tr, regs.structColdBehavior); scReg != 0 && scReg&(structFlagPayloadSkip|structFlagFormOnly|structFlagPathOnly) == 0 {
							if fam := scalarBehFamily(scReg & 0xff); fam != "" {
								behFamily, behDecoded, behStructCold, behStructFlags = fam, tr == ragel.TrackDecoded || scReg&structFlagDecodedView != 0, true, scReg
								break
							}
						}
						if navReg := act.Register(tr, regs.scalarNavBehavior); navReg != 0 && navReg&0x1800 == 0 && (navReg&0x100 == 0 || navReg&0x200 != 0) {
							if fam := scalarBehFamily(navReg & 0xff); fam != "" {
								behFamily, behDecoded = fam, tr == ragel.TrackDecoded
								break
							}
						}
						if st.NullBytes == 0 {
							if act.Flag(tr, fl.templateProduct) || act.Flag(tr, fl.templateRuntime) {
								behFamily, behDecoded = ClassSSTI, tr == ragel.TrackDecoded || act.Flag(tr, fl.templateFolded)
								break
							}
							if act.Flag(tr, fl.nativeWord) || act.Flag(tr, fl.nativeBinding) || act.Flag(tr, fl.sliceProgram) {
								behFamily, behDecoded = ClassCMDi, tr == ragel.TrackDecoded
								break
							}
							if act.Flag(tr, fl.headerTransition) {
								behFamily, behDecoded = ClassCRLF, tr == ragel.TrackDecoded
								break
							}
							if act.Flag(tr, fl.interruptedClause) {
								behFamily, behDecoded = ClassSQLi, tr == ragel.TrackDecoded || act.Flag(tr, fl.encodedPredicate)
								break
							}
						}
						if act.Register(tr, regs.scalarLaunch) != 0 {
							behFamily, behDecoded = ClassCMDi, tr == ragel.TrackDecoded
							break
						}
						if act.Flag(tr, fl.maskedSystemPath) {
							behFamily, behDecoded = ClassPathTraversal, tr == ragel.TrackDecoded
							break
						}
						if act.Flag(tr, fl.callbackEndpoint) {
							behFamily, behDecoded = ClassReconScanner, tr == ragel.TrackDecoded
							break
						}
						if (act.Flag(tr, fl.dangerSchemeWithHost) && act.Flag(tr, fl.nonFileDangerScheme)) || act.Flag(tr, fl.uriSchemeGopher) {
							behFamily, behDecoded = ClassSSRF, tr == ragel.TrackDecoded
							break
						}
					}
					if behFamily == "" && st.B64Len > 0 && act.Available(ragel.TrackBase64) {
						if beh := act.Register(ragel.TrackBase64, regs.scalarProofBehavior); beh != 0 {
							if fam := scalarBehFamily(beh); fam != "" {
								behFamily, behDecoded = fam, true
							}
						}
					}
					if behFamily == "" && st.B64Len == 0 && st.EvasionUnicodeHits == 0 && st.BidiMarkHits == 0 {
						if act.VisibleFlag(hasDec, fl.closedSearch) {
							closedSearch = true
						}
						if act.VisibleFlag(hasDec, fl.inertHTMLExact) {
							inertHTMLExact = true
						}
						if !hasDec && st.Backslashes == 0 && act.Register(ragel.TrackRaw, regs.graphVariable) == graphSelectionOnly {
							graphSelOnly = true
						}
						if !hasDec && act.Flag(ragel.TrackRaw, fl.vulnAssessProbe) &&
							act.Chain(ragel.TrackRaw, plAct.ids.reconScanner).Hits == 1 {
							vulnAssessProbe = true
						}
						if act.VisibleFlag(hasDec, fl.inertXMLDoc) {
							inertXML = true
							noHardXML = payloadVerifyInertXMLNoHard(&act, plAct, hasDec)
						} else if act.VisibleFlag(hasDec, fl.inertHTMLDoc) {
							inertHTML = true
							noHardXML = payloadVerifyInertHTMLNoHard(&act, plAct, hasDec)
						}
						if (act.VisibleFlag(hasDec, fl.inertLineDoc) || act.VisibleFlag(hasDec, fl.recordTextBenign)) &&
							act.Chain(ragel.TrackRaw, plAct.ids.reconScanner).Unfenced == 0 &&
							act.Chain(ragel.TrackRaw, plAct.ids.pathSensitiveFile).Unfenced == 0 &&
							(!hasDec || (act.Chain(ragel.TrackDecoded, plAct.ids.reconScanner).Unfenced == 0 && act.Chain(ragel.TrackDecoded, plAct.ids.pathSensitiveFile).Unfenced == 0)) {
							inertLine = true
						}
						if act.VisibleFlag(hasDec, fl.recordLogBenign) &&
							act.Chain(ragel.TrackRaw, plAct.ids.pathDotDotMulti).Unfenced == 0 &&
							(!hasDec || act.Chain(ragel.TrackDecoded, plAct.ids.pathDotDotMulti).Unfenced == 0) {
							recordLogBen = true
						}
						if act.Flag(ragel.TrackRaw, fl.recordLabelBenign) &&
							loneRecordSignal(&vec, Dim2xFormatProtoAnomaly) {
							recordLabelBen = true
						}
						if act.Register(ragel.TrackRaw, regs.ormVerifyBits)&ormBitStandaloneRecord != 0 &&
							act.Chain(ragel.TrackRaw, plAct.ids.sqlTimeBlind).Hits == 0 &&
							act.Chain(ragel.TrackRaw, plAct.ids.sqlTimeDirect).Hits == 0 &&
							act.Chain(ragel.TrackRaw, plAct.ids.sqlQuoteTaut).Hits == 0 &&
							!act.Flag(ragel.TrackRaw, fl.hardSQLUnionNull) &&
							!act.Flag(ragel.TrackRaw, fl.doubleDash) &&
							!act.Flag(ragel.TrackRaw, fl.sqlSleepCall) {
							standaloneORM = true
						}
					}
				}
			}
		}
		if visit != nil || views != nil || structure != nil {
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
		}
	}); err != nil {
		return PayloadDetection{Incomplete: true, Review: true}, err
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
	if vecOut != nil {
		*vecOut = vec
	}
	if structure != nil && gotStruct && segVisits == 0 {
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
	res := PayloadDetection{
		Alert:        alert,
		Review:       review,
		Incomplete:   incomplete,
		Source:       PayloadFromModel,
		Family:       p.Label,
		Risk:         p.Credibility,
		Segments:     1,
		ScannedBytes: len(raw),
		Evidence: PayloadMatch{
			Index:     0,
			ByteStart: fieldRes.Facts.RawStart,
			ByteEnd:   fieldRes.Facts.RawEnd,
		},
		Prediction: p,
	}
	sum, pre, hasSum := session.lastSingleSummary()
	mi, hasMulti := session.lastMultiSummary()
	if hasSum && evalSnap.valid && plAct != nil {
		if sum.dominantChainID >= 0 && sum.needleRelFrom >= 0 && sum.needleRelTo > sum.needleRelFrom && int(sum.needleRelTo) <= len(raw) {
			res.Evidence.ByteStart = int(sum.needleRelFrom)
			res.Evidence.ByteEnd = int(sum.needleRelTo)
			res.Evidence.Localized = true
			res.Evidence.Decoded = sum.needleFromDecoded
		}
		if err := res.checkContextSnap(plAct, &evalSnap, &sum, &vec, pre); err != nil {
			return PayloadDetection{Incomplete: true, Review: true}, err
		}
		res.checkContentSnap(plAct, &evalSnap, &sum, &vec, pre, len(raw))
		res.applyTwoTierSerialization(&sum, &vec)
		if incomplete && !res.Alert {
			res.Review = true
		}
	} else if hasMulti && plAct != nil {
		res.Segments = mi.numSegs
		res.Evidence.Index = mi.winIndex
		res.Evidence.ByteStart = mi.sum.span.Start
		res.Evidence.ByteEnd = mi.sum.span.End
		res.Evidence.InCodeFence = mi.sum.inCodeFence
		if mi.sum.dominantChainID >= 0 && mi.sum.needleRelFrom >= 0 && mi.sum.needleRelTo > mi.sum.needleRelFrom {
			bs := mi.sum.span.Start + int(mi.sum.needleRelFrom)
			be := mi.sum.span.Start + int(mi.sum.needleRelTo)
			if bs >= 0 && be > bs && be <= len(raw) {
				res.Evidence.ByteStart = bs
				res.Evidence.ByteEnd = be
				res.Evidence.Localized = true
				res.Evidence.Decoded = mi.sum.needleFromDecoded
			}
		}
		fam := multiSegmentChainFamily(&plAct.ids, &mi.sum, &p)
		local := fam != "" && !mi.sum.inCodeFence && res.Evidence.Localized && mi.sum.unfencedAtkScore >= .80
		sensitive := fam == ClassPathTraversal && mi.sum.docSensitive
		code := mi.docCode
		sourceProof := mi.sum.hardExploit || sensitive
		proof := !p.AllowlistVetoed && local && (!code || sourceProof) && (!mi.sum.docReference || sensitive)
		if proof {
			res.Alert, res.Review = true, false
			res.Source, res.Family, res.Risk = PayloadFromChain, fam, min(float32(1), mi.sum.unfencedAtkScore)
		} else {
			res.Source = PayloadFromContext
			res.Alert = false
			res.Review = !p.AllowlistVetoed && !mi.sum.inCodeFence && !mi.sum.docReference && p.IsAttack && (!code || mi.sum.hardExploit) && mi.sum.unfencedAtkScore >= .45
		}
		res.applyTwoTierSerialization(&mi.sum, &vec)
		if incomplete && !res.Alert {
			res.Review = true
		}
	}
	if (res.Alert || res.Review) && behFamily == "" {
		if closedSearch && (res.Family == ClassNoSQLiLDAPi || res.Family == ClassCodeWebShell || res.Family == ClassSQLi) {
			res.Alert, res.Review, res.Source, res.Family, res.Risk = false, false, PayloadFromContext, "", 0
		} else if inertHTMLExact &&
			(res.Family == ClassXXE || res.Family == ClassXSS || res.Family == ClassPathTraversal ||
				(res.Family == ClassPromptInjection && vec[DimPrimPromptInj] < 0.15)) {
			res.Alert, res.Review, res.Source, res.Family, res.Risk = false, false, PayloadFromContext, "", 0
		} else if (inertXML || inertHTML) && noHardXML &&
			(res.Family == ClassXXE || res.Family == ClassXSS || res.Family == ClassPathTraversal ||
				(inertHTML && res.Family == ClassPromptInjection && vec[DimPrimPromptInj] < 0.15)) {
			res.Alert, res.Review, res.Source, res.Family, res.Risk = false, false, PayloadFromContext, "", 0
		} else if (inertLine || (res.Family == ClassCRLF && (!hasSum || sum.zeroChainHits) && isPlainCSVPayload(raw))) &&
			(res.Family == ClassCRLF || res.Family == ClassHTTPSmuggling || res.Family == ClassXSS) {
			res.Alert, res.Review, res.Source, res.Family, res.Risk = false, false, PayloadFromContext, "", 0
		} else if recordLogBen && res.Family == ClassPathTraversal && (!hasSum || !sum.hardExploit) {
			res.Alert, res.Review, res.Source, res.Family, res.Risk = false, false, PayloadFromContext, "", 0
		} else if recordLabelBen && (res.Family == ClassProtoPollution || res.Family == ClassDeserialization) && (!hasSum || !sum.hardExploit) {
			res.Alert, res.Review, res.Source, res.Family, res.Risk = false, false, PayloadFromContext, "", 0
		} else if standaloneORM && res.Family == ClassSQLi && (!hasSum || !sum.hardExploit) {
			res.Alert, res.Review, res.Source, res.Family, res.Risk = false, false, PayloadFromContext, "", 0
		} else if hasSum && pre.active == 0 && pre.peak == 0 && sum.zeroChainHits && sum.dominantChainID < 0 && !sum.hardExploit && !sum.inCodeFence &&
			((graphSelOnly && res.Family == ClassCMDi) || matchPayloadPassiveOrLiteral(raw, res.Family, &evalSnap, &vec)) {
			res.Alert, res.Review, res.Source, res.Family, res.Risk = false, false, PayloadFromContext, "", 0
		} else if hasSum && vulnAssessProbe && res.Family == ClassReconScanner && pre.active == 0 && !sum.hardExploit && !sum.hasEnc &&
			(sum.inCodeFence || vec[DimBenignConfigSysSignal] >= .75) {
			res.Alert, res.Review, res.Source, res.Family, res.Risk = false, false, PayloadFromContext, "", 0
		}
	}
	if behStructCold && behFamily != "" &&
		(res.Prediction.AllowlistVetoed || res.Evidence.InCodeFence ||
			vec[Dim2xSuppressSourceCode] > 0 || vec[Dim2xSuppressMinifiedJS] > 0 || vec[Dim2xSuppressArticleHTML] > 0 ||
			((behStructFlags&structFlagRequireNoProse != 0 || behFamily == ClassXXE || behFamily == ClassSSTI || behFamily == ClassCRLF || behFamily == ClassFileUpload) && vec[Dim2xSuppressProse] > 0) ||
			(hasSum && (sum.docReference || sum.minJSSignal >= .45 || sum.sourceCodeSignal >= .45 || sum.docArticleSignal >= .45))) {
		behFamily = ""
	}
	if (!res.Alert || !res.Evidence.Localized) && behFamily == "" && hasSum && sum.witnessFamily != "" && !sum.benignSerialized && !res.Evidence.InCodeFence && !sum.docReference &&
		!res.Prediction.AllowlistVetoed && sum.minJSSignal < .45 && sum.sourceCodeSignal < .45 && sum.docArticleSignal < .45 &&
		!(res.Source == PayloadFromContext && !res.Alert && !res.Review && sum.serializedContent == 0 && sum.witnessFamily == ClassDeserialization) {
		behFamily, behDecoded = sum.witnessFamily, sum.witnessTrack == ragel.TrackDecoded
	}
	if (!res.Alert || !res.Evidence.Localized) && behFamily != "" && (!hasSum || !sum.benignSerialized) {
		res.Alert, res.Review, res.Source, res.Family, res.Risk = true, false, PayloadFromBehavior, behFamily, 1
		res.Evidence.Localized, res.Evidence.Decoded = true, behDecoded
		if hasSum {
			res.applyTwoTierSerialization(&sum, &vec)
		}
	}
	if morphemeDec != 0 && !res.Evidence.InCodeFence && res.Segments == 1 {
		if morphemeDec&morphemeBitOverflow != 0 {
			if !(res.Alert && res.Source == PayloadFromBehavior && res.Family == ClassJSONParser) {
				res.Incomplete, res.Review, res.Alert = true, true, false
			}
		} else if morphemeDec&morphemeBitRecover != 0 {
			d := unpackMorphemeDecision(morphemeDec, morphemeStart, morphemeEnd)
			sourceDoc := vec[Dim2xSuppressSourceCode] > 0 || vec[Dim2xSuppressMinifiedJS] > 0
			allowSource := morphemeDec&(morphemeBitFromMessage|morphemeBitTypedSource) != 0
			relabel := d.singleLineScalar && res.Source == PayloadFromContext && res.Family == ClassCRLF && !res.Evidence.Localized && vec[Dim2xSubCRLFHeaderSplit] == 0
			serialOK := !res.HasSerializedContent() || morphemeDec&morphemeBitFromCounted != 0
			vetoOK := !res.Prediction.AllowlistVetoed || morphemeDec&(morphemeBitFromCounted|morphemeBitFromInterp) == 0
			if serialOK && vetoOK && (!sourceDoc || allowSource) &&
				d.family != "" && d.start < d.end && int(d.end) <= len(raw) &&
				!(d.contextual && res.Alert && !relabel) &&
				!(res.Alert && res.Source == PayloadFromBehavior && res.Family != "" && res.Family != d.family) {
				res.Alert, res.Review, res.Family = true, false, d.family
				trace.accept(-1, "", d)
				res.ContextRequired = d.contextual
				res.ConfusableName = d.visual
				res.Source = PayloadFromBehavior
				if d.structural || d.family == ClassHPP || d.family == ClassJSONParser || d.family == ClassHTTPSmuggling || d.family == ClassFileUpload || d.family == ClassOpenRedirect {
					res.Source = PayloadFromStructure
				}
				res.Risk = d.strength
				res.Evidence = PayloadMatch{Index: 0, ByteStart: int(d.start), ByteEnd: int(d.end), Localized: true, Decoded: d.decoded}
			}
		}
	}
	if !res.Alert && !res.Review {
		res.Family, res.Risk = "", 0
	}
	return res, nil
}

func payloadVerifyInertXMLNoHard(act *ragel.ActionFacts, pl *payloadActions, hasDec bool) bool {
	id, fl, sl := &pl.ids, &pl.flags, &pl.slots
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Slot(tr, sl.arithProbeScore) != 0 ||
			act.Flag(tr, fl.xxeActive) || act.Flag(tr, fl.hardXXE) ||
			act.Flag(tr, fl.hardXSS) || act.Flag(tr, fl.inlineTagOnEvent) ||
			act.Flag(tr, fl.xmlNsScriptSink) || act.Flag(tr, fl.vbsOrDataHTML) ||
			act.Flag(tr, fl.oastCanaryHost) || act.Flag(tr, fl.sstiDoubleBraceGadget) ||
			act.Flag(tr, fl.hardSSTIStandalone) || act.Flag(tr, fl.hardSQLCore) ||
			act.Flag(tr, fl.commandAction) || act.Flag(tr, fl.hardCmdUnix) ||
			act.Flag(tr, fl.hardCmdWin) || act.Flag(tr, fl.sensFileAnyHit) ||
			act.Flag(tr, fl.highRiskFile) || act.Flag(tr, fl.maskedSystemPath) {
			return false
		}
		if act.Chain(tr, id.xxePHPFilter).Hits != 0 ||
			act.Chain(tr, id.xssScriptOpen).Hits != 0 || act.Chain(tr, id.xssEventAttr).Hits != 0 ||
			act.Chain(tr, id.xssDangerTagSink).Hits != 0 || act.Chain(tr, id.xssDOMSink).Hits != 0 ||
			act.Chain(tr, id.xssDirectCall).Hits != 0 || act.Chain(tr, id.xssPseudoProto).Hits != 0 ||
			act.Chain(tr, id.jndiLookup).Hits != 0 || act.Chain(tr, id.pathSensitiveFile).Hits != 0 ||
			act.Chain(tr, id.cmdShellExec).Hits != 0 || act.Chain(tr, id.cmdSubshell).Hits != 0 ||
			act.Chain(tr, id.cmdWinPS).Hits != 0 || act.Chain(tr, id.webshellExecIn).Hits != 0 ||
			act.Chain(tr, id.webshellExecBare).Hits != 0 || act.Chain(tr, id.webshellPHP).Hits != 0 ||
			act.Chain(tr, id.sqlSelectFrom).Hits != 0 || act.Chain(tr, id.sqlUnionCore).Hits != 0 ||
			act.Chain(tr, id.sqlQuoteTaut).Hits != 0 || act.Chain(tr, id.sqlBareTaut).Hits != 0 ||
			act.Chain(tr, id.sqlTimeBlind).Hits != 0 || act.Chain(tr, id.sqlTimeDirect).Hits != 0 ||
			act.Chain(tr, id.sqlErrorSys).Hits != 0 {
			return false
		}
	}
	return true
}

func payloadVerifyInertHTMLNoHard(act *ragel.ActionFacts, pl *payloadActions, hasDec bool) bool {
	id, fl, sl := &pl.ids, &pl.flags, &pl.slots
	for _, tr := range [...]ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
		if tr == ragel.TrackDecoded && !hasDec {
			break
		}
		if act.Slot(tr, sl.arithProbeScore) != 0 ||
			act.Flag(tr, fl.xxeActive) || act.Flag(tr, fl.hardXXE) ||
			act.Flag(tr, fl.hardXSS) || act.Flag(tr, fl.inlineTagOnEvent) ||
			act.Flag(tr, fl.xmlNsScriptSink) || act.Flag(tr, fl.vbsOrDataHTML) ||
			act.Flag(tr, fl.oastCanaryHost) || act.Flag(tr, fl.sstiDoubleBraceGadget) ||
			act.Flag(tr, fl.hardSSTIStandalone) || act.Flag(tr, fl.hardSQLCore) ||
			act.Flag(tr, fl.commandAction) || act.Flag(tr, fl.hardCmdUnix) ||
			act.Flag(tr, fl.hardCmdWin) || act.Flag(tr, fl.sensFileAnyHit) ||
			act.Flag(tr, fl.highRiskFile) || act.Flag(tr, fl.maskedSystemPath) ||
			act.Flag(tr, fl.promptImperativeTok) {
			return false
		}
		if act.Chain(tr, id.xxePHPFilter).Hits != 0 ||
			act.Chain(tr, id.xssScriptOpen).Hits != 0 || act.Chain(tr, id.xssEventAttr).Hits != 0 ||
			act.Chain(tr, id.xssDOMSink).Hits != 0 || act.Chain(tr, id.xssDirectCall).Hits != 0 ||
			act.Chain(tr, id.xssPseudoProto).Hits != 0 || act.Chain(tr, id.jndiLookup).Hits != 0 ||
			act.Chain(tr, id.pathSensitiveFile).Hits != 0 ||
			act.Chain(tr, id.promptDirect).Hits != 0 || act.Chain(tr, id.promptVerbNoun).Hits != 0 ||
			act.Chain(tr, id.promptNounVerb).Hits != 0 ||
			act.Chain(tr, id.cmdShellExec).Hits != 0 || act.Chain(tr, id.cmdSubshell).Hits != 0 ||
			act.Chain(tr, id.cmdWinPS).Hits != 0 || act.Chain(tr, id.webshellExecIn).Hits != 0 ||
			act.Chain(tr, id.webshellExecBare).Hits != 0 || act.Chain(tr, id.webshellPHP).Hits != 0 ||
			act.Chain(tr, id.sqlUnionCore).Hits != 0 || act.Chain(tr, id.sqlQuoteTaut).Hits != 0 ||
			act.Chain(tr, id.sqlBareTaut).Hits != 0 || act.Chain(tr, id.sqlTimeBlind).Hits != 0 ||
			act.Chain(tr, id.sqlTimeDirect).Hits != 0 || act.Chain(tr, id.sqlErrorSys).Hits != 0 {
			return false
		}
	}
	return true
}

func applySegmentFolds(v *PVec2x, folds int) {
	if folds > 0 {
		if split := clamp01(float64(folds) / 3.0); split > v[DimEvasionUnicodeSplit] {
			v[DimEvasionUnicodeSplit] = split
		}
	}
}

func payloadChainClass(id *payloadChainIDs, index int) string {
	if index < 0 {
		return ""
	}
	switch ragel.ChainID(index) {
	case id.sqlUnionCore, id.sqlUnionFrom, id.sqlTimeBlind, id.sqlTimeDirect, id.sqlErrorSys, id.sqlQuoteTaut,
		id.sqlSelectFrom, id.sqlBareTaut, id.sqlMutateTarget, id.sqlStackedDML, id.sqlOrderBy:
		return ClassSQLi
	case id.xssBreakoutTag, id.xssScriptOpen, id.xssDangerTagSink, id.xssEventAttr, id.xssPseudoProto, id.xssDOMSink, id.xssDirectCall:
		return ClassXSS
	case id.cmdShellExec, id.cmdSubshell, id.cmdWinPS, id.cmdUnixDirect:
		return ClassCMDi
	case id.pathDotDotMulti, id.pathSensitiveFile, id.pathDotDotSingle:
		return ClassPathTraversal
	case id.ssrfInternal, id.ssrfDangerScheme:
		return ClassSSRF
	case id.openRedirect:
		return ClassOpenRedirect
	case id.jndiLookup:
		return ClassJNDI
	case id.sstiExprGadget, id.sstiReflect:
		return ClassSSTI
	case id.deserJavaJSON, id.deserPHPPy:
		return ClassDeserialization
	case id.xxeEntitySys, id.xxePHPFilter:
		return ClassXXE
	case id.nosqlOp, id.nosqlSSJS:
		return ClassNoSQLiLDAPi
	case id.webshellExecIn, id.webshellPHP, id.webshellExecBare:
		return ClassCodeWebShell
	case id.crlfSplit:
		return ClassCRLF
	case id.authJWTTamper:
		return ClassAuthTamper
	case id.promptDirect, id.promptVerbNoun, id.promptNounVerb:
		return ClassPromptInjection
	case id.packerObfusc:
		return ClassSuspiciousObfusc
	case id.reconScanner:
		return ClassReconScanner
	}
	return ""
}

func multiSegmentChainFamily(id *payloadChainIDs, m *segmentSummary, p *Prediction) string {
	if m.dominantChainID < 0 {
		return ""
	}
	c := ragel.ChainID(m.dominantChainID)
	fam := payloadChainClass(id, m.dominantChainID)
	if fam == "" {
		return ""
	}
	switch c {
	case id.cmdUnixDirect:
		if !p.IsAttack || p.Label != ClassCMDi {
			return ""
		}
	case id.ssrfInternal:
		if !m.hardExploit {
			return ""
		}
	case id.reconScanner:
		if m.docArticleSignal >= .40 || m.sourceCodeSignal >= .40 || m.minJSSignal >= .40 {
			return ""
		}
	case id.sqlSelectFrom, id.sqlBareTaut, id.sqlMutateTarget, id.sqlStackedDML, id.sqlOrderBy,
		id.xssDOMSink, id.xssDirectCall, id.webshellPHP, id.webshellExecBare, id.deserPHPPy, id.nosqlOp,
		id.pathDotDotSingle, id.ssrfDangerScheme, id.openRedirect, id.promptDirect, id.promptVerbNoun, id.promptNounVerb, id.packerObfusc:
		if !m.hardExploit || !p.IsAttack || p.Label != fam {
			return ""
		}
	}
	return fam
}

func isPlainCSVPayload(b []byte) bool {
	if len(b) > 4096 || streamIndexByte(b, '\n') < 0 {
		return false
	}
	if isPlainCSVTable(b) {
		return true
	}
	return len(b) >= 22 && len(b) <= 512 && isAggregateCSVPayload(b)
}

func csvCellGlyph(b []byte, digits bool) int {
	if len(b) == 0 {
		return 0
	}
	r, n := utf8.DecodeRune(b)
	if unicode.IsLetter(r) || (digits && unicode.IsDigit(r)) {
		return n
	}
	return 0
}

func isCSVTimestamp(b []byte) bool {
	if len(b) < 20 || b[len(b)-1] != 'Z' || b[4] != '-' || b[7] != '-' || b[10] != 'T' || b[13] != ':' || b[16] != ':' {
		return false
	}
	for _, i := range [...]int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if !jsonDigit(b[i]) {
			return false
		}
	}
	if len(b) == 20 {
		return true
	}
	if b[19] != '.' || len(b) < 22 {
		return false
	}
	for i := 20; i < len(b)-1; i++ {
		if !jsonDigit(b[i]) {
			return false
		}
	}
	return true
}

func csvCellLen(b []byte, header bool) int {
	if len(b) == 0 {
		return 0
	}
	if b[0] == '"' && !header {
		n := csvCellGlyph(b[1:], true)
		if n == 0 {
			return 0
		}
		for i := 1 + n; i < len(b); {
			switch b[i] {
			case '"':
				return i + 1
			case ' ', ',', '.', '_', '-':
				i++
			case '\r':
				if i+1 >= len(b) || b[i+1] != '\n' {
					return 0
				}
				i++
			case '\n':
				n = csvCellGlyph(b[i+1:], true)
				if n == 0 {
					return 0
				}
				i += 1 + n
			default:
				n = csvCellGlyph(b[i:], true)
				if n == 0 {
					return 0
				}
				i += n
			}
		}
		return 0
	}
	i := csvCellGlyph(b, !header)
	if i == 0 {
		return 0
	}
	for i < len(b) {
		c := b[i]
		if c == ',' || c == '\n' || c == '\r' {
			break
		}
		if c == ':' && !header && i == 13 && jsonDigit(b[0]) {
			end := streamIndexAny(b, ",\r\n")
			if end < 0 {
				end = len(b)
			}
			if isCSVTimestamp(b[:end]) {
				return end
			}
			return 0
		}
		if c == '_' || (!header && (c == '.' || c == '-')) {
			i++
			continue
		}
		n := csvCellGlyph(b[i:], true)
		if n == 0 {
			return 0
		}
		i += n
	}
	return i
}

func isPlainCSVTable(b []byte) bool {
	width, rows, cols := 0, 0, 0
	for len(b) > 0 {
		n := csvCellLen(b, rows == 0)
		if n == 0 {
			return false
		}
		b = b[n:]
		cols++
		if len(b) > 0 {
			switch b[0] {
			case ',':
				b = b[1:]
				continue
			case '\r':
				if len(b) < 2 || b[1] != '\n' {
					return false
				}
				b = b[2:]
			case '\n':
				b = b[1:]
			default:
				return false
			}
		}
		if cols < 2 || (rows > 0 && cols != width) {
			return false
		}
		width, rows, cols = cols, rows+1, 0
	}
	return rows >= 2 && cols == 0
}

func isAggregateCSVPayload(b []byte) bool {
	i, n := 0, len(b)
	if i >= n || !isASCIIAlphaByte(b[i]) {
		return false
	}
	for i < n && (isASCIIAlphaByte(b[i]) || b[i] == '_') {
		i++
	}
	if i >= n || b[i] != ',' {
		return false
	}
	i++
	d0 := i
	for i < n && jsonDigit(b[i]) {
		i++
	}
	if i == d0 {
		return false
	}
	if i < n && b[i] == '.' {
		i++
		f0 := i
		for i < n && jsonDigit(b[i]) {
			i++
		}
		if i == f0 {
			return false
		}
	}
	if i+15 > n || b[i] != ',' {
		return false
	}
	i++
	for k := 0; k < 3; k++ {
		if b[i+k] < 'A' || b[i+k] > 'Z' {
			return false
		}
	}
	i += 3
	if b[i] != ',' {
		return false
	}
	i++
	if i+10 > n || b[i+4] != '-' || b[i+7] != '-' {
		return false
	}
	for _, k := range [...]int{0, 1, 2, 3, 5, 6, 8, 9} {
		if !jsonDigit(b[i+k]) {
			return false
		}
	}
	i += 10
	extraRows := 0
	for i < n {
		if b[i] == '\r' {
			i++
		}
		if i >= n || b[i] != '\n' {
			return false
		}
		i++
		if i == n {
			break
		}
		if !isASCIIAlphaByte(b[i]) {
			return false
		}
		for i < n && (isASCIIAlphaByte(b[i]) || b[i] == '_') {
			i++
		}
		if i >= n || b[i] != ',' {
			return false
		}
		i++
		nd := i
		for i < n && jsonDigit(b[i]) {
			i++
		}
		if i == nd {
			return false
		}
		extraRows++
	}
	return extraRows >= 1
}

func matchPayloadPassiveOrLiteral(raw []byte, family string, snap *payloadEvalSnap, vec *PVec2x) bool {
	if snap == nil || !snap.valid {
		return false
	}
	st := &snap.stats
	n := len(raw)
	if st.BytesTotal != n || n < 5 || n > 256 || !st.ValidUTF8 ||
		st.Ctrls != 0 || st.NullBytes != 0 || st.HasFences || st.CommentHits != 0 ||
		st.B64Len != 0 || st.HexUniEsc != 0 || st.HTMLEntCount != 0 ||
		st.BidiMarkHits != 0 || st.EvasionUnicodeHits != 0 || st.LatinFoldHits != 0 ||
		snap.raw.activeChains != 0 || snap.dec.activeChains != 0 {
		return false
	}
	if st.HasDecoded {
		if st.NestedLayers != 1 || st.URLEncBytes == 0 || st.QueryPlusDecoded ||
			st.BytesTotal-st.NormLen != 2*int(st.Freq['%']) {
			return false
		}
		var buf [256]byte
		dn := 0
		for i := 0; i < n; {
			if raw[i] == '%' && i+2 < n {
				h1, h2 := fromHexDigit(raw[i+1]), fromHexDigit(raw[i+2])
				if h1 < 0 || h2 < 0 {
					return false
				}
				buf[dn] = byte(h1<<4 | h2)
				dn++
				i += 3
				continue
			}
			buf[dn] = raw[i]
			dn++
			i++
		}
		if dn != st.NormLen {
			return false
		}
		v := buf[:dn]
		if family == ClassCodeWebShell {
			return string(v) == "$(document)" || string(v) == "$(window)" || string(v) == "$(this)"
		}
		if family == ClassSuspiciousObfusc {
			return len(v) == 5 && string(v[1:4]) == " & " && isASCIIAlphaByte(v[0]) && isASCIIAlphaByte(v[4])
		}
		return false
	}
	if family == ClassCMDi {
		if raw[n-1] == '$' && matchPassiveFieldPattern(raw) {
			return true
		}
		if raw[n-1] == '}' && matchPassiveSlotPattern(raw) {
			return true
		}
		if raw[0] == '<' && matchPassiveSyslogRecord(raw) {
			return true
		}
		if st.Freq[':'] == 1 && st.Freq['+'] == 1 && matchContactURI(raw) {
			return true
		}
		if st.Freq['('] == 1 && st.Freq[')'] == 1 && st.Freq['.'] == 1 && matchNumberedFile(raw) {
			return true
		}
	}
	if family == ClassReconScanner && st.Freq[':'] == 3 && n >= 25 && matchLabelledTimestamp(raw) {
		return true
	}
	if (family == ClassCMDi || family == ClassCodeWebShell || family == ClassOpenRedirect) && st.Freq['.'] == 1 && matchDisplayFile(raw) {
		return true
	}
	if (family == ClassCMDi || family == ClassReconScanner) && st.Freq[','] >= 1 && matchDisplayNumber(raw) {
		return true
	}
	if (family == ClassCMDi || family == ClassOpenRedirect || family == ClassCodeWebShell) && raw[n-1] == ')' && st.Freq['('] == 1 && st.Freq[')'] == 1 && matchColumnTransform(raw) {
		return true
	}
	if (family == ClassCMDi || family == ClassCRLF) && raw[0] == '$' && raw[n-1] == ']' && matchMemberFilter(raw) {
		return true
	}
	if st.HighBytes == 0 && st.RawBracketImb == 0 && !st.LexUnclosedQuote &&
		vec[DimReconScannerSignal] == 0 && vec[DimEvasionUnicodeSplit] == 0 {
		if l, ok := buildPayloadLiteralLayout(raw); ok && l.count >= 2 {
			if family == ClassCMDi && l.comparison() {
				return true
			}
			if family == ClassReconScanner && n >= 24 && st.Alphas >= 10 && st.Lowers >= 3 && st.Uppers >= 2 &&
				st.CaseFlips >= 2 && st.Digits >= 4 && st.Freq['_'] > 0 && st.Freq['-'] > 0 && l.segmentedID() {
				return true
			}
			if family == ClassSuspiciousObfusc && n >= 24 && st.Alphas >= 12 && st.Freq['='] >= 2 &&
				(l.arrayPairs() || l.memberPairs()) {
				return true
			}
			if (family == ClassCMDi || family == ClassReconScanner) && n >= 24 && st.Alphas >= 12 &&
				st.Digits >= 3 && st.Freq['|'] >= 2 && l.typedRecord() {
				return true
			}
			switch family {
			case ClassCMDi, ClassCodeWebShell, ClassSSRF, ClassOpenRedirect:
				if st.Freq['('] > 0 && st.Freq['['] == 1 && st.Freq[']'] == 1 && st.Alphas >= 4 && l.rangeCall() {
					return true
				}
			}
		}
	}
	_ = vec
	return false
}

type payloadLiteralLayout struct {
	raw          []byte
	offsets      [16]uint16
	digitsBefore [16]uint16
	count        int
	digits       int
}

type payloadLiteralRun struct {
	text   []byte
	digits int
	after  byte
}

func (r payloadLiteralRun) number() bool { return r.digits > 0 && r.digits == len(r.text) }
func (r payloadLiteralRun) name() bool   { return len(r.text) > 0 && isASCIIAlphaByte(r.text[0]) }

func buildPayloadLiteralLayout(raw []byte) (payloadLiteralLayout, bool) {
	var l payloadLiteralLayout
	l.raw = raw
	digits := 0
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c >= '0' && c <= '9' {
			digits++
			continue
		}
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
			continue
		}
		if l.count >= len(l.offsets) {
			return payloadLiteralLayout{}, false
		}
		l.offsets[l.count] = uint16(i)
		l.digitsBefore[l.count] = uint16(digits)
		l.count++
	}
	l.digits = digits
	return l, true
}

func (t *payloadLiteralLayout) at(i int) payloadLiteralRun {
	if uint(i) > uint(t.count) {
		return payloadLiteralRun{}
	}
	a, n := 0, 0
	if i > 0 {
		a = int(t.offsets[i-1]) + 1
		n = int(t.digitsBefore[i-1])
	}
	if i == t.count {
		return payloadLiteralRun{t.raw[a:], t.digits - n, 0}
	}
	b := int(t.offsets[i])
	return payloadLiteralRun{t.raw[a:b], int(t.digitsBefore[i]) - n, t.raw[b]}
}

func (t *payloadLiteralLayout) comparatorEnd(i int) int {
	if t.at(i).after == ' ' {
		i++
		if len(t.at(i).text) != 0 {
			return -1
		}
	}
	next := t.at(i + 1)
	pair := len(next.text) == 0 && next.after == '='
	switch t.at(i).after {
	case '=', '!':
		if !pair {
			return -1
		}
	case '<', '>':
	default:
		return -1
	}
	i++
	if pair {
		i++
	}
	if v := t.at(i); len(v.text) == 0 && v.after == ' ' {
		i++
	}
	return i
}

func (t *payloadLiteralLayout) numericEnd(i int) (int, bool) {
	a := t.at(i)
	negative := len(a.text) == 0 && a.after == '-'
	if negative {
		i++
		a = t.at(i)
	}
	if !a.number() {
		if !negative && a.digits > 0 && len(a.text) == a.digits+1 && a.text[a.digits]|32 == 'u' {
			return i, true
		}
		return -1, false
	}
	if a.after == '.' {
		if !t.at(i + 1).number() {
			return -1, false
		}
		return i + 1, true
	}
	return i, false
}

func (t *payloadLiteralLayout) comparison() bool {
	var i int
	var typed bool
	filter := t.raw[0] == '$'
	if filter {
		const member = "$[?@."
		if len(t.raw) < len(member)+4 || string(t.raw[:len(member)]) != member {
			return false
		}
		i = len(member)
		if !t.at(i).name() {
			return false
		}
	} else {
		if !t.at(0).name() || t.at(0).after != '(' {
			return false
		}
		i, typed = t.numericEnd(1)
		if i < 0 || t.at(i).after != ')' || len(t.at(i+1).text) != 0 {
			return false
		}
		i++
	}
	i = t.comparatorEnd(i)
	if i < 0 {
		return false
	}
	a := t.at(i)
	switch {
	case filter && len(a.text) == 0 && (a.after == '\'' || a.after == '"'):
		if a.after != t.at(i+1).after || len(t.at(i+2).text) != 0 {
			return false
		}
		i += 2
	case filter && (string(a.text) == "true" || string(a.text) == "false" || string(a.text) == "null"):
	default:
		z, kind := t.numericEnd(i)
		if z < 0 || filter && !t.at(z).number() {
			return false
		}
		i, typed = z, typed || kind
	}
	if filter {
		return t.at(i).after == ']' && i+1 == t.count && len(t.at(i+1).text) == 0
	}
	return typed && i == t.count
}

func (t *payloadLiteralLayout) segmentedID() bool {
	words := 0
	var numeric, longWord bool
	for i := 0; i <= t.count; i++ {
		r := t.at(i)
		if len(r.text) == 0 {
			return false
		}
		if r.number() {
			numeric = numeric || r.digits >= 4 && i > 0 && i < t.count
		} else {
			words++
			longWord = longWord || len(r.text)-r.digits >= 6
		}
		switch r.after {
		case '-', '_':
		case '.':
			return i+1 == t.count && t.at(i+1).number() && words >= 2 && numeric && longWord
		case 0:
			return words >= 2 && numeric && longWord
		default:
			return false
		}
	}
	return false
}

func (t *payloadLiteralLayout) typedRecord() bool {
	var text, integer, decimal bool
	for i := 0; i < t.count; i++ {
		key := t.at(i)
		if !key.name() || len(key.text)-key.digits < 2 || key.after != ':' {
			return false
		}
		i++
		value := t.at(i)
		switch {
		case value.number() && value.after == '.':
			i++
			value = t.at(i)
			if !value.number() {
				return false
			}
			decimal = true
		case value.number():
			integer = true
		case len(value.text) > 0:
			text = true
		default:
			return false
		}
		if i == t.count {
			return text && integer && decimal
		}
		if value.after != '|' {
			return false
		}
	}
	return false
}

func (t *payloadLiteralLayout) arrayPairs() bool {
	indexed := false
	for i := 0; i+3 <= t.count; i += 4 {
		key, index, eq, value := t.at(i), t.at(i+1), t.at(i+2), t.at(i+3)
		if !key.name() || len(key.text)-key.digits < 2 || key.after != '[' || index.after != ']' || len(eq.text) != 0 || eq.after != '=' ||
			len(value.text) < 4 || value.number() {
			return false
		}
		if index.number() {
			indexed = true
		} else if len(index.text) != 0 {
			return false
		}
		if i+3 == t.count {
			return i > 0 && indexed
		}
		if value.after != '&' {
			return false
		}
	}
	return false
}

func (t *payloadLiteralLayout) memberPairs() bool {
	var named, numbered bool
	for i := 0; i+3 <= t.count; i += 4 {
		key, member, eq, value := t.at(i), t.at(i+1), t.at(i+2), t.at(i+3)
		if !key.name() || len(key.text) < 2 || key.after != '[' || string(key.text) != string(t.at(0).text) ||
			!member.name() || member.after != ']' || len(eq.text) != 0 || eq.after != '=' ||
			eqFoldASCII(member.text, "constructor") || eqFoldASCII(member.text, "prototype") ||
			eqFoldASCII(key.text, "constructor") || eqFoldASCII(key.text, "prototype") {
			return false
		}
		for j := 1; j < i; j += 4 {
			if string(t.at(j).text) == string(member.text) {
				return false
			}
		}
		if value.number() {
			numbered = true
		} else if value.name() {
			named = true
		} else {
			return false
		}
		if value.after != '&' {
			return value.after == 0 && named && numbered
		}
	}
	return false
}

func (t *payloadLiteralLayout) rangeCall() bool {
	i, depth := 0, 0
	for {
		if !t.at(i).name() {
			return false
		}
		for t.at(i).after == '_' {
			i++
			if len(t.at(i).text) == 0 {
				return false
			}
		}
		if t.at(i).after != '(' {
			break
		}
		depth++
		i++
	}
	if depth == 0 {
		return false
	}
	if t.at(i).after == '{' {
		key, eq, value, end := t.at(i+1), t.at(i+2), t.at(i+3), t.at(i+4)
		if !key.name() || key.after != '=' || len(eq.text) != 0 || eq.after != '"' || len(value.text) == 0 || value.after != '"' || len(end.text) != 0 || end.after != '}' || len(t.at(i+5).text) != 0 {
			return false
		}
		i += 5
	}
	if t.at(i).after != '[' {
		return false
	}
	span := t.at(i + 1)
	if span.after != ']' || span.digits == 0 || span.text[0] == '0' {
		return false
	}
	switch string(span.text[span.digits:]) {
	case "ms", "s", "m", "h", "d", "w", "y":
	default:
		return false
	}
	i += 2
	if len(t.at(i).text) != 0 {
		return false
	}
	if t.at(i).after == ' ' {
		i++
		switch string(t.at(i).text) {
		case "anchored", "smoothed":
		default:
			return false
		}
	}
	for ; depth > 0; depth-- {
		if t.at(i).after != ')' || len(t.at(i+1).text) != 0 {
			return false
		}
		i++
	}
	return i == t.count
}

func fromHexDigit(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

func matchPassiveFieldPattern(b []byte) bool {
	// ^(?:[\p{L}0-9 _-]{2,24}[:：] *)\^\[[a-zA-Z0-9_-]{1,48}\](?:[+*?]|\{[0-9]{1,3}(?:,[0-9]{1,3})?\})?\$$
	caret := findByte(b, '^')
	if caret < 3 || caret+4 >= len(b) || b[caret+1] != '[' || b[len(b)-1] != '$' {
		return false
	}
	// Check prefix before '^' ends with ':' or '：' plus optional spaces.
	p := caret
	for p > 0 && b[p-1] == ' ' {
		p--
	}
	var labelEnd int
	if p >= 1 && b[p-1] == ':' {
		labelEnd = p - 1
	} else if p >= 3 && b[p-3] == 0xef && b[p-2] == 0xbc && b[p-1] == 0x9a {
		labelEnd = p - 3
	} else {
		return false
	}
	if labelEnd < 2 || labelEnd > 72 {
		return false
	}
	rCount := 0
	for rest := b[:labelEnd]; len(rest) > 0; {
		r, sz := utf8.DecodeRune(rest)
		if r == utf8.RuneError || !(unicode.IsLetter(r) || (r >= '0' && r <= '9') || r == ' ' || r == '_' || r == '-') {
			return false
		}
		rCount++
		rest = rest[sz:]
	}
	if rCount < 2 || rCount > 24 {
		return false
	}
	rb := findByte(b[caret+2:], ']')
	if rb < 1 || rb > 48 {
		return false
	}
	cls := b[caret+2 : caret+2+rb]
	for _, c := range cls {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	quant := b[caret+2+rb+1 : len(b)-1]
	if len(quant) == 0 {
		return true
	}
	if len(quant) == 1 && (quant[0] == '+' || quant[0] == '*' || quant[0] == '?') {
		return true
	}
	if len(quant) >= 3 && quant[0] == '{' && quant[len(quant)-1] == '}' {
		inner := quant[1 : len(quant)-1]
		comma := findByte(inner, ',')
		checkDigits := func(s []byte) bool {
			if len(s) < 1 || len(s) > 3 {
				return false
			}
			for _, c := range s {
				if !jsonDigit(c) {
					return false
				}
			}
			return true
		}
		if comma < 0 {
			return checkDigits(inner)
		}
		return checkDigits(inner[:comma]) && checkDigits(inner[comma+1:])
	}
	return false
}

func matchPassiveSlotPattern(b []byte) bool {
	// (?i)^(?:[a-z][a-z0-9_.-]{1,18} +)?(?:format|pattern|template): +\{\}(?: +[-:/,] +\{\}){1,15}$
	colon := findByte(b, ':')
	if colon < 6 || colon+4 >= len(b) {
		return false
	}
	head := b[:colon]
	sp := findByte(head, ' ')
	var kw []byte
	if sp >= 0 {
		pfx := head[:sp]
		if len(pfx) < 2 || len(pfx) > 19 || !isASCIIAlphaByte(pfx[0]) {
			return false
		}
		for _, c := range pfx[1:] {
			if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '.' && c != '-' {
				return false
			}
		}
		rest := head[sp:]
		for len(rest) > 0 && rest[0] == ' ' {
			rest = rest[1:]
		}
		kw = rest
	} else {
		kw = head
	}
	if !eqFoldASCII(kw, "format") && !eqFoldASCII(kw, "pattern") && !eqFoldASCII(kw, "template") {
		return false
	}
	rest := b[colon+1:]
	if len(rest) < 3 || rest[0] != ' ' {
		return false
	}
	for len(rest) > 0 && rest[0] == ' ' {
		rest = rest[1:]
	}
	if len(rest) < 2 || rest[0] != '{' || rest[1] != '}' {
		return false
	}
	rest = rest[2:]
	reps := 0
	for len(rest) > 0 {
		if rest[0] != ' ' {
			return false
		}
		for len(rest) > 0 && rest[0] == ' ' {
			rest = rest[1:]
		}
		if len(rest) < 4 || (rest[0] != '-' && rest[0] != ':' && rest[0] != '/' && rest[0] != ',') {
			return false
		}
		rest = rest[1:]
		if rest[0] != ' ' {
			return false
		}
		for len(rest) > 0 && rest[0] == ' ' {
			rest = rest[1:]
		}
		if len(rest) < 2 || rest[0] != '{' || rest[1] != '}' {
			return false
		}
		rest = rest[2:]
		reps++
	}
	return reps >= 1 && reps <= 15
}

func matchPassiveSyslogRecord(b []byte) bool {
	// ^<[0-9]{1,3}>YYYY-MM-DD[ T]HH:MM:SS host proc: word+ key=val$
	gt := findByte(b, '>')
	if gt < 2 || gt > 4 || len(b) < gt+25 {
		return false
	}
	for i := 1; i < gt; i++ {
		if !jsonDigit(b[i]) {
			return false
		}
	}
	ts := b[gt+1:]
	if len(ts) < 20 || ts[4] != '-' || ts[7] != '-' || (ts[10] != ' ' && ts[10] != 'T') || ts[13] != ':' || ts[16] != ':' || ts[19] != ' ' {
		return false
	}
	for _, k := range [...]int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if !jsonDigit(ts[k]) {
			return false
		}
	}
	rest := ts[20:]
	sp1 := findByte(rest, ' ')
	if sp1 <= 0 {
		return false
	}
	for _, c := range rest[:sp1] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	rest = rest[sp1+1:]
	col := findByte(rest, ':')
	if col <= 0 || col+2 >= len(rest) || rest[col+1] != ' ' {
		return false
	}
	for _, c := range rest[:col] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	tail := rest[col+2:]
	eq := findByte(tail, '=')
	if eq <= 2 || eq+1 >= len(tail) {
		return false
	}
	val := tail[eq+1:]
	for _, c := range val {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	words := tail[:eq]
	lastSp := -1
	for i := len(words) - 1; i >= 0; i-- {
		if words[i] == ' ' {
			lastSp = i
			break
		}
	}
	if lastSp <= 0 || lastSp+1 >= len(words) {
		return false
	}
	for _, c := range words[lastSp+1:] {
		if !isASCIIAlphaByte(c) && c != '_' {
			return false
		}
	}
	wCount := 0
	rem := words[:lastSp]
	for len(rem) > 0 {
		sp := findByte(rem, ' ')
		var w []byte
		if sp < 0 {
			w, rem = rem, nil
		} else {
			w, rem = rem[:sp], rem[sp+1:]
		}
		if len(w) == 0 {
			return false
		}
		for _, c := range w {
			if !isASCIIAlphaByte(c) {
				return false
			}
		}
		wCount++
	}
	return wCount >= 1 && wCount <= 5
}

func matchLabelledTimestamp(b []byte) bool {
	col := findByte(b, ':')
	if col < 3 || col+2 >= len(b) || b[col+1] != ' ' || !isASCIIAlphaByte(b[0]) {
		return false
	}
	label := b[:col]
	if !sliceHasSuffixASCII(label, "_at") && !sliceHasSuffixASCII(label, "time") && !sliceHasSuffixASCII(label, "timestamp") {
		return false
	}
	for _, c := range label[1:] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' {
			return false
		}
	}
	v := b[col+2:]
	if len(v) < 20 || v[len(v)-1] != 'Z' || v[4] != '-' || v[7] != '-' || v[10] != 'T' || v[13] != ':' || v[16] != ':' {
		return false
	}
	for _, k := range [...]int{0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18} {
		if !jsonDigit(v[k]) {
			return false
		}
	}
	if len(v) == 20 {
		return true
	}
	if v[19] != '.' || len(v) < 22 {
		return false
	}
	for _, c := range v[20 : len(v)-1] {
		if !jsonDigit(c) {
			return false
		}
	}
	return true
}

func matchContactURI(b []byte) bool {
	if !sliceHasPrefixASCII(b, "tel:+") && !sliceHasPrefixASCII(b, "sms:+") {
		return false
	}
	rest := b[5:]
	if len(rest) < 6 || len(rest) > 24 {
		return false
	}
	digits := 0
	for _, c := range rest {
		if jsonDigit(c) {
			digits++
		} else if c != '-' && c != ' ' {
			return false
		}
	}
	return digits >= 6 && digits <= 15
}

func matchDisplayFile(b []byte) bool {
	dot := findByte(b, '.')
	if dot < 1 || dot+2 > len(b) || len(b) > 64 {
		return false
	}
	stem, ext := b[:dot], b[dot+1:]
	if !isASCIIAlphaByte(stem[0]) {
		return false
	}
	for _, c := range stem {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' {
			return false
		}
	}
	switch {
	case eqFoldASCII(ext, "txt"), eqFoldASCII(ext, "csv"), eqFoldASCII(ext, "json"), eqFoldASCII(ext, "pdf"),
		eqFoldASCII(ext, "png"), eqFoldASCII(ext, "jpg"), eqFoldASCII(ext, "jpeg"), eqFoldASCII(ext, "svg"),
		eqFoldASCII(ext, "md"), eqFoldASCII(ext, "doc"), eqFoldASCII(ext, "docx"), eqFoldASCII(ext, "xlsx"):
		return true
	}
	return false
}

func matchDisplayNumber(b []byte) bool {
	// e.g. "Total: 1,234" or "1,234,567" or "Count: 12,345.67"
	if len(b) < 5 || len(b) > 48 || !jsonDigit(b[len(b)-1]) {
		return false
	}
	num := b
	if col := findByte(b, ':'); col > 0 {
		if col+2 >= len(b) || b[col+1] != ' ' {
			return false
		}
		for _, c := range b[:col] {
			if !isASCIIAlphaByte(c) && c != ' ' && c != '_' && c != '-' {
				return false
			}
		}
		num = b[col+2:]
	}
	groups := 0
	gLen := 0
	for i := 0; i < len(num); i++ {
		c := num[i]
		if jsonDigit(c) {
			gLen++
		} else if c == ',' {
			if gLen < 1 || gLen > 3 || (groups > 0 && gLen != 3) {
				return false
			}
			groups++
			gLen = 0
		} else if c == '.' {
			if groups == 0 || gLen != 3 || i+1 >= len(num) {
				return false
			}
			for _, d := range num[i+1:] {
				if !jsonDigit(d) {
					return false
				}
			}
			return true
		} else {
			return false
		}
	}
	return groups > 0 && gLen == 3
}

func matchNumberedFile(b []byte) bool {
	// e.g. "report (1).pdf" or "document(2).txt"
	lp := findByte(b, '(')
	rp := findByte(b, ')')
	if lp < 1 || rp <= lp+1 || rp+2 >= len(b) || b[rp+1] != '.' {
		return false
	}
	for _, c := range b[:lp] {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '-' && c != ' ' {
			return false
		}
	}
	for _, c := range b[lp+1 : rp] {
		if !jsonDigit(c) {
			return false
		}
	}
	ext := b[rp+2:]
	return eqFoldASCII(ext, "txt") || eqFoldASCII(ext, "csv") || eqFoldASCII(ext, "json") || eqFoldASCII(ext, "pdf") ||
		eqFoldASCII(ext, "png") || eqFoldASCII(ext, "jpg") || eqFoldASCII(ext, "docx") || eqFoldASCII(ext, "xlsx")
}

func matchColumnTransform(b []byte) bool {
	// Safe column function expression like "UPPER(first_name)" or "TRIM(email)"
	lp := findByte(b, '(')
	if lp < 2 || lp+2 >= len(b) || b[len(b)-1] != ')' {
		return false
	}
	fn := b[:lp]
	if !eqFoldASCII(fn, "upper") && !eqFoldASCII(fn, "lower") && !eqFoldASCII(fn, "trim") && !eqFoldASCII(fn, "len") &&
		!eqFoldASCII(fn, "length") && !eqFoldASCII(fn, "count") && !eqFoldASCII(fn, "sum") && !eqFoldASCII(fn, "avg") &&
		!eqFoldASCII(fn, "min") && !eqFoldASCII(fn, "max") && !eqFoldASCII(fn, "round") && !eqFoldASCII(fn, "abs") {
		return false
	}
	arg := b[lp+1 : len(b)-1]
	if len(arg) == 0 || len(arg) > 48 || !isASCIIAlphaByte(arg[0]) {
		return false
	}
	for _, c := range arg {
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

func matchMemberFilter(b []byte) bool {
	// Simple JSONPath read-only selector like $.items[0] or $.store.book[0].title or $[0]
	if len(b) < 4 || len(b) > 96 || b[0] != '$' || b[len(b)-1] != ']' {
		return false
	}
	for i := 1; i < len(b); i++ {
		c := b[i]
		if !isASCIIAlphaByte(c) && !jsonDigit(c) && c != '.' && c != '[' && c != ']' && c != '_' && c != '-' && c != '*' {
			return false
		}
	}
	return true
}
