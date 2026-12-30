package secvec

import (
	"errors"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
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

func (m *Model) detectPayload(raw []byte, mode ContentMode, visit func(int, ContentProfile), views func(int, ContentViews), structure *payloadStructureObserver) (PayloadDetection, error) {
	return m.detectPayloadUsing(raw, mode, visit, views, structure, nil)
}

func (m *Model) detectPayloadUsing(raw []byte, mode ContentMode, visit func(int, ContentProfile), views func(int, ContentViews), structure *payloadStructureObserver, ws *embedWorkspace) (decision PayloadDetection, detectErr error) {
	return m.detectPayloadObserved(raw, mode, visit, views, structure, ws, nil)
}

func (m *Model) detectPayloadObserved(raw []byte, mode ContentMode, visit func(int, ContentProfile), views func(int, ContentViews), structure *payloadStructureObserver, ws *embedWorkspace, trace *familyTrace) (decision PayloadDetection, detectErr error) {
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
	s := payloadStreamUsing(raw, ws)
	s.ordered = m.usesOrderedKeys()
	// next also divides oversized, otherwise unsplittable spans. Whole-value
	// rankers cannot use per-segment readings in either case. Leave the
	// document scan, witnesses and per-segment export observers untouched.
	if structure != nil && (structure.whole != nil || structure.wholeFacts) && (len(s.spans) != 1 || len(raw) > summaryDecodeBytes) {
		structure = nil
	}
	if mode == ContentDetailed {
		s.contentMinBytes = 1
	}
	defer s.close()
	segments := s.spans
	defer func() {
		if detectErr == nil && !decision.Incomplete {
			s.finishIslands(&decision, segments, trace)
			if trace != nil && decision.Alert && decision.Segments == 1 {
				trace.observeSignals(&s.vector, -1, "")
			}
		}
	}()
	if structure != nil {
		if structure.facts != nil {
			b := s.ws.structureBuffers()
			if b.retained == nil {
				b.retained = new(coordinateFacts)
			}
			s.retain = b.retained
		}
		var err error
		if structure.whole != nil || structure.wholeFacts {
			o := s.info.observed.rankOptions(structure.options, len(raw))
			err = s.ws.sc.SetRawSyntax(o)
		} else {
			err = s.ws.sc.SetSyntax(structure.options)
		}
		if err != nil {
			return PayloadDetection{Incomplete: true, Review: true}, err
		}
		defer s.ws.sc.SetSyntax(ragel.SyntaxOptions{})
	}
	// Only a closed, multi-segment call can reuse a prediction.
	// A visitor or a custom lexical projector can observe or change
	// state between predictions. Keep their per-segment calls intact.
	if len(s.spans) >= 4 && structure == nil && visit == nil && views == nil && mode == ContentOff && m.canReuseDocumentPredictions() {
		return m.detectDocument(&s)
	}
	var doc payloadDocument
	for s.next() {
		if structure != nil && structure.whole != nil {
			var columns ragel.Interpretations
			s.actions.ReadInterpretations(&columns, false)
			structure.whole.observe(&columns, &s.vector, s.ws.structureBuffers().inputs())
		} else if structure != nil && structure.interpretations != nil {
			var columns ragel.Interpretations
			s.actions.ReadInterpretations(&columns, false)
			visitInterpretations(s.ws.structureBuffers().viewStorage(), &columns, structure.options.Field, false, func(v Interpretation, grams *ragel.FieldGrams) {
				structure.interpretations(PayloadInterpretation{
					Offset: s.offset - len(s.bytes), Length: len(s.bytes),
					Lexical: s.vector, Interpretation: v,
				}, grams)
			})
		} else if structure != nil {
			off, n := s.offset-len(s.bytes), len(s.bytes)
			f := StructureFacts{lexical: s.retain, viewInputs: structure.wholeFacts, grid: structure.options.Footprint}
			s.actions.ReadSyntax(&f.syntax)
			if structure.facts != nil {
				s.actions.ReadInterpretations(&f.readings, false)
				structure.facts(off, n, f)
			} else {
				v := PayloadStructure{Offset: off, Length: n, Lexical: s.vector}
				f.projectWith(&s.ws.structureBuffers().input, &v.Structure)
				if structure.rank != nil {
					structure.rank.Observe(doc.segments, &v)
				} else {
					structure.visit(v)
				}
			}
		}
		if visit != nil {
			visit(s.offset-len(s.bytes), describeContent(s.engine, s.ws.sc, summaryDecodeBytes, mode))
		} else if views != nil {
			views(s.offset-len(s.bytes), describeViews(s.engine, s.ws.sc, summaryDecodeBytes, mode))
		}
		// A local classifier is not a ranking for a multi-segment document.
		var head *familyTrace
		if len(s.bytes) == len(raw) {
			head = trace
		}
		p := m.predictAcquired(s.vector[:], m.commitSignal(s.lexicalBytes(), &s.ws.segmentSignal), false, true, nil, head)
		result := segmentDecision(s.engine, &s.sum, s.sum.span, doc.segments, &p)
		if len(s.bytes) == len(raw) {
			if err := result.checkContext(s.engine, s.ws.sc, &s.sum, &s.vector, s.pre); err != nil {
				return doc.incomplete(), err
			}
			if result.Alert || result.Review {
				if err := result.checkContent(&s); err != nil {
					return doc.incomplete(), err
				}
				if result.Alert && result.Family == ClassSuspiciousObfusc && s.escapedProjection(m) {
					result.Alert, result.Source = false, PayloadFromContext
				}
			}
			result.Segments, result.ScannedBytes = 1, len(raw)
			s.applyTwoTierSerializationDecision(&result)
			if (result.Alert || result.Review) && (s.captionCollision(&result) || plainDocumentCollision(raw, result.Family) || closedQueryCollision(raw, result.Family) || s.plainHTTPMessageCollision(raw, result.Family)) {
				result.Alert, result.Review, result.Source = false, false, PayloadFromContext
				result.finalize(s.engine, &s.sum)
				return result, nil
			}
			result.finalize(s.engine, &s.sum)
			if !result.Alert || result.Family == ClassSQLi || !result.Evidence.Localized && (result.Source == PayloadFromModel ||
				result.Source == PayloadFromContext && s.ws.sc.HasFlag(s.engine.flags.encodedPredicate)) {
				s.locateNumericSQL(&result)
			}
			if !result.Alert || !result.Evidence.Localized || result.Family == ClassSSTI || result.Family == ClassCRLF || result.Family == ClassCMDi {
				s.locateScalarOperation(&result)
			}
			if !result.Alert || result.Family == ClassXSS || result.Family == ClassPromptInjection {
				s.locateScript(&result)
			}
			s.locateMarkupRegion(&result)
			if result.Alert && result.Family == ClassPromptInjection {
				s.refinePrompt(&result)
			}
			// Prefer a complete, located behavior to a segment label
			// without a matching span. Preserve other localized alerts.
			if (!result.Alert || !result.Evidence.Localized) && !s.sum.benignSerialized {
				s.resolveWitness(&result)
				if result.Source == PayloadFromBehavior {
					s.applyTwoTierSerializationDecision(&result)
				}
			}
			return result, nil
		}
		doc.observe(&s, &result)
		if structure != nil && structure.rank != nil {
			structure.rank.Retain(doc.plain.result.Evidence.Index, doc.source.result.Evidence.Index)
		}
	}
	if s.err != nil {
		return doc.incomplete(), s.err
	}
	res := doc.finishRaw(raw, &s.islandGate)
	if !res.Alert && !res.Prediction.AllowlistVetoed && !res.Evidence.InCodeFence && !s.islandGate.fenced && len(raw) <= 16384 {
		if p := jsonLargeStructuralProof(raw); p.family != "" {
			res.Alert, res.Review, res.Incomplete, res.Family = true, false, false, p.family
			res.Source, res.Risk = PayloadFromBehavior, 1
			res.Evidence = PayloadMatch{Localized: true, ByteEnd: len(raw), DominantChain: p.chain}
		}
	}
	return res, nil
}

// Training and inference use the very same dissection, context and
// morphology. Each call to next invalidates the previous observation.
type payloadStream struct {
	retain          *coordinateFacts
	ordered         bool
	actions         ragel.FlowActions
	engine          *payloadRulesEngine
	ws              *embedWorkspace
	pooled          bool
	raw, bytes      []byte
	spans           []ragel.Partition
	info            segSplitInfo
	ctx             ragel.ContextFlag
	offset          int
	contentMinBytes int
	sum             segmentSummary
	pre             payloadCues
	islandGate      islandGate
	margins         ragel.LetterMargins
	checkMargins    bool
	vector          PVec2x
	err             error
}

func newPayloadStream(raw []byte) payloadStream {
	s := payloadStreamUsing(raw, nil)
	s.ordered = true
	return s
}

func payloadStreamUsing(raw []byte, ws *embedWorkspace) payloadStream {
	e := getRulesEngine()
	pooled := ws == nil
	if pooled {
		ws = e.acquireWorkspace()
	}
	dst := ws.spans[:0]
	if cap(ws.longSpans) > 0 {
		dst = ws.longSpans
	}
	layout := payloadDocumentPlan.Append(raw, defaultTargetSegmentBytes, dst, &ws.islands.document)
	spans, info := layout.Intervals(), sectionInfo(layout)
	// Cache only small arrays of offsets. A large document must not
	// permanently inflate every pooled worker.
	if cap(spans) > len(ws.spans) && cap(spans) <= 512 {
		ws.longSpans = spans[:0]
	}
	ws.docOuterJSON = info.docOuterJSON
	// Only identical letter endpoints can nominate a padded
	// syntax window. Ordinary segments keep their original scan plan.
	padded := len(raw) > 2*marginWindow && uint64(len(raw)) <= uint64(^uint32(0)) && raw[0] == raw[len(raw)-1] && (raw[0]|32)-'a' < 26
	return payloadStream{engine: e, ws: ws, pooled: pooled, raw: raw, spans: spans, info: info, checkMargins: padded}
}

func (s *payloadStream) close() {
	if s.pooled {
		s.engine.releaseWorkspace(s.ws)
	}
}

func (s *payloadStream) next() bool {
	part, initial, ok := s.scanSegment()
	if ok {
		s.projectSegment(part, initial)
	}
	return ok && s.err == nil
}

func (s *payloadStream) scanSegment() (part SegmentSpan, initial ragel.ContextFlag, ok bool) {
	if s.err != nil {
		return part, 0, false
	}
	if len(s.spans) == 0 {
		if s.offset != len(s.raw) {
			s.err = errors.New("secvec: partial payload")
		}
		return part, 0, false
	}
	part = partSpan(s.spans[0])
	if part.Start != s.offset || part.End <= part.Start || part.End > len(s.raw) {
		s.err = errors.New("secvec: non-contiguous segment span")
		return part, 0, false
	}
	// A long unsplittable token still has to fit the inline decoder.
	if part.End-part.Start > summaryDecodeBytes {
		part.End = part.Start + summaryDecodeBytes
		s.spans[0].Start = part.End
	} else {
		s.spans = s.spans[1:]
	}
	b := s.raw[part.Start:part.End:part.End]
	if !part.StartsFence && part.Kind != SegKindHTMLCodeBlock && part.Kind != SegKindMarkdownFence {
		s.ctx = 0
	}
	e, ws := s.engine, s.ws
	opts := summaryStreamOptions(e, len(b))
	opts.Trailing = vecplan.ElementTail()
	if s.checkMargins && b[0] == s.raw[0] && b[len(b)-1] == s.raw[0] {
		opts.EnableSyntaxWindow = true
	}
	opts.ContentMinBytes = s.contentMinBytes
	opts.CollectRawLayout = len(b) == len(s.raw) && (indexLiteral(b) || indexBinding(b))
	opts.CollectDecodedLayout = len(b) == len(s.raw) && indexProjection(b)
	if len(b) == len(s.raw) && (indexArgument(b) || indexResult(b)) {
		opts.ExtendedLayout = true
		opts.CollectRawLayout = len(b) <= ragel.MaxLayoutBytes
		opts.CollectDecodedLayout = true
	} else if len(b) == len(s.raw) && indexRecipient(b) {
		opts.CollectDecodedLayout, opts.ExtendedLayout = true, true
	} else if len(b) == len(s.raw) && (indexPredicate(b) || len(b) > 0 && b[0] == ' ' && displayMethod(b) != 0) {
		opts.CollectRawLayout, opts.ExtendedLayout = true, true
	} else if opts.CollectRawLayout && b[0] == '{' && b[1] == '{' {
		opts.ExtendedLayout = true
	}
	opts.CollectChainPositions = len(b) == len(s.raw) || s.contentMinBytes > 0
	ws.mathFoldCount = 0
	scanTarget := b
	if s.contentMinBytes == 0 && len(b) <= summaryDecodeBytes {
		if folded, offMap, folds := foldMathAlphanumericSlice(b, ws.mathFoldBuf, ws.mathFoldOff, true); folds >= 2 {
			ws.mathFoldBuf, ws.mathFoldOff, ws.mathFoldCount = folded, offMap, folds
			// Retain the pre-scan width evidence for admission. The
			// observer reads the original stream, not these folded bytes.
			s.islandGate.wide = true
			scanTarget = folded
		}
	}
	if ws.segmentColumn == nil {
		ws.segmentColumn = new(ragel.ColumnSubscription)
	}
	plan, err := segmentProducts(s.ordered)
	if err != nil {
		s.err = err
		return part, 0, false
	}
	next, actions, n, err := plan.Scan(ws.segmentColumn, e.prog, scanTarget, s.ctx, opts, ws.sc, ws.segmentSignal.keys.Index[:])
	ws.segmentSignal.keys.Count = n
	s.actions = actions
	if err != nil {
		s.err = err
		return part, 0, false
	}
	if ws.sc.Stats.BytesTotal != len(scanTarget) {
		s.err = errors.New("secvec: segment scan incomplete")
		return part, 0, false
	}
	if s.checkMargins {
		if part.StartsFence || part.Kind == SegKindHTMLCodeBlock || part.Kind == SegKindMarkdownFence || s.ws.mathFoldCount != 0 {
			s.checkMargins = false
		} else {
			s.checkMargins = s.margins.Add(part.Start, &ws.sc.Stats)
		}
	}
	s.islandGate.observe(&ws.sc.Stats)
	initial = s.ctx
	s.bytes, s.offset, s.ctx = b, part.End, next
	return part, initial, true
}

func (s *payloadStream) lexicalBytes() []byte {
	if s.ws != nil && s.ws.mathFoldCount > 0 {
		return s.ws.mathFoldBuf
	}
	return s.bytes
}

func (s *payloadStream) projectSegment(part SegmentSpan, initial ragel.ContextFlag) {
	ws := s.ws
	whole := len(s.raw)
	single := part.End-part.Start == whole
	if ws.mathFoldCount > 0 && single {
		whole = s.actions.Statistics().BytesTotal
	}
	p, err := standaloneActions()
	if err != nil {
		s.err = err
		return
	}
	var c detectionColumn
	primitives := c.project(p, s.actions, segmentPolicy{retain: s.retain, sp: part, whole: whole, profile: SensitivityBalanced, unclosed: s.info.unclosedQ, imbalance: s.info.bracketImb, outer: ws.docOuterJSON}, initial, ws.mathFoldCount, ws.keepTypeEvidence)
	if c.missing != 0 {
		s.err = errors.New("secvec: uncommitted evidence")
		return
	}
	ws.witness, ws.operators, ws.cv = c.witness, c.operators, c.canonical
	s.sum, s.vector = c.summary, c.vector
	if ws.mathFoldCount > 0 {
		applySegmentFolds(&s.vector, ws.mathFoldCount)
		if s.sum.needleRelFrom >= 0 && s.sum.needleRelTo > s.sum.needleRelFrom &&
			int(s.sum.needleRelTo) < len(ws.mathFoldOff) {
			s.sum.needleRelFrom = ws.mathFoldOff[s.sum.needleRelFrom]
			s.sum.needleRelTo = ws.mathFoldOff[s.sum.needleRelTo]
			s.sum.needleFromDecoded = true
		}
	}
	s.pre = payloadCues{}
	if primitives && single {
		s.pre = payloadSignals(&s.vector)
	}
	s.islandGate.clause = s.islandGate.clause || s.islandGate.numeric && (s.vector[DimPrimSQLDML] > 0 || s.vector[Dim2xSubSQLiUnionStack] > 0)
	finalizeSingleSegmentGenre(&s.vector, &s.sum, SensitivityBalanced)
}

func applySegmentFolds(v *PVec2x, folds int) {
	if folds > 0 {
		if split := clamp01(float64(folds) / 3.0); split > v[DimEvasionUnicodeSplit] {
			v[DimEvasionUnicodeSplit] = split
		}
	}
}

func segmentDecision(e *payloadRulesEngine, sum *segmentSummary, sp SegmentSpan, index int, p *Prediction) PayloadDetection {
	ev := PayloadMatch{Index: index, ByteStart: sp.Start, ByteEnd: sp.End, InCodeFence: sum.inCodeFence}
	if sum.dominantChainID >= 0 {
		ev.DominantChain = e.prog.ChainName(ragel.ChainID(sum.dominantChainID))
	}
	if sum.needleRelFrom >= 0 && sum.needleRelTo > sum.needleRelFrom && int(sum.needleRelTo) <= sp.End-sp.Start {
		ev.ByteStart += int(sum.needleRelFrom)
		ev.ByteEnd = sp.Start + int(sum.needleRelTo)
		ev.Localized, ev.Decoded = true, sum.needleFromDecoded
	}
	alert := p.IsAttack && !p.AllowlistVetoed && (p.Tier == TierHigh || p.Tier == TierCritical)
	return PayloadDetection{
		Prediction:        *p,
		Evidence:          ev,
		Source:            PayloadFromModel,
		Family:            p.Label,
		Risk:              p.Credibility,
		Alert:             alert,
		Review:            !alert && p.IsAttack && !p.AllowlistVetoed,
		SerializedContent: sum.serializedContent,
	}
}

// Do not attach a nearby, unrelated chain to a classifier decision.
// In particular, a model-level alert can lack a matching span.
func (r *PayloadDetection) finalize(e *payloadRulesEngine, m *segmentSummary) {
	r.SerializedContent |= m.serializedContent
	if !r.Alert && !r.Review {
		r.Risk, r.Family = 0, ""
	}
	ev := &r.Evidence
	if r.Family == "" || r.Family != payloadChainClass(&e.ids, m.dominantChainID) {
		*ev = PayloadMatch{Index: ev.Index, ByteStart: m.span.Start, ByteEnd: m.span.End, InCodeFence: m.inCodeFence}
	}
}

// applyTwoTierSerializationDecision enforces the v0.3.5 two-tier serialization contract:
//   - Format-verified benign serialized containers/DTOs (benignSerialized == true) report
//     SerializedContent != 0 without raising a false Deserialization / Obfuscation threat alert.
//   - Unframed Java class/package mentions inside application logs, Maven/Gradle XML, or config
//     blocks without serialized framing do not trigger false AtkDeserialization model alerts.
func (s *payloadStream) applyTwoTierSerializationDecision(r *PayloadDetection) {
	r.SerializedContent |= s.sum.serializedContent
	if !r.Alert && !r.Review {
		return
	}
	if s.sum.benignSerialized && (r.Family == ClassDeserialization || r.Family == ClassSuspiciousObfusc || r.Family == "") {
		if !s.hasNonDeserHardPrimitive() {
			r.Alert, r.Review, r.Source = false, false, PayloadFromContext
			return
		}
	}
	facts := s.ws.sc.Actions()
	if r.Family == ClassDeserialization && r.SerializedContent == 0 && !s.sum.hardExploit &&
		isStructuredLogOrBuildJavaMention(s.bytes, facts.Register(ragel.TrackRaw, s.engine.regs.cfgLogScore)) && !s.hasNonDeserHardPrimitive() {
		r.Alert, r.Review, r.Source = false, false, PayloadFromContext
	}
}

var buildDescriptorsTerms = compileTerms("<groupid>", "<artifactid>", "<dependencies>", "implementation(", "testimplementation(")

func isStructuredLogOrBuildJavaMention(b []byte, logScore int32) bool {
	if len(b) >= 28 && containsMIMEFoldASCII(b, `"@context"`) &&
		(containsMIMEFoldASCII(b, "schema.org") || containsMIMEFoldASCII(b, "w3.org/ns/")) {
		return true
	}
	if len(b) < 28 || !isUnframedJavaClassMention(b, nil) {
		return false
	}
	// Must genuinely be a structured application log line or Maven/Gradle build descriptor
	if buildDescriptorsTerms.ContainsAny(b) {
		return true
	}
	return logScore >= 80
}

func (s *payloadStream) hasNonDeserHardPrimitive() bool {
	v := &s.vector
	return v[DimPrimSQLDML] >= 0.70 || v[DimPrimSQLFunc] >= 0.70 || v[DimPrimTautology] >= 0.70 ||
		v[DimPrimXSSTagDOM] >= 0.70 || v[DimPrimXSSEventProto] >= 0.70 ||
		v[DimPrimCmdShellMeta] >= 0.70 || v[DimPrimPathTraversal] >= 0.70 ||
		v[DimPrimSSRFNetScheme] >= 0.75 || v[Dim2xSubJNDILookup] >= 0.70 ||
		v[Dim2xSubSSTIEngine] >= 0.75 || v[DimPrimXXEEntity] >= 0.70 ||
		v[DimPrimWebShellCode] >= 0.70 || v[Dim2xSubCRLFHeaderSplit] >= 0.75 ||
		v[Dim2xSubAuthJWTTamper] >= 0.75
}

func (s *payloadStream) hasNonCRLFSegmentSignal(allowRedirect, allowHTML bool) bool {
	v := &s.vector
	allowed := uint64(1 << (Dim2xSubCRLFHeaderSplit - 24))
	if allowRedirect {
		allowed |= 1<<(Dim2xSubOpenRedirect-24) | 1<<(DimPrimSSRFNetScheme-24) | 1<<(Dim2xSubURLAuthorityRisk-24)
	}
	if allowHTML {
		allowed |= 1 << (DimPrimXSSTagDOM - 24)
	}
	for _, interval := range [...][2]int{{24, 40}, {64, 76}, {84, 88}} {
		for d := interval[0]; d < interval[1]; d++ {
			if v[d] >= 0.1 && allowed&(1<<(d-24)) == 0 {
				return true
			}
		}
	}
	if v[DimReconScannerSignal] >= 0.1 {
		return true
	}
	sc, id := s.ws.sc, &s.engine.ids
	return sc.TrackUnfencedHits(ragel.TrackRaw, id.reconScanner) != 0 ||
		sc.TrackUnfencedHits(ragel.TrackDecoded, id.reconScanner) != 0 ||
		sc.TrackUnfencedHits(ragel.TrackRaw, id.pathSensitiveFile) != 0 ||
		sc.TrackUnfencedHits(ragel.TrackDecoded, id.pathSensitiveFile) != 0
}

func (s *payloadStream) plainHTTPMessageCollision(raw []byte, family string) bool {
	if family != ClassCRLF || len(raw) > 1024 {
		return false
	}
	kind := plainHTTPMessageKind(raw)
	if kind == "" {
		return false
	}
	if s.hasNonCRLFSegmentSignal(kind == "redirect", kind == "html_response") {
		return false
	}
	return requestRecordProof(raw).family == ""
}
