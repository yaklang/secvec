//go:build minirehs_regions

package secvec

import (
	"errors"
	"math"
	"sync"
)

// HTTPFilter makes a decision without computing a probability. It shares
// immutable trees and cut bounds across workers. Use InspectValuesInto when
// the exact request score or all field vectors are needed.
type HTTPFilter struct {
	prefix               *httpRequestPrefix
	pool                 httpPoolPlan
	request, highRequest httpTreeCut
	weak, decision, high httpTreeCut
}

var defaultHTTPFilter = sync.OnceValues(func() (*HTTPFilter, error) {
	request, err := DefaultHTTPMultiModel()
	if err != nil {
		return nil, err
	}
	value, err := DefaultHTTPValueModel()
	if err != nil {
		return nil, err
	}
	return NewHTTPFilter(request, value)
})

// DefaultHTTPFilter returns the shared, opt-in, tiered HTTP classifier.
func DefaultHTTPFilter() (*HTTPFilter, error) { return defaultHTTPFilter() }

// NewHTTPFilter prepares both forests once. Use models calibrated for the
// same scanner and selection policy.
func NewHTTPFilter(request *HTTPMultiModel, value *HTTPValueModel) (*HTTPFilter, error) {
	if request == nil || len(request.trees) == 0 || value == nil || len(value.trees) == 0 {
		return nil, errors.New("secvec: HTTP filter needs both request and value models")
	}
	r, v := (*httpForest)(request), (*httpForest)(value)
	f := &HTTPFilter{
		request: makeHTTPTreeCut(r, r.decision), highRequest: makeHTTPTreeCut(r, r.high),
		weak: makeHTTPTreeCut(v, v.weak), decision: makeHTTPTreeCut(v, v.decision), high: makeHTTPTreeCut(v, v.high),
	}
	// Only prepare these tables for inline filtering. The value cuts
	// share a single traversal plan regardless of operating point.
	f.pool = planHTTPPool(&f.request, &f.highRequest)
	f.request.levels = compileHTTPTreeBlocks(r.trees)
	f.prefix = f.compileRequestPrefix()
	f.weak.levels = compileHTTPTreeBlocks(v.trees)
	f.decision.levels, f.high.levels = f.weak.levels, f.weak.levels
	for _, cut := range []*httpTreeCut{&f.weak, &f.decision, &f.high} {
		cut.fields = planHTTPField(cut, cut)
	}
	return f, nil
}

// HTTPAlertSource identifies the decision that established an alert.
// The zero value means there was no alert.
type HTTPAlertSource string

const (
	HTTPAlertRequest      HTTPAlertSource = "request"
	HTTPAlertPolicy       HTTPAlertSource = "policy"
	HTTPAlertSignal       HTTPAlertSource = "signal"
	HTTPAlertBehavior     HTTPAlertSource = "behavior"
	HTTPAlertConfirmation HTTPAlertSource = "confirmation"
	HTTPAlertValue        HTTPAlertSource = "value"
	HTTPAlertScalar       HTTPAlertSource = "scalar"
	HTTPAlertReview       HTTPAlertSource = "review"
	HTTPAlertMorpheme     HTTPAlertSource = "morpheme" // bound observation, never independent blocking support
)

// HTTPAttribution records where the detector decided. Index is the original
// field ordinal and is meaningful only when Location is nonempty. The
// detector never imputes a request-level decision to the highest rank.
type HTTPAttribution struct {
	Source   HTTPAlertSource
	Index    int
	Location ParamLocation
}

func (out *HTTPFilterResult) attribute(source HTTPAlertSource, region *HTTPRegion) {
	out.Attribution = HTTPAttribution{Source: source, Index: region.Index, Location: region.Location}
}

// HTTPFilterResult records the request-level decision in BaseAlert.
// FilterInto matches InspectInto. ScreenInto uses extended decoder coverage.
// Alert and Review are mutually exclusive. Review requires a separate
// disposition. Resolution records a contextual pass in ScreenInto.
// Regions borrows workspace and input storage until the next call.
type HTTPFilterResult struct {
	Resolution  HTTPResolution
	Attribution HTTPAttribution
	// Evidence identifies an independently verified behavior in ScreenInto.
	Evidence HTTPBehaviorEvidence
	// PolicyViolation identifies closed-service deviations separately
	// from a positive attack classification. It is zero without opt-in.
	PolicyViolation                        HTTPContextFlags
	Regions                                HTTPRegionReport
	Signals                                HTTPContextFlags
	BaseAlert, Alert, Review, Incomplete   bool
	RequestTrees, ValueTrees, ScoredValues int // excludes the unchanged field ranker
}

// FilterInto uses one payload pass and a bounded set of retained fields.
// A value can only corroborate evidence from its own slot. A new alert
// requires both structural evidence and a positive value decision.
func (f *HTTPFilter) FilterInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPFilterResult, error) {
	return f.filter(raw, cfg, profile, w, false, nil)
}

// ScreenInto evaluates the same forests with a larger per-field decode
// budget and contextual resolution of ambiguous alerts.
func (f *HTTPFilter) ScreenInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace) (HTTPFilterResult, error) {
	return f.filter(raw, cfg, profile, w, true, nil)
}

func (c *httpContextState) enableScreen(cfg HTTPMultiConfig) error {
	if cfg.MaxDecodeBytes < 0 || cfg.MaxDecodeBytes > math.MaxInt/2 {
		return errors.New("secvec: invalid HTTP decoder limit")
	}
	c.screen = true
	c.decodeBytes = cfg.MaxDecodeBytes
	if c.decodeBytes == 0 {
		c.decodeBytes = defaultHTTPScreenDecodeBytes
	}
	c.contentDecoded = cfg.ContentDecoded
	return nil
}

func (f *HTTPFilter) filter(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, screen bool, review *httpReviewFacts) (HTTPFilterResult, error) {
	if f == nil || f.request.forest == nil || w == nil {
		return HTTPFilterResult{}, errors.New("secvec: initialized HTTP filter and workspace required")
	}
	c := &w.context
	if screen {
		if err := c.enableScreen(cfg); err != nil {
			return HTTPFilterResult{}, err
		}
	}
	c.active, c.profile = true, profile
	w.values.active, w.values.filtering = true, true
	w.values.reviewing, w.values.blockPass, w.values.hardAnomaly = review != nil, false, false
	w.values.letterIndex, w.values.markerIndex = 0, 0
	w.values.lazyRatios = review != nil && review.inline
	// Semantic projections, selection probes and audits consume the
	// complete global vector independently of the request classifier.
	if w.semantic == nil && w.probe == nil && w.audit.contentMin() == 0 && w.sampling.active == 0 {
		w.values.globalPeaks = f.pool.peaks
	}
	defer func() {
		c.reset()
		w.values.globalPeaks = nil
		w.values.lazyRatios = false
		w.values.active, w.values.filtering = false, false
		w.values.reviewing, w.values.blockPass, w.values.hardAnomaly = false, false, false
	}()
	out, err := f.filterRequest(raw, cfg, profile, w, screen, review)
	// Navigation is observational. Preserve stronger decisions, including
	// the original attribution of an already confirmed redirect.
	morphemeRoute := screen && c.relationAlert.Source != "" && c.relationDecision.family == ClassOpenRedirect && !out.Review
	// A request-level hit need not change its disposition to acquire
	// the single committed point. Never overwrite an independent witness.
	if d := c.navigation; err == nil && out.Alert && d.Kind != 0 && !out.Incomplete && out.Evidence.Kind == 0 &&
		(out.Attribution.Source == HTTPAlertRequest || out.Attribution.Location == d.Location && out.Attribution.Index == d.Index) {
		out.Evidence = d
	}
	if d := c.navigation; err == nil && d.Kind != 0 && !morphemeRoute && !out.Alert && !out.Incomplete && out.Resolution == 0 && !w.budget.unsupportedLine {
		out.Alert, out.Review, out.Evidence = true, false, d
		out.Attribution = HTTPAttribution{Source: HTTPAlertBehavior, Index: d.Index, Location: d.Location}
		w.values.basis = HTTPBasisUnknown
	}
	if screen && err == nil {
		if out.Resolution == HTTPResolvedTemplate {
			w.confirmTemplateBinding(&out)
		}
		c.finishIslands(&out, w.views.fields)
		// Reports can contain full, independently supported field evidence
		// even when the outer envelope is incomplete. Resource overflow
		// always requires review and never admits this fallback.
		if h := c.fieldHint; h.Kind != 0 && !c.islandOverflow && !out.Alert && out.Resolution == 0 && out.PolicyViolation == 0 {
			out.Alert, out.Review, out.Evidence = true, false, h
			out.Attribution = HTTPAttribution{Source: HTTPAlertBehavior, Index: h.Index, Location: h.Location}
			w.values.basis = HTTPBasisUnknown
		}
	}
	return out, err
}

func (f *HTTPFilter) filterRequest(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, screen bool, review *httpReviewFacts) (HTTPFilterResult, error) {
	c := &w.context
	r, err := prepareHTTPMulti(raw, cfg, w)
	if err != nil {
		return HTTPFilterResult{}, err
	}
	out := HTTPFilterResult{Regions: r.Regions, Incomplete: r.Regions.Stats.Incomplete || r.Regions.SelectionCapped}
	if review != nil {
		review.cues, review.blockPass = c.cues, w.values.blockPass
		review.conflict = c.conflict || r.Vector[117] != 0
	}
	if w.zeroActiveRequest && !out.Incomplete &&
		c.evidence.Kind == 0 && c.directive.Kind == 0 && c.navigation.Kind == 0 && c.fieldHint.Kind == 0 &&
		c.islandAlert.Source == "" && c.relationAlert.Source == "" && !c.islandOverflow &&
		(c.flags&^httpProfileFlags) == 0 && c.cues == 0 &&
		!c.conflict && !c.unresolvedConflict && !w.values.blockPass &&
		r.Vector[100] == 0 && r.Vector[117] == 0 &&
		r.Regions.Stats.GraphQLFlags == 0 && r.Regions.Stats.XMLFlags == 0 &&
		r.Regions.Stats.PaddingBypassHits == 0 && r.Regions.Stats.Smuggling == 0 &&
		r.Regions.Stats.TrustHeaders == 0 && r.Regions.Stats.GhostBits == 0 {
		w.values.requestHit, w.values.requestHigh = false, false
		if review != nil && review.requestScore != nil {
			*review.requestScore = sigmoid64(f.request.forest.margin(r.Vector[:]))
		}
		if profile != nil {
			separate := screen && profile.separatePolicy
			out.PolicyViolation = c.policy()
			if separate {
				c.flags &^= httpProfileFlags
			} else {
				out.BaseAlert, out.Review = c.disposition(false, false)
				out.Signals, out.Alert = c.flags, out.BaseAlert
				if out.PolicyViolation != 0 {
					out.Attribution.Source = HTTPAlertPolicy
					out.Alert, out.Review = true, false
				}
			}
		}
		return out, nil
	}
	// A complete score always consumes the suffix. Pool once for those
	// callers and keep deferred projection for decision-only requests.
	steps := f.pool.steps
	if f.pool.dense || review != nil && review.requestScore != nil {
		r.pool()
		steps = nil
	}
	hit, high, trees, sum := f.testRequest(&r, steps)
	if review != nil && review.requestScore != nil {
		*review.requestScore = sigmoid64(f.request.completeMargin(r.Vector[:], trees, sum))
	}
	w.values.requestHit, w.values.requestHigh = hit, high
	out.RequestTrees = trees
	separate := screen && profile != nil && profile.separatePolicy
	if separate {
		if !out.Incomplete {
			out.PolicyViolation = c.policy()
			if c.readHit && out.PolicyViolation != 0 {
				c.conflict, c.unresolvedConflict, c.structuralConflict = true, true, true
			}
		}
		// Strip contract-only cues before disposition, confirmation and
		// review. A partial capture cannot prove a contract violation.
		c.flags &^= httpProfileFlags
	}
	out.BaseAlert, out.Review = c.disposition(hit, out.Incomplete)
	if !separate && !out.Incomplete {
		out.PolicyViolation = c.policy()
	}
	out.Signals, out.Alert, out.Evidence = c.flags, out.BaseAlert, c.evidence
	if c.evidence.Kind != 0 {
		out.Attribution = HTTPAttribution{Source: HTTPAlertBehavior, Index: c.evidence.Index, Location: c.evidence.Location}
		out.Alert, out.Review = true, false
		return out, nil
	}
	if screen && c.labelPath && c.flags == HTTPEncodedPath && !out.Incomplete && out.PolicyViolation == 0 &&
		!w.values.blockPass && r.Vector[117] == 0 && r.Regions.MaxDeselected < minHTTPValueRank &&
		w.isolatedLabelList(&r.Regions, hit) {
		out.Alert, out.Resolution = false, HTTPResolvedMetadata
		return out, nil
	}
	if c.flags&(HTTPRepeatedInvalidEncoding|HTTPActiveUpload|HTTPExposureProbe|HTTPEncodedNUL|HTTPEncodedPath) != 0 ||
		(screen && (r.Regions.Stats.PaddingBypassHits > 0 ||
			r.Regions.Stats.XMLFlags&HTTPXMLBillionLaughs != 0 ||
			r.Regions.Stats.GraphQLFlags&(HTTPGraphQLAliasAmplification|HTTPGraphQLDirectiveOverload|HTTPGraphQLDepthExcess) != 0)) {
		if c.flags&(HTTPRepeatedInvalidEncoding|HTTPActiveUpload|HTTPExposureProbe|HTTPEncodedNUL|HTTPEncodedPath) != 0 && c.signalLoc != "" {
			out.Attribution = HTTPAttribution{Source: HTTPAlertSignal, Index: c.signalIndex, Location: c.signalLoc}
		} else {
			out.Attribution.Source = HTTPAlertSignal
		}
		out.Alert, out.Review = true, false
		return out, nil
	}
	if !separate && out.PolicyViolation != 0 {
		out.Attribution.Source = HTTPAlertPolicy
		out.Alert, out.Review = true, false
		return out, nil
	}
	if out.Alert {
		out.Attribution.Source = HTTPAlertRequest
	}
	if c.flags&HTTPProxyReport != 0 {
		if screen && !c.conflict && !out.Incomplete {
			out.Review, out.Resolution = false, HTTPResolvedProxy
		}
		return out, nil
	}
	if out.Incomplete && !screen {
		return out, nil
	}
	if out.Alert && (c.flags != 0 || r.Vector[117] > 0) {
		return out, nil
	}
	if out.Alert && r.Regions.MaxDeselected >= minHTTPValueRank {
		w.attributeCappedTopK(f, &r, &out, screen, high)
		return out, nil
	}
	if screen && !out.Incomplete && out.PolicyViolation == 0 && c.cues > 0 &&
		!c.conflict && !c.islandOverflow && c.islandAlert.Source == "" && c.relationAlert.Source == "" &&
		c.fieldHint.Kind == 0 && c.navigation.Kind == 0 && c.directive.Kind == 0 && c.flags == 0 && r.Vector[117] == 0 &&
		r.Regions.MaxDeselected < minHTTPValueRank {
		w.commitClosedPages(&r.Regions, c.cues)
	}
	if screen && out.Alert && !out.Incomplete && out.PolicyViolation == 0 && w.placedLabels(&r.Regions) {
		out.Alert, out.Resolution, out.Attribution = false, HTTPResolvedMetadata, HTTPAttribution{}
		return out, nil
	}
	// All N candidates contribute to the required count. If the default
	// confirmation would keep a field, a weak title or sibling cannot
	// excuse it. Only an exact explanation for every cue can do so.
	if screen && out.Alert && !out.Incomplete && !c.conflict && c.cues > 0 &&
		(!w.values.blockPass || w.values.letterIndex != 0 && c.cues == 1) {
		if why := w.verifiedResolution(&r.Regions, c.cues); why != 0 {
			out.Alert, out.Resolution, out.Attribution = false, why, HTTPAttribution{}
			return out, nil
		}
	}
	// The request model can combine unrelated weak activations
	// across a large field population. Resolve each candidate separately.
	many := screen && !high && r.Regions.Stats.InputFields-w.totals.identifiers >= 64
	candidate, uncertain := false, false
	var resolved, strongResolved HTTPResolution
	var marker, isolatedLink, clickCaption, timing, typedSource bool
	nresolved, nCandidateResolved, nSecondaryBenign, recorded := 0, 0, 0, 0
	bestIdx := -1
	var bestTier uint8
	var bestSource HTTPAlertSource
	ranks := w.top.Finish()
	for i, rank := range ranks {
		risk := r.Regions.Fields[i].Vector[DimHTTPParamRisk]
		if risk < minHTTPValueRisk {
			continue
		}
		slot := &w.values.slots[rank.Slot]
		if bestIdx >= 0 && slot.evidenceTier <= bestTier {
			continue
		}
		var check *httpTreeCut
		slotResolved := false
		if out.BaseAlert {
			if rank.Score < minHTTPValueRank && risk < .5 {
				continue
			}
			candidate = true
			if field := &r.Regions.Fields[i]; (slot.history || slot.timing) && slot.vector[DimValueMixed] == 0 &&
				field.Vector[DimHTTPParamRepeated] == 0 && field.Vector[DimHTTPParamComplete] != 0 &&
				field.Vector[DimHTTPParamIncomplete] == 0 && field.Vector[DimHTTPParamContainerConflict] == 0 &&
				slot.reviewMayPass(field) && !slot.reviewMayAlert() {
				if slot.history {
					recorded++
				}
				timing = timing || slot.timing
			}
			if screen && slot.clickCaption && r.Regions.Fields[i].Vector[DimHTTPParamRepeated] == 0 {
				clickCaption = true
			}
			if screen && w.values.markerIndex == r.Regions.Fields[i].Index+1 &&
				slot.vector[Dim2xEvasionPackerObfusc] == .92 && singleFamily(slot.vector[:], 1<<(Dim2xEvasionPackerObfusc-24)) {
				marker = true
			}
			fIdx := r.Regions.Fields[i].Index
			cleanCandidateField := r.Regions.Fields[i].Vector[DimHTTPParamRepeated] == 0 &&
				r.Regions.Fields[i].Vector[DimHTTPParamComplete] != 0 &&
				r.Regions.Fields[i].Vector[DimHTTPParamIncomplete] == 0 &&
				r.Regions.Fields[i].Vector[DimHTTPParamContainerConflict] == 0
			verifiedSyntax := screen && !out.Incomplete &&
				(slot.verifiedTemplate || slot.verifiedORM || slot.verifiedStructuredDoc) && cleanCandidateField
			if screen && (slot.resolution != 0 || verifiedSyntax) {
				resolved |= slot.resolution
				if verifiedSyntax {
					resolved |= slot.verified
				}
				nresolved++
				// The source genre of a typed scalar describes its contents.
				// Only its own complete declaration can explain a sole code
				// vote. Preserve every independent syntax or policy finding.
				typedSource = c.cues == 1 && c.relationDecision.typedSource &&
					c.relationAlert.Index == fIdx && c.relationAlert.Location == r.Regions.Fields[i].Location &&
					slot.codeOrDocSuppressed && slot.verifiedCodeDoc && !slot.proseOrSearchSuppressed &&
					cleanCandidateField && slot.verified == 0 && !verifiedSyntax
				isolatedLink = slot.isolatedLink && r.Regions.Fields[i].Vector[DimHTTPParamRepeated] == 0
			}
			if verifiedSyntax && (!slot.verifiedTemplate || c.cues == 1) {
				strongResolved |= slot.verified
				nCandidateResolved++
				slotResolved = true
			} else if screen && !out.Incomplete && slot.proseOrSearchSuppressed && cleanCandidateField {
				strongResolved |= HTTPResolvedMetadata
				nCandidateResolved++
				slotResolved = true
			} else if screen && !out.Incomplete && slot.codeOrDocSuppressed && slot.verifiedCodeDoc && cleanCandidateField {
				strongResolved |= HTTPResolvedBusinessDomain
				nCandidateResolved++
				slotResolved = true
			} else if screen && !out.Incomplete && (slot.cleanBare || slot.macroURL) && slot.resolution == HTTPResolvedMetadataURL && cleanCandidateField {
				strongResolved |= HTTPResolvedMetadataURL
				nCandidateResolved++
				slotResolved = true
			}
			keep, test := f.confirmation(slot, high)
			if screen && slot.passive && c.page {
				keep, test = false, &f.high
			}
			if screen && c.evidence.Kind == 0 {
				benSer := uint(fIdx) < uint(len(w.views.fields)) &&
					((w.views.fields[fIdx].benignSerialized && isOnlySerializationOrPackerSlot(slot)) ||
						(w.views.fields[fIdx].benignUnsignedJWT && isOnlyUnsignedJWTSlot(slot)))
				domainCoherent := !out.Incomplete && r.Regions.Stats.Smuggling == 0 &&
					r.Regions.Stats.TrustHeaders == 0 && r.Regions.Stats.GhostBits == 0 &&
					(benSer || w.isLearnedDomainCoherent(c, &r.Regions.Fields[i], slot))
				if domainCoherent || verifiedSyntax || slot.proseOrSearchSuppressed && cleanCandidateField && !out.Incomplete {
					keep, test = false, nil
				} else if slot.codeOrDocSuppressed && (!high || slot.verifiedCodeDoc) {
					keep, test = false, nil
				} else if slot.codeOrDocSuppressed {
					keep, test = false, &f.high
				} else if keep && slot.uncorroborated &&
					slot.vector[DimValueNewOperators] < minHTTPValueRisk &&
					slot.vector[DimValueNewQuotes] < minHTTPValueRisk &&
					slot.vector[DimValueNewBrackets] < minHTTPValueRisk &&
					slot.vector[DimValueNewControls] < minHTTPValueRisk &&
					slot.vector[DimValueNUL] < minHTTPValueRisk {
					keep, test = false, &f.decision
				}
			}
			if keep {
				// As in verifiedResolution, a request vote alone cannot
				// supply a second field cue. Require the exact name and body.
				if screen && c.settings.name == fIdx+1 && !cfg.DisableWindows && cleanCandidateField && w.verifiedSettings(&out, slot) {
					out.Alert, out.Resolution, out.Attribution = false, HTTPResolvedMetadata, HTTPAttribution{}
					return out, nil
				}
				if screen && (slot.computed || slot.eventLabel) && !out.Incomplete && !out.Review && out.PolicyViolation == 0 &&
					!c.conflict && c.cues == 1 && !w.values.blockPass && r.Regions.Fields[i].Vector[DimHTTPParamIncomplete] == 0 {
					switch {
					case slot.computed && f.checkComputation(slot, &out):
						out.Resolution = HTTPResolvedReportQuery
					case slot.eventLabel && !high && !cfg.DisableWindows && !c.readHit && f.checkEventLabel(slot, &r.Regions.Fields[i], &out):
						out.Resolution = HTTPResolvedMetadata
					}
					if out.Resolution != 0 {
						out.Alert, out.Attribution = false, HTTPAttribution{}
						return out, nil
					}
				}
				if many && slot.ambiguous() {
					uncertain = true
					continue
				}
				// The sole confirming prompt cue and the syntax witness
				// must refer to the same value. Preserve independent alerts.
				if screen && c.cues == 1 && (c.directive.Kind != 0 || c.mentionIndex != 0) &&
					!out.Incomplete && !out.Review && out.PolicyViolation == 0 && !c.conflict &&
					!w.values.blockPass && !w.budget.unsupportedLine && slot.vector[DimPrimPromptInj] >= minHTTPValueRisk &&
					singleFamily(slot.vector[:], promptOnlyMask) {
					out.attribute(HTTPAlertConfirmation, &r.Regions.Fields[i])
					if c.directive.Kind != 0 {
						if out.Attribution.Index == c.directive.Index {
							w.bindDirective(&out)
						}
					} else if c.mentionIndex == out.Attribution.Index+1 && !cfg.DisableWindows &&
						r.Regions.Fields[i].Vector[DimHTTPParamRepeated] == 0 && r.Regions.Fields[i].Vector[DimHTTPParamIncomplete] == 0 {
						out.Alert, out.Resolution, out.Attribution = false, HTTPResolvedMetadata, HTTPAttribution{}
					}
					return out, nil
				}
				tier := max(slot.evidenceTier, 2)
				if tier >= 4 || len(ranks) <= 1 {
					out.attribute(HTTPAlertConfirmation, &r.Regions.Fields[i])
					return out, nil
				}
				if tier > bestTier {
					bestIdx, bestTier, bestSource = i, tier, HTTPAlertConfirmation
				}
				continue
			}
			check = test
		} else {
			// A framing error cannot release the request. It must not
			// suppress independent evidence in another complete scalar.
			if out.Incomplete && r.Regions.Fields[i].Vector[DimHTTPParamComplete] == 0 {
				continue
			}
			if screen && slot.sqlEvidence {
				if c.evidence.Kind == 0 && !out.Incomplete &&
					r.Regions.Stats.Smuggling == 0 && r.Regions.Stats.TrustHeaders == 0 && r.Regions.Stats.GhostBits == 0 &&
					w.isLearnedDomainCoherent(c, &r.Regions.Fields[i], slot) {
					continue
				}
				out.attribute(HTTPAlertScalar, &r.Regions.Fields[i])
				out.Alert, out.Review = true, false
				return out, nil
			}
			check = f.recovery(&slot.vector)
			fIdx := r.Regions.Fields[i].Index
			benSer := uint(fIdx) < uint(len(w.views.fields)) &&
				((w.views.fields[fIdx].benignSerialized && isOnlySerializationOrPackerSlot(slot)) ||
					(w.views.fields[fIdx].benignUnsignedJWT && isOnlyUnsignedJWTSlot(slot)))
			verifiedSyntax := screen && !out.Incomplete &&
				(slot.verifiedTemplate || slot.verifiedORM || slot.verifiedStructuredDoc || slot.proseOrSearchSuppressed) &&
				r.Regions.Fields[i].Vector[DimHTTPParamRepeated] == 0 &&
				r.Regions.Fields[i].Vector[DimHTTPParamComplete] != 0 &&
				r.Regions.Fields[i].Vector[DimHTTPParamIncomplete] == 0 &&
				r.Regions.Fields[i].Vector[DimHTTPParamContainerConflict] == 0
			if screen && c.evidence.Kind == 0 &&
				(slot.codeOrDocSuppressed || slot.macroURL || benSer || verifiedSyntax ||
					(!out.Incomplete && r.Regions.Stats.Smuggling == 0 && r.Regions.Stats.TrustHeaders == 0 &&
						r.Regions.Stats.GhostBits == 0 && w.isLearnedDomainCoherent(c, &r.Regions.Fields[i], slot))) {
				check = nil
			}
			// Newly decoded, separate markup spans can corroborate the
			// ordinary value cut on an otherwise complete, quiet request.
			if screen && slot.markupPair && check == &f.high && !out.Incomplete && !out.Review && out.PolicyViolation == 0 && out.Signals == 0 {
				check = &f.decision
			}
		}
		if check == nil {
			if screen && out.BaseAlert && !out.Incomplete && !slotResolved && slot.codeOrDocSuppressed && !high &&
				r.Regions.Fields[i].Vector[DimHTTPParamRepeated] == 0 &&
				r.Regions.Fields[i].Vector[DimHTTPParamComplete] != 0 &&
				r.Regions.Fields[i].Vector[DimHTTPParamIncomplete] == 0 &&
				r.Regions.Fields[i].Vector[DimHTTPParamContainerConflict] == 0 &&
				!slot.canary && !slot.launch && !slot.activeTagSink && !slot.arithProbe && !slot.hardSubshell {
				nSecondaryBenign++
			}
			continue
		}
		ok, _, n := check.testField(slot.vector[:], check, slot, nil)
		out.ScoredValues++
		out.ValueTrees += n
		if !ok && screen && out.BaseAlert && !out.Incomplete && !slotResolved && slot.uncorroborated && slot.placement == noPlacement &&
			r.Regions.Fields[i].Vector[DimHTTPParamRepeated] == 0 &&
			r.Regions.Fields[i].Vector[DimHTTPParamComplete] != 0 &&
			r.Regions.Fields[i].Vector[DimHTTPParamIncomplete] == 0 &&
			r.Regions.Fields[i].Vector[DimHTTPParamContainerConflict] == 0 &&
			!slot.canary && !slot.obfuscated && !slot.launch && !slot.activeTagSink && !slot.arithProbe && !slot.hardSubshell &&
			!slot.sqlEvidence && !slot.tracks.blockPass && !slot.tracks.command && !slot.tracks.subshell &&
			!slot.tracks.binary && !slot.tracks.expression && slot.vector[Dim2xSubURLAuthorityRisk] < minHTTPValueRisk {
			nSecondaryBenign++
		}
		if ok {
			if screen && !out.BaseAlert && slot.placement != noPlacement && !out.Incomplete && !out.Review &&
				c.flags == 0 && out.PolicyViolation == 0 && r.Vector[117] == 0 && r.Regions.MaxDeselected < minHTTPValueRank &&
				w.placedLabels(&r.Regions) {
				out.Resolution = HTTPResolvedMetadata
				return out, nil
			}
			// The value model can recover a lone caption even when the
			// request model did not fire. Keep independent scalar evidence,
			// pending reviews, and any competing or unscanned field intact.
			if screen && !out.BaseAlert && slot.verified == HTTPResolvedTitle && c.cues == 1 &&
				!out.Incomplete && !out.Review && !w.values.blockPass && !c.conflict && c.flags == 0 &&
				out.PolicyViolation == 0 && r.Vector[117] == 0 && r.Regions.MaxDeselected < minHTTPValueRank &&
				w.verifiedResolution(&r.Regions, 1) == HTTPResolvedTitle {
				out.Resolution = HTTPResolvedTitle
				return out, nil
			}
			if many && slot.ambiguous() {
				uncertain = true
				continue
			}
			tier := max(slot.evidenceTier, 1)
			if !out.BaseAlert || tier >= 4 || len(ranks) <= 1 {
				out.attribute(HTTPAlertValue, &r.Regions.Fields[i])
				out.Alert, out.Review = true, false
				return out, nil
			}
			if tier > bestTier {
				bestIdx, bestTier, bestSource = i, tier, HTTPAlertValue
			}
		}
	}
	if bestIdx >= 0 {
		out.attribute(bestSource, &r.Regions.Fields[bestIdx])
		out.Alert, out.Review = true, false
		return out, nil
	}
	// An unattributed request alert cannot be vetoed by a benign sibling.
	if uncertain || out.BaseAlert && candidate {
		out.Attribution = HTTPAttribution{}
	}
	if uncertain {
		out.Alert, out.Review = false, true
	} else if out.BaseAlert && candidate {
		out.Alert, out.Review = false, true
		// The count covers all N including evicted candidates. A page
		// title also requires an independent HTTP referrer.
		if screen && !out.Incomplete && !c.conflict && resolved != 0 && nresolved == c.cues &&
			(resolved&HTTPResolvedTitle == 0 || c.page) {
			out.Review, out.Resolution = false, resolved
			if typedSource && resolved == HTTPResolvedMetadata && !c.structuralConflict && !c.readHit &&
				c.flags == 0 && out.PolicyViolation == 0 && !w.values.hardAnomaly &&
				r.Regions.MaxDeselected < minHTTPValueRank && r.Vector[117] == 0 {
				// Let finishIslands publish the contextual observation.
				out.Resolution = 0
			}
		}
		if screen && out.Review && !out.Incomplete && !c.structuralConflict && !c.unresolvedConflict && !c.readHit &&
			!w.values.hardAnomaly && c.flags == 0 && out.PolicyViolation == 0 &&
			r.Regions.Stats.Smuggling == 0 && r.Regions.Stats.TrustHeaders == 0 && r.Regions.Stats.GhostBits == 0 &&
			r.Vector[117] == 0 && r.Regions.MaxDeselected < minHTTPValueRank &&
			strongResolved != 0 && nCandidateResolved > 0 && nCandidateResolved+nSecondaryBenign == c.candidateCues {
			out.Review, out.Resolution = false, strongResolved
		}
		if clickCaption && out.Review && c.cues == 1 && c.page && !c.conflict && !c.readHit && !out.Incomplete &&
			!cfg.DisableWindows && !w.values.blockPass && c.flags == 0 && out.PolicyViolation == 0 &&
			r.Vector[117] == 0 && r.Regions.MaxDeselected < minHTTPValueRank {
			out.Review, out.Resolution = false, HTTPResolvedInertLink
		}
		// Only an unconfirmed request score can reach this branch.
		// All other high-ranked fields must be complete plain words.
		if isolatedLink && out.Review && nresolved == 1 && c.cues == 1 && c.page && c.conflict && !c.unresolvedConflict &&
			!c.readHit && !out.Incomplete && !cfg.DisableWindows && !w.values.blockPass && c.flags == 0 &&
			out.PolicyViolation == 0 && r.Vector[117] == 0 && r.Regions.MaxDeselected < minHTTPValueRank {
			out.Review, out.Resolution = false, HTTPResolvedInertLink
		}
		// A control marker or a corroborated timing record can explain
		// only an unconfirmed count heuristic. A second cue vetoes both.
		timing = timing && !high && c.page && !c.readHit && !w.values.blockPass && !w.budget.unsupportedLine
		if (marker || timing) && out.Review && !cfg.DisableWindows && !out.Incomplete && c.cues == 1 && !c.conflict &&
			c.flags == 0 && out.PolicyViolation == 0 && r.Vector[117] == 0 && r.Regions.MaxDeselected < minHTTPValueRank {
			out.Review, out.Resolution = false, HTTPResolvedMetadata
		}
		// History can explain only an unconfirmed score. Every cue before
		// selection must have its own complete, observed HTTP operation.
		if screen && out.Review && !high && !cfg.DisableWindows && w.budget.historyReport &&
			recorded > 0 && recorded == c.cues && c.page && !c.conflict && !c.readHit && !w.values.blockPass &&
			!out.Incomplete && c.flags == 0 && out.PolicyViolation == 0 && r.Vector[117] == 0 && r.Regions.MaxDeselected < minHTTPValueRank {
			out.Review, out.Resolution = false, HTTPResolvedMetadata
		}
		if out.Review && c.securityReport.active && !c.conflict && !w.values.blockPass && c.securityReport.complete() {
			out.Signals |= HTTPReportedResource
			out.Review, out.Resolution = false, HTTPResolvedMetadata
		}
		if screen && out.Review && profile != nil && profile.domainIntel && !out.Incomplete &&
			out.PolicyViolation == 0 && c.evidence.Kind == 0 &&
			r.Regions.Stats.Smuggling == 0 && r.Regions.Stats.TrustHeaders == 0 && r.Regions.Stats.GhostBits == 0 &&
			r.Regions.MaxDeselected < minHTTPValueRank {
			coherentCues := 0
			allCoherent := true
			for idx, rank := range w.top.Finish() {
				if r.Regions.Fields[idx].Vector[DimHTTPParamRisk] < minHTTPValueRisk {
					continue
				}
				if w.isLearnedDomainCoherent(c, &r.Regions.Fields[idx], &w.values.slots[rank.Slot]) {
					coherentCues++
				} else {
					allCoherent = false
					break
				}
			}
			if allCoherent && coherentCues > 0 && coherentCues == c.cues {
				out.Review, out.Resolution = false, HTTPResolvedBusinessDomain
			}
		}
	}
	// Use conversational evidence only after all fields (including
	// evicted siblings) are accounted for. Never replace stronger evidence.
	if c.directive.Kind != 0 && !out.Alert && !out.Review && !out.Incomplete && out.Resolution == 0 &&
		out.Signals == 0 && out.PolicyViolation == 0 && !w.budget.unsupportedLine {
		w.bindDirective(&out)
	}
	return out, nil
}

const (
	minHTTPValueRisk = .1
	minHTTPValueRank = .05 // expansion cut used for the default request model
)

// confirmation returns an unconditional keep or the required value cut.
// A nil cut without a keep leaves this field unresolved. Always consider
// the other retained fields before routing the request to review.
func (f *HTTPFilter) confirmation(slot *httpValueSlot, highRequest bool) (bool, *httpTreeCut) {
	// Treat an isolated, declared service reference as one cue. It
	// remains eligible for review; other fields and transport evidence
	// are still considered independently.
	if slot.serviceReference {
		return false, nil
	}
	if slot.resolution == HTTPResolvedInertLink {
		return false, nil
	}
	v := &slot.vector
	has := func(d int) bool { return v[d] >= minHTTPValueRisk }
	op, quote, group := has(DimValueNewOperators), has(DimValueNewQuotes), has(DimValueNewBrackets)
	cmd := has(DimPrimCmdShellMeta) || has(DimPrimCmdBinOS) || has(Dim2xSubCMDiUnix)
	event := has(DimPrimXSSTagDOM) || has(DimPrimXSSEventProto)
	sql := has(DimPrimSQLDML) || has(DimPrimSQLFunc) || has(DimPrimTautology) || has(Dim2xSubSQLiTimeError)
	packer := has(Dim2xEvasionPackerObfusc)
	authority := has(Dim2xSubURLAuthorityRisk)
	if slot.launch || slot.activeTagSink || slot.arithProbe || slot.hardSubshell ||
		has(DimValueMixed) || has(DimPrimPathTraversal) || has(DimPrimSensitivePath) || has(DimPrimXXEEntity) ||
		has(DimPrimWebShellCode) || has(DimPrimPromptInj) || has(Dim2xSubSQLiUnionStack) ||
		has(Dim2xSubXSSDOMSink) || has(Dim2xSubCMDiWinPS) || has(Dim2xSubJNDILookup) ||
		has(Dim2xSubCRLFHeaderSplit) || v[Dim2xSubURLAuthorityRisk] >= .9 || sql && !event {
		return true, nil
	}
	// Resolve corroborated execution and network evidence before the
	// isolated address and redirect checks below.
	if highRequest && cmd && (authority || has(Dim2xSubOpenRedirect)) {
		return true, nil
	}
	// Newly introduced syntax has to occur in the same value as its cue.
	if has(DimValueNewControls) && !packer ||
		event && (quote && (op || group) || v[DimPrimXSSTagDOM] > 0 && (group || op)) ||
		cmd && (quote && (op || group) || op && group || has(DimValueNUL)) {
		return true, nil
	}
	// A protocol substring can set the event dimension on its own.
	// Reserve weak confirmation for an event attribute or a breakout
	// with independently observed syntax in the decoded track.
	if has(Dim2xSubXSSBreakout) && (op || quote || group) || slot.eventAttr && event && op && group {
		return false, &f.weak
	}
	// A nested landing URL in metadata can activate the contextual
	// redirect primitive alone. Look for a separate target or chain.
	if has(Dim2xSubOpenRedirect) {
		if slot.canary || slot.tripleSlash || slot.redirectWitness || slot.bare && slot.obfuscated {
			return true, nil
		}
		if !has(DimValueDecodedEnvelope) && !slot.macroURL && (slot.redirect || slot.bare && has(DimValueNewCategories)) {
			return false, &f.decision
		}
		return false, nil
	}
	path := has(DimValueNewPath) || has(DimValueDecodedURL)
	scheme := has(DimPrimSSRFNetScheme)
	serialization := has(DimPrimDeserMagic) || has(Dim2xSubDeserJavaJSON) || has(Dim2xSubDeserPHPPy)
	jwt := has(Dim2xSubAuthJWTTamper)
	// Common collisions include address-only telemetry, serialized cookie
	// preferences and structured documents containing a nested URL.
	if authority && !path && !serialization && !jwt ||
		has(Dim2xSubDeserPHPPy) && has(DimValueCookie) && !path ||
		has(Dim2xSubDeserJavaJSON) && has(DimValueDecodedURL) && has(DimValueDecodedEnvelope) && !has(DimValueNewCategories) && !scheme ||
		packer && !op && !group {
		return false, nil
	}
	cmdPath := cmd && (v[DimValueSlash] > 0 || has(DimValueNewPath) || slot.subshellCmd)
	if cmd && !cmdPath && !op && !group && !highRequest {
		return false, nil
	}
	if serialization || authority || cmdPath || jwt && !has(DimValueURLSafe) || slot.template ||
		has(DimPrimNoSQLLDAP) && (quote || group || slot.hasAssignmentMarker() && (v[DimValueGrouping] > 0 || v[DimValueBraces] > 0)) {
		return false, &f.decision
	}
	return false, &f.high
}

// recovery admits a narrower set of corroborated cues on a request that
// never alerted. Do not promote an isolated model score or encoding error.
func (f *HTTPFilter) recovery(v *HTTPValueVector) *httpTreeCut {
	has := func(d int) bool { return v[d] >= minHTTPValueRisk }
	tag := has(DimPrimXSSTagDOM)
	path := has(DimPrimPathTraversal) && has(DimPrimSensitivePath)
	quoted := has(DimValueNewQuotes)
	op := has(DimValueNewOperators)
	// Limit the quoted comparison signal to short, heavily escaped
	// scalars. Structured URLs, documents and key/value lists commonly
	// contain the same fragments. The length coordinate uses log1p(4096).
	compactScalar := v[DimPayloadLenLog] <= .5 && v[DimURLEncodeDensity] >= .5 &&
		!has(DimValueDecodedPairs) && !has(DimValueDecodedURL) && !has(DimValueDecodedEnvelope)
	switch {
	case v[DimPrimWebShellCode] >= .8, v[DimPrimPromptInj] >= .8, has(Dim2xSubCMDiWinPS), has(Dim2xSubJNDILookup),
		tag && (has(Dim2xSubXSSDOMSink) ||
			(v[DimPrimXSSEventProto] >= .8 && !has(DimValuePath) && !has(DimValueControls) &&
				!has(DimValueNewControls) && !has(DimValueDecodedURL) &&
				!has(Dim2xSuppressSourceCode) && !has(Dim2xSuppressMinifiedJS) && !has(Dim2xSuppressArticleHTML))) && op && quoted,
		has(DimPrimSQLFunc) && has(DimPrimTautology) && has(Dim2xSubSQLiTimeError) && quoted && compactScalar,
		has(DimPrimCmdShellMeta) && has(Dim2xSubCMDiUnix) && op && quoted && has(DimValueNewBrackets),
		path && (has(DimValueNewPath) || has(DimValueInvalidUTF8)):
		return &f.decision
	case has(DimPrimWebShellCode), has(DimPrimPromptInj), has(DimPrimXXEEntity), tag && has(Dim2xSubXSSBreakout), path:
		return &f.high
	default:
		return nil
	}
}

func isOnlySerializationOrPackerSlot(slot *httpValueSlot) bool {
	if slot == nil {
		return false
	}
	v := &slot.vector
	return v[DimPrimSQLDML] < 0.60 && v[DimPrimSQLFunc] < 0.60 && v[DimPrimTautology] < 0.60 &&
		v[DimPrimXSSTagDOM] < 0.60 && v[DimPrimXSSEventProto] < 0.60 &&
		v[DimPrimCmdShellMeta] < 0.60 && v[DimPrimPathTraversal] < 0.60 &&
		v[DimPrimSSRFNetScheme] < 0.65 && v[Dim2xSubJNDILookup] < 0.60 &&
		v[Dim2xSubSSTIEngine] < 0.65 && v[DimPrimXXEEntity] < 0.60 &&
		v[DimPrimWebShellCode] < 0.60 && v[Dim2xSubCRLFHeaderSplit] < 0.65 &&
		v[Dim2xSubAuthJWTTamper] < 0.65
}

func isOnlyUnsignedJWTSlot(slot *httpValueSlot) bool {
	if slot == nil {
		return false
	}
	v := &slot.vector
	return v[DimPrimSQLDML] < 0.60 && v[DimPrimSQLFunc] < 0.60 && v[DimPrimTautology] < 0.60 &&
		v[DimPrimXSSTagDOM] < 0.60 && v[DimPrimXSSEventProto] < 0.60 &&
		v[DimPrimCmdShellMeta] < 0.60 && v[DimPrimPathTraversal] < 0.60 &&
		v[DimPrimSSRFNetScheme] < 0.65 && v[Dim2xSubJNDILookup] < 0.60 &&
		v[Dim2xSubSSTIEngine] < 0.65 && v[DimPrimXXEEntity] < 0.60 &&
		v[DimPrimWebShellCode] < 0.60 && v[Dim2xSubCRLFHeaderSplit] < 0.65 &&
		v[DimPrimDeserMagic] < 0.60 && v[Dim2xSubDeserJavaJSON] < 0.60 && v[Dim2xSubDeserPHPPy] < 0.60
}

// attributeCappedTopK refines field attribution among retained Top-K slots when
// selection was capped (MaxDeselected >= minHTTPValueRank). It never clears
// out.Alert or out.Incomplete.
func (w *HTTPRegionWorkspace) attributeCappedTopK(f *HTTPFilter, r *HTTPMultiReport, out *HTTPFilterResult, screen, high bool) {
	c := &w.context
	ranks := w.top.Finish()
	bestIdx := -1
	var bestTier uint8
	var bestSource HTTPAlertSource
	for i, rank := range ranks {
		risk := r.Regions.Fields[i].Vector[DimHTTPParamRisk]
		if risk < minHTTPValueRisk || (rank.Score < minHTTPValueRank && risk < .5) {
			continue
		}
		slot := &w.values.slots[rank.Slot]
		if bestIdx >= 0 && slot.evidenceTier <= bestTier {
			continue
		}
		if screen && (slot.verifiedTemplate || slot.verifiedORM || slot.verifiedStructuredDoc || slot.proseOrSearchSuppressed && !out.Incomplete && slot.isVerifiedBenignSyntax(&r.Regions.Fields[i]) ||
			(slot.codeOrDocSuppressed && (!high || slot.verifiedCodeDoc))) {
			continue
		}
		fIdx := r.Regions.Fields[i].Index
		if screen && uint(fIdx) < uint(len(w.views.fields)) &&
			((w.views.fields[fIdx].benignSerialized && isOnlySerializationOrPackerSlot(slot)) ||
				(w.views.fields[fIdx].benignUnsignedJWT && isOnlyUnsignedJWTSlot(slot))) {
			continue
		}
		keep, test := f.confirmation(slot, high)
		if screen && slot.passive && c.page {
			keep, test = false, &f.high
		}
		if keep && screen && slot.uncorroborated &&
			slot.vector[DimValueNewOperators] < minHTTPValueRisk &&
			slot.vector[DimValueNewQuotes] < minHTTPValueRisk &&
			slot.vector[DimValueNewBrackets] < minHTTPValueRisk &&
			slot.vector[DimValueNewControls] < minHTTPValueRisk &&
			slot.vector[DimValueNUL] < minHTTPValueRisk {
			keep, test = false, &f.decision
		}
		if keep {
			tier := max(slot.evidenceTier, 2)
			bestIdx, bestTier, bestSource = i, tier, HTTPAlertConfirmation
			if tier >= 4 {
				break
			}
			continue
		}
		if test == nil {
			continue
		}
		ok, _, n := test.testField(slot.vector[:], test, slot, nil)
		out.ScoredValues++
		out.ValueTrees += n
		if ok {
			tier := max(slot.evidenceTier, 1)
			if tier > bestTier {
				bestIdx, bestTier, bestSource = i, tier, HTTPAlertValue
				if tier >= 4 {
					break
				}
			}
		}
	}
	if bestIdx >= 0 {
		out.attribute(bestSource, &r.Regions.Fields[bestIdx])
	}
}
