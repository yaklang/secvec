//go:build minirehs_regions

package secvec

// HTTPAction is an advisory disposition. No method in this package sends a
// response or modifies traffic. The zero value is invalid. BLOCK is reserved
// for the caller and is never produced by ShadowInto.
type HTTPAction string

const (
	HTTPAllow      HTTPAction = "ALLOW"
	HTTPObserve    HTTPAction = "OBSERVE"
	HTTPReview     HTTPAction = "REVIEW"
	HTTPWouldBlock HTTPAction = "WOULD_BLOCK"
	HTTPBlock      HTTPAction = "BLOCK"
)

// HTTPInputState states what the trusted adapter knows about the input.
// Complete means one fully captured, independently delimited message under
// the configured framing and decoding contract. A reconstructed HTTP/2 or
// HTTP/3 message needs a trusted conversion first. Never infer this state
// from a detector pass, a declared length, or an untrusted request header.
type HTTPInputState uint8

const (
	HTTPInputUnknown HTTPInputState = iota
	HTTPInputComplete
	HTTPInputPartial
)

// HTTPShadowOptions is per request. Zero does not certify capture quality.
type HTTPShadowOptions struct {
	Input HTTPInputState
	// Scores additionally evaluates the full request forest and the
	// attributable value forest for offline calibration. The normal
	// path keeps early exits. Neither path replays input bytes.
	Scores bool
}

// HTTPStatus is independent of attack detection and disposition. More than
// one status may apply, including to an alert.
type HTTPStatus uint16

const (
	HTTPStatusIncomplete HTTPStatus = 1 << iota
	HTTPStatusProtocolError
	HTTPStatusDecodeError
	HTTPStatusBudgetExceeded
	HTTPStatusModelError
	HTTPStatusPolicyViolation
	HTTPStatusUnknownContext
	HTTPStatusConfigurationError
)

// HTTPAbstention lists the reasons a request was not selected for shadow
// blocking. Only the checks reached for this input can contribute reasons.
type HTTPAbstention uint32

const (
	HTTPNoAlert HTTPAbstention = 1 << iota
	HTTPPendingReview
	HTTPUnverifiedInput
	HTTPUnclearCoverage
	HTTPProtocolDiscrepancy
	HTTPContractMismatch
	HTTPModelUnavailable
	HTTPNoBehavior
	HTTPNoAttribution
	HTTPFieldNotRetained
	HTTPUnsupportedField
	HTTPCompetingContext
	HTTPUncertainEncoding
	HTTPNoRequestSupport
	HTTPNoValueSupport
	HTTPUnsupportedBehavior
	HTTPNoBoundRelation
	HTTPUnsupportedRequestLine
	HTTPInvalidConfiguration
)

// HTTPShadowDecision owns its data. No field names, URLs, payloads or
// workspace references are included. Index is meaningful only with Location,
// Rank is one-based or zero outside top K. Family describes a behavior or
// a same-field attributed island. Empty means unknown. An explanation
// alone cannot supply the independent policy witnesses.
// Scores are model outputs, not deployment probabilities. A missing score
// must never enter a calibration calculation as a zero.
type HTTPShadowDecision struct {
	Action       HTTPAction        `json:"action"`
	Status       HTTPStatus        `json:"status"`
	Reasons      HTTPAbstention    `json:"reasons"`
	Issues       HTTPScanIssue     `json:"issues"`
	Source       HTTPAlertSource   `json:"source"`
	Behavior     HTTPBehavior      `json:"behavior"`
	Basis        HTTPBehaviorBasis `json:"basis"`
	Track        uint8             `json:"track"`
	Family       string            `json:"family"`
	Index        int               `json:"index"`
	Location     ParamLocation     `json:"location"`
	Rank         int               `json:"rank"`
	Role         HTTPParamRole     `json:"role"`
	Container    string            `json:"container"`
	Layers       uint8             `json:"encoding_depth"`
	FieldRisk    float32           `json:"field_risk"`
	RequestHit   bool              `json:"request_hit"`
	RequestHigh  bool              `json:"request_high"`
	ValueHigh    bool              `json:"value_high"`
	ValueTested  bool              `json:"value_tested"`
	Scored       bool              `json:"scored"`
	RequestScore float64           `json:"request_score"`
	ValueScore   float64           `json:"value_score"`
}

// WouldBlock excludes the zero value and any unresolved decision.
func (s HTTPShadowDecision) WouldBlock() bool {
	return s.Action == HTTPWouldBlock && s.Status == 0 && s.Reasons == 0
}

// ShadowInto runs DetectInto once, then applies an experimental, immutable
// shadow policy. Detection retains its usual borrowed lifetime. Consume the
// independent error even if a disposition is available. Missing evidence,
// limits and upstream uncertainty never authorize an automatic decision.
func (d *HTTPDetector) ShadowInto(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, opts HTTPShadowOptions) (HTTPDetection, HTTPShadowDecision, error) {
	return d.shadowIntoWithScore(raw, cfg, profile, w, opts, nil)
}

func (d *HTTPDetector) shadowIntoWithScore(raw []byte, cfg HTTPMultiConfig, profile *HTTPProfile, w *HTTPRegionWorkspace, opts HTTPShadowOptions, scoreOut *float64) (HTTPDetection, HTTPShadowDecision, error) {
	if w != nil {
		w.values.shadowing, w.values.basis = true, HTTPBasisUnknown
	}
	var score float64
	var dst *float64
	if opts.Scores {
		dst = &score
	} else if scoreOut != nil {
		dst = &score
	}
	r, err := d.detectInto(raw, cfg, profile, w, dst)
	if w != nil {
		w.values.shadowing = false
	}
	if err != nil {
		if scoreOut != nil {
			*scoreOut = 0
		}
		s := HTTPShadowDecision{Action: HTTPReview, Status: HTTPStatusIncomplete, Reasons: HTTPUnclearCoverage}
		if opts.Input != HTTPInputComplete || len(raw) == 0 {
			s.Status |= HTTPStatusUnknownContext
			s.Reasons |= HTTPUnverifiedInput
		}
		if len(raw) == 0 {
			s.Issues = HTTPInputMissing
		}
		if d == nil || d.filter == nil || d.filter.request.forest == nil {
			s.Status |= HTTPStatusModelError
			s.Reasons |= HTTPModelUnavailable
		} else if len(raw) > 0 || w == nil {
			s.Status |= HTTPStatusConfigurationError
			s.Reasons |= HTTPInvalidConfiguration
		}
		return r, s, err
	}
	if scoreOut != nil {
		*scoreOut = score
	}
	s := HTTPShadowDecision{
		Issues: r.Regions.CoverageIssues(), Source: r.Attribution.Source,
		Behavior: r.Evidence.Kind, Track: uint8(r.Evidence.Track), Basis: w.values.basis,
		Index: r.Attribution.Index, Location: r.Attribution.Location,
		RequestHit: w.values.requestHit, RequestHigh: w.values.requestHigh,
	}
	s.coverage(&r, opts.Input)
	if w.budget.unsupportedLine {
		s.Status |= HTTPStatusIncomplete | HTTPStatusProtocolError | HTTPStatusUnknownContext
		s.Reasons |= HTTPUnsupportedRequestLine | HTTPProtocolDiscrepancy | HTTPUnclearCoverage
	}
	if opts.Scores {
		s.RequestScore = score
		s.Scored = true
	}
	if r.Alert {
		s.corroborate(&r, w, d.filter, opts.Scores)
		// Explanation must not influence independent corroboration.
		if s.Family == "" {
			if a := w.attributedIsland(&r); !a.explanation {
				s.Family = a.family()
			}
		}
	} else {
		s.Reasons |= HTTPNoAlert
	}
	if r.Review {
		s.Reasons |= HTTPPendingReview
	}
	switch {
	case r.Review || s.Status&HTTPStatusIncomplete != 0:
		s.Action = HTTPReview
	case s.Status != 0:
		s.Action = HTTPObserve
	case !r.Alert:
		s.Action = HTTPAllow
	case s.Reasons != 0:
		s.Action = HTTPObserve
	default:
		s.Action = HTTPWouldBlock
	}
	return r, s, nil
}

func (s *HTTPShadowDecision) coverage(r *HTTPDetection, input HTTPInputState) {
	const decode = HTTPContentCoding | HTTPCharsetError | HTTPUnsupportedCoding |
		HTTPJSONFraming | HTTPMultipartFraming | HTTPRPCFraming
	const limits = HTTPFieldLimit | HTTPPayloadLimit | HTTPBodyDecodeLimit |
		HTTPFieldDecodeLimit | HTTPSelectionLimit | HTTPMediaLimit | HTTPJSONDepthLimit | HTTPBulkBusy
	if input != HTTPInputComplete || s.Issues&HTTPInputMissing != 0 {
		s.Status |= HTTPStatusUnknownContext
		s.Reasons |= HTTPUnverifiedInput
	}
	if input == HTTPInputPartial || r.Incomplete || s.Issues != 0 {
		s.Status |= HTTPStatusIncomplete
		s.Reasons |= HTTPUnclearCoverage
	}
	if r.wireAnomaly(s.Issues) {
		s.Status |= HTTPStatusProtocolError
		s.Reasons |= HTTPProtocolDiscrepancy
	}
	if s.Issues&decode != 0 || r.Signals&HTTPRepeatedInvalidEncoding != 0 {
		s.Status |= HTTPStatusDecodeError
		s.Reasons |= HTTPUncertainEncoding
	}
	if s.Issues&limits != 0 {
		s.Status |= HTTPStatusBudgetExceeded
	}
	if r.PolicyViolation != 0 {
		s.Status |= HTTPStatusPolicyViolation
		s.Reasons |= HTTPContractMismatch
	}
}

// This policy requires three kinds of support. The request forest can pool
// siblings, so it cannot substitute for either the behavior or a high value
// decision on that behavior's own complete, retained scalar.
func (s *HTTPShadowDecision) corroborate(r *HTTPDetection, w *HTTPRegionWorkspace, f *HTTPFilter, scores bool) {
	if !s.RequestHigh {
		s.Reasons |= HTTPNoRequestSupport
	}
	if s.Behavior == 0 || s.Source != HTTPAlertBehavior ||
		r.Evidence.Index != s.Index || r.Evidence.Location != s.Location {
		s.Reasons |= HTTPNoBehavior
	} else if s.Basis == HTTPBasisUnknown {
		s.Reasons |= HTTPNoBoundRelation
		s.Status |= HTTPStatusUnknownContext
	}
	s.Family = s.Behavior.Family()
	if s.Behavior == HTTPBehaviorTemplateProbe || s.Behavior >= HTTPBehaviorPromptDirective || s.Behavior != 0 && s.Family == "" {
		s.Reasons |= HTTPUnsupportedBehavior
	}
	if s.Location == "" || uint(s.Index) >= uint(len(w.views.fields)) {
		s.Reasons |= HTTPNoAttribution
		s.Status |= HTTPStatusUnknownContext
		return
	}
	m := &w.views.fields[s.Index]
	s.Container, s.Layers = traceContainer(s.Location, m.container), m.layers
	ranks := w.top.Finish()
	for j, rank := range ranks {
		if rank.Index != s.Index {
			continue
		}
		a := &r.Regions.Fields[j]
		v := &a.Vector
		s.Rank, s.Role, s.FieldRisk = j+1, v.Role(), v[DimHTTPParamRisk]
		if s.Reasons&HTTPNoBehavior == 0 && !a.Identifier {
			s.Family = refineBehaviorFamily(s.Behavior, v, s.Family)
		}
		if s.Behavior == HTTPBehaviorSystemPath && v[DimPrimPathTraversal] >= minHTTPValueRisk {
			s.Family = ClassPathTraversal
		}
		// A metadata/document key can legitimately carry a quoted example.
		// Shape-only guesses neither prove intent nor override the key role.
		scalar := a.Location == LocQuery || a.Location == LocCookie ||
			a.Location == LocBody && (m.container == httpForm || m.container == httpJSON)
		if !scalar || m.component != httpValueOnly || m.filename || m.identifier || m.literal ||
			m.broken || m.conflict || m.truncated || m.overflow || m.noTrack || a.Identifier ||
			v[DimHTTPParamIncomplete] != 0 || v[DimHTTPParamComplete] == 0 ||
			v[DimHTTPParamRepeated] != 0 || v[DimHTTPParamContainerConflict] != 0 {
			s.Reasons |= HTTPUnsupportedField
			s.Status |= HTTPStatusUnknownContext
		}
		if m.invalidEscapes != 0 || m.residual || m.layers > 1 {
			s.Reasons |= HTTPUncertainEncoding
			s.Status |= HTTPStatusUnknownContext
		}
		if s.Behavior == HTTPBehaviorSQL && s.Role == HTTPRoleURL ||
			v[DimHTTPParamRoleConfidence] == 1 && (s.Role == HTTPRoleCredential || s.Role == HTTPRoleToken ||
				s.Role == HTTPRoleText || s.Role == HTTPRoleDocument || s.Role == HTTPRoleFile) ||
			v[Dim2xSuppressProse] != 0 || v[Dim2xSuppressMinifiedJS] != 0 ||
			v[Dim2xSuppressSourceCode] != 0 || v[Dim2xSuppressArticleHTML] != 0 {
			s.Reasons |= HTTPCompetingContext
			s.Status |= HTTPStatusUnknownContext
		}
		// The filter deliberately leaves low-risk slots uninitialized. In
		// particular a previously evicted value is never corroboration.
		if s.FieldRisk < minHTTPValueRisk {
			s.Reasons |= HTTPNoValueSupport
			return
		}
		slot := &w.values.slots[rank.Slot]
		x := &slot.vector
		if s.Behavior == HTTPBehaviorSQL && (x[DimValueDecodedURL] != 0 || x[DimValueDecodedPairs] != 0) {
			s.Reasons |= HTTPCompetingContext
			s.Status |= HTTPStatusUnknownContext
		}
		if x[DimValueMixed] != 0 || x[DimValueInvalidUTF8] != 0 || x[DimValueNUL] != 0 {
			s.Reasons |= HTTPUncertainEncoding
			s.Status |= HTTPStatusUnknownContext
		}
		if slot.resolution != 0 || slot.verified != 0 || slot.passive {
			s.Reasons |= HTTPCompetingContext
			s.Status |= HTTPStatusUnknownContext
		}
		// The exact replay may report an unused value score. Do not run a
		// second forest for an already disqualified online observation.
		if !scores && s.Reasons != 0 {
			return
		}
		if scores {
			margin := f.high.forest.margin(x[:])
			s.ValueScore, s.ValueHigh = sigmoid64(margin), margin >= f.high.cut
		} else {
			s.ValueHigh, _, _ = f.high.test(x[:], &f.high)
		}
		s.ValueTested = true
		if !s.ValueHigh && s.Reasons == 0 {
			s.Reasons |= HTTPNoValueSupport
		}
		return
	}
	s.Reasons |= HTTPFieldNotRetained
	s.Status |= HTTPStatusUnknownContext
}
