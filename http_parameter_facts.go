package secvec

// modelFraming describes delimiters in the frozen feature schema.
// Keep the declared media type and the recovered shape independent.
// Trace, file ownership and policy still follow the enclosing media.
func modelFraming(kind uint8) uint8 {
	if kind == httpEmbeddedParts {
		return httpMultipart
	}
	return kind
}

type modelPartShape uint8

const (
	modelPartName modelPartShape = iota + 1
	modelPartContent
)

func (m *httpFieldMeta) modelFilename() bool {
	return m.filename || m.partShape == modelPartName
}

// HTTPParamFacts owns the inputs to a parameter projection. All observations
// are values, including the upstream payload prefix, the role evidence and
// the completed peer statistics. There is no field or workspace reference.
type HTTPParamFacts struct {
	prefix  [88]float32
	context paramObservation
}

func (f *HTTPParamFacts) Index() (int, bool) {
	if f == nil || !f.context.present {
		return 0, false
	}
	return f.context.index, true
}

// ProjectInto reproduces the field and context coordinates. Known budget
// failures are features of the model. A missing prefix or an unsubscribed
// route is different and cannot produce a complete parameter vector.
func (f *HTTPParamFacts) ProjectInto(dst *HTTPParamVector) bool {
	if f == nil || dst == nil || !f.context.present || !f.context.routeKnown || unavailablePayload(f.prefix[:]) {
		return false
	}
	f.context.project(&f.prefix, dst)
	return true
}

// DissectHTTPParamsWithFacts returns the independent values plus snapshots
// in parameter order. All slices are borrowed until ws is reused. Copy
// individual facts for longer lifetimes, or pass a nil workspace.
func DissectHTTPParamsWithFacts(rawReq, rawResp []byte, ws *FlowWorkspace) (*FlowDissection, []HTTPParamVector, []HTTPParamFacts) {
	return observeParameters(rawReq, rawResp, ws, valueParameter)
}

// DissectHTTPModelParamsWithFacts selects the same assignment and reduced
// document views as DissectHTTPModelParamsInto.
func DissectHTTPModelParamsWithFacts(rawReq, rawResp []byte, ws *FlowWorkspace) (*FlowDissection, []HTTPParamVector, []HTTPParamFacts) {
	return observeParameters(rawReq, rawResp, ws, modelParameter)
}

func observeParameters(req, resp []byte, ws *FlowWorkspace, source parameterSource) (*FlowDissection, []HTTPParamVector, []HTTPParamFacts) {
	if ws == nil {
		ws = new(FlowWorkspace)
	}
	v := &ws.views
	v.snapshot = true
	v.observed = v.observed[:0]
	defer func() { v.snapshot = false }()
	fd, params := dissectParameters(req, resp, ws, source)
	return fd, params, v.observed
}

type paramRouteEvidence struct {
	auth, webhook, upload, bulk, anomaly float32
}

type paramObservation struct {
	index, loc, depth                                                  int
	count                                                              float32
	peers, local                                                       int
	first, second                                                      float32
	sum                                                                float64
	parent, key                                                        uint64
	route                                                              httpTokenSketch
	hints                                                              paramRouteEvidence
	risk, agreement, fit, invalidEscapes                               float32
	group                                                              httpGroupStats
	named                                                              HTTPParamRole
	layers, shape, container                                           uint8
	truncated, broken, noTrack, unstable, residual, conflict, overflow bool
	sampled, identifier, present, routeKnown                           bool
}

type paramSketchCoord struct {
	idx  uint8
	sign float32
}

var (
	paramSketchLocLUT     [5]paramSketchCoord
	paramSketchRoleLUT    [16]paramSketchCoord
	paramSketchFramingLUT [8]paramSketchCoord
)

func init() {
	for i := range paramSketchLocLUT {
		idx, sign := HTTPTokenCoordinate(0x100 + uint64(i))
		paramSketchLocLUT[i] = paramSketchCoord{uint8(idx), sign}
	}
	for i := range paramSketchRoleLUT {
		idx, sign := HTTPTokenCoordinate(0x200 + uint64(i))
		paramSketchRoleLUT[i] = paramSketchCoord{uint8(idx), sign}
	}
	for i := range paramSketchFramingLUT {
		idx, sign := HTTPTokenCoordinate(0x300 + uint64(i))
		paramSketchFramingLUT[i] = paramSketchCoord{uint8(idx), sign}
	}
}

func (m *paramObservation) project(v *[88]float32, out *HTTPParamVector) {
	copy(out[:88], v[:88])
	clear(out[88:])
	loc := m.loc

	out[DimHTTPParamPresent] = 1
	out[DimHTTPParamPath+loc] = 1
	role, confidence := assignFieldRoleAt(m.named, m.loc, m.shape, m.fit)
	out[DimHTTPParamRole] = float32(role) / float32(HTTPRoleMetadata)
	out[DimHTTPParamRoleConfidence] = confidence
	out[DimHTTPParamShapeFit] = m.fit
	out[DimHTTPParamComplete] = httpBit(!m.truncated && !m.broken)
	if !m.noTrack {
		out[DimHTTPParamEncodingFit] = 1 - m.invalidEscapes
		out[DimHTTPParamTypeStable] = httpBit(!m.unstable)
		out[DimHTTPParamDecodeDepth] = float32(m.layers) / 4
		out[DimHTTPParamResidualEscape] = httpBit(m.residual)
		out[DimHTTPParamTrackAgreement] = m.agreement
	}
	out[DimHTTPParamDepth] = float32(min(m.depth, 8)) / 8
	out[DimHTTPParamRoleFit], out[DimHTTPParamRouteFit], out[DimHTTPParamRoleRisk] = roleEvidence(role, v, &m.hints)
	out[DimHTTPParamIncomplete] = httpBit(m.truncated || m.overflow || m.noTrack || m.broken || m.sampled)
	risk := m.risk
	out[DimHTTPParamRisk] = risk
	out[DimHTTPParamFamilyCount] = fieldFamilies(v)
	out[DimHTTPParamBoundaryIssue] = max(httpBit(m.broken), v[DimQuoteImbalance], v[Dim2xSubCRLFHeaderSplit])
	out[DimHTTPParamContainerConflict] = httpBit(m.conflict)
	out[DimHTTPParamBenignStructure] = max(v[Dim2xSuppressCleanStruct], v[Dim2xSuppressSafeURI], v[Dim2xSuppressProse], v[Dim2xSuppressArticleHTML])
	out[DimHTTPParamProtocolAnomaly] = m.hints.anomaly
	if m.routeKnown {
		sketch := m.route
		sketch.recordHash(m.key)
		if m.parent != 0 {
			sketch.recordHash(m.parent)
		}
		if uint(loc) < uint(len(paramSketchLocLUT)) {
			c := paramSketchLocLUT[loc]
			sketch.acc[c.idx] += c.sign
		} else {
			sketch.recordHash(0x100 + uint64(loc))
		}
		if uint(role) < uint(len(paramSketchRoleLUT)) {
			c := paramSketchRoleLUT[role]
			sketch.acc[c.idx] += c.sign
		} else {
			sketch.recordHash(0x200 + uint64(role))
		}
		framing := modelFraming(m.container)
		if uint(framing) < uint(len(paramSketchFramingLUT)) {
			c := paramSketchFramingLUT[framing]
			sketch.acc[c.idx] += c.sign
		} else {
			sketch.recordHash(0x300 + uint64(framing))
		}
		sketch.finish(out[DimHTTPParamSketchStart:])
	}
	n := m.peers
	out[DimHTTPParamCount] = m.count
	out[DimHTTPParamLocationShare] = float32(m.local) / float32(n)
	out[DimHTTPParamRepeated] = httpBit(m.group.repeated)
	out[DimHTTPParamRepeatedTypeConflict] = httpBit(m.group.conflict)
	if n > 1 {
		out[DimHTTPParamRelativeRisk] = clamp01(float64(risk) - (m.sum-float64(risk))/float64(n-1))
		out[DimHTTPParamPeerRisk] = m.first
		if risk == m.first {
			out[DimHTTPParamPeerRisk] = m.second
		}
	}
}
