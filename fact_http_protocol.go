package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/vecplan"
)

// httpProtocolFacts accumulates HTTP request/response protocol-level evidence
// strictly from single-pass minirehs FieldResult facts (Exact tokens,
// PropertyIdentity roles/classes/marks, and projected 128d field vectors)
// without re-scanning raw bytes or running string-matching header dissectors.
type httpProtocolFacts struct {
	delivery         protocolDelivery
	following        FieldWitness
	request          httpRequestEvidence
	response         httpResponseEvidence
	attributeMask    uint64
	method           string
	smuggling        HTTPSmugglingFlags
	trust            HTTPTrustHeaderFlags
	framingConflict  bool
	clCount          int
	teCount          int
	hostCount        int
	claims           originClaims
	members          [64]memberClaim
	ingress, limited bool
	incident         messageIncident
	pendingWire      HTTPSmugglingFlags
}

func (p *httpProtocolFacts) observeRequest(res *FieldResult, vec *PVec2x, hasVec bool) {
	p.incident = 0
	id := res.Identity
	lf := &res.Facts
	prop := id.Property
	switch id.Part {
	case plans.FlowMethod:
		p.request.method = exactMethodClass(res.Exact)
		p.method = exactMethodName(res.Exact)
	case plans.FlowTarget:
		p.claims.target = res.Signals.Line
		if !p.delivery.screen || !res.Signals.Route.Plain || res.Signals.Route.Facts.Bytes > 1 {
			p.delivery.add(routeProtocol, res.Signals.Route.Facts.Bytes)
		}
		res.Signals.Route.project(&p.request)
		if hasVec && vec != nil {
			if vec[DimReconScannerSignal] >= 0.35 || vec[DimPrimPathTraversal] >= 0.35 {
				p.request.path.debugProbe = true
			}
			if vec[Dim2xSubAuthJWTTamper] >= 0.35 {
				p.request.path.authLogin = true
			}
			if vec[DimPrimWebShellCode] >= 0.35 {
				p.request.dynamicPath = true
			}
		}
	case plans.FlowHeaderName:
		p.request.headers++
		p.pendingWire = 0
		if prop.ID != 0 && lf.Raw.Bytes != len(plans.RequestHeaderPlan().Name(prop.ID)) {
			switch prop.Role {
			case plans.HeaderContentLength:
				p.pendingWire = HTTPSmuggleCLConflict
			case plans.HeaderTransferEncoding:
				p.pendingWire = HTTPSmuggleTEObfuscated
			}
		}
		switch prop.Role {
		case plans.HeaderHost:
			p.hostCount++
			if p.hostCount > 1 {
				p.framingConflict = true
			}
		case plans.HeaderContentLength:
			p.clCount++
			if p.clCount > 1 {
				p.framingConflict = true
			}
		case plans.HeaderTransferEncoding:
			p.teCount++
		case plans.HeaderAuth, plans.HeaderAPIKey, plans.HeaderToken, plans.HeaderProxyAuth, plans.HeaderForwardedAuth:
			p.request.authorization = true
		case plans.HeaderCookie:
			p.request.cookie = true
		case plans.HeaderAcceptLanguage:
			p.request.language = true
		case plans.HeaderFetchMode, plans.HeaderBrowser:
			p.request.fetch = true
		case plans.HeaderSignature:
			p.request.signature = true
		case plans.HeaderRPC, plans.HeaderConnect:
			p.request.rpcMedia = true
		case plans.HeaderUserAgent:
			p.request.agent.present = true
		case plans.HeaderFramingAlias:
			p.smuggling |= HTTPSmuggleTEObfuscated
			p.request.anomaly = max(p.request.anomaly, 0.85)
		case plans.HeaderAdmin, plans.HeaderPrincipal:
			p.request.path.admin = true
			p.request.anomaly = max(p.request.anomaly, 0.65)
		case plans.HeaderResponseOnly, plans.HeaderIPAlias:
			p.request.anomaly = max(p.request.anomaly, 0.70)
		}
		// Length repetition and ambiguous framing share a model coordinate.
		// acceptSeries compares the values separately for wire evidence.
		if p.clCount > 1 || p.clCount != 0 && p.teCount != 0 {
			p.request.anomaly = 1
		}
	case plans.FlowBody:
		if !id.Discontinuous && id.Origin == ragel.PhysicalOrigin && p.clCount > 0 && p.teCount > 0 {
			p.recordAfter(id, lf.RawStart, lf.RawEnd-lf.RawStart, res.Signals.Record)
		}
	case plans.FlowCookieValue:
		p.acceptMember(res)
	case plans.FlowOpaque:
		if res.Role == plans.TrailerName && plans.ForbiddenTrailer(prop.ID) {
			p.smuggling |= HTTPSmuggleTrailerFraming
			p.framingConflict = true
			p.incident = framingIncident
		}
	case plans.FlowHeaderValue:
		p.acceptSeries(res.Signals.Line, prop, res.Signals.PropertyTags)
		if prop.Role == plans.HeaderOrigin {
			p.delivery.add(sourceProtocol, res.Signals.Line.AuthorityWidth)
		}
		if prop.Role == plans.HeaderUserAgent {
			p.delivery.add(agentProtocol, lf.Raw.Bytes)
		}
		if res.Signals.PropertyTags != 0 && prop.Role != plans.HeaderTrust && prop.Role != plans.HeaderRoute {
			// Routing marks identify a subscription. A quoted constant
			// or a browser brand comment alone isn't a wire anomaly.
			metadata := (prop.Role == plans.HeaderBrowser || prop.Role == plans.HeaderParameter && res.State == FieldConstant) &&
				lf.Status == 0 && !res.Identity.Discontinuous && !plans.HintOperand(lf.Raw.Mask)
			if !metadata {
				p.request.anomaly = max(p.request.anomaly, .55)
			}
		}
		if prop.Role == plans.HeaderUserAgent && res.Signals.Line.ID == plans.SeriesAgent {
			a, m := &p.request.agent, res.Signals.Line.AgentMask
			a.present = true
			a.scannerTool = a.scannerTool || m&(1<<vecplan.AgentScanner) != 0
			a.aiOrCLIAgent = a.aiOrCLIAgent || m&(1<<vecplan.AgentAutomation) != 0
			a.sdkClient = a.sdkClient || m&(1<<vecplan.AgentSDK) != 0
			a.mozilla5 = a.mozilla5 || m&(1<<vecplan.AgentMozilla) != 0
			a.browserEngine = a.browserEngine || m&(1<<vecplan.AgentBrowser) != 0
		}
	case plans.FlowPartHeader, plans.FlowPartData:
		p.request.upload = true
		p.request.bodyUpload = true
	case plans.FlowJSONName, plans.FlowJSONString, plans.FlowJSONLiteral:
		if hasVec && vec != nil && vec[DimStructuredLike] >= 0.65 {
			p.request.bodyRPC = p.request.bodyRPC || p.request.rpcMedia
		}
	}
}

// observeSetCookie counts physical response occurrences, never request
// fields. A flag with no equals is valid after the initial pair. Only an
// exact registered attribute identity can be counted as a duplicate.
func (p *httpProtocolFacts) observeSetCookie(r *FieldResult, st *HTTPScanStats) {
	id := r.Identity
	switch id.Part {
	case plans.FlowHeaderName:
		p.attributeMask = 0
		if id.Property.Role == plans.HeaderSetCookie {
			st.SetCookieFields++
		}
	case plans.FlowSetCookieName:
		if id.Bare || r.Facts.Raw.Bytes == 0 {
			st.SetCookieAnomalies++
		}
	case plans.FlowAttributeName:
		st.SetCookieAttributes++
		attr := r.Signals.Line.Word
		if attr > 0 && attr <= 64 {
			bit := uint64(1) << (attr - 1)
			if p.attributeMask&bit != 0 {
				st.SetCookieDuplicateAttributes++
			}
			p.attributeMask |= bit
		}
		if r.Facts.Raw.Bytes == 0 {
			st.SetCookieAnomalies++
		}
	case plans.FlowAttributeValue, plans.FlowSetCookieValue:
		if id.Boundary&ragel.Invalid != 0 {
			st.SetCookieAnomalies++
		}
	}
}

func (p *httpProtocolFacts) observeResponse(res *FieldResult) {
	id := res.Identity
	prop := id.Property
	switch id.Part {
	case plans.FlowStatusCode:
		p.response.status = plans.StatusValue(res.Exact)
	case plans.FlowHeaderName, plans.FlowHeaderValue:
		switch prop.Role {
		case plans.HeaderChallenge:
			p.response.auth = responseChallenge
		case plans.HeaderLocation:
			p.response.auth = responseRedirect
		case plans.HeaderDisposition:
			p.response.export = true
			p.response.body.dump = true
		}
	}
}

// shouldAdmitHeaderValue selects security-relevant or attack-carrying HTTP
// header values for field ranking while avoiding benign transport framing
// headers (Content-Length, Connection, Accept-Encoding, etc.) when clean.
func (p *httpProtocolFacts) admitHeader(res *FieldResult, v *PVec2x, screening bool) bool {
	if p.incident != 0 || res.Signals.Callback {
		return true
	}
	// Client address chains are request metadata. Only the claimant,
	// address and hop observations belong to this role. The language
	// models were trained on parameter values, not intermediary addresses.
	// Require complete typed reduction, in addition to the independently
	// evaluated conflict, lexical marks and encoding checks.
	h := res.Signals.Line
	// Canonical destination authority contributes to the protocol block.
	// Its vector and the source spelling are still delivered. The trained
	// parameter block admits conflicting or syntactically active authorities.
	if h.ID == plans.SeriesHost && h.Status == 0 && h.Count == 1 && h.Name.Present() && h.Trust == 0 && res.Signals.PropertyTags&plans.MarkHost == 0 {
		return false
	}
	if (h.ID == plans.SeriesHops || h.ID == plans.SeriesOrigin) && h.Status == 0 && h.Count != 0 && h.HasFirst && h.Trust == 0 && res.Signals.PropertyTags&plans.MarkValue == 0 {
		return false
	}
	// The unfiltered inventory retains every marked value. Screening
	// still uses the typed constant policy for complete literals, so a
	// mere quote in protocol metadata cannot evict another candidate.
	// Never extend that contract to a non-literal, a different role or
	// an occurrence with independent evidence.
	if res.Identity.Property.Role == plans.HeaderParameter && res.Signals.PropertyTags&plans.MarkParameter != 0 &&
		(!screening || res.State != FieldConstant || plans.HintOperand(res.Facts.Raw.Mask)) {
		return true
	}
	return shouldAdmitHeaderValue(res.Identity.Property, res.State, v)
}

func shouldAdmitHeaderValue(prop ragel.PropertyIdentity, state FieldState, v *PVec2x) bool {
	if v != nil && maxParamSlotAttack(v) >= 0.15 {
		return true
	}
	if state == FieldConstant {
		return false
	}
	switch prop.Role {
	case plans.HeaderContentLength, plans.HeaderTransferEncoding, plans.HeaderContentEncoding,
		plans.HeaderContentType, plans.HeaderConnection, plans.HeaderAccept,
		plans.HeaderAcceptLanguage, plans.HeaderFetchMode, plans.HeaderBrowser,
		plans.HeaderParameter, plans.HeaderTE, plans.HeaderUpgrade,
		plans.HeaderWebSocketKey, plans.HeaderWebSocketVersion, plans.HeaderHTTP2Settings:
		return false
	default:
		return true
	}
}

type messageIncident uint8

const (
	framingIncident messageIncident = iota + 1
	trustIncident
)

// memberClaim compares only exact name slots in this message. A different
// size or hash proves unequal spellings. Equal hashes never prove identity
// or suppress analysis. Conflicts within a single list are not competing
// header claims.
type memberClaim struct {
	hash         uint64
	owner, width int
}

func (p *httpProtocolFacts) acceptMember(r *FieldResult) {
	id, e, v := r.Identity, &r.Item, r.Signals.valueSpelling
	if !r.HasItem || !v.Present || id.ListKey == 0 || int(id.ListKey) > len(p.members) ||
		id.Discontinuous || id.Boundary != 0 || id.Property.Role != plans.HeaderCookie ||
		e.BadName || e.Unbalanced || e.DuplicateUnknown || e.Equal <= e.Start || p.request.headers == 0 ||
		r.Facts.Raw.Bytes != r.Facts.RawEnd-r.Facts.RawStart {
		return
	}
	m := &p.members[id.ListKey-1]
	if m.owner == 0 {
		*m = memberClaim{hash: v.Hash, owner: p.request.headers, width: r.Facts.Raw.Bytes}
		return
	}
	// Compare only the first claim on each physical header. Other
	// occurrences on the same line still have separate model rows, but
	// cannot turn an earlier disagreement into a cross-line witness.
	if p.request.headers == m.owner {
		return
	}
	m.owner = p.request.headers
	if m.width != r.Facts.Raw.Bytes || m.hash != v.Hash {
		p.incident = trustIncident
		p.trust |= HTTPTrustCookieConflict
	}
}
