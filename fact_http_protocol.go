package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
)

// httpProtocolFacts accumulates HTTP request/response protocol-level evidence
// strictly from single-pass minirehs FieldResult facts (Exact tokens,
// PropertyIdentity roles/classes/marks, and projected 128d field vectors)
// without re-scanning raw bytes or running string-matching header dissectors.
type httpProtocolFacts struct {
	request               httpRequestEvidence
	response              httpResponseEvidence
	method                string
	smuggling             HTTPSmugglingFlags
	trust                 HTTPTrustHeaderFlags
	framingConflict       bool
	clCount               int
	teCount               int
	ipTrustCount          int
	cookieFragments       int
	cookieAnomalies       int
	cookieDuplicates      int
	cookieNamesIncomplete bool
}

func (r *FieldResult) liveFacts() *ragel.FieldFacts {
	if r.factsRef != nil {
		return r.factsRef
	}
	return &r.Facts
}

func (p *httpProtocolFacts) observeRequest(res *FieldResult, vec *PVec2x, hasVec bool) {
	id := res.Identity
	lf := res.liveFacts()
	prop := id.Property
	switch id.Part {
	case plans.FlowMethod:
		p.request.method = exactMethodClass(res.Exact)
		p.method = exactMethodName(res.Exact)
	case plans.FlowTarget:
		n := lf.RawEnd - lf.RawStart
		if n > 0 {
			p.request.depth = max(1, min(8, n/12+1))
		}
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
		switch prop.Role {
		case plans.HeaderContentLength:
			p.clCount++
			if p.clCount > 1 {
				p.smuggling |= HTTPSmuggleCLConflict
				p.framingConflict = true
			}
			if p.teCount > 0 {
				p.smuggling |= HTTPSmuggleCLTEDesync
				p.framingConflict = true
			}
		case plans.HeaderTransferEncoding:
			p.teCount++
			if p.teCount > 1 {
				p.smuggling |= HTTPSmuggleTEObfuscated
				p.framingConflict = true
			}
			if p.clCount > 0 {
				p.smuggling |= HTTPSmuggleCLTEDesync
				p.framingConflict = true
			}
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
		case plans.HeaderRoute:
			p.trust |= HTTPTrustRouteOverride
			p.request.anomaly = max(p.request.anomaly, 0.75)
		case plans.HeaderFramingAlias:
			p.smuggling |= HTTPSmuggleTEObfuscated
			p.request.anomaly = max(p.request.anomaly, 0.85)
		case plans.HeaderAdmin, plans.HeaderPrincipal:
			p.request.path.admin = true
			p.request.anomaly = max(p.request.anomaly, 0.65)
		case plans.HeaderResponseOnly, plans.HeaderIPAlias:
			p.request.anomaly = max(p.request.anomaly, 0.70)
		case plans.HeaderTrust:
			kind := plans.TrustHeaderKind(prop.Class & plans.HeaderTrustKindMask)
			switch kind {
			case plans.TrustHeaderRouteOverride:
				p.trust |= HTTPTrustRouteOverride
				p.request.anomaly = max(p.request.anomaly, 0.75)
			case plans.TrustHeaderForwardedHost:
				p.trust |= HTTPTrustHostAuthorityConflict
				p.request.anomaly = max(p.request.anomaly, 0.65)
			case plans.TrustHeaderMethodOverride:
				p.request.anomaly = max(p.request.anomaly, 0.55)
			case plans.TrustHeaderIPChain, plans.TrustHeaderSingleIP, plans.TrustHeaderBypassIP, plans.TrustHeaderForwarded7239:
				p.ipTrustCount++
				if p.ipTrustCount > 1 {
					p.trust |= HTTPTrustMultiHeaderConflict
				}
				p.request.anomaly = max(p.request.anomaly, 0.45)
			}
		}
	case plans.FlowHeaderValue:
		markHit := plans.HeaderAnomalyMarkHit(prop.Role, prop.ValueMask, lf.Raw.Mask)
		if markHit {
			p.request.anomaly = max(p.request.anomaly, 0.55)
		}
		if hasVec && vec != nil {
			risk := maxParamSlotAttack(vec)
			switch prop.Role {
			case plans.HeaderUserAgent:
				p.request.agent.present = true
				if vec[DimReconScannerSignal] >= 0.35 || risk >= 0.45 {
					p.request.agent.scannerTool = true
				} else if lf.Raw.Bytes >= 48 && vec[DimNaturalTextLike] >= 0.25 {
					p.request.agent.mozilla5 = true
					p.request.agent.browserEngine = true
				}
			case plans.HeaderTrust, plans.HeaderRoute, plans.HeaderHost:
				if risk >= 0.35 || markHit {
					p.trust |= HTTPTrustSyntaxInjection
					p.request.anomaly = max(p.request.anomaly, 0.85)
				}
			}
		}
	case plans.FlowCookieValue, plans.FlowCookieName:
		if res.HasItem && (id.Part == plans.FlowCookieValue || id.Bare) {
			if id.Bare {
				p.cookieFragments++
			} else {
				if res.Item.Duplicate {
					p.cookieDuplicates++
				}
				if res.Item.DuplicateUnknown {
					p.cookieNamesIncomplete = true
				}
				if res.Item.BadName || res.Item.Unbalanced {
					p.cookieAnomalies++
				}
			}
		}
	case plans.FlowFormName, plans.FlowFormValue, plans.FlowBody, plans.FlowOpaque:
		// Micro-chunked WAF split / chunk-extension evasion: a discontinuous
		// chunked entity field whose wire span carries >33% chunk-framing overhead.
		if p.teCount > 0 && id.Discontinuous && lf.Raw.Bytes > 0 {
			wireSpan := lf.RawEnd - lf.RawStart
			if wireSpan > lf.Raw.Bytes+max(16, lf.Raw.Bytes/3) {
				p.request.anomaly = max(p.request.anomaly, 0.78)
			}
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

func (p *httpProtocolFacts) observeResponse(res *FieldResult, vec *PVec2x, hasVec bool) {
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
	case plans.FlowBody, plans.FlowOpaque:
		lf := res.liveFacts()
		n := lf.RawEnd - lf.RawStart
		p.response.length += n
		if n > 0 {
			p.response.body.present = true
		}
		if hasVec && vec != nil {
			if vec[DimStructuredLike] >= 0.55 {
				p.response.body.json = true
			}
			if vec[DimPrimXSSTagDOM] >= 0.40 {
				p.response.body.html = true
			}
			if vec[Dim2xSubSQLiTimeError] >= 0.45 || vec[DimPrimSQLDML] >= 0.55 {
				p.response.body.hits[0]++
			}
			if vec[Dim2xSubAuthJWTTamper] >= 0.50 || vec[DimPrimPathTraversal] >= 0.55 {
				p.response.body.hits[1]++
			}
			if vec[DimReconScannerSignal] >= 0.55 {
				p.response.body.hits[2]++
			}
			if vec[Dim2xSubCMDiUnix] >= 0.50 || vec[DimPrimCmdShellMeta] >= 0.60 {
				p.response.body.hits[3]++
			}
			if p.response.export || n >= 65536 {
				p.response.body.dump = true
			}
		}
	}
}

func droppedTransportHeaderRoles() []ragel.Role {
	return []ragel.Role{
		plans.HeaderContentLength, plans.HeaderTransferEncoding, plans.HeaderContentEncoding,
		plans.HeaderContentType, plans.HeaderConnection, plans.HeaderAccept,
		plans.HeaderAcceptLanguage, plans.HeaderFetchMode, plans.HeaderBrowser,
		plans.HeaderParameter, plans.HeaderTE, plans.HeaderUpgrade,
		plans.HeaderWebSocketKey, plans.HeaderWebSocketVersion, plans.HeaderHTTP2Settings,
	}
}

func isDroppedTransportHeaderRole(role ragel.Role) bool {
	switch role {
	case plans.HeaderContentLength, plans.HeaderTransferEncoding, plans.HeaderContentEncoding,
		plans.HeaderContentType, plans.HeaderConnection, plans.HeaderAccept,
		plans.HeaderAcceptLanguage, plans.HeaderFetchMode, plans.HeaderBrowser,
		plans.HeaderParameter, plans.HeaderTE, plans.HeaderUpgrade,
		plans.HeaderWebSocketKey, plans.HeaderWebSocketVersion, plans.HeaderHTTP2Settings:
		return true
	default:
		return false
	}
}

// shouldAdmitHeaderValue selects security-relevant or attack-carrying HTTP
// header values for field ranking while avoiding benign transport framing
// headers (Content-Length, Connection, Accept-Encoding, etc.) when clean.
func shouldAdmitHeaderValue(prop ragel.PropertyIdentity, state FieldState, v *PVec2x) bool {
	if v != nil && maxParamSlotAttack(v) >= 0.15 {
		return true
	}
	if state == FieldConstant {
		return false
	}
	return !isDroppedTransportHeaderRole(prop.Role)
}
