package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans/cookie"
	"github.com/yaklang/secvec/vecplan"
)

// These entry points and physical identities are owned by the protocol
// declarations. The compiler only dispatches opaque role and part IDs.
const (
	FlowPayload ragel.FlowKind = iota
	FlowCookie
	FlowQuery
	FlowForm
	FlowRequest
	FlowResponse
)
const (
	_ ragel.FlowPart = iota
	FlowCookieName
	FlowCookieValue
	FlowQueryName
	FlowQueryValue
	FlowFormName
	FlowFormValue
	FlowMethod
	FlowTarget
	FlowProtocol
	FlowStatusCode
	FlowReason
	FlowHeaderName
	FlowHeaderValue
	FlowSetCookieName
	FlowSetCookieValue
	FlowAttributeName
	FlowAttributeValue
	FlowBody
	FlowOpaque
	FlowJSONName
	FlowJSONString
	FlowJSONLiteral
	FlowPartName
	FlowPartHeader
	FlowPartData
)

// PayloadSource binds arbitrary text to a single physical field. The
// compiler can subscribe to the same text without any protocol branches.
func PayloadSource() ragel.FlowSource {
	return PayloadSourceFor(vecplan.View(ragel.PercentView))
}

// PayloadSourceFor preserves the same framing when the enclosing protocol
// selects additional terminal facts at compile time.
func PayloadSourceFor(plan *ragel.GrammarPlan) ragel.FlowSource {
	plain := ragel.MustCompileMachine(ragel.MachineSpec{
		Start: "text", States: ragel.States{
			"text": {ragel.Otherwise("", ragel.Take(Content)), ragel.AtEnd(ragel.Emit(Content))},
		},
		Programs: []ragel.FieldProgram{{Role: Content, Plan: plan}},
	})
	return ragel.FlowSource{Kind: FlowPayload, Plan: plain, Bindings: []ragel.FlowPort{{Role: Content, Part: ragel.FlowContent}}}
}

// Sources binds the same field grammars to standalone and embedded
// productions. Transition state and name ledgers are private to a cursor.
func Sources() []ragel.FlowSource { return flowSources(cookieplan.ScreenFields(), false) }

// ProjectionSources retains every field and its dictionary binding. Only
// consumers of the public list output require the raw value classifiers.
func ProjectionSources() []ragel.FlowSource { return flowSources(cookieplan.ProjectionFields(), false) }

// DetectorSources compiles the internal HTTP detector framing plans with
// unsubscribed expression, island, and cookie-list observers omitted.
func DetectorSources() []ragel.FlowSource { return flowSources(cookieplan.DetectorFields(), true) }

func flowSources(listPlan *ragel.ListProgram, detector bool) []ragel.FlowSource {
	cookie := ragel.States{}
	cookies(cookie, false)
	// The two framing controls are invalid outside an enclosing line.
	cookie["header"] = []ragel.Edge{ragel.Otherwise("cookie", malformed), ragel.AtEnd(malformed)}
	cookie["line-lf"] = cookie["header"]
	for _, name := range []string{"cookie", "cookie-key"} {
		cookie[name] = append(cookie[name], ragel.AtEnd(ragel.Flush()))
	}
	for _, name := range []string{"cookie-quoted", "cookie-escape"} {
		cookie[name] = append(cookie[name], ragel.AtEnd(ragel.Emit(CookieValue), malformed))
	}
	cookie["cookie-value"] = append(cookie["cookie-value"], ragel.AtEnd(ragel.Emit(CookieValue)))
	progs := programs()
	reqPlan, respPlan := Request(), Response()
	if detector {
		progs = detectorPrograms()
		reqPlan, respPlan = detectorRequest, detectorResponse
	}
	list := ragel.MustCompileMachine(ragel.MachineSpec{Start: "cookie", States: cookie, Programs: progs})
	var pairs = []ragel.FlowPort{
		{Role: CookieName, Next: CookieValue, Part: FlowCookieName, List: listPlan},
		{Role: CookieValue, Part: FlowCookieValue},
	}
	q := []ragel.FlowPort{{Role: QueryName, Next: QueryValue, Part: FlowQueryName}, {Role: QueryValue, Part: FlowQueryValue}}
	f := []ragel.FlowPort{{Role: FormName, Next: FormValue, Part: FlowFormName}, {Role: FormValue, Part: FlowFormValue}}
	common := func(p *Direction) []ragel.FlowPort {
		return []ragel.FlowPort{
			{Role: Version, Part: FlowProtocol}, {Role: HeaderName, Part: FlowHeaderName, Next: HeaderValue, Properties: p.Properties()},
			{Role: HeaderValue, Part: FlowHeaderValue}, {Role: Body, Part: FlowBody},
			{Role: PartName, Part: FlowPartName, Next: PartHeader}, {Role: PartHeader, Part: FlowPartHeader}, {Role: PartData, Part: FlowPartData},
			{Role: JSONName, Part: FlowJSONName, ScopedBy: JSONName}, {Role: JSONString, Part: FlowJSONString, ScopedBy: JSONName}, {Role: JSONLiteral, Part: FlowJSONLiteral, ScopedBy: JSONName},
			{Role: Opaque, Part: FlowOpaque}, {Role: TrailerName, Part: FlowOpaque}, {Role: TrailerValue, Part: FlowOpaque},
			{Role: BadHeaderLine, Part: FlowOpaque}, {Role: ChunkSurplus, Part: FlowOpaque},
		}
	}
	req := append(common(RequestHead()), ragel.FlowPort{Role: Method, Part: FlowMethod}, ragel.FlowPort{Role: Path, Part: FlowTarget})
	req = append(append(append(req, q...), f...), pairs...)
	resp := append(common(ResponseHead()),
		ragel.FlowPort{Role: StatusCode, Part: FlowStatusCode}, ragel.FlowPort{Role: Reason, Part: FlowReason},
		ragel.FlowPort{Role: CookieName, Next: CookieValue, Part: FlowSetCookieName}, ragel.FlowPort{Role: CookieValue, Part: FlowSetCookieValue},
		ragel.FlowPort{Role: AttributeName, Next: AttributeValue, Part: FlowAttributeName}, ragel.FlowPort{Role: AttributeValue, Part: FlowAttributeValue},
	)
	for _, ports := range [][]ragel.FlowPort{req, resp} {
		for i := range ports {
			switch ports[i].Role {
			case CookieName, CookieValue, AttributeName, AttributeValue:
				ports[i].Inherit = HeaderName
			}
		}
	}
	return []ragel.FlowSource{
		PayloadSource(),
		{Kind: FlowCookie, Plan: list, Bindings: pairs},
		{Kind: FlowQuery, Plan: arguments(QueryName, QueryValue, progs), Bindings: q},
		{Kind: FlowForm, Plan: arguments(FormName, FormValue, progs), Bindings: f},
		{Kind: FlowRequest, Plan: reqPlan, Bindings: req}, {Kind: FlowResponse, Plan: respPlan, Bindings: resp},
	}
}
