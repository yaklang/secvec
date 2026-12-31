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
func Sources() []ragel.FlowSource { return flowSources(cookieplan.ScreenFields()) }

// ProjectionSources retains every field and its dictionary binding. Only
// consumers of the public list output require the raw value classifiers.
func ProjectionSources() []ragel.FlowSource { return flowSources(cookieplan.ProjectionFields()) }

// Message values need only spelling inequality. No key vocabulary or
// normalized value matcher is activated by this subscription.
var memberSpelling = func() *ragel.SeriesPlan {
	p, err := ragel.CompileSpelling("", nil)
	if err != nil {
		panic(err)
	}
	return series(ragel.SeriesRule{ID: SeriesKey, Kind: ragel.SeriesSpelling, Spelling: p})
}()

// Field names receive one spelling reduction at the close edge. The same
// evidence travels with a linked value or its parent's scoped array entries.
// The key language is reusable, while the sketch domain belongs to
// the physical role. Fold only the field-name rendering, never its key ID.
func namedColumn(prefix string, fold bool) *ragel.SeriesPlan {
	return series(ragel.SeriesRule{ID: SeriesKey, Kind: ragel.SeriesSpelling, Spelling: vecplan.NameSpelling(), Label: ragel.CompileSeriesLabel(prefix, fold, fold).WithDisplayLimit(4096)})
}

var (
	requestNames  = namedColumn("H:", true)
	responseNames = namedColumn("RH:", true)
	jsonNames     = namedColumn("J:", false)
	jsonMetadata  = series(ragel.SeriesRule{ID: SeriesKey, Kind: ragel.SeriesSpelling, Spelling: vecplan.MetadataSpelling()})
	methodColumn  = series(ragel.SeriesRule{ID: SeriesKey, Kind: ragel.SeriesSpelling, Label: ragel.CompileSeriesLabel("M:", false, false)})
)
var fieldNameSeries = series(ragel.SeriesRule{ID: SeriesKey, Kind: ragel.SeriesSpelling, Spelling: vecplan.NameSpelling()})

func flowSources(listPlan *ragel.ListProgram) []ragel.FlowSource {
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
	for _, name := range []string{"cookie-value", "cookie-value-text"} {
		cookie[name] = append(cookie[name], ragel.AtEnd(ragel.Emit(CookieValue)))
	}
	list := ragel.MustCompileMachine(ragel.MachineSpec{Start: "cookie", States: cookie, Programs: programs()})
	var pairs = []ragel.FlowPort{
		{Role: CookieName, Next: CookieValue, Part: FlowCookieName, List: listPlan},
		{Role: CookieValue, Part: FlowCookieValue},
	}
	q := []ragel.FlowPort{{Role: QueryName, Series: fieldNameSeries, Next: QueryValue, Part: FlowQueryName}, {Role: QueryValue, Part: FlowQueryValue}}
	f := []ragel.FlowPort{{Role: FormName, Series: fieldNameSeries, Next: FormValue, Part: FlowFormName}, {Role: FormValue, Part: FlowFormValue}}
	common := func(p *Direction) []ragel.FlowPort {
		names := requestNames
		if p == ResponseHead() {
			names = responseNames
		}
		return []ragel.FlowPort{
			{Role: Version, Part: FlowProtocol}, {Role: HeaderName, Series: names, Part: FlowHeaderName, Next: HeaderValue, Properties: p.Properties()},
			{Role: HeaderValue, Part: FlowHeaderValue}, {Role: Body, Part: FlowBody},
			{Role: PartName, Series: fieldNameSeries, Part: FlowPartName, Next: PartHeader}, {Role: PartHeader, Part: FlowPartHeader}, {Role: PartData, Part: FlowPartData},
			{Role: SingleName, Series: jsonNames, Part: FlowJSONName, ScopedBy: JSONName, KeyAlias: true},
			{Role: SingleText, Part: FlowJSONString, ScopedBy: JSONName},
			{Role: JSONName, Series: jsonNames, Part: FlowJSONName, ScopedBy: JSONName}, {Role: JSONString, Part: FlowJSONString, ScopedBy: JSONName, Series: jsonMetadata, SelectSeries: vecplan.JSONRoleMask}, {Role: JSONLiteral, Part: FlowJSONLiteral, ScopedBy: JSONName},
			{Role: Opaque, Part: FlowOpaque}, {Role: TrailerName, Part: FlowOpaque, Next: TrailerValue, Properties: p.Properties()}, {Role: TrailerValue, Part: FlowOpaque},
		}
	}
	req := append(common(RequestHead()), ragel.FlowPort{Role: Method, Part: FlowMethod, Series: methodColumn}, ragel.FlowPort{Role: Path, Part: FlowTarget})
	req = append(append(append(req, q...), f...), pairs...)
	for i := range req {
		switch req[i].Role {
		case HeaderValue:
			req[i].Series = headerSeries
		case Path:
			req[i].Series = targetSeries
		}
	}
	resp := append(common(ResponseHead()),
		ragel.FlowPort{Role: StatusCode, Part: FlowStatusCode}, ragel.FlowPort{Role: Reason, Part: FlowReason},
		ragel.FlowPort{Role: CookieName, Next: CookieValue, Part: FlowSetCookieName}, ragel.FlowPort{Role: CookieValue, Part: FlowSetCookieValue},
		ragel.FlowPort{Role: AttributeName, Series: attributeSeries, Next: AttributeValue, Part: FlowAttributeName}, ragel.FlowPort{Role: AttributeValue, Part: FlowAttributeValue},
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
		{Kind: FlowQuery, Plan: arguments(QueryName, QueryValue), Bindings: q},
		{Kind: FlowForm, Plan: arguments(FormName, FormValue), Bindings: f},
		{Kind: FlowRequest, Plan: Request(), Bindings: req}, {Kind: FlowResponse, Plan: Response(), Bindings: resp},
	}
}

// MessageSources selects the standalone-message contract. Unlike Request,
// the caller supplies an isolated entity and its EOF, even when there is
// no transfer framing. A declared length or chunk boundary still wins.
func MessageSources() []ragel.FlowSource {
	sources := flowSources(cookieplan.RankedFields(true))
	for i := range sources {
		if sources[i].Kind == FlowRequest {
			sources[i].Plan = isolatedRequest
			sources[i].Trailing = followingRecord
			for k := range sources[i].Bindings {
				port := &sources[i].Bindings[k]
				switch port.Role {
				case Body:
					port.Series = conflictingEntity
					port.SeriesIf = AmbiguousLength | HasTransfer | HasLength | Chunked
				case CookieName:
					port.ReferenceNames = true
				case CookieValue:
					port.Series = memberSpelling
				case PartData:
					port.ScopedBy = PartLabel
				}
			}
			sources[i].Bindings = append(sources[i].Bindings,
				ragel.FlowPort{Role: PartLabel, Part: FlowPartName, Series: fieldNameSeries, ScopedBy: PartLabel},
				ragel.FlowPort{Role: PartFilename, Part: FlowPartData, ScopedBy: PartLabel},
				ragel.FlowPort{Role: PartExtendedName, Part: FlowPartData, ScopedBy: PartLabel},
				ragel.FlowPort{Role: PartFileData, Part: FlowPartData, ScopedBy: PartLabel},
			)
		}
		if sources[i].Kind == FlowRequest || sources[i].Kind == FlowResponse {
			sources[i].Extent = messageExtent
		}
	}
	return sources
}
