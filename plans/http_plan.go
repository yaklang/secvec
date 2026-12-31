// Package plans describes SecVec protocols as byte transitions, field roles,
// and bounded actions. Ragel compiles the declarations and owns the cursor.
package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// Roles belong to this grammar. A consumer can retain the facts and original
// byte offsets of a field without retaining the input buffer.
const (
	Method ragel.Role = iota + 1
	Path
	QueryName
	QueryValue
	Version
	StatusCode
	Reason
	HeaderName
	HeaderValue
	CookieName
	CookieValue
	AttributeName
	AttributeValue
	FormName
	FormValue
	Body
	TrailerName
	TrailerValue
	Opaque
	Content
	JSONName
	JSONString
	JSONLiteral
	PartName
	PartHeader
	PartData
)

var (
	request          = compile("method", false, false, false)
	isolatedRequest  = compile("method", false, true, false)
	parameterRequest = compile("method", false, true, true)
	response         = compile("response-version", true, false, false)
)

// Request and Response return immutable plans. Each concurrent reader owns
// its own ragel.MachineCursor.
func Request() *ragel.MachinePlan  { return request }
func Response() *ragel.MachinePlan { return response }

// MaxMessageFields counts physical productions, including names,
// protocol metadata and values. It is independent of the tighter
// application budgets for submitted regions and payload bytes.
const MaxMessageFields = 65536

func compile(start string, reply, isolated, parameters bool) *ragel.MachinePlan {
	states := ragel.States{}
	if reply {
		states["response-version"] = column(Version, "before-status")
		states["before-status"] = []ragel.Edge{ragel.On(" \t", ""), ragel.On("\r\n", "bad-line", malformed), ragel.Otherwise("status", ragel.Take(StatusCode))}
		states["status"] = []ragel.Edge{
			ragel.On(" \t", "reason", ragel.Emit(StatusCode), ragel.Mark(NoBody).ForClass(valueNoBody)),
			ragel.On("\r\n", "bad-line", ragel.Flush(), malformed),
			ragel.Otherwise("", ragel.Take(StatusCode)),
		}
		states["reason"] = line(Reason, "header")
	} else {
		states["method"] = column(Method, "path")
		states["path"] = []ragel.Edge{
			ragel.On("?", "query", ragel.Emit(Path)),
			ragel.On(" \t", "version", ragel.Emit(Path)),
			ragel.On("\r\n", "bad-line", ragel.Flush(), malformed),
			ragel.Otherwise("path", ragel.Take(Path)),
		}
		queryFields(states)
		states["version"] = append([]ragel.Edge{ragel.On(" \t", "", ragel.Mark(AmbiguousTarget), ragel.Take(Version))}, line(Version, "header")...)
	}
	headers(states, reply, isolated, parameters)
	cookies(states, reply)
	entity(states, reply)
	multipartFields(states)
	delim, roles := multipartDelimiter(), programs()
	if isolated {
		partProducts(states, delim)
		roles = bindParts(roles)
	}
	limit := 1024
	if isolated {
		limit = MaxMessageFields
	}
	return ragel.MustCompileMachine(ragel.MachineSpec{
		Envelope: &ragel.EnvelopeSpec{Role: Body, Rollup: vecplan.TextBinding().Rollup, Statistics: vecplan.AnyText()},
		Start:    start, States: states, Delimiter: delim, Schema: fields(), Programs: roles,
		MaxFields: limit, OnShort: ragel.Invalid,
	})
}

var malformed = ragel.Report(ragel.Invalid | ragel.Recovered)

func column(role ragel.Role, next string) []ragel.Edge {
	return []ragel.Edge{
		ragel.On(" \t", next, ragel.Emit(role)),
		ragel.On("\r\n", "bad-line", ragel.Flush(), malformed),
		ragel.Otherwise("", ragel.Take(role)),
	}
}

func line(role ragel.Role, next string) []ragel.Edge {
	return []ragel.Edge{
		ragel.On("\r", "line-lf", ragel.Emit(role)),
		ragel.On("\n", next, ragel.Emit(role)),
		ragel.Otherwise("", ragel.Take(role)),
	}
}
