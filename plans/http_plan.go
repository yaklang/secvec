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

// Detector-only wire framing roles mapped to FlowOpaque in Sources.
// Placed after FormAssignment so no existing role numeric constant shifts.
const (
	BadHeaderLine ragel.Role = FormAssignment + 1
	ChunkSurplus  ragel.Role = FormAssignment + 2
)

var (
	request          = compile("method", false, false)
	response         = compile("response-version", true, false)
	detectorRequest  = compile("method", false, true)
	detectorResponse = compile("response-version", true, true)
)

// Request and Response return immutable plans. Each concurrent reader owns
// its own ragel.MachineCursor.
func Request() *ragel.MachinePlan  { return request }
func Response() *ragel.MachinePlan { return response }

func compile(start string, reply, detector bool) *ragel.MachinePlan {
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
		states["version"] = line(Version, "header")
	}
	headers(states, reply, detector)
	cookies(states, reply)
	entity(states, reply, detector)
	multipartFields(states)
	progs := programs()
	envStats := vecplan.AnyText()
	envRollup := vecplan.TextBinding().Rollup
	maxFields := 1024
	if detector {
		progs = detectorPrograms()
		envStats = vecplan.DetectorView(ragel.RawView)
		envRollup = vecplan.DetectorTextBinding().Rollup
		maxFields = 8192
	}
	return ragel.MustCompileMachine(ragel.MachineSpec{
		Envelope: &ragel.EnvelopeSpec{Role: Body, Rollup: envRollup, Statistics: envStats},
		Start:    start, States: states, Delimiter: multipartDelimiter(), Schema: fields(), Programs: progs,
		MaxFields: maxFields, OnShort: ragel.Invalid,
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
