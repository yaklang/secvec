package plans

import (
	"sync"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// FlowAccessLog frames single-line Combined/Common Log Format (CLF) records
// and structured JSON access logs in a single pass through the same field
// roles used by wire HTTP messages.
const FlowAccessLog ragel.FlowKind = FlowResponse + 1

// Access-log distinct roles preserve referer, user-agent, and response-byte
// attribution without ambiguity when headers are absent.
const (
	AccessRespBytes ragel.Role = ChunkSurplus + 1 + iota
	AccessReferer
	AccessUserAgent
)

var accessLogMachine = sync.OnceValue(func() *ragel.MachinePlan {
	return compileAccessLogMachine(false)
})

var detectorAccessLogMachine = sync.OnceValue(func() *ragel.MachinePlan {
	return compileAccessLogMachine(true)
})

// AccessLog returns the compiled single-pass access-log framing machine.
func AccessLog() *ragel.MachinePlan { return accessLogMachine() }

// DetectorAccessLog returns the detector-specialized single-pass access-log machine.
func DetectorAccessLog() *ragel.MachinePlan { return detectorAccessLogMachine() }

// AccessLogSource binds FlowAccessLog for FieldSession / FlowPlan consumers.
func AccessLogSource(detector bool) ragel.FlowSource {
	plan := AccessLog()
	if detector {
		plan = DetectorAccessLog()
	}
	bindings := []ragel.FlowPort{
		{Role: Method, Part: FlowMethod},
		{Role: Path, Part: FlowTarget},
		{Role: QueryName, Next: QueryValue, Part: FlowQueryName},
		{Role: QueryValue, Part: FlowQueryValue},
		{Role: Version, Part: FlowProtocol},
		{Role: StatusCode, Part: FlowStatusCode},
		{Role: AccessRespBytes, Part: FlowOpaque},
		{Role: AccessReferer, Part: FlowHeaderValue},
		{Role: AccessUserAgent, Part: FlowHeaderValue},
		{Role: JSONName, Part: FlowJSONName, ScopedBy: JSONName},
		{Role: JSONString, Part: FlowJSONString, ScopedBy: JSONName},
		{Role: JSONLiteral, Part: FlowJSONLiteral, ScopedBy: JSONName},
		{Role: Opaque, Part: FlowOpaque},
	}
	return ragel.FlowSource{
		Kind:     FlowAccessLog,
		Plan:     plan,
		Bindings: bindings,
	}
}

func compileAccessLogMachine(detector bool) *ragel.MachinePlan {
	s := ragel.States{}
	jsonFields(s)

	s["entry"] = []ragel.Edge{
		ragel.On(" \t", "entry"),
		ragel.On("{", "json-object", ragel.Enter(JSONObjectScope, "json-done", "opaque")),
		ragel.On("[", "clf-in-time"),
		ragel.On("\"", "clf-method"),
		ragel.On("\r\n", "clf-done"),
		ragel.Otherwise("clf-pre-time"),
		ragel.AtEnd(),
	}
	s["clf-pre-time"] = []ragel.Edge{
		ragel.On("[", "clf-in-time"),
		ragel.On("\"", "clf-method"),
		ragel.On("\r\n", "clf-done", malformed),
		ragel.Otherwise("clf-pre-time"),
		ragel.AtEnd(malformed),
	}
	s["clf-in-time"] = []ragel.Edge{
		ragel.On("]", "clf-after-time"),
		ragel.On("\r\n", "clf-done", malformed),
		ragel.Otherwise("clf-in-time"),
		ragel.AtEnd(malformed),
	}
	s["clf-after-time"] = []ragel.Edge{
		ragel.On(" \t", "clf-after-time"),
		ragel.On("\"", "clf-method"),
		ragel.On("-", "clf-after-req"),
		ragel.On("\r\n", "clf-done", malformed),
		ragel.Otherwise("clf-pre-time"),
		ragel.AtEnd(malformed),
	}
	s["clf-method"] = []ragel.Edge{
		ragel.On("\"", "clf-after-req", ragel.Flush()),
		ragel.On(" \t", "clf-path", ragel.Emit(Method)),
		ragel.On("\r\n", "clf-done", ragel.Flush(), malformed),
		ragel.Otherwise("clf-method", ragel.Take(Method)),
		ragel.AtEnd(ragel.Flush(), malformed),
	}
	s["clf-path"] = []ragel.Edge{
		ragel.On("?", "clf-query", ragel.Emit(Path)),
		ragel.On(" \t", "clf-version", ragel.Emit(Path)),
		ragel.On("\"", "clf-after-req", ragel.Emit(Path)),
		ragel.On("\\", "clf-path-esc", ragel.Take(Path)),
		ragel.On("\r\n", "clf-done", ragel.Flush(), malformed),
		ragel.Otherwise("clf-path", ragel.Take(Path)),
		ragel.AtEnd(ragel.Emit(Path), ragel.Report(ragel.Partial)),
	}
	s["clf-path-esc"] = []ragel.Edge{
		ragel.Otherwise("clf-path", ragel.Take(Path)),
		ragel.AtEnd(ragel.Emit(Path), ragel.Report(ragel.Partial)),
	}
	s["clf-query"] = []ragel.Edge{
		ragel.On("=", "clf-query-value", ragel.Link(QueryName)),
		ragel.On("&", "clf-query", ragel.Flush()),
		ragel.On(" \t", "clf-version", ragel.Flush()),
		ragel.On("\"", "clf-after-req", ragel.Flush()),
		ragel.On("\\", "clf-query-esc", ragel.Take(QueryName)),
		ragel.On("\r\n", "clf-done", ragel.Flush(), malformed),
		ragel.Otherwise("clf-query", ragel.Take(QueryName)),
		ragel.AtEnd(ragel.Flush(), ragel.Report(ragel.Partial)),
	}
	s["clf-query-esc"] = []ragel.Edge{
		ragel.Otherwise("clf-query", ragel.Take(QueryName)),
		ragel.AtEnd(ragel.Flush(), ragel.Report(ragel.Partial)),
	}
	s["clf-query-value"] = []ragel.Edge{
		ragel.On("&", "clf-query", ragel.Emit(QueryValue)),
		ragel.On(" \t", "clf-version", ragel.Emit(QueryValue)),
		ragel.On("\"", "clf-after-req", ragel.Emit(QueryValue)),
		ragel.On("\\", "clf-qval-esc", ragel.Take(QueryValue)),
		ragel.On("\r\n", "clf-done", ragel.Emit(QueryValue), malformed),
		ragel.Otherwise("clf-query-value", ragel.Take(QueryValue)),
		ragel.AtEnd(ragel.Emit(QueryValue), ragel.Report(ragel.Partial)),
	}
	s["clf-qval-esc"] = []ragel.Edge{
		ragel.Otherwise("clf-query-value", ragel.Take(QueryValue)),
		ragel.AtEnd(ragel.Emit(QueryValue), ragel.Report(ragel.Partial)),
	}
	s["clf-version"] = []ragel.Edge{
		ragel.On("\"", "clf-after-req", ragel.Emit(Version)),
		ragel.On("\r\n", "clf-done", ragel.Flush(), malformed),
		ragel.Otherwise("clf-version", ragel.Take(Version)),
		ragel.AtEnd(ragel.Emit(Version), ragel.Report(ragel.Partial)),
	}
	s["clf-after-req"] = []ragel.Edge{
		ragel.On(" \t", "clf-after-req"),
		ragel.On("-", "clf-before-bytes"),
		ragel.On("\r\n", "clf-done"),
		ragel.Otherwise("clf-status", ragel.Take(StatusCode)),
		ragel.AtEnd(),
	}
	s["clf-status"] = []ragel.Edge{
		ragel.On(" \t", "clf-before-bytes", ragel.Emit(StatusCode)),
		ragel.On("\r\n", "clf-done", ragel.Emit(StatusCode)),
		ragel.Otherwise("clf-status", ragel.Take(StatusCode)),
		ragel.AtEnd(ragel.Emit(StatusCode)),
	}
	s["clf-before-bytes"] = []ragel.Edge{
		ragel.On(" \t", "clf-before-bytes"),
		ragel.On("-", "clf-before-ref"),
		ragel.On("\r\n", "clf-done"),
		ragel.Otherwise("clf-bytes", ragel.Take(AccessRespBytes)),
		ragel.AtEnd(),
	}
	s["clf-bytes"] = []ragel.Edge{
		ragel.On(" \t", "clf-before-ref", ragel.Emit(AccessRespBytes)),
		ragel.On("\r\n", "clf-done", ragel.Emit(AccessRespBytes)),
		ragel.Otherwise("clf-bytes", ragel.Take(AccessRespBytes)),
		ragel.AtEnd(ragel.Emit(AccessRespBytes)),
	}
	s["clf-before-ref"] = []ragel.Edge{
		ragel.On(" \t", "clf-before-ref"),
		ragel.On("\"", "clf-ref"),
		ragel.On("-", "clf-before-ua"),
		ragel.On("\r\n", "clf-done"),
		ragel.Otherwise("clf-tail"),
		ragel.AtEnd(),
	}
	s["clf-ref"] = []ragel.Edge{
		ragel.On("\"", "clf-before-ua", ragel.Emit(AccessReferer)),
		ragel.On("\\", "clf-ref-esc", ragel.Take(AccessReferer)),
		ragel.On("\r\n", "clf-done", ragel.Emit(AccessReferer), malformed),
		ragel.Otherwise("clf-ref", ragel.Take(AccessReferer)),
		ragel.AtEnd(ragel.Emit(AccessReferer), ragel.Report(ragel.Partial)),
	}
	s["clf-ref-esc"] = []ragel.Edge{
		ragel.Otherwise("clf-ref", ragel.Take(AccessReferer)),
		ragel.AtEnd(ragel.Emit(AccessReferer), ragel.Report(ragel.Partial)),
	}
	s["clf-before-ua"] = []ragel.Edge{
		ragel.On(" \t", "clf-before-ua"),
		ragel.On("\"", "clf-ua"),
		ragel.On("-", "clf-tail"),
		ragel.On("\r\n", "clf-done"),
		ragel.Otherwise("clf-tail"),
		ragel.AtEnd(),
	}
	s["clf-ua"] = []ragel.Edge{
		ragel.On("\"", "clf-tail", ragel.Emit(AccessUserAgent)),
		ragel.On("\\", "clf-ua-esc", ragel.Take(AccessUserAgent)),
		ragel.On("\r\n", "clf-done", ragel.Emit(AccessUserAgent), malformed),
		ragel.Otherwise("clf-ua", ragel.Take(AccessUserAgent)),
		ragel.AtEnd(ragel.Emit(AccessUserAgent), ragel.Report(ragel.Partial)),
	}
	s["clf-ua-esc"] = []ragel.Edge{
		ragel.Otherwise("clf-ua", ragel.Take(AccessUserAgent)),
		ragel.AtEnd(ragel.Emit(AccessUserAgent), ragel.Report(ragel.Partial)),
	}
	s["clf-tail"] = []ragel.Edge{
		ragel.On("\r\n", "clf-done"),
		ragel.Otherwise("clf-tail"),
		ragel.AtEnd(),
	}
	s["clf-done"] = []ragel.Edge{
		ragel.On("\r\n", "clf-done"),
		ragel.Otherwise("clf-tail"),
		ragel.AtEnd(),
	}
	s["opaque"] = []ragel.Edge{
		ragel.Otherwise("opaque", ragel.Take(Opaque)),
		ragel.AtEnd(ragel.Emit(Opaque)),
	}

	var progs []ragel.FieldProgram
	if detector {
		progs = append(detectorPrograms(),
			ragel.FieldProgram{Role: AccessRespBytes, Plan: vecplan.DetectorView(ragel.RawView)},
			ragel.FieldProgram{Role: AccessReferer, Plan: detectorHeaderValuePlan},
			ragel.FieldProgram{Role: AccessUserAgent, Plan: detectorHeaderValuePlan},
		)
	} else {
		progs = append(programs(),
			ragel.FieldProgram{Role: AccessRespBytes, Plan: vecplan.AnyText()},
			ragel.FieldProgram{Role: AccessReferer, Plan: headerValuePlan},
			ragel.FieldProgram{Role: AccessUserAgent, Plan: headerValuePlan},
		)
	}
	return ragel.MustCompileMachine(ragel.MachineSpec{
		Start:     "entry",
		States:    s,
		Schema:    fields(),
		Programs:  progs,
		MaxFields: 2048,
		OnShort:   ragel.Invalid,
	})
}
