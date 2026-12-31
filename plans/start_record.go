package plans

import "github.com/yaklang/minirehs/ragel"

// RequestRecord is the envelope proof from the live field machine. Recover
// invalid rows locally so that later complete fields can still be inspected.
// A CR by itself must never authorize a wire request.
type RequestRecord struct {
	MethodWidth, VersionOffset int
}

func (r RequestRecord) Supported(bits uint64, wire bool) bool {
	return r.MethodWidth > 0 && r.MethodWidth <= 32 && r.VersionOffset > r.MethodWidth+2 &&
		bits&(versionOne|lineCommitted|badRequestLine|AmbiguousTarget) == versionOne|lineCommitted && (!wire || bits&bareLineFeed == 0)
}

// The public geometry-only plan has a stable Flags contract. Compile
// start-row observations only for message consumers that subscribe to them.
func startMark(enabled bool, value uint64) ragel.Op {
	if !enabled {
		value = 0
	}
	return ragel.Mark(value)
}
func bindStartRecord(s ragel.States, enabled bool) {
	invalid := startMark(enabled, badRequestLine)
	s["method"] = []ragel.Edge{
		ragel.On(fieldNameBytes, "", ragel.Take(Method)),
		ragel.On(" ", "path", ragel.Emit(Method)),
		ragel.On("\t", "path", ragel.Emit(Method), invalid),
		ragel.On("\r\n", "bad-line", ragel.Flush(), malformed, invalid),
		ragel.Otherwise("", ragel.Take(Method), invalid),
	}
	s["path"] = []ragel.Edge{
		ragel.On("?", "query", ragel.Emit(Path)),
		ragel.On(" ", "version", ragel.Emit(Path)),
		ragel.On("\t", "version", ragel.Emit(Path), invalid),
		ragel.On("\r\n", "bad-line", ragel.Flush(), malformed, invalid),
		ragel.Otherwise("path", ragel.Take(Path)),
	}
	version := startMark(enabled, versionOne).ForClass(valueHTTP1)
	s["version"] = []ragel.Edge{
		ragel.On(" \t", "", ragel.Mark(AmbiguousTarget), ragel.Take(Version)),
		ragel.On("\r", "request-end", ragel.Emit(Version), version),
		ragel.On("\n", "header", ragel.Emit(Version), version, startMark(enabled, lineCommitted|bareLineFeed)),
		ragel.Otherwise("", ragel.Take(Version)),
	}
	s["request-end"] = []ragel.Edge{ragel.On("\n", "header", startMark(enabled, lineCommitted)), ragel.Otherwise("bad-line", malformed, invalid)}
}

// ProtocolBodyWindow bounds the independent protocol-marker subscription.
// This prefix is never a substitute for a complete entity.
const ProtocolBodyWindow = 2048

// ProtocolColumn defines the three separately bounded request summaries.
type ProtocolColumn uint8

const (
	AgentColumn ProtocolColumn = iota
	EntityColumn
	OriginColumn
)

func (p ProtocolColumn) ReuseLimit() int {
	switch p {
	case AgentColumn:
		return 256
	case EntityColumn, OriginColumn:
		return 128
	}
	return 0
}
