package plans

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// These roles refine PartData. Only the message contract asks for the
// ownership breakdown. The generic framing API still emits entire headers.
const (
	PartLabel ragel.Role = FormAssignment + 1 + iota
	PartFilename
	PartFileData
	PartExtendedName
)
const InvalidPart = partMalformed
const partState = partHasName | partHasFile | partIsJSON | partHasType | partTypeConflict

func partProducts(s ragel.States, delim *ragel.DelimiterSpec) {
	delim.Clear = partState
	delim.RecoveryLimit = 512
	missing := ragel.Mark(partMalformed).If(RequiresLabel).Unless(partHasName)
	delim.Child = ragel.DelimiterChild{Role: PartData, Start: "json-root", Require: partIsJSON, Exclude: partHasFile | partTypeConflict}
	s["part-key"][0] = ragel.On(":", "part-before", ragel.Link(PartName), ragel.Jump("disp-head").ForClass(nameDisposition), ragel.Jump("section-type").ForClass(nameType), ragel.Mark(partTypeConflict).If(partHasType).ForClass(nameType), ragel.Mark(partHasType).ForClass(nameType))
	s["part-head"][1] = ragel.On("\n", "part-body", missing, ragel.Jump("part-file").If(partHasFile))
	s["part-blank"][0] = ragel.On("\n", "part-body", missing, ragel.Jump("part-file").If(partHasFile))
	s["part-file"] = []ragel.Edge{ragel.Otherwise("", ragel.Delimited(PartFileData)), ragel.AtEnd(ragel.Flush(), ragel.Report(ragel.Invalid|ragel.Partial))}
	// Content type is compared on the complete media token, before parameters.
	typeEdges := []ragel.Edge{
		ragel.On("; \t", "part-value", ragel.Probe(), ragel.Mark(partIsJSON).ForClass(valueJSON), ragel.Take(PartHeader)),
		ragel.On("\r", "part-eol", ragel.Emit(PartHeader), ragel.Mark(partIsJSON).ForClass(valueJSON)),
		ragel.On("\n", "part-head", ragel.Emit(PartHeader), ragel.Mark(partIsJSON).ForClass(valueJSON)),
		ragel.Otherwise("section-token", ragel.Take(PartHeader)),
	}
	s["section-type"] = append([]ragel.Edge{ragel.On(" \t", "")}, typeEdges[1:]...)
	s["section-token"] = typeEdges

	lineEnd := func(edges []ragel.Edge, ops ...ragel.Op) []ragel.Edge {
		return append(edges, ragel.On("\r", "part-eol", ops...), ragel.On("\n", "part-head", ops...))
	}
	// Disposition method and unbound properties are metadata. Only exact
	// names bind a label or filename; quoted separators stay in the value.
	s["disp-head"] = lineEnd([]ragel.Edge{
		ragel.On(";", "disp-begin", ragel.Flush()), ragel.Otherwise("", ragel.Take(PartHeader)),
	}, ragel.Flush())
	s["disp-begin"] = lineEnd([]ragel.Edge{
		ragel.On(" \t;", ""), ragel.Otherwise("disp-key", ragel.Take(PartName)),
	})
	eq := ragel.On("=", "disp-other", ragel.Emit(PartName), ragel.Jump("disp-label").ForClass(paramLabel), ragel.Jump("disp-file").ForClass(paramFilename), ragel.Jump("disp-star").ForClass(paramExtended), ragel.Mark(partHasFile).ForClass(paramFilename|paramExtended),
		ragel.Mark(partMalformed).If(partHasName).ForClass(paramLabel), ragel.Mark(partHasName).ForClass(paramLabel))
	s["disp-key"] = lineEnd([]ragel.Edge{ragel.On(" \t", "disp-gap"), eq, ragel.On(";", "disp-begin", ragel.Flush(), malformed), ragel.Otherwise("", ragel.Take(PartName))}, ragel.Flush(), malformed)
	s["disp-gap"] = lineEnd([]ragel.Edge{ragel.On(" \t", ""), eq, ragel.On(";", "disp-begin", ragel.Flush(), malformed), ragel.Otherwise("disp-recover", ragel.Flush(), malformed)}, ragel.Flush(), malformed)
	s["disp-recover"] = lineEnd([]ragel.Edge{ragel.On(";", "disp-begin"), ragel.On(" \t", ""), ragel.Otherwise("", malformed)})
	for _, q := range []struct {
		prefix string
		role   ragel.Role
	}{{"disp-label", PartLabel}, {"disp-file", PartFilename}, {"disp-star", PartExtendedName}, {"disp-other", PartHeader}} {
		key, role := q.prefix, q.role
		emit, take := ragel.Emit(role), ragel.Take(role)
		finish := ragel.On(";", "disp-begin", emit)
		s[key] = lineEnd([]ragel.Edge{ragel.On(" \t", ""), finish, ragel.On("\"", key+"-quoted"), ragel.Otherwise(key+"-bare", take)}, emit)
		s[key+"-bare"] = lineEnd([]ragel.Edge{finish, ragel.On(" \t", "", ragel.Pad(role)), ragel.Otherwise("", take)}, emit)
		short := []ragel.Op{ragel.ReportField(ragel.Partial | ragel.Invalid), emit}
		s[key+"-quoted"] = lineEnd([]ragel.Edge{ragel.On("\"", "disp-recover", emit), ragel.On("\\", key+"-escape", take), ragel.Otherwise("", take)}, short...)
		s[key+"-escape"] = lineEnd([]ragel.Edge{ragel.Otherwise(key+"-quoted", take)}, short...)
	}
}

func bindParts(programs []ragel.FieldProgram) []ragel.FieldProgram {
	for i := range programs {
		if programs[i].Role == PartHeader {
			programs[i].Plan = headerValuePlan
		}
	}
	return append(programs, ragel.FieldProgram{Role: PartLabel, Plan: vecplan.AnyText()}, ragel.FieldProgram{Role: PartFilename, Plan: vecplan.AnyText()}, ragel.FieldProgram{Role: PartFileData, Plan: vecplan.AnyText()}, ragel.FieldProgram{Role: PartExtendedName, Plan: vecplan.View(ragel.PercentView)})
}
