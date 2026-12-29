package vecplan

import "github.com/yaklang/minirehs/ragel"

const ReadTablePrefix = "select * from "

const (
	ReportScalar int32 = iota + 1
	ReportKey
	ReportFilename
)

// Report syntax requires a typed filter and a named sorting key. Reserved
// words cannot stand in for identifiers. An assignment and a file suffix
// are distinct terminals, not extensions of the expression grammar.
func compileReport() *ragel.TokenGraph {
	const (
		ident uint64 = 1 << iota
		reserved
		from
		where
		constant
		and
		order
		by
		direction
		limit
		size
		selection
		extension
	)
	c, err := ragel.CompileASCIIClassifier([]string{
		"(?i:[a-z][a-z0-9_]*)",
		"(?i:select|insert|into|update|delete|drop|from|where|union|or|and|not|true|false|null|group|by|order|having|limit|case|when|end|as|asc|desc)",
		"(?i:from)", "(?i:where)", "(?i:true|false|[0-9]{1,9})", "(?i:and)", "(?i:order)", "(?i:by)",
		"(?i:desc|asc)", "(?i:limit)", "[0-9]{1,6}", "(?i:0|1|true|false|on|off|yes|no)", "(?i:txt|sql|md|csv)",
	}, 256)
	if err != nil {
		panic(err)
	}
	w, err := ragel.CompileLexemePlan("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_", c)
	if err != nil {
		panic(err)
	}
	name := func(to string) []ragel.TokenEdge { return []ragel.TokenEdge{{Any: ident, Except: reserved, To: to}} }
	end := []ragel.TokenEdge{{On: "=", To: "selection", Mark: true}, {On: ".", To: "extension"}}
	sorted := append([]ragel.TokenEdge{{On: ",", To: "sort"}, {Any: limit, To: "limit"}}, end...)
	g, err := ragel.CompileTokenGraph(ragel.TokenGraphSpec{Lexemes: w, Space: " ", MaxBytes: 512, MaxWord: 63, Nodes: []ragel.TokenNode{
		{Name: "column", Edges: name("afterColumn")},
		{Name: "afterColumn", Edges: []ragel.TokenEdge{{On: ",", To: "column"}, {Any: from, To: "table"}}},
		{Name: "table", Edges: name("where")},
		{Name: "where", Edges: []ragel.TokenEdge{{Any: where, To: "predicate"}}},
		{Name: "predicate", Edges: name("equals")},
		{Name: "equals", Edges: []ragel.TokenEdge{{On: "=", To: "constant"}}},
		{Name: "constant", Edges: []ragel.TokenEdge{{Any: constant, To: "order"}}},
		{Name: "order", Edges: []ragel.TokenEdge{{Any: and, To: "predicate"}, {Any: order, To: "by"}}},
		{Name: "by", Edges: []ragel.TokenEdge{{Any: by, To: "sort"}}},
		{Name: "sort", Edges: name("direction")},
		{Name: "direction", Result: ReportScalar, Edges: append([]ragel.TokenEdge{{Any: direction, To: "done"}}, sorted...)},
		{Name: "done", Result: ReportScalar, Edges: sorted},
		{Name: "limit", Edges: []ragel.TokenEdge{{Any: size, To: "limited"}}},
		{Name: "limited", Result: ReportScalar, Edges: end},
		{Name: "selection", Edges: []ragel.TokenEdge{{Any: selection, To: "key"}}},
		{Name: "extension", Edges: []ragel.TokenEdge{{Any: extension, To: "file"}}},
		{Name: "key", Result: ReportKey}, {Name: "file", Result: ReportFilename},
	}})
	if err != nil {
		panic(err)
	}
	return g
}

var report = compileReport()

// DeclareReport keeps table-catalog membership separate from the grammar.
// tail is a passive proof of an unchanged suffix after a physical delimiter.
func DeclareReport(b *ragel.Builder) (prefix ragel.FlagID, result, tail ragel.RegID) {
	prefix = b.Flag("read_table_prefix")
	b.PrefixFlag(ragel.PrefixSOI, true, prefix, ReadTablePrefix)
	result = b.Reg("report_query")
	tail = b.ObservationReg("report_assignment_width")
	if err := b.OnTokenPrefix("report_query", report, ragel.PrefixTrimSOI, ragel.TrackMaskAll, true, result, &tail, "select "); err != nil {
		panic(err)
	}
	return
}
