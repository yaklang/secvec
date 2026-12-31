package plans

import "github.com/yaklang/minirehs/ragel"

// A subsequent request may start at a declared end or immediately after
// the terminating empty chunk of a message with conflicting controls.
// Neither production searches through arbitrary application text.
func nextRecord(before string) *ragel.LeadingPlan {
	compile := func(expr string) *ragel.ASCIIClassifier {
		x, err := ragel.CompileASCIIClassifier([]string{expr}, 128)
		if err != nil {
			panic(err)
		}
		return x
	}
	var pre *ragel.ASCIIClassifier
	if before != "" {
		pre = compile(before)
	}
	line := compile("(GET|HEAD|POST|PUT|PATCH|DELETE|TRACE|OPTIONS|CONNECT)[ \t]+[^\\x00-\\x20\\x7f]+[ \t]+HTTP/1[.][01]\r?\n")
	p, err := ragel.CompileLeading(pre, line, 8192)
	if err != nil {
		panic(err)
	}
	return p
}

var followingRecord = nextRecord("")
var conflictingEntity = series(ragel.SeriesRule{ID: SeriesConflictingEntity, Kind: ragel.SeriesLeading, Leading: nextRecord("0+[ \t]*\r?\n\r?\n")})
