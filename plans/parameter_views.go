//go:build minirehs_regions

package plans

import "github.com/yaklang/minirehs/ragel"

// TransportViews keeps the literal-plus and form spellings separate.
// The lenient plans preserve an escaped zero and a malformed suffix.
// The ordinary view requires valid UTF-8 after a single decoding step.
type TransportViews struct {
	FormKeepNUL, LiteralKeepNUL, FormUTF8, LiteralUTF8 *ragel.PercentPlan
}

func ParameterViews() TransportViews { return parameterViews }

var parameterViews = TransportViews{
	FormKeepNUL:    ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, AllowMalformed: true, PreserveEscapedNUL: true}),
	LiteralKeepNUL: ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: false, AllowMalformed: true, PreserveEscapedNUL: true}),
	FormUTF8:       ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: true, RequireUTF8: true}),
	LiteralUTF8:    ragel.CompilePercentPlan(ragel.PercentOptions{PlusAsSpace: false, RequireUTF8: true}),
}
