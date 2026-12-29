package vecplan

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

// SQLExpressions is the compiled, read-only scalar expression vocabulary.
// The plan owns its fold and percent policies. A matching predicate does
// not by itself supply the surrounding field's classification.
func SQLExpressions() *ragel.SQLExprPlan { return sqlExpressions }

var sqlExpressions = ragel.CompileSQLExprPlan(ragel.SQLExprSpec{
	MaxBytes:           MaxNumericView,
	MaxLongPrefixBytes: 8192,
	FoldPlan:           sqlFoldPlan,
	FoldRequireTag:     syntaxQuoteGap,
	PercentPlan:        fieldplan.PercentDecoders().Container,
	PropertyFuncs:      []string{"version", "database", "user", "schema"},
	CodeFuncs:          []string{"ascii", "ord", "length", "hex", "md5", "sha1"},
	DelayFuncs:         []string{"sleep", "pg_sleep", "benchmark"},
	StatementVerbs: []string{
		"select", "exec", "execute", "begin", "copy", "create", "call",
		"declare", "drop", "set", "update", "insert", "delete", "attach",
	},
	AlternateBoolTokens: []string{"naq", "be", "kbe"},
	CaptionExcludeWords: []string{
		"select", "union", "where", "having", "limit", "from", "into",
		"insert", "update", "delete", "drop", "is", "null", "true",
		"false", "like", "between", "not",
	},
})
