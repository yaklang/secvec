package secvec

import "github.com/yaklang/minirehs/ragel"

func init() {
	if err := ragel.SetMorphemeKeywordOps([]ragel.MorphemeKeywordOp{
		{Word: "or", OpCode: ragel.MorphOpLogicOr},
		{Word: "is", OpCode: ragel.MorphOpCmpIdentity},
		{Word: "in", OpCode: ragel.MorphOpCmpSet, Flags: ragel.MorphKeywordAfterVal},
		{Word: "and", OpCode: ragel.MorphOpLogicAnd},
		{Word: "xor", OpCode: ragel.MorphOpLogicXor},
		{Word: "not", OpCode: ragel.MorphOpLogicNot},
		{Word: "like", OpCode: ragel.MorphOpCmpPattern, Flags: ragel.MorphKeywordAfterVal},
		{Word: "between", OpCode: ragel.MorphOpCmpRange},
		{Word: "select", Flags: ragel.MorphKeywordClause},
		{Word: "union", Flags: ragel.MorphKeywordClause},
		{Word: "where", Flags: ragel.MorphKeywordClause},
		{Word: "from", Flags: ragel.MorphKeywordClause},
	}); err != nil {
		panic(err)
	}
}
