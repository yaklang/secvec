package morpheme

import (
	"math/bits"

	"github.com/yaklang/minirehs/ragel"
)

// The lexer emits the same roles for every reducer configuration. Grammar
// activation controls consumers, not the meaning of the retained atoms.
var identifierClasses = [...]struct {
	words string
	roles RoleMask
	op    OperatorCode
}{
	{"or", RoleLogicalOp, OpOr},
	{"and", RoleLogicalOp, OpAnd},
	{"xor", RoleLogicalOp, OpXor},
	{"not", RoleLogicalOp | RolePrefixOp, OpNot},
	{"in", RoleCmpOp, OpIn},
	{"is", RoleCmpOp, OpIs},
	{"like|ilike|rlike|regexp", RoleCmpOp, OpLike},
	{"between", RoleCmpOp, OpBetween},
	{"div", RoleArithOp, OpDiv},
	{"mod", RoleArithOp, OpMod},
	{"end", RoleEnd, OpNone},
	{"null", RoleNullLiteral, OpNone},
	{"true|false", RoleBoolLiteral, OpNone},
	{"from", RoleSourceClause, OpNone},
	{"case", RoleChoice, OpNone},
	{"when", RoleGuard, OpNone},
	{"then", RoleConsequent, OpNone},
	{"else", RoleAlternative, OpNone},
	{"union", RoleSetConnector, OpNone},
	{"where|having", RoleFilterClause, OpNone},
	{"select", RoleProjection, OpNone},
	{"if|as|do|for|var|let|new|set|join|into|exec|eval|with|drop|cast|order|group|limit|alter|while|async|await|const|class|insert|update|delete|create|return|import|typeof|export|declare|execute|default|function|distinct|database|truncate", 0, OpNone},
}

const (
	unitClass          uint64 = 1 << len(identifierClasses)
	keywordClasses            = unitClass - 1
	identifierAlphabet        = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789"
)

// IdentifierPlan keeps the structural vocabulary fixed across consumers.
type IdentifierPlan struct {
	words      *ragel.LexemePlan
	projection *ragel.LexemeProjection
}

// Lexemes exposes the immutable word grammar to the first consumer.
func (p *IdentifierPlan) Lexemes() *ragel.LexemePlan { return p.words }

// CompileIdentifierPlan appends a consumer's whole-word classes to the
// structural dictionary. The result is immutable. Use AdditionalClasses
// to select the consumer's bits without altering their order or case.
func CompileIdentifierPlan(additional []string) (*IdentifierPlan, error) {
	exprs := make([]string, 0, len(identifierClasses)+1+len(additional))
	for _, entry := range identifierClasses {
		exprs = append(exprs, "(?i:"+entry.words+")")
	}
	exprs = append(exprs, "(?i:px|ms|gb|mb|kb|em|vh|vw|cm|mm|hz|db)")
	exprs = append(exprs, additional...)
	cls, err := ragel.CompileASCIIClassifier(exprs, 1024)
	if err != nil {
		return nil, err
	}
	words, err := ragel.CompileLexemePlan(identifierAlphabet, cls)
	if err != nil {
		return nil, err
	}
	projection, err := ragel.CompileLexemeProjection(words, topDigits)
	if err != nil {
		return nil, err
	}
	return &IdentifierPlan{words: words, projection: projection}, nil
}

// AdditionalClasses returns the consumer's class mask for this spelling.
func AdditionalClasses(classes uint64) uint64 { return classes >> (len(identifierClasses) + 1) }

var identifierWords = func() *ragel.LexemePlan {
	p, err := CompileIdentifierPlan(nil)
	if err != nil {
		panic(err)
	}
	return p.Lexemes()
}()

func (l *laneLexer) structuralWord() (RoleMask, OperatorCode, bool) {
	mask := l.ident.Match.Classes() & keywordClasses
	if mask == 0 && l.mixedLetterScripts() {
		mask = l.comparison.Classes() & keywordClasses
	}
	if mask == 0 {
		return 0, OpNone, false
	}
	spec := &identifierClasses[bits.TrailingZeros64(mask)]
	return RoleKeyword | spec.roles, spec.op, true
}
